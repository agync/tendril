//! Group administration facade: the one place group create, add, remove, ingest, and forget
//! policy lives, so the CLI and every binding call the same code.
//!
//! Every function takes the [`StateStore`] and runs its book mutation inside one
//! [`StateStore::update_group_book`] transaction. All signing and verification stays in
//! `tendril-core`; this module only checks roster and root authority, then persists the result.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use tendril_core::crypto::{b64url_decode_array, b64url_encode, device_id, random_bytes};
use tendril_core::error::CoreError;
use tendril_core::group::{
    GroupBook, GroupBuildParams, GroupIngestOutcome, GroupManifest, GroupMember, GroupSigner,
    MAX_ENDPOINT_HINT_LEN, MAX_GROUP_NAME_CHARS, MAX_MEMBER_ENDPOINTS, V2GroupSecrets, add_member,
    create_group, group_id_from_root, remove_member, renew_manifest, resolve_group_peer,
    roster_revokes_member,
};
use tendril_core::group_v2::{
    EdgeGrantSender, EpochBatch, EpochBatchOutcome, EvictedSquatV2, GROUP_V2_VERSION,
    GenesisAnchor, GenesisRoot, GrantIngestOutcome, GroupManifestV2, GroupManifestV2Unsigned,
    GroupMemberMode, GroupMemberV2, GroupRootV2, GroupV2IngestOutcome, MAX_GROUP_V2_SEQ_JUMP,
    MAX_MANIFEST_V2_VALIDITY_SECS, ProposalValidation, QuorumGrant, QuorumRevocationList,
    QuorumSignature, SIG_SCHEME_HYBRID_V1, V2EdgeSecrets, VerifiedQuorumCrl,
    assemble_quorum_manifest, derive_edge_bootstrap, derive_genesis_hash,
    edge_bootstrap_hash_b64url, group_id_from_genesis_hash, rendezvous_key_hash_b64url,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::is_valid_pairing_endpoint_hint;
use tendril_core::roster::{PeerState, Roster};

use super::{
    check_group_capacity, current_unix_secs, ingest_pushed_manifest, require_group_identity,
    root_device_of,
};
use crate::error::RuntimeError;
use crate::store::StateStore;

const ROOT_MEMBER_NAME: &str = "root";
const MAX_RFC3339_UNIX_SECS: u64 = 253_402_300_799;

/// Formats post-1970 Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Result returned by [`group_v2_init_single`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupV2InitResult {
    pub group_id: String,
    pub genesis_hash: [u8; 32],
    pub manifest: GroupManifestV2,
    pub manifest_wire_bytes: Vec<u8>,
}

fn validate_group_name(name: &str) -> Result<(), CoreError> {
    let chars = name.chars().count();
    if chars == 0 || chars > MAX_GROUP_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(CoreError::InvalidGroupManifest(
            "group name must be 1..=64 printable chars".to_owned(),
        ));
    }
    Ok(())
}

fn v2_expires_at(now_unix: u64, ttl_secs: u64) -> Result<u64, CoreError> {
    if ttl_secs == 0 || ttl_secs > MAX_MANIFEST_V2_VALIDITY_SECS {
        return Err(CoreError::InvalidGroupManifest(format!(
            "ttl_secs must be in 1..={MAX_MANIFEST_V2_VALIDITY_SECS}"
        )));
    }
    let expires_at = now_unix.checked_add(ttl_secs).ok_or_else(|| {
        CoreError::InvalidTimestamp("ttl_secs overflows unix timestamp".to_owned())
    })?;
    if expires_at > MAX_RFC3339_UNIX_SECS {
        return Err(CoreError::InvalidTimestamp(
            "expires_at exceeds RFC 3339 year 9999".to_owned(),
        ));
    }
    Ok(expires_at)
}

fn validate_member_endpoints(endpoints: &[String]) -> Result<(), CoreError> {
    if endpoints.len() > MAX_MEMBER_ENDPOINTS {
        return Err(CoreError::InvalidGroupManifest(
            "too many member endpoints".to_owned(),
        ));
    }
    for ep in endpoints {
        if ep.len() > MAX_ENDPOINT_HINT_LEN
            || ep.starts_with("local:")
            || ep.starts_with("unix://")
            || !is_valid_pairing_endpoint_hint(ep)
        {
            return Err(CoreError::InvalidGroupManifest(
                "invalid member endpoint hint".to_owned(),
            ));
        }
    }
    Ok(())
}

fn commit_group_v2_init_single(
    store: &StateStore,
    genesis_hash: [u8; 32],
    manifest: &GroupManifestV2,
    local_id: &str,
    local_static: &[u8; 32],
    rv_secrets: Option<V2GroupSecrets>,
    now_unix: u64,
) -> Result<(), RuntimeError> {
    store.update_group_book(|book| {
        book.register_pinned_genesis_hash(genesis_hash, None)?;
        book.ingest_group_manifest_v2(manifest, local_id, local_static, now_unix, None, None)?;
        if let Some(secrets) = rv_secrets {
            book.install_secrets_v2(
                &manifest.group_id,
                local_id,
                local_id,
                local_static,
                secrets,
                now_unix,
            )?;
        }
        Ok(())
    })
}

/// Initializes a 1-of-1 v2 quorum group rooted at `identity`.
///
/// Validates parameters, persists the R12 signing guard via
/// [`StateStore::prepare_and_sign_manifest_v2`] before signing, then registers the genesis pin,
/// ingests the signed manifest, and installs rendezvous secrets (when `min_wire_version == 2`,
/// with `rv_seq = 1`; `min_wire_version == 1` uses `rv_seq = 0` with no secrets) inside one atomic
/// [`StateStore::update_group_book`] transaction.
#[allow(clippy::too_many_arguments)]
pub fn group_v2_init_single(
    store: &StateStore,
    identity: &EndpointIdentity,
    name: &str,
    min_wire_version: u8,
    endpoints: Vec<String>,
    ttl_secs: u64,
    now_unix: u64,
) -> Result<GroupV2InitResult, RuntimeError> {
    if !matches!(min_wire_version, 1 | 2) {
        return Err(
            CoreError::InvalidGroupManifest("min_wire_version must be 1 or 2".to_owned()).into(),
        );
    }
    let expires_at = v2_expires_at(now_unix, ttl_secs)?;
    validate_group_name(name)?;
    let normalized_endpoints = normalize_hints(endpoints);
    validate_member_endpoints(&normalized_endpoints)?;

    let local_id = identity.device_id();
    let local_static = *identity.static_key().public_bytes();
    let salt = random_bytes::<16>()?;
    let anchor = GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&salt),
        threshold: 1,
        initial_roots: vec![GenesisRoot {
            device_id: local_id.clone(),
            signing_pub_hash: b64url_encode(&identity.signing_key().signing_pub_hash()),
            votes: 1,
        }],
        recovery_commitment: None,
    };
    let genesis_hash = derive_genesis_hash(&anchor)?;
    let group_id = group_id_from_genesis_hash(&genesis_hash);
    let (rv_seq, rv_secrets, rv_hash, edge_hash) = if min_wire_version == 2 {
        let secrets = V2GroupSecrets::generate(1)?;
        let edge_key =
            derive_edge_bootstrap(secrets.group_rendezvous_key(), &genesis_hash, &group_id)?;
        let rv_hash = rendezvous_key_hash_b64url(&group_id, secrets.group_rendezvous_key())?;
        let edge_hash = edge_bootstrap_hash_b64url(&group_id, &edge_key)?;
        (1, Some(secrets), Some(rv_hash), Some(edge_hash))
    } else {
        (0, None, None, None)
    };
    let root_member = GroupMemberV2::new(
        &local_static,
        ROOT_MEMBER_NAME,
        GroupMemberMode::Root,
        identity.signing_key().public_key(),
        normalized_endpoints,
        default_group_caps(&group_id),
    );
    let unsigned = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: group_id.clone(),
        genesis_hash: b64url_encode(&genesis_hash),
        name: name.to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq,
        min_wire_version,
        ts: format_rfc3339_utc(now_unix),
        expires_at: format_rfc3339_utc(expires_at),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: local_id.clone(),
            votes: 1,
        }],
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(BTreeMap::from([(
            local_id.clone(),
            identity.signing_key().public_key().to_b64url(),
        )])),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: rv_hash,
        edge_bootstrap_hash: edge_hash,
        members: vec![root_member],
        revoked_members: Vec::new(),
    };

    let share = store.prepare_and_sign_manifest_v2(&unsigned, identity, &[], now_unix)?;
    let manifest = assemble_quorum_manifest(unsigned, vec![share])?;
    let manifest_wire_bytes = manifest.to_wire_bytes()?;
    commit_group_v2_init_single(
        store,
        genesis_hash,
        &manifest,
        &local_id,
        &local_static,
        rv_secrets,
        now_unix,
    )?;

    Ok(GroupV2InitResult {
        group_id,
        genesis_hash,
        manifest,
        manifest_wire_bytes,
    })
}

/// Capabilities granted to a member when none are requested: send and receive in `group_id`.
#[must_use]
pub fn default_group_caps(group_id: &str) -> Vec<String> {
    vec![
        format!("group.send:{group_id}"),
        format!("group.recv:{group_id}"),
    ]
}

/// Prefixes a bare `ip:port` socket address with `direct:`; other hints pass through unchanged.
#[must_use]
pub fn normalize_endpoint_hint(hint: String) -> String {
    if hint.parse::<SocketAddr>().is_ok() {
        format!("direct:{hint}")
    } else {
        hint
    }
}

fn normalize_hints(hints: Vec<String>) -> Vec<String> {
    hints.into_iter().map(normalize_endpoint_hint).collect()
}

fn is_local_root(book: &GroupBook, group_id: &str, identity: &EndpointIdentity) -> bool {
    book.root_signing_pub(group_id) == Some(identity.signing_key().public_key())
}

/// The stored manifest and the key to sign the next one with. A root can hold a manifest whose key
/// it never got, because only an admin sends keys; it then goes on with a fresh one.
fn root_admin_view(
    book: &GroupBook,
    group_id: &str,
    identity: &EndpointIdentity,
) -> Result<(GroupManifest, V2GroupSecrets), CoreError> {
    let manifest = book
        .manifest(group_id)
        .cloned()
        .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
    if !is_local_root(book, group_id, identity) {
        return Err(CoreError::GroupUnauthorized(format!(
            "only the group root can change {group_id}"
        )));
    }
    let secrets = match book.secrets(group_id) {
        Some(secrets) if secrets.seq() == manifest.seq => secrets.clone(),
        other => {
            tracing::warn!(
                group = %group_id,
                manifest_seq = manifest.seq,
                secrets_seq = ?other.map(V2GroupSecrets::seq),
                "v1 group root has no rendezvous secrets for its stored manifest seq; \
                 generating fresh secrets (expected after receiving a manifest without its key \
                 or after restoring an older root state backup)"
            );
            V2GroupSecrets::generate(manifest.seq)?
        }
    };
    Ok((manifest, secrets))
}

/// Creates a group rooted at `identity` and persists its manifest and rendezvous secrets.
///
/// `min_wire_version` is the wire floor recorded in the manifest. Bare socket addresses in
/// `endpoints` become `direct:` hints. Refuses when this identity already roots the group or
/// when [`check_group_capacity`] fails.
pub fn group_create(
    store: &StateStore,
    identity: &EndpointIdentity,
    name: &str,
    min_wire_version: u8,
    endpoints: Vec<String>,
) -> Result<GroupManifest, RuntimeError> {
    require_group_identity(identity)?;
    let group_id = group_id_from_root(identity.signing_key().public_key());
    let root_member = GroupMember::new(
        identity.static_key().public_bytes(),
        ROOT_MEMBER_NAME,
        identity.signing_key().public_key(),
        normalize_hints(endpoints),
        default_group_caps(&group_id),
    );
    let now = current_unix_secs();
    let (manifest, secrets) = create_group(
        identity.signing_key(),
        name,
        min_wire_version,
        root_member,
        GroupBuildParams::new(now),
    )?;
    let local_id = identity.device_id();
    store.update_group_book(|book| {
        if book.manifest(&group_id).is_some() {
            return Err(CoreError::GroupUnauthorized(format!(
                "this identity already roots {group_id}"
            ))
            .into());
        }
        check_group_capacity(book, &local_id, &group_id)?;
        book.ingest_group_manifest(&manifest, now, None)?;
        book.install_secrets(&group_id, secrets.clone())?;
        Ok(())
    })?;
    Ok(manifest)
}

/// Adds the paired peer `peer_device_id` to a group `identity` roots and returns the new
/// manifest.
///
/// The peer is every roster entry whose stored or static-derived device id is `peer_device_id`
/// (a reverse pairing can leave a host label and a `dev_` entry for one peer): none may be
/// revoked or CRL-revoked, and one must be `Active` with a known signing key. Empty `caps` grant
/// [`default_group_caps`]. Only the group root may add members.
pub fn group_add_member(
    store: &StateStore,
    identity: &EndpointIdentity,
    group_id: &str,
    peer_device_id: &str,
    caps: Vec<String>,
    endpoints: Vec<String>,
) -> Result<GroupManifest, RuntimeError> {
    require_group_identity(identity)?;
    let roster = store.load_roster()?;
    let (_, entry) = resolve_group_peer(
        &roster,
        |e| e.device_id == peer_device_id || device_id(&e.static_pub) == peer_device_id,
        None,
    )
    .map_err(|err| match err {
        CoreError::PeerNotFound(_) => CoreError::PeerNotFound(peer_device_id.to_owned()),
        CoreError::PeerPending(_) => CoreError::PeerPending(peer_device_id.to_owned()),
        CoreError::PeerRevoked(_) => CoreError::PeerRevoked(peer_device_id.to_owned()),
        CoreError::IncompletePin(_) => CoreError::IncompletePin(peer_device_id.to_owned()),
        other => other,
    })?;
    let signing_pub = entry
        .signing_pub
        .as_ref()
        .ok_or_else(|| CoreError::IncompletePin(peer_device_id.to_owned()))?;
    let caps = if caps.is_empty() {
        default_group_caps(group_id)
    } else {
        caps
    };
    let member = GroupMember::new(
        &entry.static_pub,
        entry.name.clone(),
        signing_pub,
        normalize_hints(endpoints),
        caps,
    );
    let now = current_unix_secs();
    store.update_group_book(|book| {
        let (prev, secrets) = root_admin_view(book, group_id, identity)?;
        let (manifest, next_secrets) = add_member(
            &prev,
            &GroupSigner::root(identity.signing_key()),
            member.clone(),
            &secrets,
            GroupBuildParams::new(now),
        )?;
        book.ingest_group_manifest(&manifest, now, None)?;
        book.install_secrets(group_id, next_secrets)?;
        Ok(manifest)
    })
}

/// Revokes `peer_device_id` from a group `identity` roots, rotates the rendezvous key, and
/// returns the new manifest. Only the group root may remove members.
pub fn group_remove_member(
    store: &StateStore,
    identity: &EndpointIdentity,
    group_id: &str,
    peer_device_id: &str,
) -> Result<GroupManifest, RuntimeError> {
    require_group_identity(identity)?;
    let now = current_unix_secs();
    store.update_group_book(|book| {
        let (prev, secrets) = root_admin_view(book, group_id, identity)?;
        let (manifest, next_secrets) = remove_member(
            &prev,
            &GroupSigner::root(identity.signing_key()),
            peer_device_id,
            &secrets,
            GroupBuildParams::new(now),
        )?;
        book.ingest_group_manifest(&manifest, now, None)?;
        book.install_secrets(group_id, next_secrets)?;
        Ok(manifest)
    })
}

/// Re-signs a group `identity` roots at `seq + 1` with the same members and an expiry `ttl_secs`
/// from now, and returns the new manifest. The rendezvous key is unchanged, unless this root holds
/// none for the stored manifest: then it makes a new one. Only the group root may renew; an already
/// expired group can be renewed.
pub fn group_renew(
    store: &StateStore,
    identity: &EndpointIdentity,
    group_id: &str,
    ttl_secs: u64,
) -> Result<GroupManifest, RuntimeError> {
    require_group_identity(identity)?;
    let now = current_unix_secs();
    let params = GroupBuildParams {
        validity_secs: ttl_secs,
        ..GroupBuildParams::new(now)
    };
    store.update_group_book(|book| {
        let (prev, secrets) = root_admin_view(book, group_id, identity)?;
        let (manifest, next_secrets) = renew_manifest(
            &prev,
            &GroupSigner::root(identity.signing_key()),
            &secrets,
            params,
        )?;
        book.ingest_group_manifest(&manifest, now, None)?;
        book.install_secrets(group_id, next_secrets)?;
        Ok(manifest)
    })
}

/// Outcome of [`group_v2_renew`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupV2Renewal {
    /// The local root holds a quorum on its own: the manifest is signed and stored.
    Signed(GroupManifestV2),
    /// Nothing is stored yet: roots sign this body with
    /// [`group_v2_prepare_and_sign_manifest`], then it is assembled and ingested.
    Proposal(GroupManifestV2Unsigned),
}

/// Refuses signing a v2 manifest that still lists any member revoked by the root's local roster.
fn check_v2_members_not_revoked(
    roster: &Roster,
    manifest_body: &GroupManifestV2Unsigned,
    renewing: bool,
) -> Result<(), CoreError> {
    for member in &manifest_body.members {
        if roster_revokes_member(
            roster,
            &member.device_id,
            &member.static_pub,
            &member.relay_pub,
            &member.signing_pub_hash,
        ) {
            let msg = if renewing {
                format!(
                    "{} is revoked in the local roster; cannot renew a manifest that still lists \
                     it; propose a new manifest that removes {} (moving it to revoked_members and \
                     rotating the group key when min_wire_version is 2) and re-sign",
                    member.device_id, member.device_id
                )
            } else {
                format!(
                    "{} is revoked in the local roster; remove it from the manifest and re-sign",
                    member.device_id
                )
            };
            return Err(CoreError::GroupMemberRevoked(msg));
        }
    }
    Ok(())
}

/// Refuses signing a v2 manifest whose member keys conflict with confirmed or revoked entries or
/// trust anchors in the root's local roster.
///
/// Unconfirmed `Pending` entries are ignored so an unconfirmed claim cannot block signing. A
/// member unknown to the roster (neither `static_pub` nor either half of its signing key appears
/// in any checked key) is allowed because the manifest carries only `signing_pub_hash` and
/// `relay_pub`, not the full hybrid signing key.
fn check_v2_member_keys_against_roster(
    roster: &Roster,
    manifest_body: &GroupManifestV2Unsigned,
) -> Result<(), CoreError> {
    type KnownSigningKey<'a> = ([u8; 32], &'a [u8; 32], Option<[u8; 32]>);
    let known_keys: Vec<KnownSigningKey<'_>> = roster
        .entries()
        .filter(|(_, e)| matches!(e.state, PeerState::Active | PeerState::Revoked))
        .filter_map(|(_, e)| {
            e.signing_pub
                .as_ref()
                .map(|key| (key.sha256_hash(), key.ed25519_bytes(), Some(e.static_pub)))
        })
        .chain(roster.trust_anchors().map(|(_, a)| {
            (
                a.signing_pub.sha256_hash(),
                a.signing_pub.ed25519_bytes(),
                None,
            )
        }))
        .collect();
    for member in &manifest_body.members {
        let static_pub = b64url_decode_array::<32>(&member.static_pub).map_err(|_| {
            CoreError::InvalidGroupManifest(format!(
                "member {} static_pub must be 32 bytes b64url",
                member.device_id
            ))
        })?;
        let relay_pub = b64url_decode_array::<32>(&member.relay_pub).map_err(|_| {
            CoreError::InvalidGroupManifest(format!(
                "member {} relay_pub must be 32 bytes b64url",
                member.device_id
            ))
        })?;
        let signing_hash = b64url_decode_array::<32>(&member.signing_pub_hash).map_err(|_| {
            CoreError::InvalidGroupManifest(format!(
                "member {} signing_pub_hash must be 32 bytes b64url",
                member.device_id
            ))
        })?;
        for &(known_hash, known_relay, entry_static) in &known_keys {
            let hash_matches = known_hash == signing_hash;
            let relay_matches = *known_relay == relay_pub;
            if entry_static == Some(static_pub) && !(hash_matches && relay_matches) {
                return Err(CoreError::InvalidGroupManifest(format!(
                    "member {} relay_pub and signing_pub_hash do not match its roster signing key",
                    member.device_id
                )));
            }
            if hash_matches != relay_matches {
                return Err(CoreError::InvalidGroupManifest(format!(
                    "member {} relay_pub and signing_pub_hash conflict with a known signing key",
                    member.device_id
                )));
            }
        }
    }
    Ok(())
}

/// Renews a v2 group at the same epoch: same members and roots, a higher `seq`, and an expiry
/// `ttl_secs` after `now_unix`. The caller must be an active root; an already expired group can
/// be renewed.
///
/// Refuses before recording an R12 signing guard when any member is revoked by the local roster
/// or when its `relay_pub` and `signing_pub_hash` conflict with confirmed or revoked keys in the
/// local roster. When this root has signed a change that is not stored yet, renewing would
/// overtake it (a removal would then not happen), so it is refused unless `supersede_signed` is
/// set.
pub fn group_v2_renew(
    store: &StateStore,
    identity: &EndpointIdentity,
    group_id: &str,
    ttl_secs: u64,
    supersede_signed: bool,
    now_unix: u64,
) -> Result<GroupV2Renewal, RuntimeError> {
    let expires_at = v2_expires_at(now_unix, ttl_secs)?;
    let local_id = identity.device_id();
    let roster = store.load_roster()?;
    let not_found = || CoreError::GroupNotFound(group_id.to_owned());
    // Built and recorded as signed under one lock, so the body matches the stored manifest.
    let (base, body, prepared) = store.update_group_book(|book| {
        let base = book.manifest_v2(group_id).ok_or_else(not_found)?.clone();
        let pinned_here = book
            .pinned_root_pubs_v2(group_id)
            .and_then(|pubs| pubs.get(&local_id))
            == Some(identity.signing_key().public_key());
        let revoked = base.revoked_members.contains(&local_id)
            || book
                .active_crl_v2(group_id)
                .is_some_and(|crl| crl.revoked_devices.contains(&local_id));
        let votes = base
            .roots
            .iter()
            .find(|root| root.device_id == local_id)
            .filter(|_| pinned_here && !revoked)
            .map(|root| root.votes)
            .ok_or_else(|| {
                CoreError::GroupUnauthorized(format!("only an active root can renew {group_id}"))
            })?;
        if book.pending_proposal_v2(group_id).is_some() {
            return Err(CoreError::GroupEquivocation(format!(
                "a root change this root signed for {group_id} is still open and blocks renewal; \
                 finish it first (group v2 pending-proposal prints it)"
            ))
            .into());
        }
        let next_seq = book.next_signing_seq_v2(group_id).ok_or_else(not_found)?;
        if next_seq - base.seq > MAX_GROUP_V2_SEQ_JUMP {
            return Err(CoreError::InvalidGroupManifest(format!(
                "seq jump exceeds the per-ingest bound: this root already signed too far above \
                 the stored seq {} for another renewal, so only a root change (a new root epoch) \
                 moves {group_id} on. If that signed change can still be finished, assemble and \
                 ingest it instead",
                base.seq
            ))
            .into());
        }
        if let Some(seq) = book.unstored_signed_seq_v2(group_id)
            && !supersede_signed
        {
            return Err(CoreError::GroupEquivocation(format!(
                "this root recorded a signature at seq {seq} that is not stored here, and \
                 renewing would overtake that change. Assemble and ingest it if it can still be \
                 finished. If it cannot, for example after a renewal that stopped before \
                 signing, renew anyway with --supersede-signed"
            ))
            .into());
        }

        let mut body = base.unsigned();
        body.seq = next_seq;
        body.ts = format_rfc3339_utc(now_unix);
        body.expires_at = format_rfc3339_utc(expires_at);
        body.genesis = None;
        body.prev_epoch_hash = None;
        body.root_signing_pubs = None;
        body.recovery = None;

        check_v2_members_not_revoked(&roster, &body, true)?;
        check_v2_member_keys_against_roster(&roster, &body)?;

        let prepared = if votes < base.threshold {
            book.validate_manifest_proposal(&body, &local_id, &[], now_unix)?;
            None
        } else {
            Some(book.prepare_manifest_share(&body, &local_id, &[], now_unix)?)
        };
        Ok((base, body, prepared))
    })?;
    let Some(prepared) = prepared else {
        return Ok(GroupV2Renewal::Proposal(body));
    };
    let manifest = assemble_quorum_manifest(body, vec![prepared.sign(identity.signing_key())?])?;
    commit_renewal(store, identity, &base, &manifest, now_unix)?;
    Ok(GroupV2Renewal::Signed(manifest))
}

/// Stores a renewal built from `base`, unless the stored manifest has changed since.
fn commit_renewal(
    store: &StateStore,
    identity: &EndpointIdentity,
    base: &GroupManifestV2,
    manifest: &GroupManifestV2,
    now_unix: u64,
) -> Result<(), RuntimeError> {
    store.update_group_book(|book| {
        let group_id = &base.group_id;
        if book.manifest_v2(group_id) != Some(base) {
            return Err(CoreError::GroupEquivocation(format!(
                "{group_id} changed while it was being renewed; run renew again"
            ))
            .into());
        }
        book.ingest_group_manifest_v2(
            manifest,
            &identity.device_id(),
            identity.static_key().public_bytes(),
            now_unix,
            None,
            None,
        )?;
        Ok(())
    })
}

/// Parses a manifest from its strict JSON wire form and ingests it as pushed by the
/// authenticated peer `sender_device_id`.
///
/// Unknown fields and oversized input are refused by `tendril-core`; first-contact,
/// capacity rules, and the trailing v1 root warning are those of [`ingest_pushed_manifest`]
/// (also emitted by `handle_session_group_frame` and `GroupPool`).
pub fn group_ingest_manifest(
    store: &StateStore,
    local_device_id: &str,
    sender_device_id: &str,
    manifest_json: &str,
) -> Result<GroupIngestOutcome, RuntimeError> {
    let manifest = GroupManifest::from_wire_bytes(manifest_json.as_bytes())?;
    ingest_pushed_manifest(store, local_device_id, sender_device_id, &manifest)
}

/// Deletes every record of `group_id`: manifest, rendezvous secrets, group-scoped pairwise
/// secrets, and pins. Refuses for the group root, which must keep its signing authority.
pub fn group_forget(
    store: &StateStore,
    local_device_id: &str,
    group_id: &str,
) -> Result<(), RuntimeError> {
    store.update_group_book(|book| {
        let manifest = book
            .manifest(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        if root_device_of(book, manifest).as_deref() == Some(local_device_id) {
            return Err(
                CoreError::GroupUnauthorized(format!("the root cannot forget {group_id}")).into(),
            );
        }
        book.forget_group(group_id);
        Ok(())
    })
}

/// Sender authentication context for [`group_v2_ingest_local_grant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupV2GrantSender<'a> {
    /// Received over a group-bound session from an active root or routed mesh hub.
    GroupBound {
        sender_device_id: &'a str,
        sender_is_routed_mesh: bool,
    },
    /// Received over an unbound ordinary paired session from a root in the local roster.
    UnboundPaired { sender_device_id: &'a str },
}

/// Read-only R12 proposal validation against the stored group book under a shared lock.
pub fn group_v2_validate_proposal(
    store: &StateStore,
    manifest_body: &GroupManifestV2Unsigned,
    own_device_id: &str,
    pre_signed_new_shares: &[QuorumSignature],
    now_unix: u64,
) -> Result<ProposalValidation, RuntimeError> {
    store.validate_manifest_proposal_v2(
        manifest_body,
        own_device_id,
        pre_signed_new_shares,
        now_unix,
    )
}

/// Validates member keys against the local roster, then persists R12 signing guards under
/// exclusive `.groups.lock` + `fsync` before signing.
///
/// Refuses without recording signing guards if any member is revoked by the local roster or if
/// its `relay_pub` and `signing_pub_hash` conflict with an `Active` or `Revoked` roster entry or
/// trust anchor. Unknown devices (not present in those roster records by `static_pub` or either
/// half of a known signing key) are allowed because proposals omit the full hybrid signing key.
pub fn group_v2_prepare_and_sign_manifest(
    store: &StateStore,
    manifest_body: &GroupManifestV2Unsigned,
    identity: &EndpointIdentity,
    pre_signed_new_shares: &[QuorumSignature],
    now_unix: u64,
) -> Result<QuorumSignature, RuntimeError> {
    let roster = store.load_roster()?;
    check_v2_members_not_revoked(&roster, manifest_body, false)?;
    check_v2_member_keys_against_roster(&roster, manifest_body)?;
    store.prepare_and_sign_manifest_v2(manifest_body, identity, pre_signed_new_shares, now_unix)
}

/// Registers an out-of-band `pinned_genesis_hash` reservation, evicting unpinned squats.
pub fn group_v2_register_pinned_genesis(
    store: &StateStore,
    genesis_hash: [u8; 32],
    checkpoint: Option<(u64, [u8; 32])>,
) -> Result<Option<EvictedSquatV2>, RuntimeError> {
    store.update_group_book(|book| Ok(book.register_pinned_genesis_hash(genesis_hash, checkpoint)?))
}

/// Ingests a `GroupManifestV2`, loading the roster before locking the group book when paired.
pub fn group_v2_ingest_manifest(
    store: &StateStore,
    manifest: &GroupManifestV2,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    now_unix: u64,
    bound_group_id: Option<&str>,
    paired_sender_device_id: Option<&str>,
) -> Result<GroupV2IngestOutcome, RuntimeError> {
    let roster = match paired_sender_device_id {
        Some(_) => Some(store.load_roster()?),
        None => None,
    };
    store.update_group_book(|book| {
        let paired = paired_sender_device_id.zip(roster.as_ref());
        Ok(book.ingest_group_manifest_v2(
            manifest,
            local_device_id,
            local_static_pub,
            now_unix,
            bound_group_id,
            paired,
        )?)
    })
}

/// Ingests a single-page `EpochBatch` (requiring `tip`), loading the roster before locking the
/// group book when paired.
///
/// Multi-page catch-up staging (`GroupBook::pending_epoch_catchups`) is in-memory only and is not
/// persisted across disk transactions, so batches with `tip == None` are rejected without writing.
#[allow(clippy::too_many_arguments)]
pub fn group_v2_ingest_epoch_batch(
    store: &StateStore,
    peer_session_id: u64,
    batch: &EpochBatch,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    now_unix: u64,
    bound_group_id: Option<&str>,
    paired_sender_device_id: Option<&str>,
    bound_sender: Option<(&str, bool)>,
) -> Result<EpochBatchOutcome, RuntimeError> {
    if batch.tip.is_none() {
        return Err(CoreError::InvalidGroupManifest(
            "group_v2_ingest_epoch_batch requires tip; use GroupBook::ingest_epoch_batch for multi-page catch-up"
                .to_owned(),
        )
        .into());
    }
    let roster = match paired_sender_device_id {
        Some(_) => Some(store.load_roster()?),
        None => None,
    };
    store.update_group_book(|book| {
        let paired = paired_sender_device_id.zip(roster.as_ref());
        Ok(book.ingest_epoch_batch(
            peer_session_id,
            batch,
            local_device_id,
            local_static_pub,
            now_unix,
            bound_group_id,
            paired,
            bound_sender,
        )?)
    })
}

/// Verifies and stores a v2 `QuorumRevocationList`, running the core Section 6.3 sweep.
pub fn group_v2_ingest_crl(
    store: &StateStore,
    crl: &QuorumRevocationList,
    local_device_id: &str,
    now_unix: u64,
) -> Result<VerifiedQuorumCrl, RuntimeError> {
    store.update_group_book(|book| Ok(book.ingest_quorum_crl(crl, local_device_id, now_unix)?))
}

/// Verifies and persists a local `QuorumGrant`, loading the roster before locking the group book
/// when `sender` is [`GroupV2GrantSender::UnboundPaired`].
pub fn group_v2_ingest_local_grant(
    store: &StateStore,
    grant: &QuorumGrant,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    sender: GroupV2GrantSender<'_>,
    now_unix: u64,
) -> Result<GrantIngestOutcome, RuntimeError> {
    let roster = match sender {
        GroupV2GrantSender::UnboundPaired { .. } => Some(store.load_roster()?),
        GroupV2GrantSender::GroupBound { .. } => None,
    };
    store.update_group_book(|book| {
        let core_sender = match sender {
            GroupV2GrantSender::GroupBound {
                sender_device_id,
                sender_is_routed_mesh,
            } => EdgeGrantSender::GroupBound {
                sender_device_id,
                sender_is_routed_mesh,
            },
            GroupV2GrantSender::UnboundPaired { sender_device_id } => {
                let Some(roster) = roster.as_ref() else {
                    return Err(RuntimeError::Storage(
                        "missing roster for unbound paired sender".to_owned(),
                    ));
                };
                EdgeGrantSender::UnboundPaired {
                    sender_device_id,
                    roster,
                }
            }
        };
        Ok(book.ingest_local_quorum_grant(
            grant,
            local_device_id,
            local_static_pub,
            core_sender,
            now_unix,
        )?)
    })
}

/// Installs `0x0B` group rendezvous secrets for a v2 group after core R11 verification. Refuses a
/// sender the local roster revokes.
pub fn group_v2_install_secrets(
    store: &StateStore,
    group_id: &str,
    sender_device_id: &str,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    secrets: V2GroupSecrets,
    now_unix: u64,
) -> Result<(), RuntimeError> {
    if sender_device_id != local_device_id {
        super::sender_ok(&store.load_roster()?, sender_device_id)?;
    }
    store.update_group_book(|book| {
        Ok(book.install_secrets_v2(
            group_id,
            sender_device_id,
            local_device_id,
            local_static_pub,
            secrets,
            now_unix,
        )?)
    })
}

/// Installs `0x0F` edge bootstrap secrets for a v2 group after core R11 verification.
pub fn group_v2_install_edge_secrets(
    store: &StateStore,
    group_id: &str,
    sender_device_id: &str,
    local_device_id: &str,
    local_static_pub: &[u8; 32],
    secrets: V2EdgeSecrets,
    now_unix: u64,
) -> Result<(), RuntimeError> {
    store.update_group_book(|book| {
        Ok(book.install_edge_secrets_v2(
            group_id,
            sender_device_id,
            local_device_id,
            local_static_pub,
            secrets,
            now_unix,
        )?)
    })
}

/// Removes a stored v2 group record while preserving durable R12 `signing_guards_v2`.
///
/// Refuses active unrevoked `root`s with [`CoreError::GroupUnauthorized`], unless the local
/// roster revokes the peer that pushed the group or the roots it needs
/// ([`GroupBook::root_may_leave_v2`]).
pub fn group_v2_forget(
    store: &StateStore,
    local_device_id: &str,
    group_id: &str,
) -> Result<(), RuntimeError> {
    let roster = store.load_roster()?;
    store.update_group_book(|book| {
        let manifest = book
            .manifest_v2(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        let is_active_root = manifest
            .roots
            .iter()
            .any(|r| r.device_id == local_device_id)
            && !manifest
                .revoked_members
                .iter()
                .any(|r| r == local_device_id)
            && !book
                .active_crl_v2(group_id)
                .is_some_and(|crl| crl.revoked_devices.iter().any(|r| r == local_device_id))
            && manifest
                .members
                .iter()
                .any(|m| m.device_id == local_device_id && m.mode == GroupMemberMode::Root);
        if is_active_root && !book.root_may_leave_v2(&roster, group_id) {
            return Err(CoreError::GroupUnauthorized(format!(
                "an active root cannot forget {group_id}"
            ))
            .into());
        }
        book.forget_group_v2(group_id);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tendril_core::crypto::{SigningKeypair, StaticKeypair};

    #[test]
    fn a_renewal_built_from_an_older_manifest_is_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let identity = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x42; 32]),
            SigningKeypair::from_seed([0x82; 32]),
        );
        let now = 1_795_564_800;
        let day = 86_400;
        let first =
            group_v2_init_single(&store, &identity, "team", 2, vec![], 30 * day, now).unwrap();
        let gid = &first.group_id;
        let GroupV2Renewal::Signed(second) =
            group_v2_renew(&store, &identity, gid, day, false, now).unwrap()
        else {
            panic!("a single root renews on its own");
        };

        // `second` is stored now, so a renewal built from the first manifest is out of date.
        let late = commit_renewal(&store, &identity, &first.manifest, &second, now);
        assert!(
            matches!(
                late,
                Err(RuntimeError::Core(CoreError::GroupEquivocation(ref why)))
                    if why.contains("changed while")
            ),
            "{late:?}"
        );
        assert_eq!(
            store.load_group_book().unwrap().manifest_v2(gid),
            Some(&second)
        );
        commit_renewal(&store, &identity, &second, &second, now).unwrap();
    }

    #[test]
    fn commit_group_v2_init_single_rolls_back_on_secret_install_failure() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let identity = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x41; 32]),
            SigningKeypair::from_seed([0x81; 32]),
        );
        let now = 1_795_564_800;
        let local_id = identity.device_id();
        let local_static = *identity.static_key().public_bytes();
        let anchor = GenesisAnchor {
            v: GROUP_V2_VERSION,
            salt: b64url_encode(&[0x55; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: local_id.clone(),
                signing_pub_hash: b64url_encode(&identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let genesis_hash = derive_genesis_hash(&anchor).unwrap();
        let group_id = group_id_from_genesis_hash(&genesis_hash);
        let valid_secrets = V2GroupSecrets::generate(1).unwrap();
        let edge_key = derive_edge_bootstrap(
            valid_secrets.group_rendezvous_key(),
            &genesis_hash,
            &group_id,
        )
        .unwrap();
        let rv_hash =
            rendezvous_key_hash_b64url(&group_id, valid_secrets.group_rendezvous_key()).unwrap();
        let edge_hash = edge_bootstrap_hash_b64url(&group_id, &edge_key).unwrap();
        let unsigned = GroupManifestV2Unsigned {
            v: GROUP_V2_VERSION,
            group_id: group_id.clone(),
            genesis_hash: b64url_encode(&genesis_hash),
            name: "atomic-test".to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq: 1,
            min_wire_version: 2,
            ts: format_rfc3339_utc(now),
            expires_at: format_rfc3339_utc(now + 3600),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: local_id.clone(),
                votes: 1,
            }],
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(BTreeMap::from([(
                local_id.clone(),
                identity.signing_key().public_key().to_b64url(),
            )])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rv_hash),
            edge_bootstrap_hash: Some(edge_hash),
            members: vec![GroupMemberV2::new(
                &local_static,
                ROOT_MEMBER_NAME,
                GroupMemberMode::Root,
                identity.signing_key().public_key(),
                Vec::new(),
                default_group_caps(&group_id),
            )],
            revoked_members: Vec::new(),
        };
        let share = store
            .prepare_and_sign_manifest_v2(&unsigned, &identity, &[], now)
            .unwrap();
        let manifest = assemble_quorum_manifest(unsigned, vec![share]).unwrap();

        let wrong_secrets = V2GroupSecrets::generate(1).unwrap();
        let err = commit_group_v2_init_single(
            &store,
            genesis_hash,
            &manifest,
            &local_id,
            &local_static,
            Some(wrong_secrets),
            now,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::Core(CoreError::GroupRendezvousMismatch(_))
        ));

        let reloaded = store.load_group_book().unwrap();
        assert!(reloaded.manifest_v2(&group_id).is_none());
        assert!(reloaded.secrets_v2(&group_id).is_none());
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("groups.json")).unwrap())
                .unwrap();
        assert!(raw.get("pinned_genesis_hashes").is_none());
        assert!(raw.get("groups_v2").is_none());
        assert!(
            raw.get("signing_guards_v2")
                .and_then(|v| v.get(b64url_encode(&genesis_hash)))
                .is_some()
        );
    }

    #[test]
    fn v1_root_warns_when_trailing_self_signed_manifest_or_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let root = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x43; 32]),
            SigningKeypair::from_seed([0x83; 32]),
        );
        let peer = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x44; 32]),
            SigningKeypair::from_seed([0x84; 32]),
        );
        let root_id = root.device_id();
        let peer_id = peer.device_id();
        store
            .update_roster(|roster| {
                roster.insert_pinned_host(
                    peer_id.clone(),
                    "peer".to_owned(),
                    *peer.static_key().public_bytes(),
                    Some(peer.signing_key().public_key().clone()),
                    0,
                    Vec::new(),
                )?;
                Ok(())
            })
            .unwrap();

        let m1 = group_create(&store, &root, "team", 2, vec![]).unwrap();
        let gid = m1.group_id.clone();
        let secrets1 = store
            .load_group_book()
            .unwrap()
            .secrets(&gid)
            .unwrap()
            .clone();
        let now = current_unix_secs();
        let (m2, _) = renew_manifest(
            &m1,
            &GroupSigner::root(root.signing_key()),
            &secrets1,
            GroupBuildParams::new(now),
        )
        .unwrap();
        let (m2_fork, _) = renew_manifest(
            &m1,
            &GroupSigner::root(root.signing_key()),
            &secrets1,
            GroupBuildParams {
                validity_secs: 7_200,
                ..GroupBuildParams::new(now)
            },
        )
        .unwrap();
        let m1_json = String::from_utf8(m1.to_wire_bytes().unwrap()).unwrap();
        let m2_json = String::from_utf8(m2.to_wire_bytes().unwrap()).unwrap();
        let m2_fork_json = String::from_utf8(m2_fork.to_wire_bytes().unwrap()).unwrap();

        let same_warnings = crate::test_log::Warnings::default();
        tracing::subscriber::with_default(same_warnings.clone(), || {
            group_ingest_manifest(&store, &root_id, &peer_id, &m1_json).unwrap();
        });
        assert!(same_warnings.lines().is_empty());

        let ahead_warnings = crate::test_log::Warnings::default();
        let out = tracing::subscriber::with_default(ahead_warnings.clone(), || {
            group_ingest_manifest(&store, &root_id, &peer_id, &m2_json).unwrap()
        });
        assert_eq!(out.seq, 2);
        let ahead_lines = ahead_warnings.lines();
        assert_eq!(ahead_lines.len(), 1, "{ahead_lines:?}");
        assert!(
            ahead_lines[0].contains("stored_seq=1 ") && ahead_lines[0].contains("received_seq=2 "),
            "{ahead_lines:?}"
        );

        let fork_warnings = crate::test_log::Warnings::default();
        let err = tracing::subscriber::with_default(fork_warnings.clone(), || {
            group_ingest_manifest(&store, &root_id, &peer_id, &m2_fork_json).unwrap_err()
        });
        assert!(matches!(
            err,
            RuntimeError::Core(CoreError::GroupManifestFork { seq: 2 })
        ));
        let fork_lines = fork_warnings.lines();
        assert_eq!(fork_lines.len(), 1, "{fork_lines:?}");
        assert!(
            fork_lines[0].contains("stored_seq=2 ") && fork_lines[0].contains("received_seq=2 "),
            "{fork_lines:?}"
        );

        let stale_secrets_warnings = crate::test_log::Warnings::default();
        let m3 = tracing::subscriber::with_default(stale_secrets_warnings.clone(), || {
            group_renew(&store, &root, &gid, 3_600).unwrap()
        });
        assert_eq!(m3.seq, 3);
        let stale_lines = stale_secrets_warnings.lines();
        assert_eq!(stale_lines.len(), 1, "{stale_lines:?}");
        assert!(
            stale_lines[0].contains("manifest_seq=2 ")
                && stale_lines[0].contains("secrets_seq=Some(1)"),
            "{stale_lines:?}"
        );

        let clean_renew_warnings = crate::test_log::Warnings::default();
        let m4 = tracing::subscriber::with_default(clean_renew_warnings.clone(), || {
            group_renew(&store, &root, &gid, 3_600).unwrap()
        });
        assert_eq!(m4.seq, 4);
        assert!(clean_renew_warnings.lines().is_empty());

        // Live ingest_pushed_manifest path (used by handle_session_group_frame) also warns.
        let secrets4 = store
            .load_group_book()
            .unwrap()
            .secrets(&gid)
            .unwrap()
            .clone();
        let (m5, _) = renew_manifest(
            &m4,
            &GroupSigner::root(root.signing_key()),
            &secrets4,
            GroupBuildParams::new(now),
        )
        .unwrap();
        let live_warnings = crate::test_log::Warnings::default();
        let out = tracing::subscriber::with_default(live_warnings.clone(), || {
            ingest_pushed_manifest(&store, &root_id, &peer_id, &m5).unwrap()
        });
        assert_eq!(out.seq, 5);
        let live_lines = live_warnings.lines();
        assert_eq!(live_lines.len(), 1, "{live_lines:?}");
        assert!(
            live_lines[0].contains("stored_seq=4 ") && live_lines[0].contains("received_seq=5 "),
            "{live_lines:?}"
        );
    }
}
