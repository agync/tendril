//! Verification for groups v2 manifests, anchors, quorums, and epoch chains.

use std::collections::{BTreeMap, BTreeSet};

use subtle::ConstantTimeEq;

use crate::crypto::{
    HybridSigningPublicKey, b64url_decode, b64url_decode_array, device_id,
    is_valid_ed25519_public_key, is_valid_x25519_public_key,
};
use crate::error::CoreError;
use crate::grants::MAX_CLOCK_SKEW_SECS;
use crate::group::{
    check_seq, is_valid_device_id_format, is_valid_group_id, validate_endpoint_hints,
    validate_member_caps, validate_name,
};
use crate::identity::parse_rfc3339_utc;

use super::crypto::{
    derive_genesis_hash, derive_recovery_commitment, epoch_hash_from_signed_bytes,
    group_id_from_genesis_hash, manifest_v2_signed_bytes, recovery_signed_bytes_from_manifest,
};
use super::types::{
    GROUP_V2_VERSION, GenesisAnchor, GenesisRoot, GroupManifestV2, GroupMemberMode, GroupMemberV2,
    GroupRecoveryV2, GroupRootV2, MAX_GROUP_V2_MEMBERS, MAX_GROUP_V2_REVOKED, MAX_GROUP_V2_ROOTS,
    MAX_GROUP_V2_SEQ, MAX_GROUP_V2_SEQ_JUMP, MAX_MANIFEST_V2_VALIDITY_SECS, MAX_ROOT_WEIGHT,
    MAX_SIGS_PER_MANIFEST, PriorManifestContextV2, RecoveryAnchor, SIG_SCHEME_HYBRID_V1,
    VerifiedGroupManifestV2,
};

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidGroupManifest(msg.into())
}

fn decode_hash32(encoded: &str, what: &str) -> Result<[u8; 32], CoreError> {
    b64url_decode_array::<32>(encoded)
        .map_err(|_| invalid(format!("{what} must be 32 bytes b64url")))
}

fn decode_optional_hash32(
    encoded: Option<&str>,
    what: &str,
) -> Result<Option<[u8; 32]>, CoreError> {
    match encoded {
        Some(value) => Ok(Some(decode_hash32(value, what)?)),
        None => Ok(None),
    }
}

fn weights_from_roots(roots: &[GroupRootV2]) -> BTreeMap<String, u32> {
    roots
        .iter()
        .map(|root| (root.device_id.clone(), u32::from(root.votes)))
        .collect()
}

/// Validates the weighted strict-majority quorum invariant (R2) and returns total votes.
pub fn validate_weighted_quorum(roots: &[GroupRootV2], threshold: u16) -> Result<u32, CoreError> {
    if roots.is_empty() || roots.len() > MAX_GROUP_V2_ROOTS {
        return Err(invalid("roots must contain 1..=9 entries"));
    }
    let mut prev: Option<&str> = None;
    let mut sum = 0u32;
    for root in roots {
        if !is_valid_device_id_format(&root.device_id) {
            return Err(invalid("malformed root device_id"));
        }
        if let Some(previous) = prev
            && root.device_id.as_str() <= previous
        {
            return Err(invalid(
                "roots must be strictly sorted ascending by unique device_id",
            ));
        }
        prev = Some(root.device_id.as_str());
        if root.votes == 0 || root.votes > MAX_ROOT_WEIGHT {
            return Err(invalid("root votes must be in 1..=100"));
        }
        sum += u32::from(root.votes);
    }
    let threshold_u32 = u32::from(threshold);
    if threshold_u32 == 0 || threshold_u32 > sum || 2 * threshold_u32 <= sum {
        return Err(invalid(
            "threshold must satisfy 1 <= threshold <= sum and strict majority",
        ));
    }
    Ok(sum)
}

fn validate_anchor_roots(
    roots: &[GenesisRoot],
    threshold: u16,
    what: &str,
) -> Result<(), CoreError> {
    let mut hashes = BTreeSet::new();
    let mut plain_roots = Vec::with_capacity(roots.len());
    for root in roots {
        if !is_valid_device_id_format(&root.device_id) {
            return Err(invalid(format!("malformed {what} device_id")));
        }
        let hash = decode_hash32(&root.signing_pub_hash, "signing_pub_hash")?;
        if !hashes.insert(hash) {
            return Err(invalid(format!("duplicate {what} signing_pub_hash")));
        }
        plain_roots.push(GroupRootV2 {
            device_id: root.device_id.clone(),
            votes: root.votes,
        });
    }
    validate_weighted_quorum(&plain_roots, threshold)?;
    Ok(())
}

fn decode_salt(salt: &str) -> Result<(), CoreError> {
    b64url_decode_array::<16>(salt)
        .map(|_salt| ())
        .map_err(|_| invalid("anchor salt must be 16 bytes b64url"))
}

/// Validates a `GenesisAnchor` against Section 2.1 and R2.
pub fn validate_genesis_anchor(anchor: &GenesisAnchor) -> Result<(), CoreError> {
    if anchor.v != GROUP_V2_VERSION {
        return Err(invalid("genesis anchor v must be 2"));
    }
    decode_salt(&anchor.salt)?;
    validate_anchor_roots(&anchor.initial_roots, anchor.threshold, "initial root")?;
    if let Some(commitment) = &anchor.recovery_commitment {
        decode_hash32(commitment, "recovery_commitment")?;
    }
    Ok(())
}

/// Validates a `RecoveryAnchor` against Section 2.2 and R2.
pub fn validate_recovery_anchor(anchor: &RecoveryAnchor) -> Result<(), CoreError> {
    if anchor.v != GROUP_V2_VERSION {
        return Err(invalid("recovery anchor v must be 2"));
    }
    decode_salt(&anchor.salt)?;
    validate_anchor_roots(&anchor.recovery_roots, anchor.threshold, "recovery root")?;
    Ok(())
}

struct MemberData {
    signing_pub_hash: [u8; 32],
    relay_pub: [u8; 32],
    mode: GroupMemberMode,
}

fn validate_members(manifest: &GroupManifestV2) -> Result<BTreeMap<String, MemberData>, CoreError> {
    if manifest.members.is_empty() || manifest.members.len() > MAX_GROUP_V2_MEMBERS {
        return Err(invalid("members must contain 1..=256 entries"));
    }
    let mut out = BTreeMap::new();
    let mut hashes = BTreeSet::new();
    for member in &manifest.members {
        if !is_valid_device_id_format(&member.device_id) {
            return Err(invalid("malformed member device_id"));
        }
        validate_name(&member.name, "member name")?;
        if !member.mode.is_inline_allowed() {
            return Err(invalid("operator mode is forbidden in members"));
        }
        let static_pub = b64url_decode_array::<32>(&member.static_pub)
            .map_err(|_| invalid("member static_pub must be 32 bytes b64url"))?;
        if !is_valid_x25519_public_key(&static_pub) {
            return Err(invalid("member static_pub is not a valid X25519 key"));
        }
        if member.device_id != device_id(&static_pub) {
            return Err(invalid("member device_id does not match static_pub"));
        }
        let signing_pub_hash = decode_hash32(&member.signing_pub_hash, "member signing_pub_hash")?;
        let relay_pub = b64url_decode_array::<32>(&member.relay_pub)
            .map_err(|_| invalid("member relay_pub must be 32 bytes b64url"))?;
        if !is_valid_ed25519_public_key(&relay_pub) {
            return Err(invalid("member relay_pub is not a valid Ed25519 key"));
        }
        validate_endpoint_hints(&member.endpoints)?;
        validate_member_caps(&member.caps, &manifest.group_id)?;
        if out.contains_key(&member.device_id) || !hashes.insert(signing_pub_hash) {
            return Err(invalid("duplicate member device_id or signing_pub_hash"));
        }
        out.insert(
            member.device_id.clone(),
            MemberData {
                signing_pub_hash,
                relay_pub,
                mode: member.mode,
            },
        );
    }
    let root_ids: BTreeSet<&str> = manifest
        .roots
        .iter()
        .map(|root| root.device_id.as_str())
        .collect();
    for root in &manifest.roots {
        let Some(data) = out.get(&root.device_id) else {
            return Err(invalid("root device missing from members"));
        };
        if data.mode != GroupMemberMode::Root {
            return Err(invalid("every root must appear in members with mode root"));
        }
    }
    for (id, data) in &out {
        if data.mode == GroupMemberMode::Root && !root_ids.contains(id.as_str()) {
            return Err(invalid("member outside roots must not carry mode root"));
        }
    }
    Ok(out)
}

pub(crate) fn validate_sorted_revoked_members(list: &[String]) -> Result<(), CoreError> {
    if list.len() > MAX_GROUP_V2_REVOKED {
        return Err(invalid(format!(
            "too many revoked members: the limit is {MAX_GROUP_V2_REVOKED}, start a new group"
        )));
    }
    let mut prev: Option<&str> = None;
    for id in list {
        if !is_valid_device_id_format(id) {
            return Err(invalid("malformed revoked member id"));
        }
        if let Some(previous) = prev
            && id.as_str() <= previous
        {
            return Err(invalid(
                "revoked_members must be strictly sorted ascending and unique",
            ));
        }
        prev = Some(id.as_str());
    }
    Ok(())
}

fn validate_revoked(
    manifest: &GroupManifestV2,
    members: &BTreeMap<String, MemberData>,
) -> Result<BTreeSet<String>, CoreError> {
    validate_sorted_revoked_members(&manifest.revoked_members)?;
    let mut set = BTreeSet::new();
    for id in &manifest.revoked_members {
        if members.contains_key(id) {
            return Err(CoreError::GroupMemberRevoked(id.clone()));
        }
        set.insert(id.clone());
    }
    Ok(set)
}

fn validate_recovery_proposal_keys(recovery: &GroupRecoveryV2) -> Result<(), CoreError> {
    if recovery.signing_pubs.is_empty() || recovery.signing_pubs.len() > MAX_GROUP_V2_ROOTS {
        return Err(CoreError::GroupRecoveryInvalid(
            "recovery.signing_pubs must contain 1..=9 entries".to_string(),
        ));
    }
    let anchor_roots: BTreeMap<&str, &GenesisRoot> = recovery
        .anchor
        .recovery_roots
        .iter()
        .map(|root| (root.device_id.as_str(), root))
        .collect();
    for (id, encoded) in &recovery.signing_pubs {
        if !is_valid_device_id_format(id) {
            return Err(CoreError::GroupRecoveryInvalid(
                "malformed recovery signing_pubs device_id".to_string(),
            ));
        }
        let key = HybridSigningPublicKey::from_b64url(encoded).map_err(|_| {
            CoreError::GroupRecoveryInvalid(
                "recovery.signing_pubs contains an invalid key".to_string(),
            )
        })?;
        let anchor_root = anchor_roots.get(id.as_str()).ok_or_else(|| {
            CoreError::GroupRecoveryInvalid(
                "recovery signer is not in the recovery anchor".to_string(),
            )
        })?;
        let expected_hash =
            decode_hash32(&anchor_root.signing_pub_hash, "recovery signing_pub_hash")
                .map_err(|err| CoreError::GroupRecoveryInvalid(err.to_string()))?;
        if !bool::from(key.sha256_hash().ct_eq(&expected_hash)) {
            return Err(CoreError::GroupRecoveryInvalid(
                "recovery signing_pubs key does not match recovery anchor hash".to_string(),
            ));
        }
    }
    Ok(())
}

fn check_key_matches_member(
    key: &HybridSigningPublicKey,
    member: &MemberData,
) -> Result<(), CoreError> {
    let hash_ok = bool::from(member.signing_pub_hash.ct_eq(&key.sha256_hash()));
    let relay_ok = bool::from(member.relay_pub.ct_eq(key.ed25519_bytes()));
    if hash_ok && relay_ok {
        Ok(())
    } else {
        Err(invalid(
            "root signing key does not match member signing_pub_hash and relay_pub",
        ))
    }
}

fn parse_root_signing_pubs(
    map: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, HybridSigningPublicKey>, CoreError> {
    if map.is_empty() {
        return Err(invalid("root_signing_pubs must be omitted when empty"));
    }
    let mut out = BTreeMap::new();
    for (id, encoded) in map {
        if !is_valid_device_id_format(id) {
            return Err(invalid("malformed root_signing_pubs device_id"));
        }
        let key = HybridSigningPublicKey::from_b64url(encoded)
            .map_err(|_| invalid("root_signing_pubs key is not a valid hybrid signing key"))?;
        out.insert(id.clone(), key);
    }
    Ok(out)
}

fn check_introduced_roots(
    manifest: &GroupManifestV2,
    old_root_ids: &BTreeSet<String>,
    member_data: &BTreeMap<String, MemberData>,
) -> Result<BTreeMap<String, HybridSigningPublicKey>, CoreError> {
    let strictly_new: BTreeSet<&str> = manifest
        .roots
        .iter()
        .map(|root| root.device_id.as_str())
        .filter(|id| !old_root_ids.contains(*id))
        .collect();
    if manifest
        .root_signing_pubs
        .as_ref()
        .is_some_and(BTreeMap::is_empty)
    {
        return Err(invalid("root_signing_pubs must be omitted when empty"));
    }
    if strictly_new.is_empty() {
        if manifest.root_signing_pubs.is_some() {
            return Err(invalid(
                "root_signing_pubs must be omitted when no new roots are introduced",
            ));
        }
        return Ok(BTreeMap::new());
    }
    let map = manifest
        .root_signing_pubs
        .as_ref()
        .ok_or_else(|| invalid("root_signing_pubs required for newly introduced roots"))?;
    let keys = parse_root_signing_pubs(map)?;
    let key_ids: BTreeSet<&str> = keys.keys().map(String::as_str).collect();
    if key_ids != strictly_new {
        return Err(invalid(
            "root_signing_pubs must exactly match newly introduced roots",
        ));
    }
    for root in &manifest.roots {
        if strictly_new.contains(root.device_id.as_str()) {
            let key = keys
                .get(&root.device_id)
                .ok_or_else(|| invalid("missing introduced root key"))?;
            let member = member_data
                .get(&root.device_id)
                .ok_or_else(|| invalid("root missing from members"))?;
            check_key_matches_member(key, member)?;
        }
    }
    Ok(keys)
}

#[derive(Debug, Clone)]
pub(crate) struct SignatureCheck {
    pub(crate) sig: String,
    pub(crate) key: HybridSigningPublicKey,
    pub(crate) recovery_domain: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ValidatedManifestV2 {
    pub(crate) manifest: GroupManifestV2,
    pub(crate) genesis_hash: [u8; 32],
    pub(crate) signed_bytes: Vec<u8>,
    pub(crate) epoch_hash: [u8; 32],
    pub(crate) expires_at_unix: u64,
    pub(crate) root_signing_pubs: BTreeMap<String, HybridSigningPublicKey>,
    pub(crate) idempotent_replay: bool,
    pub(crate) epoch_transition: bool,
    pub(crate) checks: Vec<SignatureCheck>,
}

struct ManifestBase {
    genesis_hash: [u8; 32],
    expires: u64,
    recovery_commitment: Option<[u8; 32]>,
    member_data: BTreeMap<String, MemberData>,
    new_revoked: BTreeSet<String>,
    rv_hash: Option<[u8; 32]>,
    edge_hash: Option<[u8; 32]>,
}

fn validate_manifest_steps_1_to_5(
    manifest: &GroupManifestV2,
    now_unix: u64,
    allow_intermediate_expiry: bool,
) -> Result<ManifestBase, CoreError> {
    manifest.to_wire_bytes()?;
    if manifest.v != GROUP_V2_VERSION {
        return Err(invalid("unsupported manifest version"));
    }
    if !is_valid_group_id(&manifest.group_id) {
        return Err(invalid("malformed group_id"));
    }
    if manifest
        .root_signing_pubs
        .as_ref()
        .is_some_and(BTreeMap::is_empty)
    {
        return Err(invalid("root_signing_pubs must be omitted when empty"));
    }
    let genesis_hash = decode_hash32(&manifest.genesis_hash, "genesis_hash")?;
    check_seq(manifest.seq)?;
    if !(1..=MAX_GROUP_V2_SEQ).contains(&manifest.root_epoch) {
        return Err(invalid("root_epoch must be in 1..=2^53-1"));
    }
    if manifest.rv_seq > MAX_GROUP_V2_SEQ {
        return Err(invalid("rv_seq exceeds 2^53-1"));
    }
    if !matches!(manifest.min_wire_version, 1 | 2) {
        return Err(invalid("min_wire_version must be 1 or 2"));
    }
    validate_name(&manifest.name, "group name")?;
    if manifest.sig_scheme != SIG_SCHEME_HYBRID_V1 {
        return Err(invalid("unsupported sig_scheme"));
    }
    let recovery_commitment = decode_optional_hash32(
        manifest.recovery_commitment.as_deref(),
        "recovery_commitment",
    )?;
    let ts = parse_rfc3339_utc(&manifest.ts).map_err(|_| invalid("malformed ts"))?;
    let expires =
        parse_rfc3339_utc(&manifest.expires_at).map_err(|_| invalid("malformed expires_at"))?;
    if ts >= expires || expires - ts > MAX_MANIFEST_V2_VALIDITY_SECS {
        return Err(invalid("expires_at must be in (ts, ts + 90d]"));
    }
    if !allow_intermediate_expiry {
        if now_unix >= expires {
            return Err(invalid("manifest expired"));
        }
        if ts > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(invalid("manifest ts is in the future"));
        }
    }
    validate_weighted_quorum(&manifest.roots, manifest.threshold)?;
    let member_data = validate_members(manifest)?;
    let new_revoked = validate_revoked(manifest, &member_data)?;
    let (rv_hash, edge_hash) = if manifest.min_wire_version == 1 {
        if manifest.rv_seq != 0
            || manifest.rendezvous_key_hash.is_some()
            || manifest.edge_bootstrap_hash.is_some()
        {
            return Err(invalid(
                "min_wire_version 1 requires rv_seq 0 and omitted rendezvous commitments",
            ));
        }
        (None, None)
    } else {
        if manifest.rv_seq == 0 {
            return Err(invalid("min_wire_version 2 requires rv_seq >= 1"));
        }
        let rv_hash = manifest
            .rendezvous_key_hash
            .as_deref()
            .ok_or_else(|| invalid("rendezvous_key_hash required for min_wire_version 2"))?;
        let edge_hash = manifest
            .edge_bootstrap_hash
            .as_deref()
            .ok_or_else(|| invalid("edge_bootstrap_hash required for min_wire_version 2"))?;
        (
            Some(decode_hash32(rv_hash, "rendezvous_key_hash")?),
            Some(decode_hash32(edge_hash, "edge_bootstrap_hash")?),
        )
    };
    Ok(ManifestBase {
        genesis_hash,
        expires,
        recovery_commitment,
        member_data,
        new_revoked,
        rv_hash,
        edge_hash,
    })
}

/// Validates Section 5.1 Steps 1-5 for checkpoint onboarding verification.
pub(crate) fn validate_manifest_steps_1_to_5_for_checkpoint(
    manifest: &GroupManifestV2,
    now_unix: u64,
    allow_intermediate_expiry: bool,
) -> Result<(), CoreError> {
    validate_manifest_steps_1_to_5(manifest, now_unix, allow_intermediate_expiry).map(|_| ())
}

/// Validates Section 5.1 Steps 1-7 for a manifest, returning resolved signature checks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_manifest_body_for_signing(
    manifest: &GroupManifestV2,
    now_unix: u64,
    allow_intermediate_expiry: bool,
    ignore_seq_jump: bool,
    expected_genesis_hash: Option<&[u8; 32]>,
    prior_context: Option<&PriorManifestContextV2>,
) -> Result<ValidatedManifestV2, CoreError> {
    validate_manifest_body_impl(
        manifest,
        now_unix,
        allow_intermediate_expiry,
        ignore_seq_jump,
        expected_genesis_hash,
        prior_context,
        false,
    )
}

/// Validates a proposal body (Steps 1-6 and recovery structure, skipping top-level `sigs`).
pub(crate) fn validate_manifest_body_for_proposal(
    manifest: &GroupManifestV2,
    now_unix: u64,
    allow_intermediate_expiry: bool,
    ignore_seq_jump: bool,
    expected_genesis_hash: Option<&[u8; 32]>,
    prior_context: Option<&PriorManifestContextV2>,
) -> Result<ValidatedManifestV2, CoreError> {
    validate_manifest_body_impl(
        manifest,
        now_unix,
        allow_intermediate_expiry,
        ignore_seq_jump,
        expected_genesis_hash,
        prior_context,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_manifest_body_impl(
    manifest: &GroupManifestV2,
    now_unix: u64,
    allow_intermediate_expiry: bool,
    ignore_seq_jump: bool,
    expected_genesis_hash: Option<&[u8; 32]>,
    prior_context: Option<&PriorManifestContextV2>,
    skip_top_level_sigs: bool,
) -> Result<ValidatedManifestV2, CoreError> {
    if manifest.v != GROUP_V2_VERSION {
        if manifest.v == 1 && prior_context.is_some() {
            return Err(CoreError::GroupVersionDowngrade {
                current: GROUP_V2_VERSION,
                got: manifest.v,
            });
        }
        return Err(invalid("unsupported manifest version"));
    }
    let base = validate_manifest_steps_1_to_5(manifest, now_unix, allow_intermediate_expiry)?;
    let genesis_hash = base.genesis_hash;
    let expires = base.expires;
    if let Some(expected) = expected_genesis_hash
        && &genesis_hash != expected
    {
        return Err(CoreError::GroupUnauthorized(
            "genesis_hash does not match pinned genesis".to_string(),
        ));
    }
    let current_recovery_commitment = base.recovery_commitment;
    let member_data = base.member_data;
    let new_revoked = base.new_revoked;
    let current_rv_hash = base.rv_hash;
    let current_edge_hash = base.edge_hash;

    let current_roots_weights = weights_from_roots(&manifest.roots);
    let mut root_keys = BTreeMap::new();
    let mut prior_root_ids = BTreeSet::new();
    let mut dual_quorum: Option<(BTreeMap<String, u32>, u16)> = None;
    let mut idempotent_replay = false;
    let mut epoch_transition = false;

    if let Some(ctx) = prior_context {
        let local = &ctx.local_manifest;
        let local_genesis_hash = decode_hash32(&local.genesis_hash, "local genesis_hash")?;
        if genesis_hash != local_genesis_hash {
            return Err(CoreError::GroupUnauthorized(
                "genesis_hash does not match local manifest".to_string(),
            ));
        }
        if manifest.group_id != local.group_id
            || manifest.group_id != group_id_from_genesis_hash(&genesis_hash)
        {
            return Err(CoreError::GroupUnauthorized(
                "group_id does not match local manifest".to_string(),
            ));
        }
        if manifest.min_wire_version < local.min_wire_version {
            return Err(CoreError::GroupWireDowngrade {
                current: local.min_wire_version,
                got: manifest.min_wire_version,
            });
        }
        for root in &local.roots {
            prior_root_ids.insert(root.device_id.clone());
            if !ctx.pinned_root_pubs.contains_key(&root.device_id) {
                return Err(invalid("missing pinned root signing key"));
            }
        }
        let local_seq = local.seq;
        let local_epoch = local.root_epoch;
        if manifest.seq < local_seq {
            return Err(CoreError::GroupSeqRollback {
                current: local_seq,
                got: manifest.seq,
            });
        }
        if manifest.seq == local_seq {
            if manifest.root_epoch != local_epoch {
                return Err(CoreError::GroupEpochMismatch {
                    expected: local_epoch,
                    got: manifest.root_epoch,
                });
            }
            let local_signed = manifest_v2_signed_bytes(&local.unsigned())?;
            let current_signed = manifest_v2_signed_bytes(&manifest.unsigned())?;
            if local_signed != current_signed {
                return Err(CoreError::GroupManifestFork { seq: local_seq });
            }
            idempotent_replay = true;
        }
        if manifest.genesis.is_some() && !idempotent_replay {
            return Err(invalid("genesis must be omitted after initial manifest"));
        }

        let local_members: BTreeMap<String, &GroupMemberV2> = local
            .members
            .iter()
            .map(|member| (member.device_id.clone(), member))
            .collect();
        for member in &manifest.members {
            if let Some(local_member) = local_members.get(&member.device_id)
                && (local_member.static_pub != member.static_pub
                    || local_member.signing_pub_hash != member.signing_pub_hash
                    || local_member.relay_pub != member.relay_pub)
            {
                return Err(invalid("immutable device_id key tuple changed"));
            }
        }

        let old_revoked: BTreeSet<String> = local.revoked_members.iter().cloned().collect();
        for id in &old_revoked {
            if !new_revoked.contains(id) {
                return Err(invalid("revoked_members must be a monotonic superset"));
            }
        }
        let local_member_ids: BTreeSet<String> =
            local.members.iter().map(|m| m.device_id.clone()).collect();
        let current_member_ids: BTreeSet<String> = manifest
            .members
            .iter()
            .map(|m| m.device_id.clone())
            .collect();
        let old_root_ids: BTreeSet<String> = local
            .roots
            .iter()
            .map(|root| root.device_id.clone())
            .collect();
        let new_root_ids: BTreeSet<String> = manifest
            .roots
            .iter()
            .map(|root| root.device_id.clone())
            .collect();
        for id in local_member_ids.difference(&current_member_ids) {
            if !new_revoked.contains(id) {
                let deferred_recovery_root = manifest.recovery.is_some()
                    && old_root_ids.contains(id)
                    && !new_root_ids.contains(id);
                if !deferred_recovery_root {
                    return Err(invalid("removed member must appear in revoked_members"));
                }
            }
        }

        let local_rv_hash = decode_optional_hash32(
            local.rendezvous_key_hash.as_deref(),
            "local rendezvous_key_hash",
        )?;
        let local_edge_hash = decode_optional_hash32(
            local.edge_bootstrap_hash.as_deref(),
            "local edge_bootstrap_hash",
        )?;
        if local.min_wire_version == 2 {
            if manifest.rv_seq < local.rv_seq {
                return Err(CoreError::GroupRendezvousMismatch(
                    "rv_seq rollback".to_string(),
                ));
            }
            let prev_rv = local_rv_hash
                .ok_or_else(|| invalid("local manifest missing rendezvous_key_hash"))?;
            let prev_edge = local_edge_hash
                .ok_or_else(|| invalid("local manifest missing edge_bootstrap_hash"))?;
            let new_rv =
                current_rv_hash.ok_or_else(|| invalid("manifest missing rendezvous_key_hash"))?;
            let new_edge =
                current_edge_hash.ok_or_else(|| invalid("manifest missing edge_bootstrap_hash"))?;

            let local_modes: BTreeMap<String, GroupMemberMode> = local
                .members
                .iter()
                .map(|m| (m.device_id.clone(), m.mode))
                .collect();
            let current_modes: BTreeMap<String, GroupMemberMode> = manifest
                .members
                .iter()
                .map(|m| (m.device_id.clone(), m.mode))
                .collect();
            let demoted = local_modes.iter().any(|(id, mode)| {
                matches!(mode, GroupMemberMode::Root | GroupMemberMode::Mesh)
                    && current_modes.get(id).is_some_and(|new_mode| {
                        matches!(new_mode, GroupMemberMode::Spoke | GroupMemberMode::Observer)
                    })
            });
            if manifest.rv_seq == local.rv_seq {
                if new_revoked.len() != old_revoked.len() {
                    return Err(CoreError::GroupRendezvousMismatch(
                        "revocation requires rv_seq rotation".to_string(),
                    ));
                }
                if new_rv != prev_rv || new_edge != prev_edge {
                    return Err(CoreError::GroupRendezvousMismatch(
                        "commitments must stay unchanged when rv_seq is unchanged".to_string(),
                    ));
                }
                if demoted {
                    return Err(CoreError::GroupRendezvousMismatch(
                        "demotion requires rv_seq rotation".to_string(),
                    ));
                }
            } else if new_rv == prev_rv || new_edge == prev_edge {
                return Err(CoreError::GroupRendezvousMismatch(
                    "rv_seq rotation requires new rendezvous and edge commitments".to_string(),
                ));
            }
        }

        if manifest.root_epoch == local_epoch {
            if manifest.threshold != local.threshold
                || manifest.roots != local.roots
                || current_recovery_commitment
                    != decode_optional_hash32(
                        local.recovery_commitment.as_deref(),
                        "local recovery_commitment",
                    )?
            {
                return Err(CoreError::GroupEpochMismatch {
                    expected: local_epoch.saturating_add(1),
                    got: manifest.root_epoch,
                });
            }
            if !idempotent_replay {
                if manifest.genesis.is_some()
                    || manifest.prev_epoch_hash.is_some()
                    || manifest.root_signing_pubs.is_some()
                    || manifest.recovery.is_some()
                {
                    return Err(invalid(
                        "same-epoch manifest must omit genesis, prev_epoch_hash, root_signing_pubs, and recovery",
                    ));
                }
                if manifest.seq > local_seq
                    && !ignore_seq_jump
                    && manifest.seq - local_seq > MAX_GROUP_V2_SEQ_JUMP
                {
                    return Err(invalid("seq jump exceeds the per-ingest bound"));
                }
                if manifest.sigs.len() > MAX_GROUP_V2_ROOTS {
                    return Err(invalid("same-epoch sigs must contain 1..=9 entries"));
                }
            }
            for root in &manifest.roots {
                let key = ctx
                    .pinned_root_pubs
                    .get(&root.device_id)
                    .ok_or_else(|| invalid("missing pinned root signing key"))?
                    .clone();
                let member = member_data
                    .get(&root.device_id)
                    .ok_or_else(|| invalid("root missing from members"))?;
                check_key_matches_member(&key, member)?;
                root_keys.insert(root.device_id.clone(), key);
            }
        } else if local_epoch.checked_add(1) == Some(manifest.root_epoch) {
            epoch_transition = true;
            let prev_hash = manifest
                .prev_epoch_hash
                .as_deref()
                .ok_or_else(|| {
                    CoreError::GroupEpochChainInvalid("prev_epoch_hash missing".to_string())
                })
                .and_then(|encoded| {
                    decode_hash32(encoded, "prev_epoch_hash").map_err(|_| {
                        CoreError::GroupEpochChainInvalid("prev_epoch_hash malformed".to_string())
                    })
                })?;
            if prev_hash != ctx.local_epoch_opening_hash {
                return Err(CoreError::GroupEpochChainInvalid(
                    "prev_epoch_hash mismatch".to_string(),
                ));
            }
            let introduced_keys = check_introduced_roots(manifest, &old_root_ids, &member_data)?;
            for root in &manifest.roots {
                let member = member_data
                    .get(&root.device_id)
                    .ok_or_else(|| invalid("root missing from members"))?;
                let key = if old_root_ids.contains(&root.device_id) {
                    let key = ctx
                        .pinned_root_pubs
                        .get(&root.device_id)
                        .ok_or_else(|| invalid("missing pinned root signing key"))?
                        .clone();
                    check_key_matches_member(&key, member)?;
                    key
                } else {
                    introduced_keys
                        .get(&root.device_id)
                        .ok_or_else(|| invalid("missing introduced root signing key"))?
                        .clone()
                };
                root_keys.insert(root.device_id.clone(), key);
            }
            if let Some(recovery) = &manifest.recovery {
                let anchor = &recovery.anchor;
                validate_recovery_anchor(anchor)
                    .map_err(|err| CoreError::GroupRecoveryInvalid(err.to_string()))?;
                let Some(prior_commitment) = ctx.local_recovery_commitment else {
                    return Err(CoreError::GroupRecoveryInvalid(
                        "local_recovery_commitment is unset".to_string(),
                    ));
                };
                let derived = derive_recovery_commitment(anchor)
                    .map_err(|err| CoreError::GroupRecoveryInvalid(err.to_string()))?;
                if derived != prior_commitment {
                    return Err(CoreError::GroupRecoveryInvalid(
                        "recovery anchor does not match local_recovery_commitment".to_string(),
                    ));
                }
                for old_id in &old_root_ids {
                    if !new_root_ids.contains(old_id) && !new_revoked.contains(old_id) {
                        return Err(CoreError::GroupRecoveryInvalid(
                            "evicted old root must appear in revoked_members".to_string(),
                        ));
                    }
                }
                if current_recovery_commitment == Some(prior_commitment) {
                    return Err(CoreError::GroupRecoveryInvalid(
                        "spent recovery_commitment must not be reused".to_string(),
                    ));
                }
                if skip_top_level_sigs {
                    validate_recovery_proposal_keys(recovery)?;
                }
            } else {
                dual_quorum = Some((weights_from_roots(&local.roots), local.threshold));
            }
        } else {
            let expected = if manifest.root_epoch > local_epoch {
                local_epoch.saturating_add(1)
            } else {
                local_epoch
            };
            return Err(CoreError::GroupEpochMismatch {
                expected,
                got: manifest.root_epoch,
            });
        }
    } else {
        if manifest.seq != 1 || manifest.root_epoch != 1 {
            let got = if manifest.seq != 1 {
                manifest.seq
            } else {
                manifest.root_epoch
            };
            return Err(CoreError::GroupEpochMismatch { expected: 1, got });
        }
        if manifest.prev_epoch_hash.is_some() || manifest.recovery.is_some() {
            return Err(invalid(
                "genesis manifest must omit prev_epoch_hash and recovery",
            ));
        }
        let genesis = manifest
            .genesis
            .as_ref()
            .ok_or_else(|| invalid("genesis manifest requires genesis anchor"))?;
        validate_genesis_anchor(genesis)?;
        let derived = derive_genesis_hash(genesis)?;
        if derived != genesis_hash {
            return Err(invalid("genesis_hash does not match genesis anchor"));
        }
        if group_id_from_genesis_hash(&derived) != manifest.group_id {
            return Err(invalid("group_id does not match genesis_hash"));
        }
        if genesis.threshold != manifest.threshold {
            return Err(invalid(
                "genesis threshold does not match manifest threshold",
            ));
        }
        let genesis_commitment = decode_optional_hash32(
            genesis.recovery_commitment.as_deref(),
            "genesis recovery_commitment",
        )?;
        if genesis_commitment != current_recovery_commitment {
            return Err(invalid(
                "genesis recovery_commitment does not match manifest recovery_commitment",
            ));
        }
        if genesis.initial_roots.len() != manifest.roots.len() {
            return Err(invalid("genesis initial_roots must match roots"));
        }
        for (genesis_root, root) in genesis.initial_roots.iter().zip(&manifest.roots) {
            if genesis_root.device_id != root.device_id || genesis_root.votes != root.votes {
                return Err(invalid("genesis initial_roots must match roots"));
            }
            let hash = decode_hash32(&genesis_root.signing_pub_hash, "genesis signing_pub_hash")?;
            let member = member_data
                .get(&root.device_id)
                .ok_or_else(|| invalid("root missing from members"))?;
            if hash != member.signing_pub_hash {
                return Err(invalid(
                    "genesis root signing_pub_hash does not match member",
                ));
            }
        }
        let map = manifest
            .root_signing_pubs
            .as_ref()
            .ok_or_else(|| invalid("genesis manifest requires root_signing_pubs"))?;
        let new_keys = parse_root_signing_pubs(map)?;
        let key_ids: BTreeSet<&str> = new_keys.keys().map(String::as_str).collect();
        let root_ids: BTreeSet<&str> = manifest
            .roots
            .iter()
            .map(|root| root.device_id.as_str())
            .collect();
        if key_ids != root_ids {
            return Err(invalid("root_signing_pubs must exactly match roots"));
        }
        for root in &manifest.roots {
            let key = new_keys
                .get(&root.device_id)
                .ok_or_else(|| invalid("missing genesis root signing key"))?;
            let member = member_data
                .get(&root.device_id)
                .ok_or_else(|| invalid("root missing from members"))?;
            check_key_matches_member(key, member)?;
            root_keys.insert(root.device_id.clone(), key.clone());
        }
    }

    if idempotent_replay
        && prior_context.is_some_and(|ctx| {
            manifest.sigs == ctx.local_manifest.sigs
                && manifest.recovery.as_ref().map(|r| &r.sigs)
                    == ctx.local_manifest.recovery.as_ref().map(|r| &r.sigs)
        })
    {
        let signed_bytes = manifest_v2_signed_bytes(&manifest.unsigned())?;
        let epoch_hash = epoch_hash_from_signed_bytes(&signed_bytes);
        return Ok(ValidatedManifestV2 {
            manifest: manifest.clone(),
            genesis_hash,
            signed_bytes,
            epoch_hash,
            expires_at_unix: expires,
            root_signing_pubs: root_keys,
            idempotent_replay: true,
            epoch_transition,
            checks: Vec::new(),
        });
    }

    if skip_top_level_sigs {
        let signed_bytes = manifest_v2_signed_bytes(&manifest.unsigned())?;
        let epoch_hash = epoch_hash_from_signed_bytes(&signed_bytes);
        return Ok(ValidatedManifestV2 {
            manifest: manifest.clone(),
            genesis_hash,
            signed_bytes,
            epoch_hash,
            expires_at_unix: expires,
            root_signing_pubs: root_keys,
            idempotent_replay,
            epoch_transition,
            checks: Vec::new(),
        });
    }

    if manifest.sigs.is_empty() || manifest.sigs.len() > MAX_SIGS_PER_MANIFEST {
        return Err(invalid("sigs must contain 1..=18 entries"));
    }
    let mut prev_signer: Option<&str> = None;
    for share in &manifest.sigs {
        if !is_valid_device_id_format(&share.device_id) {
            return Err(invalid("malformed signature device_id"));
        }
        if let Some(previous) = prev_signer
            && share.device_id.as_str() <= previous
        {
            return Err(invalid(
                "sigs must be strictly sorted ascending by unique device_id",
            ));
        }
        prev_signer = Some(share.device_id.as_str());
    }

    let mut prior_checks = Vec::new();
    let mut new_checks = Vec::new();
    let mut recovery_checks = Vec::new();
    let mut old_sum = 0u32;
    let mut new_sum = 0u32;
    let new_threshold = u32::from(manifest.threshold);

    for share in &manifest.sigs {
        let in_old = dual_quorum
            .as_ref()
            .is_some_and(|(old_weights, _)| old_weights.contains_key(&share.device_id));
        if !in_old && !current_roots_weights.contains_key(&share.device_id) {
            return Err(CoreError::GroupUnauthorized(format!(
                "extraneous signer {}",
                share.device_id
            )));
        }
        if let Some((old_weights, _)) = &dual_quorum
            && let Some(weight) = old_weights.get(&share.device_id)
        {
            old_sum += *weight;
        }
        if let Some(weight) = current_roots_weights.get(&share.device_id) {
            new_sum += *weight;
        }
        let is_prior = prior_root_ids.contains(&share.device_id);
        let key = if is_prior {
            prior_context
                .and_then(|ctx| ctx.pinned_root_pubs.get(&share.device_id))
                .ok_or_else(|| invalid("missing pinned root signing key"))?
                .clone()
        } else {
            root_keys
                .get(&share.device_id)
                .ok_or_else(|| invalid("missing root signing key"))?
                .clone()
        };
        let check = SignatureCheck {
            sig: share.sig.clone(),
            key,
            recovery_domain: false,
        };
        if is_prior {
            prior_checks.push(check);
        } else {
            new_checks.push(check);
        }
    }
    let mut recovery_quorum: Option<(u32, u32)> = None;
    if let Some(recovery) = &manifest.recovery {
        if recovery.sigs.is_empty() || recovery.sigs.len() > MAX_GROUP_V2_ROOTS {
            return Err(invalid("recovery.sigs must contain 1..=9 entries"));
        }
        let mut prev_recovery: Option<&str> = None;
        for share in &recovery.sigs {
            if !is_valid_device_id_format(&share.device_id) {
                return Err(invalid("malformed recovery signature device_id"));
            }
            if let Some(previous) = prev_recovery
                && share.device_id.as_str() <= previous
            {
                return Err(invalid(
                    "recovery.sigs must be strictly sorted ascending by unique device_id",
                ));
            }
            prev_recovery = Some(share.device_id.as_str());
        }
        if recovery.signing_pubs.len() != recovery.sigs.len() {
            return Err(CoreError::GroupRecoveryInvalid(
                "recovery.signing_pubs must exactly match recovery signers".to_string(),
            ));
        }
        let anchor_roots: BTreeMap<&str, &GenesisRoot> = recovery
            .anchor
            .recovery_roots
            .iter()
            .map(|root| (root.device_id.as_str(), root))
            .collect();
        let mut recovery_sum = 0u32;
        for share in &recovery.sigs {
            let encoded = recovery.signing_pubs.get(&share.device_id).ok_or_else(|| {
                CoreError::GroupRecoveryInvalid(
                    "recovery.signing_pubs is missing a signer".to_string(),
                )
            })?;
            let key = HybridSigningPublicKey::from_b64url(encoded).map_err(|_| {
                CoreError::GroupRecoveryInvalid(
                    "recovery.signing_pubs contains an invalid key".to_string(),
                )
            })?;
            let anchor_root = anchor_roots.get(share.device_id.as_str()).ok_or_else(|| {
                CoreError::GroupRecoveryInvalid(
                    "recovery signer is not in the recovery anchor".to_string(),
                )
            })?;
            let expected_hash =
                decode_hash32(&anchor_root.signing_pub_hash, "recovery signing_pub_hash")
                    .map_err(|err| CoreError::GroupRecoveryInvalid(err.to_string()))?;
            if !bool::from(key.sha256_hash().ct_eq(&expected_hash)) {
                return Err(CoreError::GroupRecoveryInvalid(
                    "recovery signing_pubs key does not match recovery anchor hash".to_string(),
                ));
            }
            recovery_sum += u32::from(anchor_root.votes);
            recovery_checks.push(SignatureCheck {
                sig: share.sig.clone(),
                key,
                recovery_domain: true,
            });
        }
        recovery_quorum = Some((u32::from(recovery.anchor.threshold), recovery_sum));
    }

    if let Some((_, old_threshold)) = &dual_quorum {
        let required = u32::from(*old_threshold);
        if old_sum < required {
            return Err(CoreError::GroupQuorumInsufficient {
                required,
                got: old_sum,
            });
        }
    }
    if new_sum < new_threshold {
        return Err(CoreError::GroupQuorumInsufficient {
            required: new_threshold,
            got: new_sum,
        });
    }
    if let Some((required, got)) = recovery_quorum
        && got < required
    {
        return Err(CoreError::GroupQuorumInsufficient { required, got });
    }

    let mut checks =
        Vec::with_capacity(prior_checks.len() + new_checks.len() + recovery_checks.len());
    checks.extend(prior_checks);
    checks.extend(new_checks);
    checks.extend(recovery_checks);

    let signed_bytes = manifest_v2_signed_bytes(&manifest.unsigned())?;
    let epoch_hash = epoch_hash_from_signed_bytes(&signed_bytes);

    Ok(ValidatedManifestV2 {
        manifest: manifest.clone(),
        genesis_hash,
        signed_bytes,
        epoch_hash,
        expires_at_unix: expires,
        root_signing_pubs: root_keys,
        idempotent_replay,
        epoch_transition,
        checks,
    })
}

/// Verifies a single `GroupManifestV2` following Section 5.1 Steps 1-8.
pub fn verify_group_manifest_v2(
    manifest: &GroupManifestV2,
    now_unix: u64,
    allow_intermediate_expiry: bool,
    ignore_seq_jump: bool,
    expected_genesis_hash: Option<&[u8; 32]>,
    prior_context: Option<&PriorManifestContextV2>,
) -> Result<VerifiedGroupManifestV2, CoreError> {
    let validated = validate_manifest_body_for_signing(
        manifest,
        now_unix,
        allow_intermediate_expiry,
        ignore_seq_jump,
        expected_genesis_hash,
        prior_context,
    )?;
    let recovery_signed = validated
        .manifest
        .recovery
        .as_ref()
        .map(|_| recovery_signed_bytes_from_manifest(&validated.signed_bytes));
    let mut decoded = Vec::with_capacity(validated.checks.len());
    for check in &validated.checks {
        let bytes = b64url_decode(&check.sig).map_err(|_| CoreError::InvalidSignature)?;
        decoded.push((check, bytes));
    }
    for (check, signature) in &decoded {
        let message = if check.recovery_domain {
            recovery_signed
                .as_deref()
                .ok_or_else(|| invalid("recovery signature without recovery section"))?
        } else {
            &validated.signed_bytes
        };
        check.key.verify_ed25519(message, signature)?;
    }
    for (check, signature) in &decoded {
        let message = if check.recovery_domain {
            recovery_signed
                .as_deref()
                .ok_or_else(|| invalid("recovery signature without recovery section"))?
        } else {
            &validated.signed_bytes
        };
        check.key.verify_mldsa65(message, signature)?;
    }
    Ok(VerifiedGroupManifestV2 {
        manifest: validated.manifest,
        genesis_hash: validated.genesis_hash,
        epoch_hash: validated.epoch_hash,
        signed_bytes: validated.signed_bytes,
        expires_at_unix: validated.expires_at_unix,
        root_signing_pubs: validated.root_signing_pubs,
        idempotent_replay: validated.idempotent_replay,
        epoch_transition: validated.epoch_transition,
    })
}

/// Evaluates the R12 new-roots-first overlap precondition for an epoch transition.
pub fn evaluate_epoch_overlap_precondition(
    old_roots: &[GroupRootV2],
    old_threshold: u16,
    new_roots: &[GroupRootV2],
    new_threshold: u16,
    pre_signed_new_ids: &[String],
) -> Result<super::types::ProposalValidation, CoreError> {
    validate_weighted_quorum(old_roots, old_threshold)?;
    validate_weighted_quorum(new_roots, new_threshold)?;

    let mut prev: Option<&str> = None;
    for id in pre_signed_new_ids {
        if !is_valid_device_id_format(id) {
            return Err(invalid("malformed pre_signed_new_ids device_id"));
        }
        if let Some(previous) = prev
            && id.as_str() <= previous
        {
            return Err(invalid(
                "pre_signed_new_ids must be strictly sorted ascending and unique",
            ));
        }
        prev = Some(id.as_str());
    }

    let old_root_ids: BTreeSet<&str> = old_roots
        .iter()
        .map(|root| root.device_id.as_str())
        .collect();
    let new_weights = weights_from_roots(new_roots);
    let strictly_new: BTreeSet<&str> = new_roots
        .iter()
        .map(|root| root.device_id.as_str())
        .filter(|id| !old_root_ids.contains(*id))
        .collect();
    for id in pre_signed_new_ids {
        if !strictly_new.contains(id.as_str()) {
            return Err(CoreError::GroupUnauthorized(format!(
                "pre-signed signer {id} is not a strictly new root"
            )));
        }
    }
    let pre_signed_weight: u32 = pre_signed_new_ids
        .iter()
        .filter_map(|id| new_weights.get(id.as_str()).copied())
        .sum();
    let strictly_new_total: u32 = new_roots
        .iter()
        .filter(|root| !old_root_ids.contains(root.device_id.as_str()))
        .map(|root| u32::from(root.votes))
        .sum();

    let n = old_roots.len();
    let mut min_overlap_new_weight: Option<u32> = None;
    for mask in 0u32..(1u32 << n) {
        let mut old_sum = 0u32;
        let mut overlap_new = 0u32;
        for (idx, root) in old_roots.iter().enumerate() {
            if mask & (1u32 << idx) != 0 {
                old_sum += u32::from(root.votes);
                if let Some(weight) = new_weights.get(&root.device_id) {
                    overlap_new += *weight;
                }
            }
        }
        if old_sum >= u32::from(old_threshold)
            && match min_overlap_new_weight {
                None => true,
                Some(current) => overlap_new < current,
            }
        {
            min_overlap_new_weight = Some(overlap_new);
        }
    }
    let min_overlap_new_weight =
        min_overlap_new_weight.ok_or_else(|| invalid("old quorum is unattainable"))?;
    let new_threshold_u32 = u32::from(new_threshold);
    let overlap_deficit = new_threshold_u32.saturating_sub(min_overlap_new_weight);
    let clamped = strictly_new_total < overlap_deficit;
    let required_pre_signed_new_weight = strictly_new_total.min(overlap_deficit);
    let overlap_new_weight_needed = new_threshold_u32.saturating_sub(pre_signed_weight);

    let overlap_roots: Vec<&GroupRootV2> = old_roots
        .iter()
        .filter(|root| new_weights.contains_key(&root.device_id))
        .collect();
    let overlap_total_new: u32 = overlap_roots
        .iter()
        .map(|root| new_weights[&root.device_id])
        .sum();
    let critical_overlap_roots: Vec<String> = overlap_roots
        .iter()
        .filter_map(|root| {
            let weight = new_weights[&root.device_id];
            let without = overlap_total_new.saturating_sub(weight);
            if pre_signed_weight.saturating_add(without) < new_threshold_u32 {
                Some(root.device_id.clone())
            } else {
                None
            }
        })
        .collect();

    Ok(super::types::ProposalValidation {
        required_pre_signed_new_weight,
        clamped,
        overlap_new_weight_needed,
        critical_overlap_roots,
    })
}

/// Verifies a contiguous `+1` epoch transition chain, allowing intermediate expiry.
///
/// When `final_is_live` is `true`, the final manifest is checked for liveness at `now_unix`.
/// Setting `final_is_live = false` treats the chain as non-tip historical pages
/// (`epoch_manifests`), allowing the final manifest to be expired as well.
pub fn verify_epoch_transition_chain(
    initial_prior: Option<&PriorManifestContextV2>,
    manifests: &[GroupManifestV2],
    now_unix: u64,
    expected_genesis_hash: Option<&[u8; 32]>,
    final_is_live: bool,
) -> Result<Vec<VerifiedGroupManifestV2>, CoreError> {
    let mut results = Vec::with_capacity(manifests.len());
    let mut prior = initial_prior.cloned();
    let len = manifests.len();
    for (idx, manifest) in manifests.iter().enumerate() {
        let is_final = idx + 1 == len;
        if let Some(ctx) = &prior {
            let expected_epoch = ctx
                .local_manifest
                .root_epoch
                .checked_add(1)
                .ok_or_else(|| {
                    CoreError::GroupEpochChainInvalid("root_epoch overflow".to_string())
                })?;
            if manifest.root_epoch != expected_epoch {
                return Err(CoreError::GroupEpochChainInvalid(format!(
                    "root_epoch {} does not follow {}",
                    manifest.root_epoch, ctx.local_manifest.root_epoch
                )));
            }
            let prev_ts = parse_rfc3339_utc(&ctx.local_manifest.ts).map_err(|_| {
                CoreError::GroupEpochChainInvalid("malformed prior manifest ts".to_string())
            })?;
            let cur_ts = parse_rfc3339_utc(&manifest.ts).map_err(|_| {
                CoreError::GroupEpochChainInvalid("malformed manifest ts".to_string())
            })?;
            if cur_ts < prev_ts {
                return Err(CoreError::GroupEpochChainInvalid(
                    "manifest ts is older than prior manifest ts".to_string(),
                ));
            }
        }
        let verified = verify_group_manifest_v2(
            manifest,
            now_unix,
            !is_final || !final_is_live,
            true,
            expected_genesis_hash,
            prior.as_ref(),
        )?;
        let local_recovery_commitment = decode_optional_hash32(
            verified.manifest().recovery_commitment.as_deref(),
            "recovery_commitment",
        )?;
        let next_prior = PriorManifestContextV2 {
            local_manifest: verified.manifest().clone(),
            pinned_root_pubs: verified.root_signing_pubs().clone(),
            local_epoch_opening_hash: *verified.epoch_hash(),
            local_recovery_commitment,
        };
        results.push(verified);
        prior = Some(next_prior);
    }
    Ok(results)
}
