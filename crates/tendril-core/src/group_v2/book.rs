//! Unified `GroupBook` v2 state machine, R12 signing guards, catch-up, and authorization.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;

use crate::crypto::{
    HYBRID_SIG_LEN, HybridSigningPublicKey, SigningKeypair, b64url_decode, b64url_decode_array,
    b64url_encode, device_id,
};
use crate::error::CoreError;
use crate::grants::Capability;
use crate::group::{
    ADMIN_NAMESPACE, ADMIN_VERB, GroupBook, MAX_GROUPS_PER_SIGNER, MAX_LOCAL_GROUPS,
    MAX_STORED_GROUPS, V2GroupSecrets, check_group_request, check_group_scope, deserialize_some,
    is_valid_device_id_format, is_valid_group_id, peer_handles, resolve_group_peer,
};
use crate::identity::parse_rfc3339_utc;
use crate::roster::{Roster, V2PeerSecrets};

use super::batch::{
    EpochBatch, EpochCatchupState, RetainedEpochOpening, hash32_b64, option_hash32_b64,
};
use super::crl::{
    QuorumRevocationList, VerifiedQuorumCrl, validate_sorted_devices, validate_sorted_nonces,
    verify_quorum_crl,
};
use super::crypto::{
    V2EdgeSecrets, derive_edge_bootstrap, edge_bootstrap_hash, epoch_hash_from_signed_bytes,
    group_id_from_genesis_hash, manifest_v2_signed_bytes, recovery_signed_bytes_from_manifest,
    rendezvous_key_hash,
};
use super::grant::{
    EdgeGrantSender, GrantReplacementAction, QuorumGrant, QuorumGrantVerifierRole,
    VerifiedQuorumGrant, check_quorum_grant_replacement, crl_revokes_device, crl_revokes_nonce,
    recheck_quorum_grant, recompute_verified_grant_on_reload, reverify_quorum_grant_live,
    surviving_grant_weight, verify_quorum_grant,
};
use super::types::{
    CATCHUP_TIMEOUT_SECS, GROUP_V2_VERSION, GroupManifestV2, GroupManifestV2Unsigned,
    GroupMemberMode, GroupMemberV2, GroupRecoveryV2, MAX_CATCHUP_EPOCHS, MAX_EPOCH_BATCH_LEN,
    MAX_GROUP_V2_ROOTS, MAX_GROUP_V2_SEQ, MAX_GROUP_V2_SEQ_JUMP, MAX_PENDING_CATCHUPS,
    MAX_SIGS_PER_MANIFEST, PriorManifestContextV2, ProposalValidation, QuorumSignature,
    can_group_peers_connect,
};
use super::verify::{
    evaluate_epoch_overlap_precondition, validate_manifest_body_for_proposal,
    validate_manifest_steps_1_to_5_for_checkpoint, validate_recovery_anchor,
    validate_sorted_revoked_members, verify_group_manifest_v2,
};

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidGroupManifest(msg.into())
}

fn decode_hash32(encoded: &str, what: &str) -> Result<[u8; 32], CoreError> {
    b64url_decode_array::<32>(encoded)
        .map_err(|_| invalid(format!("{what} must be 32 bytes b64url")))
}

fn decode_opt_hash32(encoded: Option<&str>, what: &str) -> Result<Option<[u8; 32]>, CoreError> {
    match encoded {
        Some(value) => Ok(Some(decode_hash32(value, what)?)),
        None => Ok(None),
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

mod option_seq_hash {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<(u64, [u8; 32])>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some((seq, hash)) => (seq, b64url_encode(hash)).serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<(u64, [u8; 32])>, D::Error> {
        let pair = Option::<(u64, String)>::deserialize(deserializer)?
            .ok_or_else(|| serde::de::Error::custom("null guard field must be omitted"))?;
        let hash = b64url_decode_array::<32>(&pair.1).map_err(serde::de::Error::custom)?;
        Ok(Some((pair.0, hash)))
    }
}

mod option_epoch_seq_hash {
    use super::*;

    type EpochSeqHash = (u64, u64, [u8; 32]);

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<EpochSeqHash>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some((epoch, seq, hash)) => (epoch, seq, b64url_encode(hash)).serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<EpochSeqHash>, D::Error> {
        let triple = Option::<(u64, u64, String)>::deserialize(deserializer)?
            .ok_or_else(|| serde::de::Error::custom("null guard field must be omitted"))?;
        let hash = b64url_decode_array::<32>(&triple.2).map_err(serde::de::Error::custom)?;
        Ok(Some((triple.0, triple.1, hash)))
    }
}

/// Out-of-band genesis pin reservation (with optional checkpoint epoch anchor).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedGenesisReservation {
    #[serde(with = "hash32_b64")]
    pub genesis_hash: [u8; 32],
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub checkpoint_root_epoch: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_hash32_b64"
    )]
    pub checkpoint_epoch_opening_hash: Option<[u8; 32]>,
}

impl PinnedGenesisReservation {
    pub(crate) fn validate(&self, group_id: &str) -> Result<(), CoreError> {
        if group_id_from_genesis_hash(&self.genesis_hash) != group_id {
            return Err(invalid("persisted pinned_genesis_hashes key mismatch"));
        }
        if self.checkpoint_root_epoch.is_some() != self.checkpoint_epoch_opening_hash.is_some() {
            return Err(invalid(
                "checkpoint_root_epoch and checkpoint_epoch_opening_hash must appear together",
            ));
        }
        if let Some(cp_epoch) = self.checkpoint_root_epoch
            && (cp_epoch <= 1 || cp_epoch > MAX_GROUP_V2_SEQ)
        {
            return Err(invalid("checkpoint_root_epoch must be in 2..=2^53-1"));
        }
        Ok(())
    }
}

/// Durable R12 pre-sign equivocation guard keyed by `b64url(genesis_hash)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningGuardV2 {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_seq_hash"
    )]
    pub last_signed_seq: Option<(u64, [u8; 32])>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_epoch_seq_hash"
    )]
    pub pending_epoch_opening: Option<(u64, u64, [u8; 32])>,
    /// The body behind `pending_epoch_opening`, kept so a lost proposal file can be recovered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_body: Option<Box<GroupManifestV2Unsigned>>,
}

/// Serializable record for one stored v2 group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRecordV2 {
    #[serde(with = "hash32_b64")]
    pub genesis_hash: [u8; 32],
    pub pinned_root_pubs: BTreeMap<String, HybridSigningPublicKey>,
    #[serde(with = "hash32_b64")]
    pub local_epoch_opening_hash: [u8; 32],
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_hash32_b64"
    )]
    pub local_recovery_commitment: Option<[u8; 32]>,
    pub manifest: GroupManifestV2,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub secrets: Option<V2GroupSecrets>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub edge_secrets: Option<V2EdgeSecrets>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub edge_secrets_outbound_only: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pairwise: BTreeMap<String, V2PeerSecrets>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub active_crl: Option<QuorumRevocationList>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some"
    )]
    pub local_grant: Option<QuorumGrant>,
    #[serde(skip)]
    pub(crate) verified_local_grant: Option<VerifiedQuorumGrant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retained_epoch_openings: Vec<RetainedEpochOpening>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pinned_by: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub explicitly_pinned: bool,
}

impl GroupRecordV2 {
    pub(crate) fn normalize_loaded(&mut self, id: &str) -> Result<(), CoreError> {
        if *id != self.manifest.group_id || group_id_from_genesis_hash(&self.genesis_hash) != id {
            return Err(invalid("persisted v2 group record id mismatch"));
        }
        let manifest_genesis = decode_hash32(&self.manifest.genesis_hash, "manifest genesis_hash")?;
        if manifest_genesis != self.genesis_hash {
            return Err(invalid("persisted v2 group genesis_hash mismatch"));
        }
        validate_sorted_revoked_members(&self.manifest.revoked_members)?;
        for root in &self.manifest.roots {
            if !self.pinned_root_pubs.contains_key(&root.device_id) {
                return Err(invalid("persisted v2 group missing pinned root key"));
            }
        }
        if self
            .secrets
            .as_ref()
            .is_some_and(|s| s.seq() > self.manifest.seq)
        {
            return Err(invalid("persisted v2 group secrets are ahead of manifest"));
        }
        if self
            .edge_secrets
            .as_ref()
            .is_some_and(|s| s.rv_seq() > self.manifest.rv_seq)
        {
            return Err(invalid(
                "persisted v2 edge secrets are ahead of manifest rv_seq",
            ));
        }
        if let Some(crl) = &self.active_crl {
            let crl_genesis = decode_hash32(&crl.genesis_hash, "active_crl genesis_hash")?;
            if crl.group_id != self.manifest.group_id || crl_genesis != self.genesis_hash {
                return Err(invalid("persisted active_crl group binding mismatch"));
            }
            if crl.root_epoch > self.manifest.root_epoch {
                return Err(invalid(
                    "persisted active_crl root_epoch is ahead of manifest",
                ));
            }
            validate_sorted_devices(&crl.revoked_devices)?;
            validate_sorted_nonces(&crl.revoked_nonces)?;
        }
        self.prune_pairwise_inline_only();
        self.verified_local_grant = self.local_grant.as_ref().and_then(|grant| {
            recompute_verified_grant_on_reload(
                grant,
                &self.manifest,
                &self.pinned_root_pubs,
                self.active_crl.as_ref(),
            )
        });
        Ok(())
    }

    fn prior_context(&self) -> PriorManifestContextV2 {
        PriorManifestContextV2::new(
            self.manifest.clone(),
            self.pinned_root_pubs.clone(),
            self.local_epoch_opening_hash,
            self.local_recovery_commitment,
        )
    }

    fn prune_pairwise_inline_only(&mut self) {
        let manifest = &self.manifest;
        let active_crl = self.active_crl.as_ref();
        self.pairwise
            .retain(|peer_id, _| is_active_inline_member(manifest, active_crl, peer_id).is_some());
    }

    fn prune_pairwise_for_mode(&mut self, local_mode: Option<GroupMemberMode>) -> usize {
        let before = self.pairwise.len();
        let Some(local_mode) = local_mode else {
            self.pairwise.clear();
            return before;
        };
        let manifest = &self.manifest;
        let active_crl = self.active_crl.as_ref();
        self.pairwise.retain(|peer_id, _| {
            is_active_inline_member(manifest, active_crl, peer_id)
                .is_some_and(|peer| can_group_peers_connect(local_mode, peer.mode))
        });
        before.saturating_sub(self.pairwise.len())
    }

    fn retain_opening(&mut self, opening: RetainedEpochOpening) {
        if self
            .retained_epoch_openings
            .iter()
            .any(|existing| existing.manifest.root_epoch == opening.manifest.root_epoch)
        {
            return;
        }
        self.retained_epoch_openings.push(opening);
        self.retained_epoch_openings
            .sort_by_key(|entry| entry.manifest.root_epoch);
    }
}

/// Record evicted when an out-of-band `pinned_genesis_hash` supersedes an unpinned squat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvictedSquatV2 {
    V1 {
        group_id: String,
    },
    V2 {
        group_id: String,
        genesis_hash: [u8; 32],
    },
}

/// How an ingested v2 manifest changed stored state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupV2IngestStatus {
    Created,
    Updated,
    Unchanged,
}

/// Diff and sweep flags emitted by [`GroupBook::ingest_group_manifest_v2`] and `EpochBatch` commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupV2IngestOutcome {
    pub group_id: String,
    pub genesis_hash: [u8; 32],
    pub root_epoch: u64,
    pub seq: u64,
    pub rv_seq: u64,
    pub status: GroupV2IngestStatus,
    pub newly_revoked: Vec<String>,
    pub newly_joined: Vec<String>,
    pub removed: Vec<String>,
    pub dropped_rendezvous_secrets: bool,
    pub dropped_edge_secrets: bool,
    pub cleared_local_grant: bool,
    pub promoted_to_hub: bool,
    pub self_static_pub_collision: bool,
    pub evicted_squat: Option<EvictedSquatV2>,
    pub grant_updated: bool,
}

/// Outcome of [`GroupBook::ingest_epoch_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpochBatchOutcome {
    CatchupPending {
        group_id: String,
        genesis_hash: [u8; 32],
        staged_root_epoch: u64,
        staged_seq: u64,
        deadline_unix: u64,
    },
    Committed(GroupV2IngestOutcome),
}

/// Outcome of [`GroupBook::ingest_local_quorum_grant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantIngestOutcome {
    pub group_id: String,
    pub action: GrantReplacementAction,
    pub cleared_previous_mode: Option<GroupMemberMode>,
    pub mode: GroupMemberMode,
    pub pruned_pairwise: usize,
}

/// Active verified member pin returned by [`GroupBook::verified_member_pins_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMemberPinV2 {
    pub device_id: String,
    pub mode: GroupMemberMode,
    pub static_pub: [u8; 32],
    pub signing_pub_hash: [u8; 32],
    pub caps: Vec<String>,
}

/// Pre-checked canonical signing bytes returned by [`GroupBook::prepare_manifest_share`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedShare {
    device_id: String,
    signed_bytes: Vec<u8>,
}

impl PreparedShare {
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    #[must_use]
    pub fn signed_bytes(&self) -> &[u8] {
        &self.signed_bytes
    }

    /// Signs the prepared canonical bytes after the runtime persists the updated guard.
    pub fn sign(&self, signing_key: &SigningKeypair) -> Result<QuorumSignature, CoreError> {
        let sig = signing_key.sign(&self.signed_bytes)?;
        Ok(QuorumSignature {
            device_id: self.device_id.clone(),
            sig: b64url_encode(&sig),
        })
    }

    /// Deterministically signs the prepared canonical bytes for reproducible vectors.
    pub fn sign_deterministic(
        &self,
        signing_key: &SigningKeypair,
    ) -> Result<QuorumSignature, CoreError> {
        let sig = signing_key.sign_deterministic(&self.signed_bytes)?;
        Ok(QuorumSignature {
            device_id: self.device_id.clone(),
            sig: b64url_encode(&sig),
        })
    }
}

enum SlotState {
    Unknown,
    KnownV2,
    CollidingUnpinnedV1,
    CollidingUnpinnedV2([u8; 32]),
}

struct CheckedProposal {
    validation: ProposalValidation,
    genesis_hash: [u8; 32],
    signed_bytes: Vec<u8>,
    epoch_hash: [u8; 32],
    sets_pending_epoch_opening: bool,
}

fn is_revoked_v2(
    manifest: &GroupManifestV2,
    active_crl: Option<&QuorumRevocationList>,
    device_id: &str,
) -> bool {
    crl_revokes_device(active_crl, device_id)
        || manifest
            .revoked_members
            .binary_search_by(|r| r.as_str().cmp(device_id))
            .is_ok()
}

fn is_active_inline_member<'a>(
    manifest: &'a GroupManifestV2,
    active_crl: Option<&QuorumRevocationList>,
    device_id: &str,
) -> Option<&'a GroupMemberV2> {
    if is_revoked_v2(manifest, active_crl, device_id) {
        return None;
    }
    manifest.members.iter().find(|m| m.device_id == device_id)
}

fn is_active_root(
    manifest: &GroupManifestV2,
    active_crl: Option<&QuorumRevocationList>,
    device_id: &str,
) -> bool {
    manifest.roots.iter().any(|r| r.device_id == device_id)
        && is_active_inline_member(manifest, active_crl, device_id)
            .is_some_and(|m| m.mode == GroupMemberMode::Root)
}

fn matches_member_static_pub(member: &GroupMemberV2, static_pub: &[u8; 32]) -> bool {
    b64url_decode_array::<32>(&member.static_pub)
        .is_ok_and(|stored| bool::from(stored.ct_eq(static_pub)))
}

fn check_key_matches_member_v2(
    key: &HybridSigningPublicKey,
    member: &GroupMemberV2,
) -> Result<(), CoreError> {
    let expected_hash = decode_hash32(&member.signing_pub_hash, "member signing_pub_hash")?;
    let expected_relay = b64url_decode_array::<32>(&member.relay_pub)
        .map_err(|_| invalid("member relay_pub must be 32 bytes b64url"))?;
    let hash_ok = bool::from(expected_hash.ct_eq(&key.sha256_hash()));
    let relay_ok = bool::from(expected_relay.ct_eq(key.ed25519_bytes()));
    if hash_ok && relay_ok {
        Ok(())
    } else {
        Err(invalid(
            "root signing key does not match member signing_pub_hash and relay_pub",
        ))
    }
}

fn dummy_manifest_from_unsigned(unsigned: &GroupManifestV2Unsigned) -> GroupManifestV2 {
    GroupManifestV2 {
        v: unsigned.v,
        group_id: unsigned.group_id.clone(),
        genesis_hash: unsigned.genesis_hash.clone(),
        name: unsigned.name.clone(),
        seq: unsigned.seq,
        root_epoch: unsigned.root_epoch,
        rv_seq: unsigned.rv_seq,
        min_wire_version: unsigned.min_wire_version,
        ts: unsigned.ts.clone(),
        expires_at: unsigned.expires_at.clone(),
        sig_scheme: unsigned.sig_scheme.clone(),
        threshold: unsigned.threshold,
        roots: unsigned.roots.clone(),
        genesis: unsigned.genesis.clone(),
        prev_epoch_hash: unsigned.prev_epoch_hash.clone(),
        root_signing_pubs: unsigned.root_signing_pubs.clone(),
        recovery_commitment: unsigned.recovery_commitment.clone(),
        recovery: unsigned.recovery.as_ref().map(|r| GroupRecoveryV2 {
            anchor: r.anchor.clone(),
            signing_pubs: r.signing_pubs.clone(),
            sigs: Vec::new(),
        }),
        rendezvous_key_hash: unsigned.rendezvous_key_hash.clone(),
        edge_bootstrap_hash: unsigned.edge_bootstrap_hash.clone(),
        members: unsigned.members.clone(),
        revoked_members: unsigned.revoked_members.clone(),
        sigs: Vec::new(),
    }
}

fn verify_sorted_unique_sig_ids(
    sigs: &[QuorumSignature],
    min: usize,
    max: usize,
    what: &str,
) -> Result<(), CoreError> {
    if sigs.len() < min || sigs.len() > max {
        return Err(invalid(format!(
            "{what} must contain {min}..={max} entries"
        )));
    }
    let mut prev: Option<&str> = None;
    for share in sigs {
        if !is_valid_device_id_format(&share.device_id) {
            return Err(invalid(format!("malformed {what} device_id")));
        }
        if let Some(previous) = prev
            && share.device_id.as_str() <= previous
        {
            return Err(invalid(format!(
                "{what} must be strictly sorted ascending by unique device_id"
            )));
        }
        prev = Some(share.device_id.as_str());
    }
    Ok(())
}

fn decode_sig_bytes(sig: &str) -> Result<Vec<u8>, CoreError> {
    let bytes = b64url_decode(sig).map_err(|_| CoreError::InvalidSignature)?;
    if bytes.len() != HYBRID_SIG_LEN {
        return Err(CoreError::InvalidSignature);
    }
    Ok(bytes)
}

fn merge_root_pubs(
    existing: &BTreeMap<String, HybridSigningPublicKey>,
    introduced: &BTreeMap<String, HybridSigningPublicKey>,
    manifest: &GroupManifestV2,
) -> Result<BTreeMap<String, HybridSigningPublicKey>, CoreError> {
    let mut out = BTreeMap::new();
    for root in &manifest.roots {
        let key = introduced
            .get(&root.device_id)
            .or_else(|| existing.get(&root.device_id))
            .ok_or_else(|| invalid("missing pinned root signing key"))?
            .clone();
        out.insert(root.device_id.clone(), key);
    }
    Ok(out)
}

fn ensure_manifest_unexpired(manifest: &GroupManifestV2, now_unix: u64) -> Result<(), CoreError> {
    let expires = parse_rfc3339_utc(&manifest.expires_at)
        .map_err(|_| invalid("malformed manifest expires_at"))?;
    if now_unix >= expires {
        return Err(CoreError::GroupUnauthorized(
            "stored manifest has expired".to_owned(),
        ));
    }
    Ok(())
}

fn check_live_monotonicity(
    local: &GroupManifestV2,
    tip: &GroupManifestV2,
) -> Result<bool, CoreError> {
    if tip.root_epoch < local.root_epoch {
        return Err(CoreError::GroupEpochMismatch {
            expected: local.root_epoch,
            got: tip.root_epoch,
        });
    }
    if tip.seq < local.seq {
        return Err(CoreError::GroupSeqRollback {
            current: local.seq,
            got: tip.seq,
        });
    }
    if tip.seq == local.seq {
        if tip.root_epoch != local.root_epoch {
            return Err(CoreError::GroupEpochMismatch {
                expected: local.root_epoch,
                got: tip.root_epoch,
            });
        }
        let local_signed = manifest_v2_signed_bytes(&local.unsigned())?;
        let tip_signed = manifest_v2_signed_bytes(&tip.unsigned())?;
        if local_signed != tip_signed {
            return Err(CoreError::GroupManifestFork { seq: tip.seq });
        }
        return Ok(true);
    }
    if tip.min_wire_version < local.min_wire_version {
        return Err(CoreError::GroupWireDowngrade {
            current: local.min_wire_version,
            got: tip.min_wire_version,
        });
    }
    let local_members: BTreeMap<&str, &GroupMemberV2> = local
        .members
        .iter()
        .map(|m| (m.device_id.as_str(), m))
        .collect();
    for member in &tip.members {
        if let Some(prev) = local_members.get(member.device_id.as_str())
            && (prev.static_pub != member.static_pub
                || prev.signing_pub_hash != member.signing_pub_hash
                || prev.relay_pub != member.relay_pub)
        {
            return Err(invalid("immutable device_id key tuple changed"));
        }
    }
    let old_revoked: BTreeSet<&str> = local.revoked_members.iter().map(String::as_str).collect();
    let new_revoked: BTreeSet<&str> = tip.revoked_members.iter().map(String::as_str).collect();
    if old_revoked.iter().any(|id| !new_revoked.contains(id)) {
        return Err(invalid("revoked_members must be a monotonic superset"));
    }
    let tip_member_ids: BTreeSet<&str> = tip.members.iter().map(|m| m.device_id.as_str()).collect();
    for prev_id in local_members.keys() {
        if !tip_member_ids.contains(prev_id) && !new_revoked.contains(prev_id) {
            return Err(invalid("removed member must appear in revoked_members"));
        }
    }
    if local.min_wire_version == 2 {
        if tip.rv_seq < local.rv_seq {
            return Err(CoreError::GroupRendezvousMismatch(
                "rv_seq rollback".to_owned(),
            ));
        }
        let demoted = local_members.iter().any(|(id, prev)| {
            prev.mode.is_hub()
                && tip.members.iter().any(|m| {
                    m.device_id == *id
                        && matches!(m.mode, GroupMemberMode::Spoke | GroupMemberMode::Observer)
                })
        });
        if tip.rv_seq == local.rv_seq {
            if new_revoked.len() != old_revoked.len() {
                return Err(CoreError::GroupRendezvousMismatch(
                    "revocation requires rv_seq rotation".to_owned(),
                ));
            }
            if tip.rendezvous_key_hash != local.rendezvous_key_hash
                || tip.edge_bootstrap_hash != local.edge_bootstrap_hash
            {
                return Err(CoreError::GroupRendezvousMismatch(
                    "commitments must stay unchanged when rv_seq is unchanged".to_owned(),
                ));
            }
            if demoted {
                return Err(CoreError::GroupRendezvousMismatch(
                    "demotion requires rv_seq rotation".to_owned(),
                ));
            }
        } else if tip.rendezvous_key_hash == local.rendezvous_key_hash
            || tip.edge_bootstrap_hash == local.edge_bootstrap_hash
        {
            return Err(CoreError::GroupRendezvousMismatch(
                "rv_seq rotation requires new rendezvous and edge commitments".to_owned(),
            ));
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn verify_checkpoint_manifest(
    m_cp: &GroupManifestV2,
    batch_group_id: &str,
    pinned_genesis_hash: &[u8; 32],
    cp_epoch: u64,
    cp_hash: &[u8; 32],
    checkpoint_signing_pubs: Option<&BTreeMap<String, String>>,
    now_unix: u64,
    allow_intermediate_expiry: bool,
) -> Result<EpochCatchupState, CoreError> {
    let m_cp_genesis = decode_hash32(&m_cp.genesis_hash, "checkpoint genesis_hash")?;
    if m_cp.group_id != batch_group_id
        || m_cp.group_id != group_id_from_genesis_hash(pinned_genesis_hash)
        || m_cp_genesis != *pinned_genesis_hash
    {
        return Err(CoreError::GroupUnauthorized(
            "checkpoint manifest does not match pinned genesis".to_owned(),
        ));
    }
    if m_cp.root_epoch != cp_epoch {
        return Err(CoreError::GroupEpochMismatch {
            expected: cp_epoch,
            got: m_cp.root_epoch,
        });
    }
    validate_manifest_steps_1_to_5_for_checkpoint(m_cp, now_unix, allow_intermediate_expiry)?;
    let signed_bytes = manifest_v2_signed_bytes(&m_cp.unsigned())?;
    let epoch_hash = epoch_hash_from_signed_bytes(&signed_bytes);
    if epoch_hash != *cp_hash {
        return Err(CoreError::GroupEpochChainInvalid(
            "checkpoint_epoch_opening_hash mismatch".to_owned(),
        ));
    }
    if m_cp.genesis.is_some() {
        return Err(invalid("checkpoint manifest must omit genesis"));
    }
    let prev_hash = m_cp
        .prev_epoch_hash
        .as_deref()
        .ok_or_else(|| invalid("checkpoint manifest requires prev_epoch_hash"))?;
    decode_hash32(prev_hash, "checkpoint prev_epoch_hash")?;

    let root_ids: BTreeSet<&str> = m_cp.roots.iter().map(|r| r.device_id.as_str()).collect();
    let weights: BTreeMap<&str, u32> = m_cp
        .roots
        .iter()
        .map(|r| (r.device_id.as_str(), u32::from(r.votes)))
        .collect();
    let members: BTreeMap<&str, &GroupMemberV2> = m_cp
        .members
        .iter()
        .map(|m| (m.device_id.as_str(), m))
        .collect();

    let mut all_keys = BTreeMap::new();
    let mut manifest_key_ids = BTreeSet::new();
    if let Some(map) = &m_cp.root_signing_pubs {
        if map.is_empty() {
            return Err(invalid("root_signing_pubs must be omitted when empty"));
        }
        for (id, encoded) in map {
            if !root_ids.contains(id.as_str()) {
                return Err(invalid(
                    "checkpoint root_signing_pubs contains non-root key",
                ));
            }
            let key = HybridSigningPublicKey::from_b64url(encoded)
                .map_err(|_| invalid("invalid checkpoint root_signing_pubs key"))?;
            let member = members
                .get(id.as_str())
                .ok_or_else(|| invalid("checkpoint root missing from members"))?;
            check_key_matches_member_v2(&key, member)?;
            manifest_key_ids.insert(id.as_str());
            all_keys.insert(id.clone(), key);
        }
    }

    let missing: BTreeSet<&str> = root_ids
        .iter()
        .copied()
        .filter(|id| !manifest_key_ids.contains(id))
        .collect();
    if missing.is_empty() {
        if checkpoint_signing_pubs.is_some() {
            return Err(invalid(
                "checkpoint_signing_pubs must be omitted when all root keys are inline",
            ));
        }
    } else {
        let cp_map = checkpoint_signing_pubs
            .ok_or_else(|| invalid("checkpoint_signing_pubs required for carried-over roots"))?;
        let cp_ids: BTreeSet<&str> = cp_map.keys().map(String::as_str).collect();
        if cp_ids != missing {
            return Err(invalid(
                "checkpoint_signing_pubs must exactly match roots absent from root_signing_pubs",
            ));
        }
        for (id, encoded) in cp_map {
            let key = HybridSigningPublicKey::from_b64url(encoded)
                .map_err(|_| invalid("invalid checkpoint_signing_pubs key"))?;
            let member = members
                .get(id.as_str())
                .ok_or_else(|| invalid("checkpoint root missing from members"))?;
            check_key_matches_member_v2(&key, member)?;
            all_keys.insert(id.clone(), key);
        }
    }

    let sig_max = if m_cp.recovery.is_some() {
        MAX_GROUP_V2_ROOTS
    } else {
        MAX_SIGS_PER_MANIFEST
    };
    verify_sorted_unique_sig_ids(&m_cp.sigs, 1, sig_max, "checkpoint sigs")?;
    let mut non_root_sigs = 0usize;
    let mut root_sum = 0u32;
    let mut root_sig_entries = Vec::new();
    for share in &m_cp.sigs {
        if let Some(weight) = weights.get(share.device_id.as_str()) {
            root_sum = root_sum.saturating_add(*weight);
            root_sig_entries.push(share);
        } else if m_cp.recovery.is_some() {
            return Err(CoreError::GroupUnauthorized(format!(
                "extraneous checkpoint recovery signer {}",
                share.device_id
            )));
        } else {
            non_root_sigs += 1;
            if non_root_sigs > MAX_GROUP_V2_ROOTS {
                return Err(invalid(
                    "checkpoint manifest has too many non-root signatures",
                ));
            }
        }
    }

    let mut recovery_sig_entries: Vec<(HybridSigningPublicKey, &str)> = Vec::new();
    let mut recovery_quorum: Option<(u32, u32)> = None;
    if let Some(recovery) = &m_cp.recovery {
        validate_recovery_anchor(&recovery.anchor)
            .map_err(|err| CoreError::GroupRecoveryInvalid(err.to_string()))?;
        verify_sorted_unique_sig_ids(&recovery.sigs, 1, MAX_GROUP_V2_ROOTS, "recovery.sigs")?;
        if recovery.signing_pubs.len() != recovery.sigs.len() {
            return Err(CoreError::GroupRecoveryInvalid(
                "recovery.signing_pubs must match recovery.sigs".to_owned(),
            ));
        }
        let anchor_roots: BTreeMap<&str, &super::types::GenesisRoot> = recovery
            .anchor
            .recovery_roots
            .iter()
            .map(|r| (r.device_id.as_str(), r))
            .collect();
        let mut recovery_sum = 0u32;
        for share in &recovery.sigs {
            let encoded = recovery.signing_pubs.get(&share.device_id).ok_or_else(|| {
                CoreError::GroupRecoveryInvalid("recovery.signing_pubs missing signer".to_owned())
            })?;
            let key = HybridSigningPublicKey::from_b64url(encoded).map_err(|_| {
                CoreError::GroupRecoveryInvalid("invalid recovery signing key".to_owned())
            })?;
            let anchor_root = anchor_roots.get(share.device_id.as_str()).ok_or_else(|| {
                CoreError::GroupRecoveryInvalid(
                    "recovery signer is not in recovery anchor".to_owned(),
                )
            })?;
            let expected_hash =
                decode_hash32(&anchor_root.signing_pub_hash, "recovery signing_pub_hash")
                    .map_err(|err| CoreError::GroupRecoveryInvalid(err.to_string()))?;
            if !bool::from(key.sha256_hash().ct_eq(&expected_hash)) {
                return Err(CoreError::GroupRecoveryInvalid(
                    "recovery key does not match anchor hash".to_owned(),
                ));
            }
            recovery_sum = recovery_sum.saturating_add(u32::from(anchor_root.votes));
            recovery_sig_entries.push((key, share.sig.as_str()));
        }
        recovery_quorum = Some((u32::from(recovery.anchor.threshold), recovery_sum));
    }

    let required = u32::from(m_cp.threshold);
    if root_sum < required {
        return Err(CoreError::GroupQuorumInsufficient {
            required,
            got: root_sum,
        });
    }
    if let Some((rec_required, rec_got)) = recovery_quorum
        && rec_got < rec_required
    {
        return Err(CoreError::GroupQuorumInsufficient {
            required: rec_required,
            got: rec_got,
        });
    }

    let recovery_signed = m_cp
        .recovery
        .as_ref()
        .map(|_| recovery_signed_bytes_from_manifest(&signed_bytes));
    let mut decoded_root = Vec::with_capacity(root_sig_entries.len());
    for share in root_sig_entries {
        let key = all_keys
            .get(&share.device_id)
            .ok_or_else(|| invalid("missing checkpoint root key"))?;
        let sig = decode_sig_bytes(&share.sig)?;
        decoded_root.push((key, sig));
    }
    let mut decoded_recovery = Vec::with_capacity(recovery_sig_entries.len());
    for (key, sig_b64) in recovery_sig_entries {
        let sig = decode_sig_bytes(sig_b64)?;
        decoded_recovery.push((key, sig));
    }
    for (key, sig) in &decoded_root {
        key.verify_ed25519(&signed_bytes, sig)?;
    }
    if let Some(rec_msg) = recovery_signed.as_deref() {
        for (key, sig) in &decoded_recovery {
            key.verify_ed25519(rec_msg, sig)?;
        }
    }
    for (key, sig) in &decoded_root {
        key.verify_mldsa65(&signed_bytes, sig)?;
    }
    if let Some(rec_msg) = recovery_signed.as_deref() {
        for (key, sig) in &decoded_recovery {
            key.verify_mldsa65(rec_msg, sig)?;
        }
    }

    let local_recovery_commitment = decode_opt_hash32(
        m_cp.recovery_commitment.as_deref(),
        "checkpoint recovery_commitment",
    )?;
    let opening = RetainedEpochOpening {
        manifest: m_cp.clone(),
        epoch_hash,
        checkpoint_seeded: true,
    };
    Ok(EpochCatchupState {
        group_id: batch_group_id.to_owned(),
        genesis_hash: *pinned_genesis_hash,
        manifest: m_cp.clone(),
        pinned_root_pubs: all_keys,
        local_epoch_opening_hash: epoch_hash,
        local_recovery_commitment,
        opening_epoch_hash: epoch_hash,
        pending_openings: vec![opening],
        epochs_walked: if allow_intermediate_expiry { 1 } else { 0 },
        deadline_unix: now_unix.saturating_add(CATCHUP_TIMEOUT_SECS),
        protected: true,
    })
}

fn diff_manifest(
    prev: &GroupManifestV2,
    next: &GroupManifestV2,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let prev_revoked: BTreeSet<&str> = prev.revoked_members.iter().map(String::as_str).collect();
    let new_revoked: BTreeSet<&str> = next.revoked_members.iter().map(String::as_str).collect();
    let prev_members: BTreeSet<&str> = prev.members.iter().map(|m| m.device_id.as_str()).collect();
    let new_members: BTreeSet<&str> = next.members.iter().map(|m| m.device_id.as_str()).collect();
    let newly_revoked = new_revoked
        .difference(&prev_revoked)
        .map(|s| (*s).to_owned())
        .collect();
    let newly_joined = new_members
        .difference(&prev_members)
        .map(|s| (*s).to_owned())
        .collect();
    let removed = prev_members
        .difference(&new_members)
        .map(|s| (*s).to_owned())
        .collect();
    (newly_revoked, newly_joined, removed)
}

fn caps_cover(held_caps: &[String], requested: &Capability) -> bool {
    held_caps
        .iter()
        .filter_map(|raw| Capability::parse(raw).ok())
        .any(|held| held.covers(requested))
}

fn check_admin_cap_v2(
    manifest: &GroupManifestV2,
    device_id: &str,
    group_id: &str,
    requested: &Capability,
) -> Result<(), CoreError> {
    if requested.resource.as_deref() != Some(group_id) {
        return Err(CoreError::GroupUnauthorized(
            "only the exact group.admin capability is permitted".to_owned(),
        ));
    }
    if manifest.roots.iter().any(|r| r.device_id == device_id) {
        Ok(())
    } else {
        Err(CoreError::GroupUnauthorized(
            "device is not a group root".to_owned(),
        ))
    }
}

impl GroupBook {
    /// Returns whether `local_device_id` actively holds v2 group `group_id`.
    #[must_use]
    pub fn holds_group_v2(&self, local_device_id: &str, group_id: &str) -> bool {
        let Some(rec) = self.groups_v2.get(group_id) else {
            return false;
        };
        if is_revoked_v2(&rec.manifest, rec.active_crl.as_ref(), local_device_id) {
            return false;
        }
        if rec
            .manifest
            .members
            .iter()
            .any(|m| m.device_id == local_device_id)
        {
            return true;
        }
        rec.verified_local_grant.as_ref().is_some_and(|vg| {
            vg.grant.subject == local_device_id
                && vg.grant.group_id == rec.manifest.group_id
                && vg.grant.genesis_hash == rec.manifest.genesis_hash
                && vg.grant.root_epoch <= rec.manifest.root_epoch
                && !crl_revokes_nonce(rec.active_crl.as_ref(), &vg.grant.nonce)
                && surviving_grant_weight(vg, &rec.manifest, rec.active_crl.as_ref())
                    >= u32::from(rec.manifest.threshold)
        })
    }

    /// Returns whether `local_device_id` (matching `local_static_pub`) currently holds
    /// live authorization in v2 group `group_id` at `now_unix`.
    #[must_use]
    pub fn holds_group_v2_live(
        &self,
        group_id: &str,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        now_unix: u64,
    ) -> bool {
        let Some(rec) = self.groups_v2.get(group_id) else {
            return false;
        };
        if ensure_manifest_unexpired(&rec.manifest, now_unix).is_err() {
            return false;
        }
        if is_revoked_v2(&rec.manifest, rec.active_crl.as_ref(), local_device_id) {
            return false;
        }
        if let Some(m_self) = rec
            .manifest
            .members
            .iter()
            .find(|m| m.device_id == local_device_id)
        {
            return matches_member_static_pub(m_self, local_static_pub);
        }
        rec.verified_local_grant.as_ref().is_some_and(|vg| {
            vg.grant.subject == local_device_id
                && bool::from(vg.subject_static_pub.ct_eq(local_static_pub))
                && reverify_quorum_grant_live(vg, &rec.manifest, rec.active_crl.as_ref(), now_unix)
                    .is_ok()
        })
    }

    #[must_use]
    pub fn manifest_v2(&self, group_id: &str) -> Option<&GroupManifestV2> {
        self.groups_v2.get(group_id).map(|r| &r.manifest)
    }

    /// Returns the parsed RFC 3339 UTC expiry timestamp (Unix seconds) of `group_id`'s v2 manifest.
    #[must_use]
    pub fn manifest_v2_expires_at_unix(&self, group_id: &str) -> Option<u64> {
        let rec = self.groups_v2.get(group_id)?;
        parse_rfc3339_utc(&rec.manifest.expires_at).ok()
    }

    #[must_use]
    pub fn genesis_hash_v2(&self, group_id: &str) -> Option<&[u8; 32]> {
        self.groups_v2.get(group_id).map(|r| &r.genesis_hash)
    }

    #[must_use]
    pub fn pinned_root_pubs_v2(
        &self,
        group_id: &str,
    ) -> Option<&BTreeMap<String, HybridSigningPublicKey>> {
        self.groups_v2.get(group_id).map(|r| &r.pinned_root_pubs)
    }

    #[must_use]
    pub fn secrets_v2(&self, group_id: &str) -> Option<&V2GroupSecrets> {
        self.groups_v2
            .get(group_id)
            .and_then(|r| r.secrets.as_ref())
    }

    #[must_use]
    pub fn edge_secrets_v2(&self, group_id: &str) -> Option<&V2EdgeSecrets> {
        self.groups_v2
            .get(group_id)
            .and_then(|r| r.edge_secrets.as_ref())
    }

    #[must_use]
    pub fn edge_secrets_outbound_only(&self, group_id: &str) -> bool {
        self.groups_v2
            .get(group_id)
            .is_some_and(|r| r.edge_secrets_outbound_only)
    }

    #[must_use]
    pub fn local_grant_v2(&self, group_id: &str) -> Option<&QuorumGrant> {
        self.groups_v2
            .get(group_id)
            .and_then(|r| r.local_grant.as_ref())
    }

    #[must_use]
    pub fn verified_local_grant_v2(&self, group_id: &str) -> Option<&VerifiedQuorumGrant> {
        self.groups_v2
            .get(group_id)
            .and_then(|r| r.verified_local_grant.as_ref())
    }

    #[must_use]
    pub fn active_crl_v2(&self, group_id: &str) -> Option<&QuorumRevocationList> {
        self.groups_v2
            .get(group_id)
            .and_then(|r| r.active_crl.as_ref())
    }

    /// Returns `active_crl` only when it matches `local_manifest.root_epoch` (Section 6.3).
    #[must_use]
    pub fn gossipable_crl_v2(&self, group_id: &str) -> Option<&QuorumRevocationList> {
        self.groups_v2.get(group_id).and_then(|rec| {
            rec.active_crl
                .as_ref()
                .filter(|crl| crl.root_epoch == rec.manifest.root_epoch)
        })
    }

    #[must_use]
    pub fn pairwise_secrets_v2(
        &self,
        group_id: &str,
        peer_device_id: &str,
    ) -> Option<&V2PeerSecrets> {
        self.groups_v2
            .get(group_id)
            .and_then(|r| r.pairwise.get(peer_device_id))
    }

    pub fn set_pairwise_secrets_v2(
        &mut self,
        group_id: &str,
        peer_device_id: &str,
        secrets: V2PeerSecrets,
    ) -> Result<(), CoreError> {
        let rec = self
            .groups_v2
            .get_mut(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        if is_active_inline_member(&rec.manifest, rec.active_crl.as_ref(), peer_device_id).is_none()
        {
            return Err(CoreError::GroupMemberRevoked(peer_device_id.to_owned()));
        }
        rec.pairwise.insert(peer_device_id.to_owned(), secrets);
        Ok(())
    }

    pub fn remove_pairwise_secrets_v2(&mut self, group_id: &str, peer_device_id: &str) -> bool {
        self.groups_v2
            .get_mut(group_id)
            .is_some_and(|r| r.pairwise.remove(peer_device_id).is_some())
    }

    /// Returns contiguous retained epoch-opening manifests strictly after `peer_epoch`.
    ///
    /// Never serves a checkpoint-seeded opening manifest when `peer_epoch < manifest.root_epoch`.
    #[must_use]
    pub fn serve_epoch_openings_since(
        &self,
        group_id: &str,
        peer_epoch: u64,
    ) -> Vec<&GroupManifestV2> {
        let Some(rec) = self.groups_v2.get(group_id) else {
            return Vec::new();
        };
        let local_epoch = rec.manifest.root_epoch;
        if peer_epoch >= local_epoch {
            return Vec::new();
        }
        let Some(mut expected) = peer_epoch.checked_add(1) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in &rec.retained_epoch_openings {
            if entry.manifest.root_epoch < expected {
                continue;
            }
            if entry.manifest.root_epoch != expected || entry.checkpoint_seeded {
                return Vec::new();
            }
            out.push(&entry.manifest);
            expected = match expected.checked_add(1) {
                Some(next) => next,
                None => break,
            };
        }
        if out.is_empty() || expected <= local_epoch {
            return Vec::new();
        }
        out
    }

    pub fn drop_pending_epoch_catchups_for_session(&mut self, peer_session_id: u64) -> usize {
        let before = self.pending_epoch_catchups.len();
        self.pending_epoch_catchups
            .retain(|(sid, _), _| *sid != peer_session_id);
        before.saturating_sub(self.pending_epoch_catchups.len())
    }

    pub fn forget_group_v2(&mut self, group_id: &str) -> bool {
        let Some(removed) = self.groups_v2.remove(group_id) else {
            return false;
        };
        self.prune_catchups_for_genesis(&removed.genesis_hash);
        true
    }

    #[must_use]
    pub fn group_v2_ids(&self) -> Vec<String> {
        self.groups_v2.keys().cloned().collect()
    }

    fn prune_catchups_for_genesis(&mut self, genesis_hash: &[u8; 32]) {
        self.pending_epoch_catchups
            .retain(|(_, g), _| g != genesis_hash);
    }

    fn clear_pending_epoch_opening(
        &mut self,
        genesis_hash: &[u8; 32],
        committed: &GroupManifestV2,
    ) {
        let guard_key = b64url_encode(genesis_hash);
        let Some(guard) = self.signing_guards_v2.get_mut(&guard_key) else {
            return;
        };
        if let Some((pending_epoch, pending_seq, _)) = guard.pending_epoch_opening
            && (committed.root_epoch >= pending_epoch
                || (committed.root_epoch.checked_add(1) == Some(pending_epoch)
                    && committed.seq >= pending_seq))
        {
            guard.pending_epoch_opening = None;
            guard.pending_body = None;
        }
    }

    /// Returns the next manifest `seq` this node can sign for `group_id`: above both the stored
    /// manifest and anything it has already signed.
    #[must_use]
    pub fn next_signing_seq_v2(&self, group_id: &str) -> Option<u64> {
        let rec = self.groups_v2.get(group_id)?;
        let signed = self
            .signing_guards_v2
            .get(&b64url_encode(&rec.genesis_hash))
            .and_then(|guard| guard.last_signed_seq)
            .map_or(0, |(seq, _)| seq);
        Some(rec.manifest.seq.max(signed).saturating_add(1))
    }

    /// Returns the `seq` of a manifest this node signed above the stored one, if any: a change
    /// that signing past it would overtake. An open epoch change is not reported, because it
    /// already blocks every other body.
    #[must_use]
    pub fn unstored_signed_seq_v2(&self, group_id: &str) -> Option<u64> {
        let rec = self.groups_v2.get(group_id)?;
        let guard = self
            .signing_guards_v2
            .get(&b64url_encode(&rec.genesis_hash))?;
        if guard.pending_epoch_opening.is_some() {
            return None;
        }
        guard
            .last_signed_seq
            .map(|(seq, _)| seq)
            .filter(|seq| *seq > rec.manifest.seq)
    }

    /// Returns the members of `group_id` that its active revocation list names.
    #[must_use]
    pub fn listed_members_v2(&self, group_id: &str) -> Vec<String> {
        let Some(rec) = self.groups_v2.get(group_id) else {
            return Vec::new();
        };
        rec.manifest
            .members
            .iter()
            .filter(|m| crl_revokes_device(rec.active_crl.as_ref(), &m.device_id))
            .map(|m| m.device_id.clone())
            .collect()
    }

    /// Returns the epoch-change body this node signed for `group_id` that no quorum has committed
    /// yet, as the signing calls accept it.
    ///
    /// Only the stored group's genesis counts. With no stored group, any genesis of `group_id`
    /// does, so a lost file can still be recovered.
    #[must_use]
    pub fn pending_proposal_v2(&self, group_id: &str) -> Option<&GroupManifestV2Unsigned> {
        match self.groups_v2.get(group_id) {
            Some(rec) => self
                .signing_guards_v2
                .get(&b64url_encode(&rec.genesis_hash))
                .and_then(|guard| guard.pending_body.as_deref()),
            None => self
                .signing_guards_v2
                .values()
                .filter_map(|guard| guard.pending_body.as_deref())
                .find(|body| body.group_id == group_id),
        }
    }

    fn classify_group_slot(
        &self,
        group_id: &str,
        genesis_hash: &[u8; 32],
    ) -> Result<SlotState, CoreError> {
        let pin = self.pinned_genesis_hashes.get(group_id);
        if let Some(pin) = pin
            && pin.genesis_hash != *genesis_hash
        {
            return Err(CoreError::GroupUnauthorized(
                "genesis_hash does not match pinned_genesis_hashes reservation".to_owned(),
            ));
        }
        let pinned_match = pin.is_some();
        if self.v1_has_group(group_id) {
            if pinned_match && self.v1_is_unpinned(group_id) {
                return Ok(SlotState::CollidingUnpinnedV1);
            }
            return Err(CoreError::GroupVersionDowngrade { current: 1, got: 2 });
        }
        if let Some(rec) = self.groups_v2.get(group_id) {
            if rec.genesis_hash == *genesis_hash {
                return Ok(SlotState::KnownV2);
            }
            if !rec.explicitly_pinned && pinned_match {
                return Ok(SlotState::CollidingUnpinnedV2(rec.genesis_hash));
            }
            return Err(CoreError::GroupVersionDowngrade { current: 2, got: 2 });
        }
        Ok(SlotState::Unknown)
    }

    fn evict_slot_squat(&mut self, evicted: Option<&EvictedSquatV2>) {
        let Some(evicted) = evicted else {
            return;
        };
        match evicted {
            EvictedSquatV2::V1 { group_id } => {
                self.v1_remove_group(group_id);
            }
            EvictedSquatV2::V2 {
                group_id,
                genesis_hash,
            } => {
                self.groups_v2.remove(group_id);
                self.prune_catchups_for_genesis(genesis_hash);
            }
        }
    }

    fn check_onboarding_capacity(
        &self,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        now_unix: u64,
        evicted: Option<&EvictedSquatV2>,
    ) -> Result<(), CoreError> {
        let stored = self.v1_group_count() + self.groups_v2.len() - usize::from(evicted.is_some());
        if stored >= MAX_STORED_GROUPS {
            return Err(CoreError::GroupUnauthorized(format!(
                "more than {MAX_STORED_GROUPS} stored groups"
            )));
        }
        let evicted_held = match evicted {
            Some(EvictedSquatV2::V1 { group_id }) => self.holds_group(local_device_id, group_id),
            Some(EvictedSquatV2::V2 { group_id, .. }) => {
                self.holds_group_v2_live(group_id, local_device_id, local_static_pub, now_unix)
            }
            None => false,
        };
        let held_v2 = self
            .groups_v2
            .keys()
            .filter(|id| self.holds_group_v2_live(id, local_device_id, local_static_pub, now_unix))
            .count();
        let held = self.v1_held_group_count(local_device_id) + held_v2 - usize::from(evicted_held);
        if held >= MAX_LOCAL_GROUPS {
            return Err(CoreError::GroupUnauthorized(format!(
                "more than {MAX_LOCAL_GROUPS} local groups"
            )));
        }
        Ok(())
    }

    fn check_paired_sender_quota(&self, handles: &BTreeSet<String>) -> Result<(), CoreError> {
        if handles.is_empty() {
            return Err(CoreError::GroupUnauthorized(
                "first-contact pin without peer handles".to_owned(),
            ));
        }
        let attributed = self.v1_pinned_by_count(handles)
            + self
                .groups_v2
                .values()
                .filter(|r| !r.pinned_by.is_disjoint(handles))
                .count();
        if attributed >= MAX_GROUPS_PER_SIGNER {
            return Err(CoreError::GroupUnauthorized(format!(
                "more than {MAX_GROUPS_PER_SIGNER} groups pinned by this peer"
            )));
        }
        Ok(())
    }

    fn verify_paired_root_sender(
        &self,
        manifest: &GroupManifestV2,
        root_pubs: &BTreeMap<String, HybridSigningPublicKey>,
        active_crl: Option<&QuorumRevocationList>,
        sender_device_id: &str,
        roster: &Roster,
    ) -> Result<BTreeSet<String>, CoreError> {
        if crl_revokes_device(active_crl, sender_device_id) {
            return Err(CoreError::GroupMemberRevoked(sender_device_id.to_owned()));
        }
        if !is_active_root(manifest, active_crl, sender_device_id) {
            return Err(CoreError::GroupUnauthorized(
                "first-contact sender is not an active root".to_owned(),
            ));
        }
        let sender_pub = root_pubs.get(sender_device_id).ok_or_else(|| {
            CoreError::GroupUnauthorized("missing pinned sender root key".to_owned())
        })?;
        let (key, entry) = resolve_group_peer(
            roster,
            |e| device_id(&e.static_pub) == sender_device_id,
            Some(sender_pub),
        )
        .map_err(|_| {
            CoreError::GroupUnauthorized(
                "first-contact sender is not an active paired root".to_owned(),
            )
        })?;
        let handles = peer_handles(roster, key, entry);
        self.check_paired_sender_quota(&handles)?;
        Ok(handles)
    }

    fn check_paired_sender_pre_crypto(
        &self,
        sender_device_id: &str,
        roster: &Roster,
    ) -> Result<BTreeSet<String>, CoreError> {
        let (key, entry) = resolve_group_peer(
            roster,
            |e| device_id(&e.static_pub) == sender_device_id,
            None,
        )
        .map_err(|_| {
            CoreError::GroupUnauthorized(
                "first-contact sender is not an active paired peer".to_owned(),
            )
        })?;
        let handles = peer_handles(roster, key, entry);
        self.check_paired_sender_quota(&handles)?;
        Ok(handles)
    }

    /// Registers an out-of-band `pinned_genesis_hash` reservation (R14), evicting unpinned squats.
    pub fn register_pinned_genesis_hash(
        &mut self,
        genesis_hash: [u8; 32],
        checkpoint: Option<(u64, [u8; 32])>,
    ) -> Result<Option<EvictedSquatV2>, CoreError> {
        let group_id = group_id_from_genesis_hash(&genesis_hash);
        if let Some((cp_epoch, _)) = checkpoint
            && (cp_epoch <= 1 || cp_epoch > MAX_GROUP_V2_SEQ)
        {
            return Err(invalid("checkpoint root_epoch must be in 2..=2^53-1"));
        }
        if let Some(existing_pin) = self.pinned_genesis_hashes.get(&group_id)
            && existing_pin.genesis_hash != genesis_hash
        {
            return Err(CoreError::GroupVersionDowngrade { current: 2, got: 2 });
        }
        if let Some(existing_v2) = self.groups_v2.get(&group_id)
            && existing_v2.explicitly_pinned
            && existing_v2.genesis_hash != genesis_hash
        {
            return Err(CoreError::GroupVersionDowngrade { current: 2, got: 2 });
        }
        if self.v1_has_group(&group_id) && !self.v1_is_unpinned(&group_id) {
            return Err(CoreError::GroupVersionDowngrade { current: 1, got: 2 });
        }
        let evicted = if self.v1_remove_group(&group_id) {
            Some(EvictedSquatV2::V1 {
                group_id: group_id.clone(),
            })
        } else if self
            .groups_v2
            .get(&group_id)
            .is_some_and(|rec| rec.genesis_hash != genesis_hash)
        {
            let removed = self
                .groups_v2
                .remove(&group_id)
                .ok_or_else(|| invalid("group vanished during squat eviction"))?;
            self.prune_catchups_for_genesis(&removed.genesis_hash);
            Some(EvictedSquatV2::V2 {
                group_id: group_id.clone(),
                genesis_hash: removed.genesis_hash,
            })
        } else {
            None
        };
        self.pending_epoch_catchups
            .retain(|_, state| !(state.group_id == group_id && state.genesis_hash != genesis_hash));
        let (checkpoint_root_epoch, checkpoint_epoch_opening_hash) = match checkpoint {
            Some((epoch, hash)) => (Some(epoch), Some(hash)),
            None => (None, None),
        };
        self.pinned_genesis_hashes.insert(
            group_id,
            PinnedGenesisReservation {
                genesis_hash,
                checkpoint_root_epoch,
                checkpoint_epoch_opening_hash,
            },
        );
        Ok(evicted)
    }

    fn check_proposal_internal(
        &self,
        manifest_body: &GroupManifestV2Unsigned,
        own_device_id: &str,
        pre_signed_new_shares: &[QuorumSignature],
        now_unix: u64,
    ) -> Result<CheckedProposal, CoreError> {
        let genesis_hash = decode_hash32(&manifest_body.genesis_hash, "genesis_hash")?;
        if group_id_from_genesis_hash(&genesis_hash) != manifest_body.group_id {
            return Err(invalid("group_id does not match genesis_hash"));
        }
        let dummy = dummy_manifest_from_unsigned(manifest_body);
        let local_rec = match self.classify_group_slot(&manifest_body.group_id, &genesis_hash)? {
            SlotState::KnownV2 => self.groups_v2.get(&manifest_body.group_id),
            SlotState::Unknown
            | SlotState::CollidingUnpinnedV1
            | SlotState::CollidingUnpinnedV2(_) => None,
        };

        let mut validation = ProposalValidation {
            required_pre_signed_new_weight: 0,
            clamped: false,
            overlap_new_weight_needed: 0,
            critical_overlap_roots: Vec::new(),
        };
        let mut sets_pending_epoch_opening = false;

        let signed_bytes = manifest_v2_signed_bytes(manifest_body)?;
        let epoch_hash = epoch_hash_from_signed_bytes(&signed_bytes);

        match local_rec {
            None if manifest_body.root_epoch > 1 => {
                let pinned = self
                    .pinned_genesis_hashes
                    .get(&manifest_body.group_id)
                    .is_some_and(|p| p.genesis_hash == genesis_hash);
                if !pinned {
                    return Err(CoreError::GroupUnauthorized(
                        "unpinned root_epoch > 1 proposal rejected".to_owned(),
                    ));
                }
                validate_manifest_steps_1_to_5_for_checkpoint(&dummy, now_unix, false)?;
                if manifest_body.seq <= 1 {
                    return Err(CoreError::GroupEpochMismatch {
                        expected: 2,
                        got: manifest_body.seq,
                    });
                }
                if manifest_body.genesis.is_some()
                    || manifest_body.recovery.is_some()
                    || manifest_body.prev_epoch_hash.is_none()
                {
                    return Err(invalid(
                        "new-root epoch > 1 proposal must omit genesis/recovery and include prev_epoch_hash",
                    ));
                }
                decode_hash32(
                    manifest_body.prev_epoch_hash.as_deref().unwrap_or(""),
                    "prev_epoch_hash",
                )?;
                if !manifest_body
                    .roots
                    .iter()
                    .any(|r| r.device_id == own_device_id)
                {
                    return Err(CoreError::GroupUnauthorized(
                        "own_device_id is not in proposal roots".to_owned(),
                    ));
                }
                let root_pubs = manifest_body
                    .root_signing_pubs
                    .as_ref()
                    .ok_or_else(|| invalid("proposal root_signing_pubs missing own_device_id"))?;
                let own_pub_b64 = root_pubs
                    .get(own_device_id)
                    .ok_or_else(|| invalid("proposal root_signing_pubs missing own_device_id"))?;
                let own_pub = HybridSigningPublicKey::from_b64url(own_pub_b64)
                    .map_err(|_| invalid("invalid own root_signing_pubs key"))?;
                let member = manifest_body
                    .members
                    .iter()
                    .find(|m| m.device_id == own_device_id)
                    .ok_or_else(|| invalid("own_device_id missing from proposal members"))?;
                check_key_matches_member_v2(&own_pub, member)?;
                if !pre_signed_new_shares.is_empty() {
                    return Err(invalid(
                        "pre_signed_new_shares must be empty for strictly new root",
                    ));
                }
            }
            None => {
                validate_manifest_body_for_proposal(&dummy, now_unix, false, false, None, None)?;
                if !manifest_body
                    .roots
                    .iter()
                    .any(|r| r.device_id == own_device_id)
                {
                    return Err(CoreError::GroupUnauthorized(
                        "own_device_id is not in genesis roots".to_owned(),
                    ));
                }
                if !pre_signed_new_shares.is_empty() {
                    return Err(invalid("pre_signed_new_shares must be empty for seq == 1"));
                }
            }
            Some(rec) => {
                let ctx = rec.prior_context();
                validate_manifest_body_for_proposal(
                    &dummy,
                    now_unix,
                    false,
                    false,
                    Some(&rec.genesis_hash),
                    Some(&ctx),
                )?;
                let old_root_ids: BTreeSet<&str> = rec
                    .manifest
                    .roots
                    .iter()
                    .map(|r| r.device_id.as_str())
                    .collect();
                let new_root_ids: BTreeSet<&str> = manifest_body
                    .roots
                    .iter()
                    .map(|r| r.device_id.as_str())
                    .collect();
                let is_old = old_root_ids.contains(own_device_id);
                let is_new = new_root_ids.contains(own_device_id);

                if manifest_body.root_epoch == rec.manifest.root_epoch {
                    if !is_new {
                        return Err(CoreError::GroupUnauthorized(
                            "own_device_id is not a local root".to_owned(),
                        ));
                    }
                    if !pre_signed_new_shares.is_empty() {
                        return Err(invalid(
                            "pre_signed_new_shares must be empty for same-epoch proposal",
                        ));
                    }
                } else if manifest_body.recovery.is_some() {
                    if !is_new {
                        return Err(CoreError::GroupUnauthorized(
                            "own_device_id is not a new root for recovery transition".to_owned(),
                        ));
                    }
                    if !pre_signed_new_shares.is_empty() {
                        return Err(invalid(
                            "pre_signed_new_shares must be empty for recovery transition",
                        ));
                    }
                } else {
                    if !is_old && !is_new {
                        return Err(CoreError::GroupUnauthorized(
                            "own_device_id is not eligible to sign epoch transition".to_owned(),
                        ));
                    }
                    if is_old {
                        if !pre_signed_new_shares.is_empty() {
                            verify_sorted_unique_sig_ids(
                                pre_signed_new_shares,
                                1,
                                MAX_GROUP_V2_ROOTS,
                                "pre_signed_new_shares",
                            )?;
                        }
                        let pre_ids: Vec<String> = pre_signed_new_shares
                            .iter()
                            .map(|s| s.device_id.clone())
                            .collect();
                        let pv = evaluate_epoch_overlap_precondition(
                            &rec.manifest.roots,
                            rec.manifest.threshold,
                            &manifest_body.roots,
                            manifest_body.threshold,
                            &pre_ids,
                        )?;
                        let new_weights: BTreeMap<&str, u32> = manifest_body
                            .roots
                            .iter()
                            .map(|r| (r.device_id.as_str(), u32::from(r.votes)))
                            .collect();
                        let pre_weight: u32 = pre_ids
                            .iter()
                            .filter_map(|id| new_weights.get(id.as_str()).copied())
                            .sum();
                        if pre_weight < pv.required_pre_signed_new_weight {
                            return Err(CoreError::GroupQuorumInsufficient {
                                required: pv.required_pre_signed_new_weight,
                                got: pre_weight,
                            });
                        }
                        if !pre_signed_new_shares.is_empty() {
                            let root_pubs =
                                manifest_body.root_signing_pubs.as_ref().ok_or_else(|| {
                                    invalid("missing root_signing_pubs for pre-signed shares")
                                })?;
                            let mut checks = Vec::with_capacity(pre_signed_new_shares.len());
                            for share in pre_signed_new_shares {
                                let encoded = root_pubs.get(&share.device_id).ok_or_else(|| {
                                    invalid("missing root_signing_pubs entry for pre-signed share")
                                })?;
                                let key = HybridSigningPublicKey::from_b64url(encoded)
                                    .map_err(|_| invalid("invalid root_signing_pubs key"))?;
                                let sig = decode_sig_bytes(&share.sig)?;
                                checks.push((key, sig));
                            }
                            for (key, sig) in &checks {
                                key.verify_ed25519(&signed_bytes, sig)?;
                            }
                            for (key, sig) in &checks {
                                key.verify_mldsa65(&signed_bytes, sig)?;
                            }
                        }
                        validation = pv;
                        sets_pending_epoch_opening = true;
                    } else {
                        if !pre_signed_new_shares.is_empty() {
                            return Err(invalid(
                                "pre_signed_new_shares must be empty for strictly new root",
                            ));
                        }
                        validation = evaluate_epoch_overlap_precondition(
                            &rec.manifest.roots,
                            rec.manifest.threshold,
                            &manifest_body.roots,
                            manifest_body.threshold,
                            &[],
                        )?;
                    }
                }
            }
        }

        self.check_signable_counters_v2(manifest_body)?;

        let guard_key = b64url_encode(&genesis_hash);
        if let Some(guard) = self.signing_guards_v2.get(&guard_key) {
            if let Some((last_seq, last_hash)) = guard.last_signed_seq
                && (manifest_body.seq < last_seq
                    || (manifest_body.seq == last_seq && epoch_hash != last_hash))
            {
                return Err(CoreError::GroupEquivocation(format!(
                    "conflicting or regressed manifest seq: this root last signed seq \
                     {last_seq}; a new body needs a higher seq; a renewal on this root makes one \
                     or says what is open"
                )));
            }
            if manifest_body.recovery.is_none()
                && let Some((pending_epoch, _pending_seq, pending_hash)) =
                    guard.pending_epoch_opening
                && (manifest_body.root_epoch < pending_epoch
                    || (manifest_body.root_epoch == pending_epoch && epoch_hash != pending_hash))
            {
                return Err(CoreError::GroupEquivocation(
                    "pending epoch opening blocks conflicting or lower-epoch share".to_owned(),
                ));
            }
        }

        Ok(CheckedProposal {
            validation,
            genesis_hash,
            signed_bytes,
            epoch_hash,
            sets_pending_epoch_opening,
        })
    }

    /// Refuses to sign a `seq` or `rv_seq` more than [`MAX_GROUP_V2_SEQ_JUMP`] above the stored
    /// manifest, or above zero at genesis. For `seq` the starting point is what this node last
    /// signed, when that is higher: nothing at or below it can be signed any more.
    ///
    /// Both counters only grow and stop at 2^53-1, so a signature near that limit cannot be
    /// corrected later. This applies to signing only: a quorum-signed manifest is still accepted.
    /// A later-epoch body for a group that is not stored has nothing to compare with and passes.
    pub fn check_signable_counters_v2(
        &self,
        manifest_body: &GroupManifestV2Unsigned,
    ) -> Result<(), CoreError> {
        let genesis_hash = decode_hash32(&manifest_body.genesis_hash, "genesis_hash")?;
        let stored = self
            .groups_v2
            .get(&manifest_body.group_id)
            .filter(|rec| rec.genesis_hash == genesis_hash)
            .map(|rec| (rec.manifest.seq, rec.manifest.rv_seq));
        let (seq, rv_seq) = match stored {
            Some(counters) => counters,
            None if manifest_body.root_epoch <= 1 => (0, 0),
            None => return Ok(()),
        };
        let seq = self
            .signing_guards_v2
            .get(&b64url_encode(&genesis_hash))
            .and_then(|guard| guard.last_signed_seq)
            .map_or(seq, |(signed, _)| seq.max(signed));
        for (name, current, proposed) in [
            ("seq", seq, manifest_body.seq),
            ("rv_seq", rv_seq, manifest_body.rv_seq),
        ] {
            if proposed.saturating_sub(current) > MAX_GROUP_V2_SEQ_JUMP {
                return Err(invalid(format!(
                    "refusing to sign: {name} {proposed} is more than {MAX_GROUP_V2_SEQ_JUMP} above \
                     {current}; if this device is behind, ingest the current manifest first"
                )));
            }
        }
        Ok(())
    }

    /// Read-only R12 proposal validation returning the overlap precondition metrics.
    pub fn validate_manifest_proposal(
        &self,
        manifest_body: &GroupManifestV2Unsigned,
        own_device_id: &str,
        pre_signed_new_shares: &[QuorumSignature],
        now_unix: u64,
    ) -> Result<ProposalValidation, CoreError> {
        self.check_proposal_internal(
            manifest_body,
            own_device_id,
            pre_signed_new_shares,
            now_unix,
        )
        .map(|checked| checked.validation)
    }

    /// Validates a proposal and records R12 signing guards before returning [`PreparedShare`].
    pub fn prepare_manifest_share(
        &mut self,
        manifest_body: &GroupManifestV2Unsigned,
        own_device_id: &str,
        pre_signed_new_shares: &[QuorumSignature],
        now_unix: u64,
    ) -> Result<PreparedShare, CoreError> {
        let checked = self.check_proposal_internal(
            manifest_body,
            own_device_id,
            pre_signed_new_shares,
            now_unix,
        )?;
        let guard_key = b64url_encode(&checked.genesis_hash);
        let guard = self.signing_guards_v2.entry(guard_key).or_default();
        guard.last_signed_seq = Some((manifest_body.seq, checked.epoch_hash));
        if checked.sets_pending_epoch_opening {
            guard.pending_epoch_opening = Some((
                manifest_body.root_epoch,
                manifest_body.seq,
                checked.epoch_hash,
            ));
            guard.pending_body = Some(Box::new(manifest_body.clone()));
        }
        Ok(PreparedShare {
            device_id: own_device_id.to_owned(),
            signed_bytes: checked.signed_bytes,
        })
    }

    /// Directly ingests a `GroupManifestV2` (`0x0E kind = 0x01`) following Section 5.1 Step 9.
    pub fn ingest_group_manifest_v2(
        &mut self,
        manifest: &GroupManifestV2,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        now_unix: u64,
        bound_group_id: Option<&str>,
        paired_sender: Option<(&str, &Roster)>,
    ) -> Result<GroupV2IngestOutcome, CoreError> {
        if bound_group_id.is_some_and(|g| g != manifest.group_id) {
            return Err(CoreError::GroupUnauthorized(
                "cross-group manifest on bound session".to_owned(),
            ));
        }
        manifest.to_wire_bytes()?;
        if manifest.v != GROUP_V2_VERSION {
            if manifest.v == 1 && self.groups_v2.contains_key(&manifest.group_id) {
                return Err(CoreError::GroupVersionDowngrade { current: 2, got: 1 });
            }
            return Err(invalid("unsupported manifest version"));
        }
        let manifest_genesis = decode_hash32(&manifest.genesis_hash, "manifest genesis_hash")?;
        let slot = self.classify_group_slot(&manifest.group_id, &manifest_genesis)?;

        match slot {
            SlotState::Unknown
            | SlotState::CollidingUnpinnedV1
            | SlotState::CollidingUnpinnedV2(_) => {
                let evicted_squat = match slot {
                    SlotState::CollidingUnpinnedV1 => Some(EvictedSquatV2::V1 {
                        group_id: manifest.group_id.clone(),
                    }),
                    SlotState::CollidingUnpinnedV2(old_gen) => Some(EvictedSquatV2::V2 {
                        group_id: manifest.group_id.clone(),
                        genesis_hash: old_gen,
                    }),
                    _ => None,
                };
                self.check_onboarding_capacity(
                    local_device_id,
                    local_static_pub,
                    now_unix,
                    evicted_squat.as_ref(),
                )?;
                let is_pinned = self
                    .pinned_genesis_hashes
                    .get(&manifest.group_id)
                    .is_some_and(|p| p.genesis_hash == manifest_genesis);
                if !is_pinned {
                    let Some((sender_id, roster)) = paired_sender else {
                        return Err(CoreError::GroupUnauthorized(
                            "unpinned unknown v2 group requires paired sender".to_owned(),
                        ));
                    };
                    self.check_paired_sender_pre_crypto(sender_id, roster)?;
                }
                let verified = verify_group_manifest_v2(
                    manifest,
                    now_unix,
                    false,
                    false,
                    is_pinned.then_some(&manifest_genesis),
                    None,
                )?;
                let m_self = manifest
                    .members
                    .iter()
                    .find(|m| m.device_id == local_device_id)
                    .ok_or_else(|| {
                        CoreError::GroupUnauthorized(
                            "local device is not an active member".to_owned(),
                        )
                    })?;
                if manifest
                    .revoked_members
                    .iter()
                    .any(|r| r == local_device_id)
                    || !matches_member_static_pub(m_self, local_static_pub)
                {
                    return Err(CoreError::GroupUnauthorized(
                        "local device static_pub mismatch or revoked".to_owned(),
                    ));
                }
                let pinned_by = if is_pinned {
                    BTreeSet::new()
                } else {
                    let (sender_id, roster) = paired_sender.ok_or_else(|| {
                        CoreError::GroupUnauthorized("missing paired sender".to_owned())
                    })?;
                    self.verify_paired_root_sender(
                        manifest,
                        verified.root_signing_pubs(),
                        None,
                        sender_id,
                        roster,
                    )?
                };
                let local_recovery_commitment = decode_opt_hash32(
                    manifest.recovery_commitment.as_deref(),
                    "recovery_commitment",
                )?;
                let mut retained_epoch_openings = Vec::new();
                if manifest
                    .roots
                    .iter()
                    .any(|r| r.device_id == local_device_id)
                {
                    retained_epoch_openings.push(RetainedEpochOpening {
                        manifest: manifest.clone(),
                        epoch_hash: *verified.epoch_hash(),
                        checkpoint_seeded: false,
                    });
                }
                let newly_joined: Vec<String> = manifest
                    .members
                    .iter()
                    .map(|m| m.device_id.clone())
                    .collect();
                let newly_revoked = manifest.revoked_members.clone();
                self.evict_slot_squat(evicted_squat.as_ref());
                self.groups_v2.insert(
                    manifest.group_id.clone(),
                    GroupRecordV2 {
                        genesis_hash: manifest_genesis,
                        pinned_root_pubs: verified.root_signing_pubs().clone(),
                        local_epoch_opening_hash: *verified.epoch_hash(),
                        local_recovery_commitment,
                        manifest: manifest.clone(),
                        secrets: None,
                        edge_secrets: None,
                        edge_secrets_outbound_only: false,
                        pairwise: BTreeMap::new(),
                        active_crl: None,
                        local_grant: None,
                        verified_local_grant: None,
                        retained_epoch_openings,
                        pinned_by,
                        explicitly_pinned: is_pinned,
                    },
                );
                self.prune_catchups_for_genesis(&manifest_genesis);
                self.clear_pending_epoch_opening(&manifest_genesis, manifest);
                Ok(GroupV2IngestOutcome {
                    group_id: manifest.group_id.clone(),
                    genesis_hash: manifest_genesis,
                    root_epoch: manifest.root_epoch,
                    seq: manifest.seq,
                    rv_seq: manifest.rv_seq,
                    status: GroupV2IngestStatus::Created,
                    newly_revoked,
                    newly_joined,
                    removed: Vec::new(),
                    dropped_rendezvous_secrets: false,
                    dropped_edge_secrets: false,
                    cleared_local_grant: false,
                    promoted_to_hub: false,
                    self_static_pub_collision: false,
                    evicted_squat,
                    grant_updated: false,
                })
            }
            SlotState::KnownV2 => {
                let ctx = self.groups_v2[&manifest.group_id].prior_context();
                let verified = verify_group_manifest_v2(
                    manifest,
                    now_unix,
                    false,
                    false,
                    Some(&manifest_genesis),
                    Some(&ctx),
                )?;
                if verified.is_idempotent_replay() {
                    return Ok(GroupV2IngestOutcome {
                        group_id: manifest.group_id.clone(),
                        genesis_hash: manifest_genesis,
                        root_epoch: manifest.root_epoch,
                        seq: manifest.seq,
                        rv_seq: manifest.rv_seq,
                        status: GroupV2IngestStatus::Unchanged,
                        newly_revoked: Vec::new(),
                        newly_joined: Vec::new(),
                        removed: Vec::new(),
                        dropped_rendezvous_secrets: false,
                        dropped_edge_secrets: false,
                        cleared_local_grant: false,
                        promoted_to_hub: false,
                        self_static_pub_collision: false,
                        evicted_squat: None,
                        grant_updated: false,
                    });
                }
                let merged_pubs = merge_root_pubs(
                    &self.groups_v2[&manifest.group_id].pinned_root_pubs,
                    verified.root_signing_pubs(),
                    manifest,
                )?;
                let opening = if verified.is_epoch_transition() {
                    vec![RetainedEpochOpening {
                        manifest: manifest.clone(),
                        epoch_hash: *verified.epoch_hash(),
                        checkpoint_seeded: false,
                    }]
                } else {
                    Vec::new()
                };
                let outcome = self.commit_known_update(
                    &manifest.group_id,
                    manifest,
                    merged_pubs,
                    *verified.epoch_hash(),
                    opening,
                    local_device_id,
                    local_static_pub,
                    now_unix,
                    None,
                    false,
                )?;
                Ok(outcome)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_known_update(
        &mut self,
        group_id: &str,
        new_manifest: &GroupManifestV2,
        new_root_pubs: BTreeMap<String, HybridSigningPublicKey>,
        opening_epoch_hash: [u8; 32],
        new_openings: Vec<RetainedEpochOpening>,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        now_unix: u64,
        incoming_grant: Option<VerifiedQuorumGrant>,
        grant_updated: bool,
    ) -> Result<GroupV2IngestOutcome, CoreError> {
        let local_recovery_commitment = decode_opt_hash32(
            new_manifest.recovery_commitment.as_deref(),
            "recovery_commitment",
        )?;
        let (genesis_hash, outcome) = {
            let rec = self
                .groups_v2
                .get_mut(group_id)
                .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
            let genesis_hash = rec.genesis_hash;
            let prev_manifest = rec.manifest.clone();
            let (newly_revoked, newly_joined, removed) =
                diff_manifest(&prev_manifest, new_manifest);

            let prev_local_mode = if let Some(prev_m) = prev_manifest
                .members
                .iter()
                .find(|m| m.device_id == local_device_id)
            {
                if !is_revoked_v2(&prev_manifest, rec.active_crl.as_ref(), local_device_id)
                    && matches_member_static_pub(prev_m, local_static_pub)
                {
                    Some(prev_m.mode)
                } else {
                    None
                }
            } else {
                rec.verified_local_grant
                    .as_ref()
                    .filter(|vg| {
                        vg.grant.subject == local_device_id
                            && bool::from(vg.subject_static_pub.ct_eq(local_static_pub))
                            && reverify_quorum_grant_live(
                                vg,
                                &prev_manifest,
                                rec.active_crl.as_ref(),
                                now_unix,
                            )
                            .is_ok()
                    })
                    .map(|vg| vg.grant.mode)
            };

            if grant_updated && let Some(vg) = incoming_grant {
                rec.local_grant = Some(vg.grant.clone());
                rec.verified_local_grant = Some(vg);
            }

            let advanced_epoch = new_manifest.root_epoch > prev_manifest.root_epoch;
            let rv_rotated = new_manifest.rv_seq != prev_manifest.rv_seq;
            rec.manifest = new_manifest.clone();
            rec.pinned_root_pubs = new_root_pubs;
            rec.local_recovery_commitment = local_recovery_commitment;
            if advanced_epoch {
                rec.local_epoch_opening_hash = opening_epoch_hash;
            }

            let mut dropped_rendezvous_secrets = false;
            let mut dropped_edge_secrets = false;
            let mut cleared_local_grant = false;
            let mut promoted_to_hub = false;
            let mut self_static_pub_collision = false;
            let mut new_local_mode = None;

            let self_crl_revoked = crl_revokes_device(rec.active_crl.as_ref(), local_device_id);
            let self_revoked = self_crl_revoked
                || new_manifest
                    .revoked_members
                    .iter()
                    .any(|r| r == local_device_id);
            let new_m_self = new_manifest
                .members
                .iter()
                .find(|m| m.device_id == local_device_id);

            if self_crl_revoked {
                if rec.secrets.take().is_some() {
                    dropped_rendezvous_secrets = true;
                }
                if rec.edge_secrets.take().is_some() {
                    dropped_edge_secrets = true;
                }
                rec.edge_secrets_outbound_only = false;
                if rec.local_grant.take().is_some() {
                    cleared_local_grant = true;
                }
                rec.verified_local_grant = None;
                rec.pairwise.clear();
            } else if let Some(m_self) = new_m_self {
                if !matches_member_static_pub(m_self, local_static_pub) {
                    self_static_pub_collision = true;
                    if rec.secrets.take().is_some() {
                        dropped_rendezvous_secrets = true;
                    }
                    if rec.edge_secrets.take().is_some() {
                        dropped_edge_secrets = true;
                    }
                    rec.edge_secrets_outbound_only = false;
                    if rec.local_grant.take().is_some() {
                        cleared_local_grant = true;
                    }
                    rec.verified_local_grant = None;
                    rec.pairwise.clear();
                } else {
                    new_local_mode = Some(m_self.mode);
                    if rec.local_grant.take().is_some() {
                        cleared_local_grant = true;
                    }
                    rec.verified_local_grant = None;
                    let was_edge = matches!(
                        prev_local_mode,
                        Some(
                            GroupMemberMode::Spoke
                                | GroupMemberMode::Observer
                                | GroupMemberMode::Operator
                        )
                    );
                    let now_hub = m_self.mode.is_hub();
                    promoted_to_hub = was_edge && now_hub;

                    if rv_rotated {
                        if rec.secrets.take().is_some() {
                            dropped_rendezvous_secrets = true;
                        }
                        if rec.edge_secrets.take().is_some() {
                            dropped_edge_secrets = true;
                        }
                        rec.edge_secrets_outbound_only = false;
                    } else if now_hub {
                        if promoted_to_hub && rec.edge_secrets.is_some() {
                            rec.edge_secrets_outbound_only = true;
                        }
                        if let Some(secrets) = rec.secrets.take() {
                            rec.secrets = Some(secrets.rebound(new_manifest.seq));
                        }
                    } else if rec.secrets.take().is_some() {
                        dropped_rendezvous_secrets = true;
                    }

                    if new_manifest
                        .roots
                        .iter()
                        .any(|r| r.device_id == local_device_id)
                    {
                        for opening in new_openings {
                            rec.retain_opening(opening);
                        }
                    }
                }
            } else {
                if rec.secrets.take().is_some() {
                    dropped_rendezvous_secrets = true;
                }
                rec.edge_secrets_outbound_only = false;
                if rv_rotated && rec.edge_secrets.take().is_some() {
                    dropped_edge_secrets = true;
                }
                if self_revoked {
                    if rec.local_grant.take().is_some() {
                        cleared_local_grant = true;
                    }
                    rec.verified_local_grant = None;
                    if rec.edge_secrets.take().is_some() {
                        dropped_edge_secrets = true;
                    }
                    rec.pairwise.clear();
                } else if rec.local_grant.is_some() {
                    let live_mode = rec.verified_local_grant.as_ref().and_then(|vg| {
                        reverify_quorum_grant_live(
                            vg,
                            &rec.manifest,
                            rec.active_crl.as_ref(),
                            now_unix,
                        )
                        .ok()
                        .filter(|_| {
                            vg.grant.subject == local_device_id
                                && bool::from(vg.subject_static_pub.ct_eq(local_static_pub))
                        })
                        .map(|_| vg.grant.mode)
                    });
                    if let Some(mode) = live_mode {
                        new_local_mode = Some(mode);
                    } else {
                        rec.local_grant = None;
                        rec.verified_local_grant = None;
                        cleared_local_grant = true;
                        if rec.edge_secrets.take().is_some() {
                            dropped_edge_secrets = true;
                        }
                        rec.pairwise.clear();
                    }
                } else {
                    if rec.edge_secrets.take().is_some() {
                        dropped_edge_secrets = true;
                    }
                    rec.pairwise.clear();
                }
            }

            rec.prune_pairwise_for_mode(new_local_mode);

            (
                genesis_hash,
                GroupV2IngestOutcome {
                    group_id: group_id.to_owned(),
                    genesis_hash,
                    root_epoch: new_manifest.root_epoch,
                    seq: new_manifest.seq,
                    rv_seq: new_manifest.rv_seq,
                    status: GroupV2IngestStatus::Updated,
                    newly_revoked,
                    newly_joined,
                    removed,
                    dropped_rendezvous_secrets,
                    dropped_edge_secrets,
                    cleared_local_grant,
                    promoted_to_hub,
                    self_static_pub_collision,
                    evicted_squat: None,
                    grant_updated,
                },
            )
        };

        self.prune_catchups_for_genesis(&genesis_hash);
        self.clear_pending_epoch_opening(&genesis_hash, new_manifest);
        Ok(outcome)
    }

    /// Ingests an `EpochBatch` (`0x0E kind = 0x02`) following Section 5.2 Steps 1-6.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_epoch_batch(
        &mut self,
        peer_session_id: u64,
        batch: &EpochBatch,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        now_unix: u64,
        bound_group_id: Option<&str>,
        paired_sender: Option<(&str, &Roster)>,
        bound_sender: Option<(&str, bool)>,
    ) -> Result<EpochBatchOutcome, CoreError> {
        batch.to_wire_bytes()?;
        if batch.v != GROUP_V2_VERSION {
            if batch.v == 1 && self.groups_v2.contains_key(&batch.group_id) {
                return Err(CoreError::GroupVersionDowngrade { current: 2, got: 1 });
            }
            return Err(invalid("unsupported epoch batch version"));
        }
        if !is_valid_group_id(&batch.group_id) {
            return Err(invalid("malformed epoch batch group_id"));
        }
        if batch.epoch_manifests.len() > MAX_EPOCH_BATCH_LEN {
            return Err(invalid("epoch_manifests exceeds MAX_EPOCH_BATCH_LEN"));
        }
        if batch.epoch_manifests.is_empty() && batch.tip.is_none() {
            return Err(invalid("epoch batch must contain epoch_manifests or tip"));
        }
        if batch.quorum_grant.is_some() && batch.tip.is_none() {
            return Err(invalid("epoch batch quorum_grant requires tip"));
        }
        if bound_group_id.is_some() != bound_sender.is_some() {
            return Err(CoreError::GroupUnauthorized(
                "bound_group_id and bound_sender must both be set or both omitted".to_owned(),
            ));
        }
        if bound_group_id.is_some_and(|g| g != batch.group_id) {
            return Err(CoreError::GroupUnauthorized(
                "cross-group epoch batch on bound session".to_owned(),
            ));
        }
        if batch
            .checkpoint_signing_pubs
            .as_ref()
            .is_some_and(BTreeMap::is_empty)
        {
            return Err(invalid(
                "checkpoint_signing_pubs must be omitted when empty",
            ));
        }

        let mut batch_genesis: Option<[u8; 32]> = None;
        for m in batch.epoch_manifests.iter().chain(batch.tip.iter()) {
            if m.v != GROUP_V2_VERSION {
                if m.v == 1 && self.groups_v2.contains_key(&batch.group_id) {
                    return Err(CoreError::GroupVersionDowngrade { current: 2, got: 1 });
                }
                return Err(invalid("unsupported manifest version in epoch batch"));
            }
            if m.group_id != batch.group_id {
                return Err(CoreError::GroupUnauthorized(
                    "epoch batch manifest group_id mismatch".to_owned(),
                ));
            }
            let g = decode_hash32(&m.genesis_hash, "epoch batch genesis_hash")?;
            if let Some(expected) = batch_genesis {
                if g != expected {
                    return Err(CoreError::GroupUnauthorized(
                        "epoch batch contains mixed genesis hashes".to_owned(),
                    ));
                }
            } else {
                batch_genesis = Some(g);
            }
        }
        let batch_genesis = batch_genesis.ok_or_else(|| invalid("epoch batch has no manifests"))?;

        let slot = self.classify_group_slot(&batch.group_id, &batch_genesis)?;
        let (is_known_group, evicted_squat) = match slot {
            SlotState::KnownV2 => (true, None),
            SlotState::Unknown => (false, None),
            SlotState::CollidingUnpinnedV1 => (
                false,
                Some(EvictedSquatV2::V1 {
                    group_id: batch.group_id.clone(),
                }),
            ),
            SlotState::CollidingUnpinnedV2(old_gen) => (
                false,
                Some(EvictedSquatV2::V2 {
                    group_id: batch.group_id.clone(),
                    genesis_hash: old_gen,
                }),
            ),
        };
        let pin_res = self
            .pinned_genesis_hashes
            .get(&batch.group_id)
            .filter(|p| p.genesis_hash == batch_genesis)
            .cloned();
        let protected = is_known_group || pin_res.is_some();

        if !is_known_group {
            self.check_onboarding_capacity(
                local_device_id,
                local_static_pub,
                now_unix,
                evicted_squat.as_ref(),
            )?;
            if pin_res.is_none() {
                let Some((sender_id, roster)) = paired_sender else {
                    return Err(CoreError::GroupUnauthorized(
                        "unpinned unknown v2 epoch batch requires paired sender".to_owned(),
                    ));
                };
                self.check_paired_sender_pre_crypto(sender_id, roster)?;
            }
        }

        // Step 2: prune expired catch-ups and determine staging base.
        self.pending_epoch_catchups
            .retain(|_, s| now_unix < s.deadline_unix);
        let existing_staging = self
            .pending_epoch_catchups
            .get(&(peer_session_id, batch_genesis))
            .cloned();
        let staging_was_some = existing_staging.is_some() || is_known_group;
        let mut checkpoint_tip_verified = false;
        let mut start_idx = 0usize;

        let mut staging = if let Some(st) = existing_staging {
            if batch.checkpoint_signing_pubs.is_some() {
                return Err(invalid(
                    "checkpoint_signing_pubs forbidden on continuation batch",
                ));
            }
            if st.epochs_walked + batch.epoch_manifests.len() > MAX_CATCHUP_EPOCHS {
                return Err(CoreError::GroupEpochChainInvalid(
                    "catch-up exceeds MAX_CATCHUP_EPOCHS".to_owned(),
                ));
            }
            Some(st)
        } else if is_known_group {
            if batch.checkpoint_signing_pubs.is_some() {
                return Err(invalid(
                    "checkpoint_signing_pubs forbidden on known-group catch-up",
                ));
            }
            if batch.epoch_manifests.len() > MAX_CATCHUP_EPOCHS {
                return Err(CoreError::GroupEpochChainInvalid(
                    "catch-up exceeds MAX_CATCHUP_EPOCHS".to_owned(),
                ));
            }
            let rec = &self.groups_v2[&batch.group_id];
            Some(EpochCatchupState {
                group_id: batch.group_id.clone(),
                genesis_hash: batch_genesis,
                manifest: rec.manifest.clone(),
                pinned_root_pubs: rec.pinned_root_pubs.clone(),
                local_epoch_opening_hash: rec.local_epoch_opening_hash,
                local_recovery_commitment: rec.local_recovery_commitment,
                opening_epoch_hash: rec.local_epoch_opening_hash,
                pending_openings: Vec::new(),
                epochs_walked: 0,
                deadline_unix: now_unix.saturating_add(CATCHUP_TIMEOUT_SECS),
                protected: true,
            })
        } else if let Some(pin) = &pin_res
            && let Some(cp_epoch) = pin.checkpoint_root_epoch
            && cp_epoch > 1
        {
            if batch.epoch_manifests.len() > MAX_CATCHUP_EPOCHS {
                return Err(CoreError::GroupEpochChainInvalid(
                    "catch-up exceeds MAX_CATCHUP_EPOCHS".to_owned(),
                ));
            }
            let cp_hash = pin
                .checkpoint_epoch_opening_hash
                .ok_or_else(|| invalid("missing checkpoint_epoch_opening_hash"))?;
            let (m_cp, cp_is_tip) = match batch.epoch_manifests.first() {
                Some(m) => (m, false),
                None => (
                    batch
                        .tip
                        .as_ref()
                        .ok_or_else(|| invalid("checkpoint batch is empty"))?,
                    true,
                ),
            };
            let st = verify_checkpoint_manifest(
                m_cp,
                &batch.group_id,
                &batch_genesis,
                cp_epoch,
                &cp_hash,
                batch.checkpoint_signing_pubs.as_ref(),
                now_unix,
                !cp_is_tip,
            )?;
            checkpoint_tip_verified = cp_is_tip;
            start_idx = usize::from(!cp_is_tip);
            Some(st)
        } else {
            if batch.checkpoint_signing_pubs.is_some() {
                return Err(invalid(
                    "checkpoint_signing_pubs requires a checkpoint pin with root_epoch > 1",
                ));
            }
            if batch.epoch_manifests.len() > MAX_CATCHUP_EPOCHS {
                return Err(CoreError::GroupEpochChainInvalid(
                    "catch-up exceeds MAX_CATCHUP_EPOCHS".to_owned(),
                ));
            }
            None
        };

        // Step 3: walk epoch_manifests in memory without mutating GroupBook.
        let mut transitions_advanced = 0usize;
        for manifest in &batch.epoch_manifests[start_idx..] {
            if let Some(st) = staging.as_mut() {
                let expected_epoch = st.manifest.root_epoch.checked_add(1).ok_or_else(|| {
                    CoreError::GroupEpochChainInvalid("root_epoch overflow".to_owned())
                })?;
                if manifest.root_epoch != expected_epoch {
                    return Err(CoreError::GroupEpochChainInvalid(format!(
                        "root_epoch {} does not follow {}",
                        manifest.root_epoch, st.manifest.root_epoch
                    )));
                }
                let prev_ts = parse_rfc3339_utc(&st.manifest.ts).map_err(|_| {
                    CoreError::GroupEpochChainInvalid("malformed prior manifest ts".to_owned())
                })?;
                let cur_ts = parse_rfc3339_utc(&manifest.ts).map_err(|_| {
                    CoreError::GroupEpochChainInvalid("malformed manifest ts".to_owned())
                })?;
                if cur_ts < prev_ts {
                    return Err(CoreError::GroupEpochChainInvalid(
                        "manifest ts is older than prior manifest ts".to_owned(),
                    ));
                }
                if manifest.seq <= st.manifest.seq {
                    return Err(CoreError::GroupSeqRollback {
                        current: st.manifest.seq,
                        got: manifest.seq,
                    });
                }
                let prior_ctx = PriorManifestContextV2::new(
                    st.manifest.clone(),
                    st.pinned_root_pubs.clone(),
                    st.local_epoch_opening_hash,
                    st.local_recovery_commitment,
                );
                let verified = verify_group_manifest_v2(
                    manifest,
                    now_unix,
                    true,
                    true,
                    Some(&st.genesis_hash),
                    Some(&prior_ctx),
                )?;
                let merged_pubs =
                    merge_root_pubs(&st.pinned_root_pubs, verified.root_signing_pubs(), manifest)?;
                let next_recovery_commitment = decode_opt_hash32(
                    manifest.recovery_commitment.as_deref(),
                    "recovery_commitment",
                )?;
                st.manifest = manifest.clone();
                st.pinned_root_pubs = merged_pubs;
                st.local_epoch_opening_hash = *verified.epoch_hash();
                st.opening_epoch_hash = *verified.epoch_hash();
                st.local_recovery_commitment = next_recovery_commitment;
                st.pending_openings.push(RetainedEpochOpening {
                    manifest: manifest.clone(),
                    epoch_hash: *verified.epoch_hash(),
                    checkpoint_seeded: false,
                });
                st.epochs_walked += 1;
                transitions_advanced += 1;
            } else {
                let verified = verify_group_manifest_v2(
                    manifest,
                    now_unix,
                    true,
                    true,
                    pin_res.as_ref().map(|p| &p.genesis_hash),
                    None,
                )?;
                let next_recovery_commitment = decode_opt_hash32(
                    manifest.recovery_commitment.as_deref(),
                    "recovery_commitment",
                )?;
                staging = Some(EpochCatchupState {
                    group_id: batch.group_id.clone(),
                    genesis_hash: batch_genesis,
                    manifest: manifest.clone(),
                    pinned_root_pubs: verified.root_signing_pubs().clone(),
                    local_epoch_opening_hash: *verified.epoch_hash(),
                    local_recovery_commitment: next_recovery_commitment,
                    opening_epoch_hash: *verified.epoch_hash(),
                    pending_openings: vec![RetainedEpochOpening {
                        manifest: manifest.clone(),
                        epoch_hash: *verified.epoch_hash(),
                        checkpoint_seeded: false,
                    }],
                    epochs_walked: 1,
                    deadline_unix: now_unix.saturating_add(CATCHUP_TIMEOUT_SECS),
                    protected,
                });
            }
        }

        // Step 4: intermediate page.
        let Some(tip) = batch.tip.as_ref() else {
            let mut st = staging
                .ok_or_else(|| invalid("intermediate epoch batch produced no staging state"))?;
            if staging_was_some && transitions_advanced == 0 {
                return Err(CoreError::GroupEpochChainInvalid(
                    "continuation epoch batch must advance at least one epoch".to_owned(),
                ));
            }
            st.protected = protected;
            let key = (peer_session_id, batch_genesis);
            if !self.pending_epoch_catchups.contains_key(&key) {
                self.drop_pending_epoch_catchups_for_session(peer_session_id);
                if self.pending_epoch_catchups.len() >= MAX_PENDING_CATCHUPS {
                    let evict_key = if protected {
                        self.pending_epoch_catchups
                            .iter()
                            .filter(|(_, entry)| !entry.protected)
                            .min_by_key(|(k, entry)| (entry.deadline_unix, **k))
                            .map(|(k, _)| *k)
                    } else {
                        None
                    };
                    let Some(evict_key) = evict_key else {
                        return Err(CoreError::GroupUnauthorized(
                            "pending epoch catch-up capacity exceeded".to_owned(),
                        ));
                    };
                    self.pending_epoch_catchups.remove(&evict_key);
                }
            }
            st.refresh(now_unix);
            let deadline_unix = st.deadline_unix;
            let staged_root_epoch = st.manifest.root_epoch;
            let staged_seq = st.manifest.seq;
            self.pending_epoch_catchups.insert(key, st);
            return Ok(EpochBatchOutcome::CatchupPending {
                group_id: batch.group_id.clone(),
                genesis_hash: batch_genesis,
                staged_root_epoch,
                staged_seq,
                deadline_unix,
            });
        };

        // Step 5: final tip verification (live expiry/skew, ignore_seq_jump = true).
        let (tip_root_pubs, opening_epoch_hash, pending_openings, tip_recovery_commitment) =
            if checkpoint_tip_verified {
                let st =
                    staging.ok_or_else(|| invalid("missing checkpoint staging state for tip"))?;
                (
                    st.pinned_root_pubs,
                    st.opening_epoch_hash,
                    st.pending_openings,
                    st.local_recovery_commitment,
                )
            } else if let Some(st) = staging.as_ref()
                && *tip == st.manifest
            {
                validate_manifest_steps_1_to_5_for_checkpoint(tip, now_unix, false)?;
                (
                    st.pinned_root_pubs.clone(),
                    st.opening_epoch_hash,
                    st.pending_openings.clone(),
                    st.local_recovery_commitment,
                )
            } else {
                let prior_ctx = staging.as_ref().map(|st| {
                    PriorManifestContextV2::new(
                        st.manifest.clone(),
                        st.pinned_root_pubs.clone(),
                        st.local_epoch_opening_hash,
                        st.local_recovery_commitment,
                    )
                });
                let expected_gen = pin_res
                    .as_ref()
                    .map(|p| &p.genesis_hash)
                    .or_else(|| staging.as_ref().map(|st| &st.genesis_hash));
                let verified = verify_group_manifest_v2(
                    tip,
                    now_unix,
                    false,
                    true,
                    expected_gen,
                    prior_ctx.as_ref(),
                )?;
                let tip_recovery_commitment =
                    decode_opt_hash32(tip.recovery_commitment.as_deref(), "recovery_commitment")?;
                if let Some(st) = staging {
                    let merged_pubs =
                        merge_root_pubs(&st.pinned_root_pubs, verified.root_signing_pubs(), tip)?;
                    let mut openings = st.pending_openings;
                    let opening_hash = if verified.is_epoch_transition() {
                        if st.epochs_walked >= MAX_CATCHUP_EPOCHS {
                            return Err(CoreError::GroupEpochChainInvalid(
                                "catch-up exceeds MAX_CATCHUP_EPOCHS".to_owned(),
                            ));
                        }
                        let prev_ts = parse_rfc3339_utc(&st.manifest.ts).map_err(|_| {
                            CoreError::GroupEpochChainInvalid(
                                "malformed prior manifest ts".to_owned(),
                            )
                        })?;
                        let cur_ts = parse_rfc3339_utc(&tip.ts).map_err(|_| {
                            CoreError::GroupEpochChainInvalid("malformed tip ts".to_owned())
                        })?;
                        if cur_ts < prev_ts {
                            return Err(CoreError::GroupEpochChainInvalid(
                                "tip ts is older than prior manifest ts".to_owned(),
                            ));
                        }
                        openings.push(RetainedEpochOpening {
                            manifest: tip.clone(),
                            epoch_hash: *verified.epoch_hash(),
                            checkpoint_seeded: false,
                        });
                        *verified.epoch_hash()
                    } else {
                        st.opening_epoch_hash
                    };
                    (merged_pubs, opening_hash, openings, tip_recovery_commitment)
                } else {
                    (
                        verified.root_signing_pubs().clone(),
                        *verified.epoch_hash(),
                        vec![RetainedEpochOpening {
                            manifest: tip.clone(),
                            epoch_hash: *verified.epoch_hash(),
                            checkpoint_seeded: false,
                        }],
                        tip_recovery_commitment,
                    )
                }
            };

        // Live concurrent-commit monotonicity check against current GroupBook state.
        let manifest_noop = if is_known_group {
            check_live_monotonicity(&self.groups_v2[&batch.group_id].manifest, tip)?
        } else {
            false
        };
        if manifest_noop && batch.quorum_grant.is_none() {
            self.pending_epoch_catchups
                .remove(&(peer_session_id, batch_genesis));
            return Ok(EpochBatchOutcome::Committed(GroupV2IngestOutcome {
                group_id: batch.group_id.clone(),
                genesis_hash: batch_genesis,
                root_epoch: tip.root_epoch,
                seq: tip.seq,
                rv_seq: tip.rv_seq,
                status: GroupV2IngestStatus::Unchanged,
                newly_revoked: Vec::new(),
                newly_joined: Vec::new(),
                removed: Vec::new(),
                dropped_rendezvous_secrets: false,
                dropped_edge_secrets: false,
                cleared_local_grant: false,
                promoted_to_hub: false,
                self_static_pub_collision: false,
                evicted_squat: None,
                grant_updated: false,
            }));
        }

        let self_in_tip = tip.members.iter().find(|m| m.device_id == local_device_id);
        let mut verified_grant: Option<VerifiedQuorumGrant> = None;
        let mut grant_updated = false;
        let mut onboarding_pinned_by = BTreeSet::new();

        if !is_known_group {
            if let Some(m_self) = self_in_tip {
                if batch.quorum_grant.is_some() {
                    return Err(CoreError::GroupModeDenied(
                        "inline member must not present a quorum grant".to_owned(),
                    ));
                }
                if tip.revoked_members.iter().any(|r| r == local_device_id)
                    || !matches_member_static_pub(m_self, local_static_pub)
                {
                    return Err(CoreError::GroupUnauthorized(
                        "local device static_pub mismatch or revoked".to_owned(),
                    ));
                }
            } else {
                let grant = batch.quorum_grant.as_ref().ok_or_else(|| {
                    CoreError::GroupUnauthorized(
                        "onboarding requires active membership or quorum_grant".to_owned(),
                    )
                })?;
                let sender = if pin_res.is_some() {
                    EdgeGrantSender::PinnedOnboarding
                } else if let Some((sender_id, roster)) = paired_sender {
                    EdgeGrantSender::UnboundPaired {
                        sender_device_id: sender_id,
                        roster,
                    }
                } else {
                    return Err(CoreError::GroupUnauthorized(
                        "unpinned onboarding requires paired sender".to_owned(),
                    ));
                };
                let vg = verify_quorum_grant(
                    grant,
                    tip,
                    &tip_root_pubs,
                    None,
                    QuorumGrantVerifierRole::Edge {
                        local_device_id,
                        local_static_pub,
                        sender,
                    },
                    now_unix,
                )?;
                verified_grant = Some(vg);
                grant_updated = true;
            }
            if pin_res.is_none() {
                let (sender_id, roster) = paired_sender.ok_or_else(|| {
                    CoreError::GroupUnauthorized("missing paired sender".to_owned())
                })?;
                onboarding_pinned_by =
                    self.verify_paired_root_sender(tip, &tip_root_pubs, None, sender_id, roster)?;
            }
        } else if let Some(grant) = batch.quorum_grant.as_ref() {
            if self_in_tip.is_some() {
                return Err(CoreError::GroupModeDenied(
                    "inline member must not present a quorum grant".to_owned(),
                ));
            }
            let local_rec = &self.groups_v2[&batch.group_id];
            let sender = if let Some((sender_id, sender_is_routed_mesh)) = bound_sender {
                EdgeGrantSender::GroupBound {
                    sender_device_id: sender_id,
                    sender_is_routed_mesh,
                }
            } else if let Some((sender_id, roster)) = paired_sender {
                EdgeGrantSender::UnboundPaired {
                    sender_device_id: sender_id,
                    roster,
                }
            } else {
                return Err(CoreError::GroupUnauthorized(
                    "missing authenticated sender for quorum_grant".to_owned(),
                ));
            };
            let vg = verify_quorum_grant(
                grant,
                tip,
                &tip_root_pubs,
                local_rec.active_crl.as_ref(),
                QuorumGrantVerifierRole::Edge {
                    local_device_id,
                    local_static_pub,
                    sender,
                },
                now_unix,
            )?;
            let action = check_quorum_grant_replacement(
                local_rec.verified_local_grant.as_ref(),
                &vg,
                tip,
                local_rec.active_crl.as_ref(),
                now_unix,
            )?;
            grant_updated = action == GrantReplacementAction::Replace;
            verified_grant = Some(vg);
        }

        // Step 6: atomic commit.
        if !is_known_group {
            let retain_history = self_in_tip.is_some_and(|m| {
                matches_member_static_pub(m, local_static_pub)
                    && tip.roots.iter().any(|r| r.device_id == local_device_id)
            });
            let retained_epoch_openings = if retain_history {
                pending_openings
            } else {
                Vec::new()
            };
            let newly_joined: Vec<String> =
                tip.members.iter().map(|m| m.device_id.clone()).collect();
            let newly_revoked = tip.revoked_members.clone();
            let local_grant = verified_grant.as_ref().map(|v| v.grant.clone());
            self.evict_slot_squat(evicted_squat.as_ref());
            self.groups_v2.insert(
                batch.group_id.clone(),
                GroupRecordV2 {
                    genesis_hash: batch_genesis,
                    pinned_root_pubs: tip_root_pubs,
                    local_epoch_opening_hash: opening_epoch_hash,
                    local_recovery_commitment: tip_recovery_commitment,
                    manifest: tip.clone(),
                    secrets: None,
                    edge_secrets: None,
                    edge_secrets_outbound_only: false,
                    pairwise: BTreeMap::new(),
                    active_crl: None,
                    local_grant,
                    verified_local_grant: verified_grant,
                    retained_epoch_openings,
                    pinned_by: onboarding_pinned_by,
                    explicitly_pinned: pin_res.is_some(),
                },
            );
            self.prune_catchups_for_genesis(&batch_genesis);
            self.clear_pending_epoch_opening(&batch_genesis, tip);
            return Ok(EpochBatchOutcome::Committed(GroupV2IngestOutcome {
                group_id: batch.group_id.clone(),
                genesis_hash: batch_genesis,
                root_epoch: tip.root_epoch,
                seq: tip.seq,
                rv_seq: tip.rv_seq,
                status: GroupV2IngestStatus::Created,
                newly_revoked,
                newly_joined,
                removed: Vec::new(),
                dropped_rendezvous_secrets: false,
                dropped_edge_secrets: false,
                cleared_local_grant: false,
                promoted_to_hub: false,
                self_static_pub_collision: false,
                evicted_squat,
                grant_updated,
            }));
        }

        if manifest_noop {
            let rec = self
                .groups_v2
                .get_mut(&batch.group_id)
                .ok_or_else(|| CoreError::GroupNotFound(batch.group_id.clone()))?;
            if grant_updated && let Some(vg) = verified_grant {
                rec.local_grant = Some(vg.grant.clone());
                rec.verified_local_grant = Some(vg);
            }
            let local_mode = rec.verified_local_grant.as_ref().map(|vg| vg.grant.mode);
            rec.prune_pairwise_for_mode(local_mode);
            self.pending_epoch_catchups
                .remove(&(peer_session_id, batch_genesis));
            return Ok(EpochBatchOutcome::Committed(GroupV2IngestOutcome {
                group_id: batch.group_id.clone(),
                genesis_hash: batch_genesis,
                root_epoch: tip.root_epoch,
                seq: tip.seq,
                rv_seq: tip.rv_seq,
                status: GroupV2IngestStatus::Unchanged,
                newly_revoked: Vec::new(),
                newly_joined: Vec::new(),
                removed: Vec::new(),
                dropped_rendezvous_secrets: false,
                dropped_edge_secrets: false,
                cleared_local_grant: false,
                promoted_to_hub: false,
                self_static_pub_collision: false,
                evicted_squat: None,
                grant_updated,
            }));
        }

        let outcome = self.commit_known_update(
            &batch.group_id,
            tip,
            tip_root_pubs,
            opening_epoch_hash,
            pending_openings,
            local_device_id,
            local_static_pub,
            now_unix,
            verified_grant,
            grant_updated,
        )?;
        Ok(EpochBatchOutcome::Committed(outcome))
    }

    /// Verifies and stores a `QuorumRevocationList` (`0x0E kind = 0x03`), running Section 6.3 sweep.
    pub fn ingest_quorum_crl(
        &mut self,
        crl: &QuorumRevocationList,
        local_device_id: &str,
        now_unix: u64,
    ) -> Result<VerifiedQuorumCrl, CoreError> {
        let rec = self
            .groups_v2
            .get_mut(&crl.group_id)
            .ok_or_else(|| CoreError::GroupNotFound(crl.group_id.clone()))?;
        let verified = verify_quorum_crl(
            crl,
            &rec.manifest,
            &rec.pinned_root_pubs,
            rec.active_crl.as_ref(),
            now_unix,
        )?;
        if verified.is_idempotent_replay() {
            return Ok(verified);
        }
        rec.active_crl = Some(crl.clone());
        if crl_revokes_device(Some(crl), local_device_id) {
            rec.secrets = None;
            rec.edge_secrets = None;
            rec.edge_secrets_outbound_only = false;
            rec.local_grant = None;
            rec.verified_local_grant = None;
            rec.pairwise.clear();
            return Ok(verified);
        }
        let local_mode = if let Some(m_self) =
            is_active_inline_member(&rec.manifest, Some(crl), local_device_id)
        {
            Some(m_self.mode)
        } else if rec.local_grant.is_some() {
            let valid_mode = rec.verified_local_grant.as_ref().and_then(|vg| {
                reverify_quorum_grant_live(vg, &rec.manifest, Some(crl), now_unix)
                    .ok()
                    .filter(|_| vg.grant.subject == local_device_id)
                    .map(|_| vg.grant.mode)
            });
            if valid_mode.is_none() {
                rec.local_grant = None;
                rec.verified_local_grant = None;
                rec.edge_secrets = None;
                rec.edge_secrets_outbound_only = false;
                rec.pairwise.clear();
            }
            valid_mode
        } else {
            None
        };
        rec.prune_pairwise_for_mode(local_mode);
        Ok(verified)
    }

    /// Verifies and persists a local `QuorumGrant` (`0x0E kind = 0x04`, hub -> edge).
    pub fn ingest_local_quorum_grant(
        &mut self,
        grant: &QuorumGrant,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        sender: EdgeGrantSender<'_>,
        now_unix: u64,
    ) -> Result<GrantIngestOutcome, CoreError> {
        if matches!(sender, EdgeGrantSender::PinnedOnboarding) {
            return Err(CoreError::GroupUnauthorized(
                "pinned onboarding sender is invalid for mid-session grant update".to_owned(),
            ));
        }
        let rec = self
            .groups_v2
            .get_mut(&grant.group_id)
            .ok_or_else(|| CoreError::GroupNotFound(grant.group_id.clone()))?;
        let verified = verify_quorum_grant(
            grant,
            &rec.manifest,
            &rec.pinned_root_pubs,
            rec.active_crl.as_ref(),
            QuorumGrantVerifierRole::Edge {
                local_device_id,
                local_static_pub,
                sender,
            },
            now_unix,
        )?;
        let action = check_quorum_grant_replacement(
            rec.verified_local_grant.as_ref(),
            &verified,
            &rec.manifest,
            rec.active_crl.as_ref(),
            now_unix,
        )?;
        let cleared_previous_mode = if action == GrantReplacementAction::Replace {
            rec.local_grant.as_ref().map(|g| g.mode)
        } else {
            None
        };
        if action == GrantReplacementAction::Replace {
            rec.local_grant = Some(grant.clone());
            rec.verified_local_grant = Some(verified);
        }
        let pruned_pairwise = rec.prune_pairwise_for_mode(Some(grant.mode));
        Ok(GrantIngestOutcome {
            group_id: grant.group_id.clone(),
            action,
            cleared_previous_mode,
            mode: grant.mode,
            pruned_pairwise,
        })
    }

    /// Installs `0x0B` group rendezvous secrets after enforcing R11 role and commitment checks.
    pub fn install_secrets_v2(
        &mut self,
        group_id: &str,
        sender_device_id: &str,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        secrets: V2GroupSecrets,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        let rec = self
            .groups_v2
            .get_mut(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        if rec.manifest.min_wire_version != 2 || rec.manifest.rv_seq == 0 {
            return Err(CoreError::GroupRendezvousMismatch(
                "0x0B requires min_wire_version 2 and rv_seq >= 1".to_owned(),
            ));
        }
        ensure_manifest_unexpired(&rec.manifest, now_unix)?;
        if is_revoked_v2(&rec.manifest, rec.active_crl.as_ref(), sender_device_id) {
            return Err(CoreError::GroupMemberRevoked(sender_device_id.to_owned()));
        }
        if is_revoked_v2(&rec.manifest, rec.active_crl.as_ref(), local_device_id) {
            return Err(CoreError::GroupMemberRevoked(local_device_id.to_owned()));
        }
        let m_self = rec
            .manifest
            .members
            .iter()
            .find(|m| m.device_id == local_device_id)
            .ok_or_else(|| {
                CoreError::GroupModeDenied(
                    "0x0B requires active inline root or mesh membership".to_owned(),
                )
            })?;
        if !matches_member_static_pub(m_self, local_static_pub) {
            return Err(CoreError::GroupUnauthorized(
                "local device static_pub mismatch".to_owned(),
            ));
        }
        if !m_self.mode.is_hub() {
            return Err(CoreError::GroupModeDenied(
                "0x0B is restricted to root and mesh members".to_owned(),
            ));
        }
        if !is_active_root(&rec.manifest, rec.active_crl.as_ref(), sender_device_id) {
            return Err(CoreError::GroupUnauthorized(
                "0x0B sender is not an active root".to_owned(),
            ));
        }
        if secrets.seq() != rec.manifest.seq {
            return Err(CoreError::GroupRendezvousMismatch(
                "0x0B seq does not match stored manifest seq".to_owned(),
            ));
        }
        let expected_rv = rec
            .manifest
            .rendezvous_key_hash
            .as_deref()
            .ok_or_else(|| {
                CoreError::GroupRendezvousMismatch("missing rendezvous_key_hash".to_owned())
            })
            .and_then(|s| {
                b64url_decode_array::<32>(s).map_err(|_| {
                    CoreError::GroupRendezvousMismatch("invalid rendezvous_key_hash".to_owned())
                })
            })?;
        let expected_edge = rec
            .manifest
            .edge_bootstrap_hash
            .as_deref()
            .ok_or_else(|| {
                CoreError::GroupRendezvousMismatch("missing edge_bootstrap_hash".to_owned())
            })
            .and_then(|s| {
                b64url_decode_array::<32>(s).map_err(|_| {
                    CoreError::GroupRendezvousMismatch("invalid edge_bootstrap_hash".to_owned())
                })
            })?;
        let actual_rv = rendezvous_key_hash(group_id, secrets.group_rendezvous_key())?;
        if !bool::from(actual_rv.ct_eq(&expected_rv)) {
            return Err(CoreError::GroupRendezvousMismatch(
                "rendezvous_key_hash mismatch".to_owned(),
            ));
        }
        let derived_edge =
            derive_edge_bootstrap(secrets.group_rendezvous_key(), &rec.genesis_hash, group_id)?;
        let actual_edge = edge_bootstrap_hash(group_id, &derived_edge)?;
        if !bool::from(actual_edge.ct_eq(&expected_edge)) {
            return Err(CoreError::GroupRendezvousMismatch(
                "derived edge_bootstrap_hash mismatch".to_owned(),
            ));
        }
        rec.secrets = Some(secrets);
        rec.edge_secrets = None;
        rec.edge_secrets_outbound_only = false;
        Ok(())
    }

    /// Installs `0x0F` edge bootstrap secrets after enforcing R11 role and commitment checks.
    pub fn install_edge_secrets_v2(
        &mut self,
        group_id: &str,
        sender_device_id: &str,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        secrets: V2EdgeSecrets,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        let rec = self
            .groups_v2
            .get_mut(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        if rec.manifest.min_wire_version != 2 || rec.manifest.rv_seq == 0 {
            return Err(CoreError::GroupRendezvousMismatch(
                "0x0F requires min_wire_version 2 and rv_seq >= 1".to_owned(),
            ));
        }
        ensure_manifest_unexpired(&rec.manifest, now_unix)?;
        if is_revoked_v2(&rec.manifest, rec.active_crl.as_ref(), sender_device_id) {
            return Err(CoreError::GroupMemberRevoked(sender_device_id.to_owned()));
        }
        if is_revoked_v2(&rec.manifest, rec.active_crl.as_ref(), local_device_id) {
            return Err(CoreError::GroupMemberRevoked(local_device_id.to_owned()));
        }
        if !is_active_root(&rec.manifest, rec.active_crl.as_ref(), sender_device_id) {
            return Err(CoreError::GroupUnauthorized(
                "0x0F sender is not an active root".to_owned(),
            ));
        }
        if let Some(m_self) = rec
            .manifest
            .members
            .iter()
            .find(|m| m.device_id == local_device_id)
        {
            if !matches_member_static_pub(m_self, local_static_pub) {
                return Err(CoreError::GroupUnauthorized(
                    "local device static_pub mismatch".to_owned(),
                ));
            }
            if !matches!(
                m_self.mode,
                GroupMemberMode::Spoke | GroupMemberMode::Observer
            ) {
                return Err(CoreError::GroupModeDenied(
                    "0x0F is forbidden for root and mesh members".to_owned(),
                ));
            }
        } else if let Some(vg) = rec.verified_local_grant.as_ref() {
            reverify_quorum_grant_live(vg, &rec.manifest, rec.active_crl.as_ref(), now_unix)?;
            if vg.grant.subject != local_device_id
                || !bool::from(vg.subject_static_pub.ct_eq(local_static_pub))
            {
                return Err(CoreError::GroupUnauthorized(
                    "stored local grant does not match local identity".to_owned(),
                ));
            }
        } else {
            return Err(CoreError::GroupUnauthorized(
                "local device lacks edge eligibility for 0x0F".to_owned(),
            ));
        }
        if secrets.rv_seq() != rec.manifest.rv_seq {
            return Err(CoreError::GroupRendezvousMismatch(
                "0x0F rv_seq does not match stored manifest rv_seq".to_owned(),
            ));
        }
        let expected_edge = rec
            .manifest
            .edge_bootstrap_hash
            .as_deref()
            .ok_or_else(|| {
                CoreError::GroupRendezvousMismatch("missing edge_bootstrap_hash".to_owned())
            })
            .and_then(|s| {
                b64url_decode_array::<32>(s).map_err(|_| {
                    CoreError::GroupRendezvousMismatch("invalid edge_bootstrap_hash".to_owned())
                })
            })?;
        let actual_edge = edge_bootstrap_hash(group_id, secrets.edge_bootstrap())?;
        if !bool::from(actual_edge.ct_eq(&expected_edge)) {
            return Err(CoreError::GroupRendezvousMismatch(
                "edge_bootstrap_hash mismatch".to_owned(),
            ));
        }
        rec.edge_secrets = Some(secrets);
        rec.edge_secrets_outbound_only = false;
        Ok(())
    }

    /// Zero-crypto v2 authorization check following Section 6.4 Steps 1-4 verbatim.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_group_v2(
        &self,
        group_id: &str,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        target_device_id: &str,
        session_grant_opt: Option<&VerifiedQuorumGrant>,
        requested_cap: &str,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        self.check_group_v2(
            group_id,
            local_device_id,
            local_static_pub,
            target_device_id,
            session_grant_opt,
            requested_cap,
            now_unix,
            check_group_request,
        )
    }

    /// [`Self::authorize_group_v2`] for a capability that `target_device_id` itself holds, to
    /// check a live link again. No application reads it as a request, so only the scope rules
    /// that made its manifest or grant valid apply to it.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn reauthorize_held_cap_v2(
        &self,
        group_id: &str,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        target_device_id: &str,
        session_grant_opt: Option<&VerifiedQuorumGrant>,
        held_cap: &str,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        self.check_group_v2(
            group_id,
            local_device_id,
            local_static_pub,
            target_device_id,
            session_grant_opt,
            held_cap,
            now_unix,
            check_group_scope,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_group_v2(
        &self,
        group_id: &str,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        target_device_id: &str,
        session_grant_opt: Option<&VerifiedQuorumGrant>,
        cap: &str,
        now_unix: u64,
        check_cap: fn(&Capability, &str) -> Result<(), CoreError>,
    ) -> Result<(), CoreError> {
        let rec = self
            .groups_v2
            .get(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        let manifest = &rec.manifest;
        let active_crl = rec.active_crl.as_ref();
        ensure_manifest_unexpired(manifest, now_unix)?;
        if is_revoked_v2(manifest, active_crl, local_device_id) {
            return Err(CoreError::GroupMemberRevoked(local_device_id.to_owned()));
        }
        if is_revoked_v2(manifest, active_crl, target_device_id) {
            return Err(CoreError::GroupMemberRevoked(target_device_id.to_owned()));
        }
        if let Some(g) = session_grant_opt {
            if g.grant.group_id != group_id {
                return Err(CoreError::GroupUnauthorized(
                    "session grant group_id mismatch".to_owned(),
                ));
            }
            reverify_quorum_grant_live(g, manifest, active_crl, now_unix)?;
        }

        let cap = Capability::parse(cap)?;
        check_cap(&cap, group_id)?;

        let (local_mode, local_caps, local_is_inline) = if let Some(m_self) = manifest
            .members
            .iter()
            .find(|m| m.device_id == local_device_id)
        {
            if !matches_member_static_pub(m_self, local_static_pub) {
                return Err(CoreError::GroupUnauthorized(
                    "local device static_pub collision".to_owned(),
                ));
            }
            (m_self.mode, m_self.caps.as_slice(), true)
        } else if let Some(vg) = rec.verified_local_grant.as_ref() {
            reverify_quorum_grant_live(vg, manifest, active_crl, now_unix)?;
            if vg.grant.subject != local_device_id
                || !bool::from(vg.subject_static_pub.ct_eq(local_static_pub))
            {
                return Err(CoreError::GroupUnauthorized(
                    "stored local grant does not match local identity".to_owned(),
                ));
            }
            (vg.grant.mode, vg.grant.caps.as_slice(), false)
        } else {
            return Err(CoreError::GroupUnauthorized(
                "local device is not authorized in group".to_owned(),
            ));
        };

        let is_admin_cap = cap.namespace == ADMIN_NAMESPACE && cap.verb == ADMIN_VERB;
        if target_device_id == local_device_id {
            if is_admin_cap {
                return check_admin_cap_v2(manifest, local_device_id, group_id, &cap);
            }
            if local_is_inline {
                return if caps_cover(local_caps, &cap) {
                    Ok(())
                } else {
                    Err(CoreError::GroupUnauthorized(format!(
                        "{local_device_id} lacks {cap}"
                    )))
                };
            }
            if !caps_cover(local_caps, &cap) {
                return Err(CoreError::GroupUnauthorized(format!(
                    "{local_device_id} stored local grant lacks {cap}"
                )));
            }
            if let Some(g) = session_grant_opt {
                if g.grant.subject != local_device_id {
                    return Err(CoreError::GroupUnauthorized(
                        "session grant subject does not match local device".to_owned(),
                    ));
                }
                if !caps_cover(&g.grant.caps, &cap) {
                    return Err(CoreError::GroupUnauthorized(format!(
                        "session grant lacks {cap}"
                    )));
                }
            }
            return Ok(());
        }

        if let Some(m_peer) = manifest
            .members
            .iter()
            .find(|m| m.device_id == target_device_id)
        {
            if let Some(g) = session_grant_opt
                && g.grant.subject != local_device_id
            {
                return Err(CoreError::GroupUnauthorized(
                    "session grant subject does not match local device".to_owned(),
                ));
            }
            if !can_group_peers_connect(local_mode, m_peer.mode) {
                return Err(CoreError::GroupModeDenied(format!(
                    "{local_mode:?} cannot connect to {:?}",
                    m_peer.mode
                )));
            }
            if is_admin_cap {
                return check_admin_cap_v2(manifest, target_device_id, group_id, &cap);
            }
            return if caps_cover(&m_peer.caps, &cap) {
                Ok(())
            } else {
                Err(CoreError::GroupUnauthorized(format!(
                    "{target_device_id} lacks {cap}"
                )))
            };
        }

        let g = session_grant_opt.ok_or_else(|| {
            CoreError::GroupUnauthorized(
                "un-membered target requires a verified session grant".to_owned(),
            )
        })?;
        if g.grant.subject != target_device_id {
            return Err(CoreError::GroupUnauthorized(
                "session grant subject does not match target".to_owned(),
            ));
        }
        if !can_group_peers_connect(local_mode, g.grant.mode) {
            return Err(CoreError::GroupModeDenied(format!(
                "{local_mode:?} cannot connect to {:?}",
                g.grant.mode
            )));
        }
        if is_admin_cap {
            return check_admin_cap_v2(manifest, target_device_id, group_id, &cap);
        }
        if caps_cover(&g.grant.caps, &cap) {
            Ok(())
        } else {
            Err(CoreError::GroupUnauthorized(format!(
                "{target_device_id} lacks {cap}"
            )))
        }
    }

    /// Checks that `sender_device_id` has not lost the right to send what was accepted from it
    /// before. Both ends are unrevoked members with the pinned static key, or hold a grant that
    /// no list revokes and that still has its quorum, and the sender holds
    /// `group.send:<group_id>`. Unlike [`Self::authorize_group_v2`] it does not ask whether the
    /// manifest or a grant has ended since, nor whether the modes may connect.
    ///
    /// `kept_local_grant` is the local grant at that time. It counts when the book has none, as
    /// the book also forgets a grant that only ended.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn check_accepted_data_v2(
        &self,
        group_id: &str,
        local_device_id: &str,
        local_static_pub: &[u8; 32],
        kept_local_grant: Option<&VerifiedQuorumGrant>,
        sender_device_id: &str,
        sender_static_pub: &[u8; 32],
        sender_grant: Option<&VerifiedQuorumGrant>,
    ) -> Result<(), CoreError> {
        let rec = self
            .groups_v2
            .get(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        let local_grant = rec.verified_local_grant.as_ref().or(kept_local_grant);
        let standing = |id: &str, key: &[u8; 32], grant| caps_without_time(rec, id, key, grant);
        standing(local_device_id, local_static_pub, local_grant)?;
        let caps = standing(sender_device_id, sender_static_pub, sender_grant)?;
        let cap = Capability::parse(&format!("group.send:{group_id}"))?;
        if caps_cover(caps, &cap) {
            Ok(())
        } else {
            Err(CoreError::GroupUnauthorized(format!(
                "{sender_device_id} lacks {cap}"
            )))
        }
    }

    /// Returns active verified inline member pins, excluding revoked and CRL-revoked members.
    pub fn verified_member_pins_v2(
        &self,
        group_id: &str,
        now_unix: u64,
    ) -> Result<Vec<VerifiedMemberPinV2>, CoreError> {
        let rec = self
            .groups_v2
            .get(group_id)
            .ok_or_else(|| CoreError::GroupNotFound(group_id.to_owned()))?;
        ensure_manifest_unexpired(&rec.manifest, now_unix)?;
        let active_crl = rec.active_crl.as_ref();
        let mut pins = Vec::new();
        for member in &rec.manifest.members {
            if is_revoked_v2(&rec.manifest, active_crl, &member.device_id) {
                continue;
            }
            let static_pub = b64url_decode_array::<32>(&member.static_pub)
                .map_err(|_| invalid("member static_pub must be 32 bytes b64url"))?;
            let signing_pub_hash =
                decode_hash32(&member.signing_pub_hash, "member signing_pub_hash")?;
            pins.push(VerifiedMemberPinV2 {
                device_id: member.device_id.clone(),
                mode: member.mode,
                static_pub,
                signing_pub_hash,
                caps: member.caps.clone(),
            });
        }
        Ok(pins)
    }
}

/// The capabilities of `device_id` as a member, else by `grant`, whatever has run out since.
fn caps_without_time<'r>(
    rec: &'r GroupRecordV2,
    device_id: &str,
    static_pub: &[u8; 32],
    grant: Option<&'r VerifiedQuorumGrant>,
) -> Result<&'r [String], CoreError> {
    let (manifest, active_crl) = (&rec.manifest, rec.active_crl.as_ref());
    if is_revoked_v2(manifest, active_crl, device_id) {
        return Err(CoreError::GroupMemberRevoked(device_id.to_owned()));
    }
    let not_the_device =
        || CoreError::GroupUnauthorized(format!("{device_id} has another static key in the group"));
    if let Some(member) = manifest.members.iter().find(|m| m.device_id == device_id) {
        return if matches_member_static_pub(member, static_pub) {
            Ok(&member.caps)
        } else {
            Err(not_the_device())
        };
    }
    let grant = grant.ok_or_else(|| {
        CoreError::GroupUnauthorized(format!("{device_id} is not a member and has no grant"))
    })?;
    recheck_quorum_grant(grant, manifest, active_crl, None)?;
    if grant.grant.subject != device_id || !bool::from(grant.subject_static_pub.ct_eq(static_pub)) {
        return Err(not_the_device());
    }
    Ok(&grant.grant.caps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::StaticKeypair;
    use crate::group::{GroupBuildParams, GroupMember, create_group};
    use crate::group_v2::{
        GenesisAnchor, GenesisRoot, GroupRootV2, SIG_SCHEME_HYBRID_V1, assemble_quorum_manifest,
        derive_edge_bootstrap, derive_genesis_hash, edge_bootstrap_hash_b64url,
        rendezvous_key_hash_b64url, sign_manifest_share_deterministic,
    };
    use crate::identity::format_rfc3339_utc;

    #[test]
    fn colliding_unpinned_squat_eviction_and_net_zero_capacity() {
        let now = 1_795_564_800u64;
        let sk = SigningKeypair::from_seed([0x41; 32]);
        let mut scalar = [0x42; 32];
        scalar[31] = (scalar[31] & 0x7F) | 0x40;
        let st = StaticKeypair::from_scalar(scalar);
        let dev_id = device_id(st.public_bytes());

        let anchor = GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[9u8; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: dev_id.clone(),
                signing_pub_hash: b64url_encode(&sk.signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        };
        let gh = derive_genesis_hash(&anchor).unwrap();
        let gid = group_id_from_genesis_hash(&gh);
        let rk = [0x55u8; 32];
        let eb = derive_edge_bootstrap(&rk, &gh, &gid).unwrap();
        let unsigned = GroupManifestV2Unsigned {
            v: 2,
            group_id: gid.clone(),
            genesis_hash: b64url_encode(&gh),
            name: "pinned".to_owned(),
            seq: 1,
            root_epoch: 1,
            rv_seq: 1,
            min_wire_version: 2,
            ts: format_rfc3339_utc(now).unwrap(),
            expires_at: format_rfc3339_utc(now + 30 * 86_400).unwrap(),
            sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
            threshold: 1,
            roots: vec![GroupRootV2 {
                device_id: dev_id.clone(),
                votes: 1,
            }],
            genesis: Some(anchor),
            prev_epoch_hash: None,
            root_signing_pubs: Some(BTreeMap::from([(
                dev_id.clone(),
                sk.public_key().to_b64url(),
            )])),
            recovery_commitment: None,
            recovery: None,
            rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rk).unwrap()),
            edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &eb).unwrap()),
            members: vec![GroupMemberV2::new(
                st.public_bytes(),
                "root",
                GroupMemberMode::Root,
                sk.public_key(),
                Vec::new(),
                vec![format!("group.send:{gid}")],
            )],
            revoked_members: Vec::new(),
        };
        let share = sign_manifest_share_deterministic(&unsigned, &dev_id, &sk).unwrap();
        let manifest = assemble_quorum_manifest(unsigned, vec![share]).unwrap();

        // 1. register_pinned_genesis_hash evicts unpinned v2 squat and prunes its catch-up.
        let fake_squat_genesis = [0xEE; 32];
        let mut book = GroupBook::new();
        book.groups_v2.insert(
            gid.clone(),
            GroupRecordV2 {
                genesis_hash: fake_squat_genesis,
                pinned_root_pubs: BTreeMap::from([(dev_id.clone(), sk.public_key().clone())]),
                local_epoch_opening_hash: [0; 32],
                local_recovery_commitment: None,
                manifest: manifest.clone(),
                secrets: None,
                edge_secrets: None,
                edge_secrets_outbound_only: false,
                pairwise: BTreeMap::new(),
                active_crl: None,
                local_grant: None,
                verified_local_grant: None,
                retained_epoch_openings: Vec::new(),
                pinned_by: BTreeSet::new(),
                explicitly_pinned: false,
            },
        );
        book.pending_epoch_catchups.insert(
            (42, fake_squat_genesis),
            EpochCatchupState {
                group_id: gid.clone(),
                genesis_hash: fake_squat_genesis,
                manifest: manifest.clone(),
                pinned_root_pubs: BTreeMap::new(),
                local_epoch_opening_hash: [0; 32],
                local_recovery_commitment: None,
                opening_epoch_hash: [0; 32],
                pending_openings: Vec::new(),
                epochs_walked: 0,
                deadline_unix: now + 60,
                protected: false,
            },
        );
        let evicted = book.register_pinned_genesis_hash(gh, None).unwrap();
        assert_eq!(
            evicted,
            Some(EvictedSquatV2::V2 {
                group_id: gid.clone(),
                genesis_hash: fake_squat_genesis,
            })
        );
        assert!(book.pending_epoch_catchups.is_empty());

        // 2. Direct pinned ingest replaces unpinned v2 squat at exact MAX_LOCAL_GROUPS (net +0).
        let mut cap_book = GroupBook::new();
        for i in 0..MAX_LOCAL_GROUPS {
            let f_anchor = GenesisAnchor {
                v: 2,
                salt: b64url_encode(&[100 + i as u8; 16]),
                threshold: 1,
                initial_roots: vec![GenesisRoot {
                    device_id: dev_id.clone(),
                    signing_pub_hash: b64url_encode(&sk.signing_pub_hash()),
                    votes: 1,
                }],
                recovery_commitment: None,
            };
            let f_gh = derive_genesis_hash(&f_anchor).unwrap();
            let f_gid = if i == 0 {
                gid.clone()
            } else {
                group_id_from_genesis_hash(&f_gh)
            };
            let f_rk = [i as u8; 32];
            let f_eb = derive_edge_bootstrap(&f_rk, &f_gh, &f_gid).unwrap();
            let f_u = GroupManifestV2Unsigned {
                v: 2,
                group_id: f_gid.clone(),
                genesis_hash: b64url_encode(&f_gh),
                name: "fill".to_owned(),
                seq: 1,
                root_epoch: 1,
                rv_seq: 1,
                min_wire_version: 2,
                ts: format_rfc3339_utc(now).unwrap(),
                expires_at: format_rfc3339_utc(now + 30 * 86_400).unwrap(),
                sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
                threshold: 1,
                roots: vec![GroupRootV2 {
                    device_id: dev_id.clone(),
                    votes: 1,
                }],
                genesis: Some(f_anchor),
                prev_epoch_hash: None,
                root_signing_pubs: Some(BTreeMap::from([(
                    dev_id.clone(),
                    sk.public_key().to_b64url(),
                )])),
                recovery_commitment: None,
                recovery: None,
                rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&f_gid, &f_rk).unwrap()),
                edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&f_gid, &f_eb).unwrap()),
                members: vec![GroupMemberV2::new(
                    st.public_bytes(),
                    "root",
                    GroupMemberMode::Root,
                    sk.public_key(),
                    Vec::new(),
                    vec![format!("group.send:{f_gid}")],
                )],
                revoked_members: Vec::new(),
            };
            let f_s = sign_manifest_share_deterministic(&f_u, &dev_id, &sk).unwrap();
            let f_m = assemble_quorum_manifest(f_u, vec![f_s]).unwrap();
            cap_book.groups_v2.insert(
                f_gid,
                GroupRecordV2 {
                    genesis_hash: if i == 0 { fake_squat_genesis } else { f_gh },
                    pinned_root_pubs: BTreeMap::from([(dev_id.clone(), sk.public_key().clone())]),
                    local_epoch_opening_hash: [0; 32],
                    local_recovery_commitment: None,
                    manifest: f_m,
                    secrets: None,
                    edge_secrets: None,
                    edge_secrets_outbound_only: false,
                    pairwise: BTreeMap::new(),
                    active_crl: None,
                    local_grant: None,
                    verified_local_grant: None,
                    retained_epoch_openings: Vec::new(),
                    pinned_by: BTreeSet::new(),
                    explicitly_pinned: false,
                },
            );
        }
        // Pre-insert pin reservation directly to test direct ingest net +0 squat replacement.
        cap_book.pinned_genesis_hashes.insert(
            gid.clone(),
            PinnedGenesisReservation {
                genesis_hash: gh,
                checkpoint_root_epoch: None,
                checkpoint_epoch_opening_hash: None,
            },
        );
        let outcome = cap_book
            .ingest_group_manifest_v2(&manifest, &dev_id, st.public_bytes(), now, None, None)
            .unwrap();
        assert_eq!(
            outcome.evicted_squat,
            Some(EvictedSquatV2::V2 {
                group_id: gid.clone(),
                genesis_hash: fake_squat_genesis,
            })
        );
        assert_eq!(cap_book.genesis_hash_v2(&gid), Some(&gh));

        // Already-pinned colliding distinct genesis_hash at same group_id fails GroupVersionDowngrade.
        cap_book.groups_v2.get_mut(&gid).unwrap().genesis_hash = fake_squat_genesis;
        cap_book.groups_v2.get_mut(&gid).unwrap().explicitly_pinned = true;
        cap_book.pinned_genesis_hashes.remove(&gid);
        assert!(matches!(
            cap_book.register_pinned_genesis_hash(gh, None),
            Err(CoreError::GroupVersionDowngrade { current: 2, got: 2 })
        ));
        cap_book.groups_v2.get_mut(&gid).unwrap().genesis_hash = gh;

        // 3. Explicitly pinned v1 group (pinned_by empty) MUST reject with GroupVersionDowngrade;
        //    unpinned v1 squat (pinned_by non-empty) IS evicted.
        let (v1_m, _) = create_group(
            &sk,
            "v1",
            2,
            GroupMember::new(
                st.public_bytes(),
                "r",
                sk.public_key(),
                Vec::new(),
                Vec::new(),
            ),
            GroupBuildParams::new(now),
        )
        .unwrap();
        let mut v1_explicit_book = GroupBook::new();
        v1_explicit_book
            .ingest_group_manifest(&v1_m, now, None)
            .unwrap();
        let mut v1_collide_book = GroupBook::new();
        v1_collide_book
            .ingest_group_manifest(&v1_m, now, None)
            .unwrap();
        v1_collide_book.v1_rekey_for_test(&v1_m.group_id, gid.clone(), BTreeSet::new());
        assert!(matches!(
            v1_collide_book.register_pinned_genesis_hash(gh, None),
            Err(CoreError::GroupVersionDowngrade { current: 1, got: 2 })
        ));
        v1_collide_book.pinned_genesis_hashes.insert(
            gid.clone(),
            PinnedGenesisReservation {
                genesis_hash: gh,
                checkpoint_root_epoch: None,
                checkpoint_epoch_opening_hash: None,
            },
        );
        assert!(matches!(
            v1_collide_book.ingest_group_manifest_v2(
                &manifest,
                &dev_id,
                st.public_bytes(),
                now,
                None,
                None,
            ),
            Err(CoreError::GroupVersionDowngrade { current: 1, got: 2 })
        ));
        // Now mark v1 record as unpinned (pinned_by non-empty): both register_pinned_genesis_hash
        // and classify_group_slot evict it cleanly.
        v1_collide_book.v1_rekey_for_test(
            &gid,
            gid.clone(),
            BTreeSet::from(["squatter".to_owned()]),
        );
        assert!(v1_collide_book.v1_is_unpinned(&gid));
        assert!(matches!(
            v1_collide_book.classify_group_slot(&gid, &gh),
            Ok(SlotState::CollidingUnpinnedV1)
        ));
        v1_collide_book.pinned_genesis_hashes.remove(&gid);
        assert_eq!(
            v1_collide_book
                .register_pinned_genesis_hash(gh, None)
                .unwrap(),
            Some(EvictedSquatV2::V1 {
                group_id: gid.clone(),
            })
        );
        assert!(!v1_collide_book.v1_has_group(&gid));

        // 4. Pre-registered pinned_genesis_hashes rejects colliding G_fake v2 and colliding v1.
        let mut pre_pin_book = GroupBook::new();
        pre_pin_book.pinned_genesis_hashes.insert(
            gid.clone(),
            PinnedGenesisReservation {
                genesis_hash: fake_squat_genesis,
                checkpoint_root_epoch: None,
                checkpoint_epoch_opening_hash: None,
            },
        );
        assert!(matches!(
            pre_pin_book.ingest_group_manifest_v2(
                &manifest,
                &dev_id,
                st.public_bytes(),
                now,
                None,
                None,
            ),
            Err(CoreError::GroupUnauthorized(_))
        ));
        let mut pre_pin_v1_book = GroupBook::new();
        pre_pin_v1_book.pinned_genesis_hashes.insert(
            v1_m.group_id.clone(),
            PinnedGenesisReservation {
                genesis_hash: fake_squat_genesis,
                checkpoint_root_epoch: None,
                checkpoint_epoch_opening_hash: None,
            },
        );
        assert!(matches!(
            pre_pin_v1_book.ingest_group_manifest(&v1_m, now, None),
            Err(CoreError::GroupVersionDowngrade { current: 2, got: 1 })
        ));
        assert!(pre_pin_v1_book.manifest(&v1_m.group_id).is_none());

        // Check unrelated pin does not reject non-colliding group.
        assert_eq!(
            v1_explicit_book
                .register_pinned_genesis_hash(gh, None)
                .unwrap(),
            None
        );
        assert_eq!(MAX_STORED_GROUPS, 64);
    }
}
