//! Quorum grants (`v: 2`), role-parameterized verification, and live re-checks.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::crypto::{
    HYBRID_SIG_LEN, HybridSigningPublicKey, SigningKeypair, b64url_decode, b64url_decode_array,
    b64url_encode, device_id, is_valid_x25519_public_key,
};
use crate::error::CoreError;
use crate::grants::MAX_CLOCK_SKEW_SECS;
use crate::group::{
    is_valid_device_id_format, is_valid_group_id, resolve_group_peer, validate_member_caps,
};
use crate::identity::parse_rfc3339_utc;
use crate::roster::Roster;

use super::crl::QuorumRevocationList;
use super::crypto::quorum_grant_signed_bytes;
use super::types::{
    GROUP_V2_VERSION, GroupManifestV2, GroupMemberMode, MAX_GROUP_V2_ROOTS, MAX_GROUP_V2_SEQ,
    MAX_QUORUM_GRANT_LEN, MAX_QUORUM_GRANT_VALIDITY_SECS, QuorumSignature,
};

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidGroupManifest(msg.into())
}

fn decode_hash32(encoded: &str, what: &str) -> Result<[u8; 32], CoreError> {
    b64url_decode_array::<32>(encoded)
        .map_err(|_| invalid(format!("{what} must be 32 bytes b64url")))
}

/// Unsigned body of a v2 quorum grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumGrantUnsigned {
    pub v: u8,
    pub group_id: String,
    pub genesis_hash: String,
    pub root_epoch: u64,
    pub subject: String,
    pub mode: GroupMemberMode,
    pub subject_static_pub: String,
    pub caps: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub nonce: String,
}

/// Signed v2 quorum grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumGrant {
    pub v: u8,
    pub group_id: String,
    pub genesis_hash: String,
    pub root_epoch: u64,
    pub subject: String,
    pub mode: GroupMemberMode,
    pub subject_static_pub: String,
    pub caps: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub nonce: String,
    pub sigs: Vec<QuorumSignature>,
}

impl QuorumGrant {
    /// Extracts the unsigned portion of this grant.
    #[must_use]
    pub fn unsigned(&self) -> QuorumGrantUnsigned {
        QuorumGrantUnsigned {
            v: self.v,
            group_id: self.group_id.clone(),
            genesis_hash: self.genesis_hash.clone(),
            root_epoch: self.root_epoch,
            subject: self.subject.clone(),
            mode: self.mode,
            subject_static_pub: self.subject_static_pub.clone(),
            caps: self.caps.clone(),
            not_before: self.not_before.clone(),
            not_after: self.not_after.clone(),
            nonce: self.nonce.clone(),
        }
    }

    /// Serializes this grant as compact JSON, enforcing `MAX_QUORUM_GRANT_LEN`.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let bytes = serde_json::to_vec(self).map_err(|err| CoreError::Json(err.to_string()))?;
        if bytes.len() > MAX_QUORUM_GRANT_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: bytes.len(),
                max: MAX_QUORUM_GRANT_LEN,
            });
        }
        Ok(bytes)
    }

    /// Parses a compact grant payload, checking the size limit before parsing.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > MAX_QUORUM_GRANT_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: bytes.len(),
                max: MAX_QUORUM_GRANT_LEN,
            });
        }
        serde_json::from_slice(bytes)
            .map_err(|err| CoreError::InvalidGroupManifest(err.to_string()))
    }
}

fn sign_grant_bytes(
    message: &[u8],
    device_id: &str,
    signing_key: &SigningKeypair,
    deterministic: bool,
) -> Result<QuorumSignature, CoreError> {
    if !is_valid_device_id_format(device_id) {
        return Err(invalid("malformed signing device_id"));
    }
    let sig = if deterministic {
        signing_key.sign_deterministic(message)?
    } else {
        signing_key.sign(message)?
    };
    Ok(QuorumSignature {
        device_id: device_id.to_string(),
        sig: b64url_encode(&sig),
    })
}

/// Signs the canonical grant signing bytes for one quorum share.
pub fn sign_quorum_grant(
    unsigned: &QuorumGrantUnsigned,
    device_id: &str,
    signing_key: &SigningKeypair,
) -> Result<QuorumSignature, CoreError> {
    let message = quorum_grant_signed_bytes(unsigned)?;
    sign_grant_bytes(&message, device_id, signing_key, false)
}

/// Deterministically signs the canonical grant signing bytes for test vectors.
pub fn sign_quorum_grant_deterministic(
    unsigned: &QuorumGrantUnsigned,
    device_id: &str,
    signing_key: &SigningKeypair,
) -> Result<QuorumSignature, CoreError> {
    let message = quorum_grant_signed_bytes(unsigned)?;
    sign_grant_bytes(&message, device_id, signing_key, true)
}

/// Sorts shares ascending by unique `device_id` and assembles a signed grant.
pub fn assemble_quorum_grant(
    unsigned: QuorumGrantUnsigned,
    mut shares: Vec<QuorumSignature>,
) -> Result<QuorumGrant, CoreError> {
    if shares.is_empty() || shares.len() > MAX_GROUP_V2_ROOTS {
        return Err(invalid("sigs must contain 1..=9 entries"));
    }
    shares.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut prev: Option<&str> = None;
    for share in &shares {
        if !is_valid_device_id_format(&share.device_id) {
            return Err(invalid("malformed signature device_id"));
        }
        if let Some(previous) = prev
            && share.device_id.as_str() <= previous
        {
            return Err(invalid(
                "sigs must be strictly sorted ascending by unique device_id",
            ));
        }
        prev = Some(share.device_id.as_str());
    }
    let grant = QuorumGrant {
        v: unsigned.v,
        group_id: unsigned.group_id,
        genesis_hash: unsigned.genesis_hash,
        root_epoch: unsigned.root_epoch,
        subject: unsigned.subject,
        mode: unsigned.mode,
        subject_static_pub: unsigned.subject_static_pub,
        caps: unsigned.caps,
        not_before: unsigned.not_before,
        not_after: unsigned.not_after,
        nonce: unsigned.nonce,
        sigs: shares,
    };
    grant.to_wire_bytes()?;
    Ok(grant)
}

/// Sender authentication context for edge-role grant verification.
#[derive(Clone, Copy)]
pub enum EdgeGrantSender<'a> {
    PinnedOnboarding,
    GroupBound {
        sender_device_id: &'a str,
        sender_is_routed_mesh: bool,
    },
    UnboundPaired {
        sender_device_id: &'a str,
        roster: &'a Roster,
    },
}

/// Verifier role for `QuorumGrant` subject and sender binding.
#[derive(Clone, Copy)]
pub enum QuorumGrantVerifierRole<'a> {
    Hub {
        authenticated_remote_device_id: &'a str,
        authenticated_remote_static_pub: &'a [u8; 32],
    },
    Edge {
        local_device_id: &'a str,
        local_static_pub: &'a [u8; 32],
        sender: EdgeGrantSender<'a>,
    },
}

/// A verified v2 quorum grant with its cryptographically verified signer set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuorumGrant {
    pub(crate) grant: QuorumGrant,
    pub(crate) signed_bytes: Vec<u8>,
    pub(crate) subject_static_pub: [u8; 32],
    pub(crate) not_before_unix: u64,
    pub(crate) not_after_unix: u64,
    pub(crate) verified_signers: BTreeSet<String>,
}

impl VerifiedQuorumGrant {
    /// Returns the verified grant.
    #[must_use]
    pub const fn grant(&self) -> &QuorumGrant {
        &self.grant
    }

    /// Returns the canonical bytes covered by grant signatures.
    #[must_use]
    pub fn signed_bytes(&self) -> &[u8] {
        &self.signed_bytes
    }

    /// Returns the decoded subject static public key.
    #[must_use]
    pub const fn subject_static_pub(&self) -> &[u8; 32] {
        &self.subject_static_pub
    }

    /// Returns the maximum tolerated `not_before` skew window start.
    #[must_use]
    pub const fn not_before_unix(&self) -> u64 {
        self.not_before_unix
    }

    /// Returns the grant expiry instant.
    #[must_use]
    pub const fn not_after_unix(&self) -> u64 {
        self.not_after_unix
    }

    /// Returns the cryptographically verified signer set.
    #[must_use]
    pub const fn verified_signers(&self) -> &BTreeSet<String> {
        &self.verified_signers
    }
}

struct ParsedGrant {
    subject_static_pub: [u8; 32],
    not_before_unix: u64,
    not_after_unix: u64,
}

fn validate_grant_structure(
    grant: &QuorumGrant,
    target_manifest: &GroupManifestV2,
    now_unix: Option<u64>,
) -> Result<ParsedGrant, CoreError> {
    grant.to_wire_bytes()?;
    if grant.v != GROUP_V2_VERSION {
        return Err(invalid("unsupported quorum grant version"));
    }
    if !is_valid_group_id(&grant.group_id) {
        return Err(invalid("malformed grant group_id"));
    }
    if !is_valid_device_id_format(&grant.subject) {
        return Err(invalid("malformed grant subject"));
    }
    let genesis_hash = decode_hash32(&grant.genesis_hash, "grant genesis_hash")?;
    let target_genesis = decode_hash32(&target_manifest.genesis_hash, "manifest genesis_hash")?;
    if grant.group_id != target_manifest.group_id || genesis_hash != target_genesis {
        return Err(CoreError::GroupUnauthorized(
            "quorum grant group binding mismatch".to_string(),
        ));
    }
    if !(1..=MAX_GROUP_V2_SEQ).contains(&grant.root_epoch) {
        return Err(invalid("grant root_epoch must be in 1..=2^53-1"));
    }
    if !grant.mode.is_grant_allowed() {
        return Err(CoreError::GroupModeDenied(
            "quorum grant mode must be spoke, observer, or operator".to_string(),
        ));
    }
    let subject_static_pub = b64url_decode_array::<32>(&grant.subject_static_pub)
        .map_err(|_| invalid("grant subject_static_pub must be 32 bytes b64url"))?;
    if !is_valid_x25519_public_key(&subject_static_pub) {
        return Err(invalid(
            "grant subject_static_pub is not a valid X25519 key",
        ));
    }
    if device_id(&subject_static_pub) != grant.subject {
        return Err(invalid("grant subject does not match subject_static_pub"));
    }
    validate_member_caps(&grant.caps, &grant.group_id)?;
    let _nonce = b64url_decode_array::<16>(&grant.nonce)
        .map_err(|_| invalid("grant nonce must be 16 bytes b64url"))?;
    let not_before_unix =
        parse_rfc3339_utc(&grant.not_before).map_err(|_| invalid("malformed grant not_before"))?;
    let not_after_unix =
        parse_rfc3339_utc(&grant.not_after).map_err(|_| invalid("malformed grant not_after"))?;
    if not_before_unix >= not_after_unix
        || not_after_unix - not_before_unix > MAX_QUORUM_GRANT_VALIDITY_SECS
    {
        return Err(invalid(
            "grant validity must satisfy not_before < not_after <= not_before + 30 days",
        ));
    }
    if let Some(now_unix) = now_unix {
        if !(not_before_unix.saturating_sub(MAX_CLOCK_SKEW_SECS) <= now_unix
            && now_unix < not_after_unix)
        {
            return Err(CoreError::GroupUnauthorized(
                "quorum grant is outside its validity window".to_string(),
            ));
        }
        let manifest_expires = parse_rfc3339_utc(&target_manifest.expires_at)
            .map_err(|_| invalid("malformed manifest expires_at"))?;
        if now_unix >= manifest_expires {
            return Err(CoreError::GroupUnauthorized(
                "target manifest has expired".to_string(),
            ));
        }
    }
    Ok(ParsedGrant {
        subject_static_pub,
        not_before_unix,
        not_after_unix,
    })
}

pub(crate) fn crl_revokes_device(active_crl: Option<&QuorumRevocationList>, id: &str) -> bool {
    active_crl.is_some_and(|crl| {
        crl.revoked_devices
            .binary_search_by(|d| d.as_str().cmp(id))
            .is_ok()
    })
}

pub(crate) fn crl_revokes_nonce(active_crl: Option<&QuorumRevocationList>, nonce: &str) -> bool {
    active_crl.is_some_and(|crl| {
        crl.revoked_nonces
            .binary_search_by(|n| n.as_str().cmp(nonce))
            .is_ok()
    })
}

pub(crate) fn surviving_grant_weight(
    verified: &VerifiedQuorumGrant,
    local_manifest: &GroupManifestV2,
    active_crl: Option<&QuorumRevocationList>,
) -> u32 {
    let mut sum = 0u32;
    for root in &local_manifest.roots {
        if verified.verified_signers.contains(&root.device_id)
            && !crl_revokes_device(active_crl, &root.device_id)
        {
            sum = sum.saturating_add(u32::from(root.votes));
        }
    }
    sum
}

fn validate_sig_entries(grant: &QuorumGrant) -> Result<Vec<(String, Vec<u8>)>, CoreError> {
    if grant.sigs.is_empty() || grant.sigs.len() > MAX_GROUP_V2_ROOTS {
        return Err(invalid("sigs must contain 1..=9 entries"));
    }
    let mut prev: Option<&str> = None;
    let mut decoded = Vec::with_capacity(grant.sigs.len());
    for share in &grant.sigs {
        if !is_valid_device_id_format(&share.device_id) {
            return Err(invalid("malformed signature device_id"));
        }
        if let Some(previous) = prev
            && share.device_id.as_str() <= previous
        {
            return Err(invalid(
                "sigs must be strictly sorted ascending by unique device_id",
            ));
        }
        prev = Some(share.device_id.as_str());
        let bytes = b64url_decode(&share.sig).map_err(|_| CoreError::InvalidSignature)?;
        if bytes.len() != HYBRID_SIG_LEN {
            return Err(CoreError::InvalidSignature);
        }
        decoded.push((share.device_id.clone(), bytes));
    }
    Ok(decoded)
}

fn root_weights(manifest: &GroupManifestV2) -> BTreeMap<&str, u32> {
    manifest
        .roots
        .iter()
        .map(|root| (root.device_id.as_str(), u32::from(root.votes)))
        .collect()
}

fn verify_two_pass(
    signed_bytes: &[u8],
    entries: &[(String, Vec<u8>, HybridSigningPublicKey)],
) -> Result<(), CoreError> {
    for (_, signature, key) in entries {
        key.verify_ed25519(signed_bytes, signature)?;
    }
    for (_, signature, key) in entries {
        key.verify_mldsa65(signed_bytes, signature)?;
    }
    Ok(())
}

fn verify_grant_signatures(
    grant: &QuorumGrant,
    target_manifest: &GroupManifestV2,
    pinned_root_pubs: &BTreeMap<String, HybridSigningPublicKey>,
    active_crl: Option<&QuorumRevocationList>,
) -> Result<BTreeSet<String>, CoreError> {
    let decoded = validate_sig_entries(grant)?;
    if grant.root_epoch > target_manifest.root_epoch {
        return Err(CoreError::GroupUnauthorized(
            "grant root_epoch is ahead of target manifest".to_string(),
        ));
    }
    let weights = root_weights(target_manifest);
    let threshold = u32::from(target_manifest.threshold);
    let current_epoch = grant.root_epoch == target_manifest.root_epoch;
    if current_epoch {
        for (id, _) in &decoded {
            if !weights.contains_key(id.as_str()) {
                return Err(CoreError::GroupUnauthorized(format!(
                    "extraneous grant signer {id}"
                )));
            }
        }
    }
    let mut surviving = Vec::new();
    let mut sum = 0u32;
    for (id, signature) in decoded {
        if !weights.contains_key(id.as_str()) {
            continue;
        }
        if crl_revokes_device(active_crl, &id) {
            continue;
        }
        let weight = weights[id.as_str()];
        sum = sum.saturating_add(weight);
        surviving.push((id, signature));
    }
    if sum < threshold {
        return Err(CoreError::GroupQuorumInsufficient {
            required: threshold,
            got: sum,
        });
    }
    let signed_bytes = quorum_grant_signed_bytes(&grant.unsigned())?;
    let mut checks = Vec::with_capacity(surviving.len());
    for (id, signature) in surviving {
        let key = pinned_root_pubs
            .get(&id)
            .ok_or_else(|| invalid("missing pinned root signing key"))?
            .clone();
        checks.push((id, signature, key));
    }
    verify_two_pass(&signed_bytes, &checks)?;
    Ok(checks.into_iter().map(|(id, _, _)| id).collect())
}

/// Verifies a v2 quorum grant against a target manifest and role binding.
#[allow(clippy::too_many_arguments)]
pub fn verify_quorum_grant(
    grant: &QuorumGrant,
    target_manifest: &GroupManifestV2,
    pinned_root_pubs: &BTreeMap<String, HybridSigningPublicKey>,
    active_crl: Option<&QuorumRevocationList>,
    role: QuorumGrantVerifierRole<'_>,
    now_unix: u64,
) -> Result<VerifiedQuorumGrant, CoreError> {
    let parsed = validate_grant_structure(grant, target_manifest, Some(now_unix))?;
    if target_manifest
        .members
        .iter()
        .any(|m| m.device_id == grant.subject)
    {
        return Err(CoreError::GroupModeDenied(
            "inline member must not present a quorum grant".to_string(),
        ));
    }
    if target_manifest
        .revoked_members
        .iter()
        .any(|id| id == &grant.subject)
        || crl_revokes_device(active_crl, &grant.subject)
    {
        return Err(CoreError::GroupMemberRevoked(grant.subject.clone()));
    }
    if crl_revokes_nonce(active_crl, &grant.nonce) {
        return Err(CoreError::GroupUnauthorized(
            "quorum grant nonce is revoked".to_string(),
        ));
    }
    match role {
        QuorumGrantVerifierRole::Hub {
            authenticated_remote_device_id,
            authenticated_remote_static_pub,
        } => {
            if grant.subject != authenticated_remote_device_id
                || !bool::from(
                    parsed
                        .subject_static_pub
                        .ct_eq(authenticated_remote_static_pub),
                )
            {
                return Err(CoreError::GroupUnauthorized(
                    "grant subject does not match authenticated hub peer".to_string(),
                ));
            }
        }
        QuorumGrantVerifierRole::Edge {
            local_device_id,
            local_static_pub,
            sender,
        } => {
            if grant.subject != local_device_id
                || !bool::from(parsed.subject_static_pub.ct_eq(local_static_pub))
            {
                return Err(CoreError::GroupUnauthorized(
                    "grant subject does not match local edge".to_string(),
                ));
            }
            validate_edge_sender(grant, target_manifest, pinned_root_pubs, active_crl, sender)?;
        }
    }
    let verified_signers =
        verify_grant_signatures(grant, target_manifest, pinned_root_pubs, active_crl)?;
    Ok(VerifiedQuorumGrant {
        grant: grant.clone(),
        signed_bytes: quorum_grant_signed_bytes(&grant.unsigned())?,
        subject_static_pub: parsed.subject_static_pub,
        not_before_unix: parsed.not_before_unix,
        not_after_unix: parsed.not_after_unix,
        verified_signers,
    })
}

fn active_member<'a>(
    manifest: &'a GroupManifestV2,
    device_id: &str,
    active_crl: Option<&QuorumRevocationList>,
) -> Option<&'a super::types::GroupMemberV2> {
    if crl_revokes_device(active_crl, device_id)
        || manifest.revoked_members.iter().any(|id| id == device_id)
    {
        return None;
    }
    manifest.members.iter().find(|m| m.device_id == device_id)
}

fn validate_edge_sender(
    grant: &QuorumGrant,
    target_manifest: &GroupManifestV2,
    pinned_root_pubs: &BTreeMap<String, HybridSigningPublicKey>,
    active_crl: Option<&QuorumRevocationList>,
    sender: EdgeGrantSender<'_>,
) -> Result<(), CoreError> {
    match sender {
        EdgeGrantSender::PinnedOnboarding => Ok(()),
        EdgeGrantSender::GroupBound {
            sender_device_id,
            sender_is_routed_mesh,
        } => {
            if crl_revokes_device(active_crl, sender_device_id) {
                return Err(CoreError::GroupMemberRevoked(sender_device_id.to_string()));
            }
            let Some(member) = active_member(target_manifest, sender_device_id, active_crl) else {
                return Err(CoreError::GroupUnauthorized(
                    "grant sender is not an active member".to_string(),
                ));
            };
            let is_root = member.mode == GroupMemberMode::Root;
            let is_routed_mesh = sender_is_routed_mesh && member.mode == GroupMemberMode::Mesh;
            if is_root || is_routed_mesh {
                Ok(())
            } else {
                Err(CoreError::GroupUnauthorized(
                    "grant sender must be an active root or routed mesh hub".to_string(),
                ))
            }
        }
        EdgeGrantSender::UnboundPaired {
            sender_device_id,
            roster,
        } => {
            if crl_revokes_device(active_crl, sender_device_id) {
                return Err(CoreError::GroupMemberRevoked(sender_device_id.to_string()));
            }
            let is_root = target_manifest
                .roots
                .iter()
                .any(|root| root.device_id == sender_device_id);
            let active = target_manifest
                .members
                .iter()
                .any(|m| m.device_id == sender_device_id && m.mode == GroupMemberMode::Root)
                && !target_manifest
                    .revoked_members
                    .iter()
                    .any(|id| id == sender_device_id);
            if !is_root || !active {
                return Err(CoreError::GroupUnauthorized(
                    "grant sender is not an active root".to_string(),
                ));
            }
            let pinned_root_pub = pinned_root_pubs.get(sender_device_id).ok_or_else(|| {
                CoreError::GroupUnauthorized("missing pinned sender root key".to_string())
            })?;
            resolve_group_peer(
                roster,
                |e| device_id(&e.static_pub) == sender_device_id,
                Some(pinned_root_pub),
            )
            .map_err(|_| {
                CoreError::GroupUnauthorized(
                    "grant sender is not an active paired root".to_string(),
                )
            })?;
            let _ = grant;
            Ok(())
        }
    }
}

/// Zero-crypto live re-check of a previously verified quorum grant.
pub fn reverify_quorum_grant_live(
    verified: &VerifiedQuorumGrant,
    local_manifest: &GroupManifestV2,
    active_crl: Option<&QuorumRevocationList>,
    now_unix: u64,
) -> Result<(), CoreError> {
    recheck_quorum_grant(verified, local_manifest, active_crl, Some(now_unix))
}

/// [`reverify_quorum_grant_live`]; without `now_unix` neither the grant nor the manifest is asked
/// whether it is still in time.
pub(crate) fn recheck_quorum_grant(
    verified: &VerifiedQuorumGrant,
    local_manifest: &GroupManifestV2,
    active_crl: Option<&QuorumRevocationList>,
    now_unix: Option<u64>,
) -> Result<(), CoreError> {
    let grant = &verified.grant;
    let local_genesis = decode_hash32(&local_manifest.genesis_hash, "manifest genesis_hash")?;
    let grant_genesis = decode_hash32(&grant.genesis_hash, "grant genesis_hash")?;
    if grant.group_id != local_manifest.group_id
        || grant.genesis_hash != local_manifest.genesis_hash
        || grant_genesis != local_genesis
    {
        return Err(CoreError::GroupUnauthorized(
            "quorum grant group binding mismatch".to_string(),
        ));
    }
    if local_manifest
        .members
        .iter()
        .any(|m| m.device_id == grant.subject)
    {
        return Err(CoreError::GroupModeDenied(
            "inline member must not present a quorum grant".to_string(),
        ));
    }
    if local_manifest
        .revoked_members
        .iter()
        .any(|id| id == &grant.subject)
        || crl_revokes_device(active_crl, &grant.subject)
    {
        return Err(CoreError::GroupMemberRevoked(grant.subject.clone()));
    }
    if crl_revokes_nonce(active_crl, &grant.nonce) {
        return Err(CoreError::GroupUnauthorized(
            "quorum grant nonce is revoked".to_string(),
        ));
    }
    if let Some(now_unix) = now_unix {
        if !(verified.not_before_unix.saturating_sub(MAX_CLOCK_SKEW_SECS) <= now_unix
            && now_unix < verified.not_after_unix)
        {
            return Err(CoreError::GroupUnauthorized(
                "quorum grant is outside its validity window".to_string(),
            ));
        }
        let manifest_expires = parse_rfc3339_utc(&local_manifest.expires_at)
            .map_err(|_| invalid("malformed manifest expires_at"))?;
        if now_unix >= manifest_expires {
            return Err(CoreError::GroupUnauthorized(
                "local manifest has expired".to_string(),
            ));
        }
    }
    if grant.root_epoch > local_manifest.root_epoch {
        return Err(CoreError::GroupUnauthorized(
            "grant root_epoch is ahead of local manifest".to_string(),
        ));
    }
    let threshold = u32::from(local_manifest.threshold);
    let sum = surviving_grant_weight(verified, local_manifest, active_crl);
    if sum < threshold {
        return Err(CoreError::GroupQuorumInsufficient {
            required: threshold,
            got: sum,
        });
    }
    Ok(())
}

/// Outcome of monotonic grant replacement evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantReplacementAction {
    Replace,
    IdempotentSync,
}

/// Evaluates Section 6.4's monotonic `(root_epoch, not_before)` replacement rule.
pub fn check_quorum_grant_replacement(
    current: Option<&VerifiedQuorumGrant>,
    incoming: &VerifiedQuorumGrant,
    local_manifest: &GroupManifestV2,
    active_crl: Option<&QuorumRevocationList>,
    now_unix: u64,
) -> Result<GrantReplacementAction, CoreError> {
    let Some(cur) = current else {
        return Ok(GrantReplacementAction::Replace);
    };
    if reverify_quorum_grant_live(cur, local_manifest, active_crl, now_unix).is_err() {
        return Ok(GrantReplacementAction::Replace);
    }
    if incoming.signed_bytes == cur.signed_bytes {
        return Ok(GrantReplacementAction::IdempotentSync);
    }
    if (incoming.grant.root_epoch, incoming.not_before_unix)
        <= (cur.grant.root_epoch, cur.not_before_unix)
    {
        return Err(CoreError::GroupSeqRollback {
            current: cur.grant.root_epoch,
            got: incoming.grant.root_epoch,
        });
    }
    Ok(GrantReplacementAction::Replace)
}

/// Recomputes `verified_signers` for a persisted grant without rejecting expired or quorum-lost
/// grants so `GroupBook` reloads safely while never trusting unverified or forged signatures.
pub(crate) fn recompute_verified_grant_on_reload(
    grant: &QuorumGrant,
    local_manifest: &GroupManifestV2,
    pinned_root_pubs: &BTreeMap<String, HybridSigningPublicKey>,
    active_crl: Option<&QuorumRevocationList>,
) -> Option<VerifiedQuorumGrant> {
    let parsed = validate_grant_structure(grant, local_manifest, None).ok()?;
    if grant.root_epoch > local_manifest.root_epoch {
        return None;
    }
    let decoded = validate_sig_entries(grant).ok()?;
    let signed_bytes = quorum_grant_signed_bytes(&grant.unsigned()).ok()?;
    let root_ids: BTreeSet<&str> = local_manifest
        .roots
        .iter()
        .map(|root| root.device_id.as_str())
        .collect();
    let current_epoch = grant.root_epoch == local_manifest.root_epoch;
    if current_epoch
        && decoded
            .iter()
            .any(|(id, _)| !root_ids.contains(id.as_str()))
    {
        return None;
    }
    let mut verified_signers = BTreeSet::new();
    for (id, signature) in decoded {
        if !root_ids.contains(id.as_str()) || crl_revokes_device(active_crl, &id) {
            continue;
        }
        let key = pinned_root_pubs.get(&id)?;
        key.verify_ed25519(&signed_bytes, &signature).ok()?;
        key.verify_mldsa65(&signed_bytes, &signature).ok()?;
        verified_signers.insert(id);
    }
    Some(VerifiedQuorumGrant {
        grant: grant.clone(),
        signed_bytes,
        subject_static_pub: parsed.subject_static_pub,
        not_before_unix: parsed.not_before_unix,
        not_after_unix: parsed.not_after_unix,
        verified_signers,
    })
}
