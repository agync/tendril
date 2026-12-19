//! Co-signing and manifest assembly helpers for groups v2.

use crate::crypto::{HybridSigningPublicKey, SigningKeypair, b64url_decode, b64url_encode};
use crate::error::CoreError;
use crate::group::is_valid_device_id_format;

use super::crypto::{manifest_v2_signed_bytes, recovery_signed_bytes_from_manifest};
use super::types::{
    GroupManifestV2, GroupManifestV2Unsigned, GroupRecoveryV2, MAX_GROUP_V2_ROOTS,
    MAX_SIGS_PER_MANIFEST, QuorumSignature,
};

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidGroupManifest(msg.into())
}

fn sign_bytes(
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

/// Signs the canonical manifest signing bytes for one quorum share.
pub fn sign_manifest_share(
    unsigned: &GroupManifestV2Unsigned,
    device_id: &str,
    signing_key: &SigningKeypair,
) -> Result<QuorumSignature, CoreError> {
    let message = manifest_v2_signed_bytes(unsigned)?;
    sign_bytes(&message, device_id, signing_key, false)
}

/// Deterministically signs the canonical manifest signing bytes for test vectors.
pub fn sign_manifest_share_deterministic(
    unsigned: &GroupManifestV2Unsigned,
    device_id: &str,
    signing_key: &SigningKeypair,
) -> Result<QuorumSignature, CoreError> {
    let message = manifest_v2_signed_bytes(unsigned)?;
    sign_bytes(&message, device_id, signing_key, true)
}

/// Signs the domain-separated recovery signing input for one recovery share.
pub fn sign_recovery_share(
    unsigned: &GroupManifestV2Unsigned,
    device_id: &str,
    signing_key: &SigningKeypair,
) -> Result<QuorumSignature, CoreError> {
    let manifest_message = manifest_v2_signed_bytes(unsigned)?;
    let message = recovery_signed_bytes_from_manifest(&manifest_message);
    sign_bytes(&message, device_id, signing_key, false)
}

/// Deterministically signs the recovery signing input for test vectors.
pub fn sign_recovery_share_deterministic(
    unsigned: &GroupManifestV2Unsigned,
    device_id: &str,
    signing_key: &SigningKeypair,
) -> Result<QuorumSignature, CoreError> {
    let manifest_message = manifest_v2_signed_bytes(unsigned)?;
    let message = recovery_signed_bytes_from_manifest(&manifest_message);
    sign_bytes(&message, device_id, signing_key, true)
}

/// Verifies one manifest share against canonical manifest signing bytes.
pub fn verify_manifest_share(
    signed_bytes: &[u8],
    share: &QuorumSignature,
    signing_pub: &HybridSigningPublicKey,
) -> Result<(), CoreError> {
    let signature = b64url_decode(&share.sig).map_err(|_| CoreError::InvalidSignature)?;
    signing_pub.verify(signed_bytes, &signature)
}

/// Verifies one recovery share against recovery signing input bytes.
pub fn verify_recovery_share(
    recovery_signed_bytes: &[u8],
    share: &QuorumSignature,
    signing_pub: &HybridSigningPublicKey,
) -> Result<(), CoreError> {
    let signature = b64url_decode(&share.sig).map_err(|_| CoreError::InvalidSignature)?;
    signing_pub.verify(recovery_signed_bytes, &signature)
}

fn sort_shares(
    mut shares: Vec<QuorumSignature>,
    min: usize,
    max: usize,
    what: &str,
) -> Result<Vec<QuorumSignature>, CoreError> {
    if shares.len() < min || shares.len() > max {
        return Err(invalid(format!(
            "{what} must contain {min}..={max} entries"
        )));
    }
    shares.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    for share in &shares {
        if !is_valid_device_id_format(&share.device_id) {
            return Err(invalid("malformed quorum signature device_id"));
        }
    }
    for pair in shares.windows(2) {
        if pair[0].device_id == pair[1].device_id {
            return Err(invalid("duplicate quorum signer"));
        }
    }
    Ok(shares)
}

fn assemble_unsigned(
    unsigned: GroupManifestV2Unsigned,
    sigs: Vec<QuorumSignature>,
    recovery: Option<GroupRecoveryV2>,
) -> GroupManifestV2 {
    GroupManifestV2 {
        v: unsigned.v,
        group_id: unsigned.group_id,
        genesis_hash: unsigned.genesis_hash,
        name: unsigned.name,
        seq: unsigned.seq,
        root_epoch: unsigned.root_epoch,
        rv_seq: unsigned.rv_seq,
        min_wire_version: unsigned.min_wire_version,
        ts: unsigned.ts,
        expires_at: unsigned.expires_at,
        sig_scheme: unsigned.sig_scheme,
        threshold: unsigned.threshold,
        roots: unsigned.roots,
        genesis: unsigned.genesis,
        prev_epoch_hash: unsigned.prev_epoch_hash,
        root_signing_pubs: unsigned.root_signing_pubs,
        recovery_commitment: unsigned.recovery_commitment,
        recovery,
        rendezvous_key_hash: unsigned.rendezvous_key_hash,
        edge_bootstrap_hash: unsigned.edge_bootstrap_hash,
        members: unsigned.members,
        revoked_members: unsigned.revoked_members,
        sigs,
    }
}

/// Sorts shares ascending by `device_id` and assembles a non-recovery manifest.
///
/// This is a stateless combiner: it does not validate manifest semantics, anchors,
/// or signatures. Callers MUST verify the emitted manifest with
/// [`verify_group_manifest_v2`](crate::group_v2::verify_group_manifest_v2) or
/// `ingest_group_manifest_v2` before accepting or persisting it.
pub fn assemble_quorum_manifest(
    unsigned: GroupManifestV2Unsigned,
    shares: Vec<QuorumSignature>,
) -> Result<GroupManifestV2, CoreError> {
    if unsigned.recovery.is_some() {
        return Err(invalid(
            "recovery manifest requires assemble_recovery_manifest",
        ));
    }
    let sigs = sort_shares(shares, 1, MAX_SIGS_PER_MANIFEST, "sigs")?;
    let manifest = assemble_unsigned(unsigned, sigs, None);
    manifest.to_wire_bytes()?;
    Ok(manifest)
}

/// Assembles a break-glass recovery manifest from recovery and new-root shares.
///
/// This is a stateless combiner: it does not validate manifest semantics, recovery
/// commitments, or signatures. Callers MUST verify the emitted manifest with
/// [`verify_group_manifest_v2`](crate::group_v2::verify_group_manifest_v2) or
/// `ingest_group_manifest_v2` before accepting or persisting it.
pub fn assemble_recovery_manifest(
    unsigned: GroupManifestV2Unsigned,
    recovery_shares: Vec<QuorumSignature>,
    new_root_shares: Vec<QuorumSignature>,
) -> Result<GroupManifestV2, CoreError> {
    let recovery_unsigned = unsigned
        .recovery
        .clone()
        .ok_or_else(|| invalid("recovery manifest requires a recovery section"))?;
    let recovery_sigs = sort_shares(recovery_shares, 1, MAX_GROUP_V2_ROOTS, "recovery.sigs")?;
    if recovery_unsigned.signing_pubs.len() != recovery_sigs.len() {
        return Err(CoreError::GroupRecoveryInvalid(
            "recovery.signing_pubs must exactly match recovery signers".to_string(),
        ));
    }
    for share in &recovery_sigs {
        if !recovery_unsigned
            .signing_pubs
            .contains_key(&share.device_id)
        {
            return Err(CoreError::GroupRecoveryInvalid(
                "recovery.signing_pubs must exactly match recovery signers".to_string(),
            ));
        }
    }
    let sigs = sort_shares(new_root_shares, 1, MAX_GROUP_V2_ROOTS, "sigs")?;
    let recovery = GroupRecoveryV2 {
        anchor: recovery_unsigned.anchor,
        signing_pubs: recovery_unsigned.signing_pubs,
        sigs: recovery_sigs,
    };
    let manifest = assemble_unsigned(unsigned, sigs, Some(recovery));
    manifest.to_wire_bytes()?;
    Ok(manifest)
}
