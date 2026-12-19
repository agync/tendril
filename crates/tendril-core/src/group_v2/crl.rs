//! Quorum revocation lists (`v: 2`) and verification.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::crypto::{
    HYBRID_SIG_LEN, HybridSigningPublicKey, SigningKeypair, b64url_decode, b64url_decode_array,
    b64url_encode,
};
use crate::error::CoreError;
use crate::grants::MAX_CLOCK_SKEW_SECS;
use crate::group::{is_valid_device_id_format, is_valid_group_id};
use crate::identity::parse_rfc3339_utc;

use super::crypto::quorum_crl_signed_bytes;
use super::types::{
    GROUP_V2_VERSION, GroupManifestV2, MAX_GROUP_V2_ROOTS, MAX_GROUP_V2_SEQ,
    MAX_QUORUM_CRL_DEVICES, MAX_QUORUM_CRL_LEN, MAX_QUORUM_CRL_NONCES, QuorumSignature,
};

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidGroupManifest(msg.into())
}

fn decode_hash32(encoded: &str, what: &str) -> Result<[u8; 32], CoreError> {
    b64url_decode_array::<32>(encoded)
        .map_err(|_| invalid(format!("{what} must be 32 bytes b64url")))
}

/// Unsigned body of a v2 quorum revocation list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumRevocationListUnsigned {
    pub v: u8,
    pub group_id: String,
    pub genesis_hash: String,
    pub root_epoch: u64,
    pub seq: u64,
    pub revoked_devices: Vec<String>,
    pub revoked_nonces: Vec<String>,
    pub ts: String,
}

/// Signed v2 quorum revocation list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumRevocationList {
    pub v: u8,
    pub group_id: String,
    pub genesis_hash: String,
    pub root_epoch: u64,
    pub seq: u64,
    pub revoked_devices: Vec<String>,
    pub revoked_nonces: Vec<String>,
    pub ts: String,
    pub sigs: Vec<QuorumSignature>,
}

impl QuorumRevocationList {
    /// Extracts the unsigned portion of this revocation list.
    #[must_use]
    pub fn unsigned(&self) -> QuorumRevocationListUnsigned {
        QuorumRevocationListUnsigned {
            v: self.v,
            group_id: self.group_id.clone(),
            genesis_hash: self.genesis_hash.clone(),
            root_epoch: self.root_epoch,
            seq: self.seq,
            revoked_devices: self.revoked_devices.clone(),
            revoked_nonces: self.revoked_nonces.clone(),
            ts: self.ts.clone(),
        }
    }

    /// Serializes this list as compact JSON, enforcing `MAX_QUORUM_CRL_LEN`.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let bytes = serde_json::to_vec(self).map_err(|err| CoreError::Json(err.to_string()))?;
        if bytes.len() > MAX_QUORUM_CRL_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: bytes.len(),
                max: MAX_QUORUM_CRL_LEN,
            });
        }
        Ok(bytes)
    }

    /// Parses a compact list payload, checking the size limit before parsing.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > MAX_QUORUM_CRL_LEN {
            return Err(CoreError::GroupBundleTooLarge {
                len: bytes.len(),
                max: MAX_QUORUM_CRL_LEN,
            });
        }
        serde_json::from_slice(bytes)
            .map_err(|err| CoreError::InvalidGroupManifest(err.to_string()))
    }
}

fn sign_crl_bytes(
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

/// Signs the canonical CRL signing bytes for one quorum share.
pub fn sign_quorum_crl(
    unsigned: &QuorumRevocationListUnsigned,
    device_id: &str,
    signing_key: &SigningKeypair,
) -> Result<QuorumSignature, CoreError> {
    let message = quorum_crl_signed_bytes(unsigned)?;
    sign_crl_bytes(&message, device_id, signing_key, false)
}

/// Deterministically signs the canonical CRL signing bytes for test vectors.
pub fn sign_quorum_crl_deterministic(
    unsigned: &QuorumRevocationListUnsigned,
    device_id: &str,
    signing_key: &SigningKeypair,
) -> Result<QuorumSignature, CoreError> {
    let message = quorum_crl_signed_bytes(unsigned)?;
    sign_crl_bytes(&message, device_id, signing_key, true)
}

/// Sorts shares ascending by unique `device_id` and assembles a signed CRL.
pub fn assemble_quorum_crl(
    unsigned: QuorumRevocationListUnsigned,
    mut shares: Vec<QuorumSignature>,
) -> Result<QuorumRevocationList, CoreError> {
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
    let crl = QuorumRevocationList {
        v: unsigned.v,
        group_id: unsigned.group_id,
        genesis_hash: unsigned.genesis_hash,
        root_epoch: unsigned.root_epoch,
        seq: unsigned.seq,
        revoked_devices: unsigned.revoked_devices,
        revoked_nonces: unsigned.revoked_nonces,
        ts: unsigned.ts,
        sigs: shares,
    };
    crl.to_wire_bytes()?;
    Ok(crl)
}

/// A verified v2 quorum revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuorumCrl {
    pub(crate) crl: QuorumRevocationList,
    pub(crate) signed_bytes: Vec<u8>,
    pub(crate) idempotent_replay: bool,
    pub(crate) verified_signers: BTreeSet<String>,
}

impl VerifiedQuorumCrl {
    /// Returns the verified CRL.
    #[must_use]
    pub const fn crl(&self) -> &QuorumRevocationList {
        &self.crl
    }

    /// Returns the canonical bytes covered by CRL signatures.
    #[must_use]
    pub fn signed_bytes(&self) -> &[u8] {
        &self.signed_bytes
    }

    /// Reports whether this CRL exactly matched the active CRL.
    #[must_use]
    pub const fn is_idempotent_replay(&self) -> bool {
        self.idempotent_replay
    }

    /// Returns the cryptographically verified signer set.
    #[must_use]
    pub const fn verified_signers(&self) -> &BTreeSet<String> {
        &self.verified_signers
    }
}

pub(crate) fn validate_sorted_devices(list: &[String]) -> Result<(), CoreError> {
    if list.len() > MAX_QUORUM_CRL_DEVICES {
        return Err(invalid("too many revoked_devices entries"));
    }
    let mut prev: Option<&str> = None;
    for id in list {
        if !is_valid_device_id_format(id) {
            return Err(invalid("malformed revoked_devices device_id"));
        }
        if let Some(previous) = prev
            && id.as_str() <= previous
        {
            return Err(invalid(
                "revoked_devices must be strictly sorted ascending and unique",
            ));
        }
        prev = Some(id.as_str());
    }
    Ok(())
}

pub(crate) fn validate_sorted_nonces(list: &[String]) -> Result<(), CoreError> {
    if list.len() > MAX_QUORUM_CRL_NONCES {
        return Err(invalid("too many revoked_nonces entries"));
    }
    let mut prev: Option<&str> = None;
    for nonce in list {
        b64url_decode_array::<16>(nonce)
            .map_err(|_| invalid("revoked_nonces entry must be 16 bytes b64url"))?;
        if let Some(previous) = prev
            && nonce.as_str() <= previous
        {
            return Err(invalid(
                "revoked_nonces must be strictly sorted ascending and unique",
            ));
        }
        prev = Some(nonce.as_str());
    }
    Ok(())
}

fn verify_crl_signatures(
    crl: &QuorumRevocationList,
    local_manifest: &GroupManifestV2,
    pinned_root_pubs: &BTreeMap<String, HybridSigningPublicKey>,
) -> Result<BTreeSet<String>, CoreError> {
    if crl.sigs.is_empty() || crl.sigs.len() > MAX_GROUP_V2_ROOTS {
        return Err(invalid("sigs must contain 1..=9 entries"));
    }
    let root_ids: BTreeSet<&str> = local_manifest
        .roots
        .iter()
        .map(|root| root.device_id.as_str())
        .collect();
    let weights: BTreeMap<&str, u32> = local_manifest
        .roots
        .iter()
        .map(|root| (root.device_id.as_str(), u32::from(root.votes)))
        .collect();
    let mut prev: Option<&str> = None;
    let mut decoded = Vec::with_capacity(crl.sigs.len());
    let mut sum = 0u32;
    for share in &crl.sigs {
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
        if !root_ids.contains(share.device_id.as_str()) {
            return Err(CoreError::GroupUnauthorized(format!(
                "extraneous CRL signer {}",
                share.device_id
            )));
        }
        let bytes = b64url_decode(&share.sig).map_err(|_| CoreError::InvalidSignature)?;
        if bytes.len() != HYBRID_SIG_LEN {
            return Err(CoreError::InvalidSignature);
        }
        sum = sum.saturating_add(weights[share.device_id.as_str()]);
        let key = pinned_root_pubs
            .get(&share.device_id)
            .ok_or_else(|| invalid("missing pinned root signing key"))?
            .clone();
        decoded.push((share.device_id.clone(), bytes, key));
    }
    let threshold = u32::from(local_manifest.threshold);
    if sum < threshold {
        return Err(CoreError::GroupQuorumInsufficient {
            required: threshold,
            got: sum,
        });
    }
    let signed_bytes = quorum_crl_signed_bytes(&crl.unsigned())?;
    for (_, signature, key) in &decoded {
        key.verify_ed25519(&signed_bytes, signature)?;
    }
    for (_, signature, key) in &decoded {
        key.verify_mldsa65(&signed_bytes, signature)?;
    }
    Ok(decoded.into_iter().map(|(id, _, _)| id).collect())
}

/// Verifies a v2 quorum revocation list against the local manifest and active CRL.
pub fn verify_quorum_crl(
    crl: &QuorumRevocationList,
    local_manifest: &GroupManifestV2,
    pinned_root_pubs: &BTreeMap<String, HybridSigningPublicKey>,
    active_crl: Option<&QuorumRevocationList>,
    now_unix: u64,
) -> Result<VerifiedQuorumCrl, CoreError> {
    crl.to_wire_bytes()?;
    if crl.v != GROUP_V2_VERSION {
        return Err(invalid("unsupported quorum CRL version"));
    }
    if !is_valid_group_id(&crl.group_id) {
        return Err(invalid("malformed CRL group_id"));
    }
    if !(1..=MAX_GROUP_V2_SEQ).contains(&crl.seq) {
        return Err(invalid("CRL seq must be in 1..=2^53-1"));
    }
    let crl_genesis = decode_hash32(&crl.genesis_hash, "CRL genesis_hash")?;
    let local_genesis = decode_hash32(&local_manifest.genesis_hash, "manifest genesis_hash")?;
    if crl.group_id != local_manifest.group_id || crl_genesis != local_genesis {
        return Err(CoreError::GroupUnauthorized(
            "CRL does not match local group".to_string(),
        ));
    }
    validate_sorted_devices(&crl.revoked_devices)?;
    validate_sorted_nonces(&crl.revoked_nonces)?;
    let ts = parse_rfc3339_utc(&crl.ts).map_err(|_| invalid("malformed CRL ts"))?;
    if ts > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(invalid("CRL ts is in the future"));
    }
    if crl.root_epoch != local_manifest.root_epoch {
        return Err(CoreError::GroupEpochMismatch {
            expected: local_manifest.root_epoch,
            got: crl.root_epoch,
        });
    }
    let signed_bytes = quorum_crl_signed_bytes(&crl.unsigned())?;
    let mut idempotent_replay = false;
    if let Some(active) = active_crl {
        let ordering = (crl.root_epoch, crl.seq).cmp(&(active.root_epoch, active.seq));
        if ordering.is_lt() {
            return Err(CoreError::GroupSeqRollback {
                current: active.seq,
                got: crl.seq,
            });
        }
        if ordering.is_eq() {
            let active_signed = quorum_crl_signed_bytes(&active.unsigned())?;
            if active_signed != signed_bytes {
                return Err(CoreError::GroupManifestFork { seq: crl.seq });
            }
            if active.sigs == crl.sigs {
                return Ok(VerifiedQuorumCrl {
                    crl: crl.clone(),
                    signed_bytes,
                    idempotent_replay: true,
                    verified_signers: BTreeSet::new(),
                });
            }
            idempotent_replay = true;
        }
    }
    let verified_signers = verify_crl_signatures(crl, local_manifest, pinned_root_pubs)?;
    Ok(VerifiedQuorumCrl {
        crl: crl.clone(),
        signed_bytes,
        idempotent_replay,
        verified_signers,
    })
}
