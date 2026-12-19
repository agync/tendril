//! Domain-separated hashes and HKDF derivations for groups v2 (`spec/groups-v2.md`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{b64url_decode_array, b64url_encode, hkdf_sha256_32, random_bytes};
use crate::error::CoreError;
use crate::grants::canonical_json;
use crate::group::{check_seq, is_valid_device_id_format, is_valid_group_id};

use super::crl::QuorumRevocationListUnsigned;
use super::grant::QuorumGrantUnsigned;
use super::types::{GenesisAnchor, GroupManifestV2Unsigned, RecoveryAnchor};

pub const GENESIS_DOMAIN: &[u8] = b"tendril-group-v2-genesis\0";
pub const QUORUM_GRANT_DOMAIN: &[u8] = b"tendril-grant-v2\0";
pub const QUORUM_CRL_DOMAIN: &[u8] = b"tendril-crl-v2\0";
pub const RECOVERY_COMMITMENT_DOMAIN: &[u8] = b"tendril-group-v2-recovery\0";
pub const GROUP_V2_MANIFEST_DOMAIN: &[u8] = b"tendril-group-v2\0";
pub const RECOVERY_EXEC_DOMAIN: &[u8] = b"tendril-group-v2-recovery-exec\0";
pub const RV_KEY_HASH_DOMAIN: &[u8] = b"tendril-group-v2-rv-id\0";
pub const EDGE_BOOTSTRAP_HASH_DOMAIN: &[u8] = b"tendril-group-v2-edge-id\0";
pub const EDGE_BOOTSTRAP_INFO_PREFIX: &[u8] = b"tendril-group-v2-edge-bootstrap\0";
pub const GROUP_EDGE_MAILBOX_INFO_PREFIX: &[u8] = b"tendril-group-v2-edge-mailbox\0";

const _: () = assert!(GENESIS_DOMAIN.len() == 25);
const _: () = assert!(QUORUM_GRANT_DOMAIN.len() == 17);
const _: () = assert!(QUORUM_CRL_DOMAIN.len() == 15);
const _: () = assert!(RECOVERY_COMMITMENT_DOMAIN.len() == 26);
const _: () = assert!(GROUP_V2_MANIFEST_DOMAIN.len() == 17);
const _: () = assert!(RECOVERY_EXEC_DOMAIN.len() == 31);
const _: () = assert!(RV_KEY_HASH_DOMAIN.len() == 23);
const _: () = assert!(EDGE_BOOTSTRAP_HASH_DOMAIN.len() == 25);
const _: () = assert!(EDGE_BOOTSTRAP_INFO_PREFIX.len() == 32);
const _: () = assert!(GROUP_EDGE_MAILBOX_INFO_PREFIX.len() == 30);

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidGroupManifest(msg.into())
}

/// Derives `SHA-256(GENESIS_DOMAIN || JCS(anchor))`.
pub fn derive_genesis_hash(anchor: &GenesisAnchor) -> Result<[u8; 32], CoreError> {
    let jcs = canonical_json(anchor)?;
    let mut hasher = Sha256::new();
    hasher.update(GENESIS_DOMAIN);
    hasher.update(jcs.as_bytes());
    Ok(hasher.finalize().into())
}

/// Derives `group_id = "grp_" || hex_lower(genesis_hash[0..8])`.
#[must_use]
pub fn group_id_from_genesis_hash(genesis_hash: &[u8; 32]) -> String {
    format!("grp_{}", hex::encode(&genesis_hash[..8]))
}

/// Derives `SHA-256(RECOVERY_COMMITMENT_DOMAIN || JCS(anchor))`.
pub fn derive_recovery_commitment(anchor: &RecoveryAnchor) -> Result<[u8; 32], CoreError> {
    let jcs = canonical_json(anchor)?;
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_COMMITMENT_DOMAIN);
    hasher.update(jcs.as_bytes());
    Ok(hasher.finalize().into())
}

/// Builds `"tendril-group-v2\0" || UTF-8(RFC8785_JCS(unsigned))`.
pub fn manifest_v2_signed_bytes(unsigned: &GroupManifestV2Unsigned) -> Result<Vec<u8>, CoreError> {
    let jcs = canonical_json(unsigned)?;
    let mut out = Vec::with_capacity(GROUP_V2_MANIFEST_DOMAIN.len() + jcs.len());
    out.extend_from_slice(GROUP_V2_MANIFEST_DOMAIN);
    out.extend_from_slice(jcs.as_bytes());
    Ok(out)
}

/// Builds `"tendril-grant-v2\0" || UTF-8(RFC8785_JCS(QuorumGrant without sigs))`.
pub fn quorum_grant_signed_bytes(unsigned: &QuorumGrantUnsigned) -> Result<Vec<u8>, CoreError> {
    let jcs = canonical_json(unsigned)?;
    let mut out = Vec::with_capacity(QUORUM_GRANT_DOMAIN.len() + jcs.len());
    out.extend_from_slice(QUORUM_GRANT_DOMAIN);
    out.extend_from_slice(jcs.as_bytes());
    Ok(out)
}

/// Builds `"tendril-crl-v2\0" || UTF-8(RFC8785_JCS(QuorumRevocationList without sigs))`.
pub fn quorum_crl_signed_bytes(
    unsigned: &QuorumRevocationListUnsigned,
) -> Result<Vec<u8>, CoreError> {
    let jcs = canonical_json(unsigned)?;
    let mut out = Vec::with_capacity(QUORUM_CRL_DOMAIN.len() + jcs.len());
    out.extend_from_slice(QUORUM_CRL_DOMAIN);
    out.extend_from_slice(jcs.as_bytes());
    Ok(out)
}

/// Computes the 32-byte epoch hash over canonical manifest signing bytes.
#[must_use]
pub fn epoch_hash_from_signed_bytes(signed_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(signed_bytes).into()
}

/// Builds `"tendril-group-v2-recovery-exec\0" || manifest_signed_bytes`.
#[must_use]
pub fn recovery_signed_bytes_from_manifest(manifest_signed_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECOVERY_EXEC_DOMAIN.len() + manifest_signed_bytes.len());
    out.extend_from_slice(RECOVERY_EXEC_DOMAIN);
    out.extend_from_slice(manifest_signed_bytes);
    out
}

/// Derives `SHA-256(RV_KEY_HASH_DOMAIN || group_id || group_rendezvous_key)`.
pub fn rendezvous_key_hash(
    group_id: &str,
    group_rendezvous_key: &[u8; 32],
) -> Result<[u8; 32], CoreError> {
    if !is_valid_group_id(group_id) {
        return Err(invalid("malformed group_id"));
    }
    let mut hasher = Sha256::new();
    hasher.update(RV_KEY_HASH_DOMAIN);
    hasher.update(group_id.as_bytes());
    hasher.update(group_rendezvous_key);
    Ok(hasher.finalize().into())
}

/// Base64url encoding of [`rendezvous_key_hash`].
pub fn rendezvous_key_hash_b64url(
    group_id: &str,
    group_rendezvous_key: &[u8; 32],
) -> Result<String, CoreError> {
    Ok(b64url_encode(&rendezvous_key_hash(
        group_id,
        group_rendezvous_key,
    )?))
}

/// Derives `SHA-256(EDGE_BOOTSTRAP_HASH_DOMAIN || group_id || edge_bootstrap)`.
pub fn edge_bootstrap_hash(
    group_id: &str,
    edge_bootstrap: &[u8; 32],
) -> Result<[u8; 32], CoreError> {
    if !is_valid_group_id(group_id) {
        return Err(invalid("malformed group_id"));
    }
    let mut hasher = Sha256::new();
    hasher.update(EDGE_BOOTSTRAP_HASH_DOMAIN);
    hasher.update(group_id.as_bytes());
    hasher.update(edge_bootstrap);
    Ok(hasher.finalize().into())
}

/// Base64url encoding of [`edge_bootstrap_hash`].
pub fn edge_bootstrap_hash_b64url(
    group_id: &str,
    edge_bootstrap: &[u8; 32],
) -> Result<String, CoreError> {
    Ok(b64url_encode(&edge_bootstrap_hash(
        group_id,
        edge_bootstrap,
    )?))
}

/// Derives `edge_bootstrap` from the group rendezvous key and genesis hash.
pub fn derive_edge_bootstrap(
    group_rendezvous_key: &[u8; 32],
    genesis_hash: &[u8; 32],
    group_id: &str,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if !is_valid_group_id(group_id) {
        return Err(invalid("malformed group_id"));
    }
    let mut info = Vec::with_capacity(EDGE_BOOTSTRAP_INFO_PREFIX.len() + group_id.len());
    info.extend_from_slice(EDGE_BOOTSTRAP_INFO_PREFIX);
    info.extend_from_slice(group_id.as_bytes());
    Ok(hkdf_sha256_32(group_rendezvous_key, genesis_hash, &info))
}

/// Derives `group_edge_mailbox` from `edge_bootstrap`, `rv_seq`, and the target member id.
pub fn derive_group_edge_mailbox_secret(
    edge_bootstrap: &[u8; 32],
    rv_seq: u64,
    member_device_id: &str,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if !is_valid_device_id_format(member_device_id) {
        return Err(invalid("malformed member_device_id"));
    }
    check_seq(rv_seq)?;
    let mut info =
        Vec::with_capacity(GROUP_EDGE_MAILBOX_INFO_PREFIX.len() + member_device_id.len());
    info.extend_from_slice(GROUP_EDGE_MAILBOX_INFO_PREFIX);
    info.extend_from_slice(member_device_id.as_bytes());
    Ok(hkdf_sha256_32(edge_bootstrap, &rv_seq.to_be_bytes(), &info))
}

/// Zeroizing edge bootstrap secret bound to the `rv_seq` it was issued for.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct V2EdgeSecrets {
    edge_bootstrap: [u8; 32],
    rv_seq: u64,
}

impl V2EdgeSecrets {
    #[must_use]
    pub const fn new(edge_bootstrap: [u8; 32], rv_seq: u64) -> Self {
        Self {
            edge_bootstrap,
            rv_seq,
        }
    }

    /// Generates a fresh CSPRNG edge bootstrap secret for `rv_seq`.
    pub fn generate(rv_seq: u64) -> Result<Self, CoreError> {
        let key = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self::new(*key, rv_seq))
    }

    #[must_use]
    pub const fn edge_bootstrap(&self) -> &[u8; 32] {
        &self.edge_bootstrap
    }

    #[must_use]
    pub const fn rv_seq(&self) -> u64 {
        self.rv_seq
    }
}

impl PartialEq for V2EdgeSecrets {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.edge_bootstrap.ct_eq(&other.edge_bootstrap)) && self.rv_seq == other.rv_seq
    }
}

impl Eq for V2EdgeSecrets {}

impl fmt::Debug for V2EdgeSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2EdgeSecrets")
            .field("edge_bootstrap", &"<redacted>")
            .field("rv_seq", &self.rv_seq)
            .finish()
    }
}

struct SecretString(Zeroizing<String>);

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|s| Self(Zeroizing::new(s)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2EdgeSecretsDe {
    edge_bootstrap: SecretString,
    rv_seq: u64,
}

#[derive(Serialize)]
struct V2EdgeSecretsSerde<'a> {
    edge_bootstrap: &'a str,
    rv_seq: u64,
}

impl Serialize for V2EdgeSecrets {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = Zeroizing::new(b64url_encode(&self.edge_bootstrap));
        V2EdgeSecretsSerde {
            edge_bootstrap: &encoded,
            rv_seq: self.rv_seq,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for V2EdgeSecrets {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = V2EdgeSecretsDe::deserialize(deserializer)?;
        let key = Zeroizing::new(
            b64url_decode_array::<32>(&repr.edge_bootstrap.0).map_err(serde::de::Error::custom)?,
        );
        Ok(Self::new(*key, repr.rv_seq))
    }
}
