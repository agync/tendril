//! Revocable public and scoped share links (`tendril://share`, ADR-0008).
//!
//! This module implements pure Sans-I/O share identifiers, HKDF subkey derivation,
//! mandatory-signed canonical [`ShareUri`] parsing/building, [`ShareTable`] host state,
//! [`ShareClaim`] wire proofs, and [`ShareAudience::Anchor`] grant verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{
    HYBRID_SIGNING_HASH_LEN, HybridSigningPublicKey, SigningKeypair, b64url_decode_array,
    b64url_encode, device_id, has_control_chars, hkdf_sha256_32, is_valid_ed25519_public_key,
    is_valid_x25519_public_key, random_bytes,
};
use crate::error::CoreError;
use crate::grants::{
    AuditEvent, Capability, Grant, canonicalize_capability_path, check_delivered_size,
    check_minted_path, parse_caps, verify_crl_signature, verify_grant_with_chain,
};
use crate::identity::{
    EndpointIdentity, MAX_HOST_ID_LEN, RotationRecord, SigningKeyPin, is_valid_host_id,
    parse_rfc3339_utc, verify_rotation_chain_pin,
};
use crate::pairing::{
    MAX_PAIRING_ENDPOINT_HINT_LEN, announce_rank, is_ipc_hint, is_v2_p2p_hint, is_v2_relay_hint,
    is_valid_pairing_endpoint_hint, qr_version_m,
};
use crate::roster::{Roster, StaticResolution, signing_keys_share_identity};
use crate::routes::MAX_ROUTE_SEQ;
use crate::v2::RendezvousMacMidstate;

type HmacSha256 = Hmac<Sha256>;

/// Canonical prefix for share identifiers (`shr_<16 lower hex>`).
pub const SHARE_ID_PREFIX: &str = "shr_";

/// Random byte length of a share identifier (`8` bytes, rendered as `16` lowercase hex chars).
pub const SHARE_ID_BYTES_LEN: usize = 8;

/// Exact ASCII byte length of a canonical share identifier (`"shr_" + 16 hex = 20`).
pub const SHARE_ID_LEN: usize = 20;

/// Byte length of the bearer secret `sk` carried inside a share URI.
pub const SHARE_SECRET_LEN: usize = 32;

/// Maximum number of active share entries stored in a host [`ShareTable`].
pub const MAX_ACTIVE_SHARES: usize = 64;

/// Maximum number of claimed devices permitted on a `Claim` share (`1..=16`).
pub const MAX_SHARE_CLAIM_DEVICES: u8 = 16;

/// Default per-share concurrent guest session cap.
pub const MAX_SHARE_CONCURRENT_DEFAULT: u16 = 8;

/// Hard ceiling on per-share concurrent guest sessions (`1..=32`).
pub const MAX_SHARE_CONCURRENT_CEIL: u16 = 32;

/// Maximum byte length of an extracted `tendril://share?...` URI (`1,024` B).
pub const MAX_SHARE_URI_LEN: usize = 1_024;

/// Soft QR Version 21 ECC-M byte target for an encoded share URI (`711` B).
pub const SHARE_URI_QR_SOFT_LEN: usize = 711;

/// Maximum byte length of raw wrapper input before `#` extraction (`2,048` B).
pub const MAX_SHARE_URI_WRAPPER_LEN: usize = 2_048;

/// Maximum number of endpoint hints carried in a share URI.
pub const MAX_SHARE_URI_HINTS: usize = 6;

/// Maximum UTF-8 byte length of a share label, URI `host`, or `ShareClaim.name`.
pub const MAX_SHARE_LABEL_LEN: usize = 64;

/// Maximum number of active dedicated per-share P2P listeners before `GuestShared` fallback.
pub const MAX_DEDICATED_SHARE_P2P: usize = 8;

/// Clock-skew grace window added to a share URI's `exp` before refusing to dial (`60` s).
pub const SHARE_EXPIRY_SKEW_SECS: u64 = 60;

/// Maximum Unix-seconds timestamp permitted in a share URI's `exp` parameter (`2^53 - 1`).
pub const MAX_SHARE_URI_EXP: u64 = MAX_ROUTE_SEQ;

/// HKDF-SHA256 info label for the share Wire v2 `msg1`/`msg2` rendezvous key.
pub const SHARE_RV_INFO: &[u8] = b"tendril-share-rv-v1";

/// HKDF-SHA256 info label for the share `msg3` `ShareClaim.proof` HMAC key.
pub const SHARE_CLAIM_INFO: &[u8] = b"tendril-share-claim-v1";

/// HKDF-SHA256 info label for deriving a share's `/v1/relay` Ed25519 keypair from `transport_seed`.
pub const SHARE_RELAY_INFO: &[u8] = b"tendril-share-relay-v1-ed25519";

/// HKDF-SHA256 info label for deriving a share's `iroh` P2P seed from `transport_seed`.
pub const SHARE_P2P_INFO: &[u8] = b"tendril-share-p2p-v1-ed25519";

/// 24-byte domain separator prefix for Ed25519 share URI `rs` route signatures.
pub const SHARE_ROUTES_DOMAIN: &[u8] = b"tendril-share-routes-v1\0";

/// 27-byte domain separator prefix for `ShareClaim.proof` HMAC-SHA256.
pub const SHARE_CLAIM_MAC_DOMAIN: &[u8] = b"tendril-share-claim-mac-v1\0";

/// 21-byte domain separator prefix for `ShareClaim.key_proof` hybrid signatures.
pub const SHARE_KEY_PROOF_DOMAIN: &[u8] = b"tendril-share-key-v1\0";

const B64URL_32_LEN: usize = 43;
const B64URL_64_LEN: usize = 86;

const CANONICAL_SHARE_PARAMS: [&str; 15] = [
    "v", "host", "sid", "sk", "k", "sh", "id", "seq", "aud", "sub", "rp", "ep", "exp", "rq", "rs",
];

// ---------------------------------------------------------------------------
// Serde helpers for 32-byte arrays and zeroized secrets
// ---------------------------------------------------------------------------

mod b64url_array_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::crypto::{b64url_decode_array, b64url_encode};

    pub(super) fn serialize<S: Serializer>(val: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64url_encode(val))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let raw = String::deserialize(d)?;
        b64url_decode_array::<32>(&raw).map_err(serde::de::Error::custom)
    }
}

mod b64url_zeroizing_32 {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    use crate::crypto::{b64url_decode_array, b64url_encode};

    pub(super) fn serialize<S: Serializer>(
        val: &Zeroizing<[u8; 32]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded = Zeroizing::new(b64url_encode(val.as_slice()));
        s.serialize_str(encoded.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Zeroizing<[u8; 32]>, D::Error> {
        let raw = Zeroizing::new(String::deserialize(d)?);
        b64url_decode_array::<32>(raw.as_str())
            .map(Zeroizing::new)
            .map_err(serde::de::Error::custom)
    }
}

mod b64url_opt_zeroizing_32 {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    use crate::crypto::{b64url_decode_array, b64url_encode};

    pub(super) fn serialize<S: Serializer>(
        val: &Option<Zeroizing<[u8; 32]>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(bytes) => {
                let encoded = Zeroizing::new(b64url_encode(bytes.as_slice()));
                s.serialize_some(encoded.as_str())
            }
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            Some(raw) => {
                let raw = Zeroizing::new(raw);
                b64url_decode_array::<32>(raw.as_str())
                    .map(|bytes| Some(Zeroizing::new(bytes)))
                    .map_err(serde::de::Error::custom)
            }
            None => Ok(None),
        }
    }
}

// ---------------------------------------------------------------------------
// Pure ID, HKDF, MAC, and Signature Helpers
// ---------------------------------------------------------------------------

/// Generates a fresh random share identifier (`shr_` + 16 lowercase hex chars).
pub fn generate_share_id() -> Result<String, CoreError> {
    let bytes = random_bytes::<SHARE_ID_BYTES_LEN>()?;
    Ok(format!("{SHARE_ID_PREFIX}{}", hex::encode(bytes)))
}

/// Parses and validates a canonical share identifier (`^shr_[0-9a-f]{16}$`).
pub fn parse_share_id(sid: &str) -> Result<[u8; SHARE_ID_BYTES_LEN], CoreError> {
    if sid.len() != SHARE_ID_LEN {
        return Err(CoreError::InvalidShareUri(
            "share id must be 20 characters".into(),
        ));
    }
    let Some(hex_part) = sid.strip_prefix(SHARE_ID_PREFIX) else {
        return Err(CoreError::InvalidShareUri(
            "share id must start with shr_".into(),
        ));
    };
    if !hex_part
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CoreError::InvalidShareUri(
            "share id suffix must be 16 lowercase hex characters".into(),
        ));
    }
    let mut out = [0u8; SHARE_ID_BYTES_LEN];
    hex::decode_to_slice(hex_part, &mut out)
        .map_err(|_| CoreError::InvalidShareUri("malformed share id hex".into()))?;
    Ok(out)
}

/// Derives the 32-byte Wire v2 `msg1`/`msg2` rendezvous key from `(sk, sid_bytes)`.
#[must_use]
pub fn derive_share_rendezvous_key(
    sk: &[u8; SHARE_SECRET_LEN],
    sid_bytes: &[u8; SHARE_ID_BYTES_LEN],
) -> Zeroizing<[u8; 32]> {
    hkdf_sha256_32(sk, sid_bytes, SHARE_RV_INFO)
}

/// Derives the 32-byte `ShareClaim.proof` HMAC key from `(sk, sid_bytes)`.
#[must_use]
pub fn derive_share_claim_key(
    sk: &[u8; SHARE_SECRET_LEN],
    sid_bytes: &[u8; SHARE_ID_BYTES_LEN],
) -> Zeroizing<[u8; 32]> {
    hkdf_sha256_32(sk, sid_bytes, SHARE_CLAIM_INFO)
}

/// Derives a share's isolated `/v1/relay` Ed25519 signing keypair from `(transport_seed, sid_bytes)`.
///
/// The Ed25519 verifying key bytes serve as the share URI's `rp` relay mailbox public key.
#[must_use]
pub fn derive_share_relay_keypair(
    transport_seed: &[u8; 32],
    sid_bytes: &[u8; SHARE_ID_BYTES_LEN],
) -> SigningKey {
    let seed = hkdf_sha256_32(transport_seed, sid_bytes, SHARE_RELAY_INFO);
    SigningKey::from_bytes(&seed)
}

/// Derives a share's isolated `iroh` P2P Ed25519 seed from `(transport_seed, sid_bytes)`.
#[must_use]
pub fn derive_share_p2p_seed(
    transport_seed: &[u8; 32],
    sid_bytes: &[u8; SHARE_ID_BYTES_LEN],
) -> Zeroizing<[u8; 32]> {
    hkdf_sha256_32(transport_seed, sid_bytes, SHARE_P2P_INFO)
}

/// Builds the exact input authenticated by `ShareClaim.proof`:
/// `SHARE_CLAIM_MAC_DOMAIN (27 B) || h_post_msg2 (32 B) || peer_static_pub (32 B) || sid (20 B)`.
#[must_use]
pub fn share_claim_mac_input(
    h_post_msg2: &[u8; 32],
    peer_static_pub: &[u8; 32],
    sid: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SHARE_CLAIM_MAC_DOMAIN.len() + 32 + 32 + sid.len());
    out.extend_from_slice(SHARE_CLAIM_MAC_DOMAIN);
    out.extend_from_slice(h_post_msg2);
    out.extend_from_slice(peer_static_pub);
    out.extend_from_slice(sid.as_bytes());
    out
}

/// Computes `HMAC-SHA256(claim_key, SHARE_CLAIM_MAC_DOMAIN || h_post_msg2 || peer_static_pub || sid)`.
#[must_use]
pub fn share_claim_mac(
    claim_key: &[u8; 32],
    h_post_msg2: &[u8; 32],
    peer_static_pub: &[u8; 32],
    sid: &str,
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(claim_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(SHARE_CLAIM_MAC_DOMAIN);
    mac.update(h_post_msg2);
    mac.update(peer_static_pub);
    mac.update(sid.as_bytes());
    mac.finalize().into_bytes().into()
}

/// Verifies `candidate` against [`share_claim_mac`] in constant time.
#[must_use]
pub fn verify_share_claim_mac(
    claim_key: &[u8; 32],
    h_post_msg2: &[u8; 32],
    peer_static_pub: &[u8; 32],
    sid: &str,
    candidate: &[u8; 32],
) -> bool {
    let expected = share_claim_mac(claim_key, h_post_msg2, peer_static_pub, sid);
    bool::from(expected.ct_eq(candidate))
}

/// Builds the exact payload signed by `ShareClaim.key_proof`:
/// `SHARE_KEY_PROOF_DOMAIN (21 B) || h_post_msg2 (32 B) || peer_static_pub (32 B) || sid (20 B)`.
#[must_use]
pub fn share_key_proof_bytes(
    h_post_msg2: &[u8; 32],
    peer_static_pub: &[u8; 32],
    sid: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SHARE_KEY_PROOF_DOMAIN.len() + 32 + 32 + sid.len());
    out.extend_from_slice(SHARE_KEY_PROOF_DOMAIN);
    out.extend_from_slice(h_post_msg2);
    out.extend_from_slice(peer_static_pub);
    out.extend_from_slice(sid.as_bytes());
    out
}

/// Signs a hybrid `ShareClaim.key_proof` binding `h_post_msg2`, `peer_static_pub`, and `sid`.
pub fn sign_share_key_proof(
    signing_key: &SigningKeypair,
    h_post_msg2: &[u8; 32],
    peer_static_pub: &[u8; 32],
    sid: &str,
) -> Result<Vec<u8>, CoreError> {
    signing_key.sign(&share_key_proof_bytes(h_post_msg2, peer_static_pub, sid))
}

/// Deterministically signs `ShareClaim.key_proof` for reproducible test vectors.
pub fn sign_share_key_proof_deterministic(
    signing_key: &SigningKeypair,
    h_post_msg2: &[u8; 32],
    peer_static_pub: &[u8; 32],
    sid: &str,
) -> Result<Vec<u8>, CoreError> {
    signing_key.sign_deterministic(&share_key_proof_bytes(h_post_msg2, peer_static_pub, sid))
}

/// Strictly verifies both halves of a `ShareClaim.key_proof` hybrid signature.
pub fn verify_share_key_proof(
    signing_pub: &HybridSigningPublicKey,
    h_post_msg2: &[u8; 32],
    peer_static_pub: &[u8; 32],
    sid: &str,
    sig_bytes: &[u8],
) -> Result<(), CoreError> {
    signing_pub.verify(
        &share_key_proof_bytes(h_post_msg2, peer_static_pub, sid),
        sig_bytes,
    )
}

/// Builds the Ed25519 share URI route statement input `SHARE_ROUTES_DOMAIN || uri_bytes_before_rs`.
#[must_use]
pub fn share_route_statement_input(uri_bytes_before_rs: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(SHARE_ROUTES_DOMAIN.len() + uri_bytes_before_rs.len());
    out.extend_from_slice(SHARE_ROUTES_DOMAIN);
    out.extend_from_slice(uri_bytes_before_rs.as_bytes());
    out
}

/// Signs `uri_bytes_before_rs` with the Ed25519 component of `identity`'s signing key.
#[must_use]
pub fn sign_share_route_statement(
    identity: &EndpointIdentity,
    uri_bytes_before_rs: &str,
) -> [u8; 64] {
    identity
        .signing_key()
        .ed25519_signing_key()
        .sign(&share_route_statement_input(uri_bytes_before_rs))
        .to_bytes()
}

// ---------------------------------------------------------------------------
// Capability Policy for Shares
// ---------------------------------------------------------------------------

/// Validates capabilities granted by a share link.
///
/// Rejects empty capability lists, invalid capability syntax, disallowed path escapes, and
/// administrative/meta capabilities (`session.open`, `pair.*`, `roster.*`, `group.*`,
/// `share.redeem*`).
pub fn validate_share_caps(caps: &[String]) -> Result<(), CoreError> {
    if caps.is_empty() {
        return Err(CoreError::ShareCapabilityDisallowed(
            "share capabilities cannot be empty".to_string(),
        ));
    }
    for raw in caps {
        let cap = Capability::parse(raw)?;
        check_minted_path(&cap)?;
        let disallowed = (cap.namespace == "session" && cap.verb == "open")
            || matches!(cap.namespace.as_str(), "pair" | "roster" | "group")
            || (cap.namespace == "share" && cap.verb.starts_with("redeem"));
        if disallowed {
            return Err(CoreError::ShareCapabilityDisallowed(raw.clone()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Share Audience, P2P Mode, Host Table, and Wire Claim Types
// ---------------------------------------------------------------------------

/// Host-side audience policy for a share link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ShareAudience {
    /// Any bearer of the URI secret `sk`.
    Any,
    /// Up to `max_devices` (`1..=16`) distinct devices that claim a persistent slot.
    Claim { max_devices: u8 },
    /// One specific Noise X25519 static public key.
    Device {
        #[serde(with = "b64url_array_32")]
        static_pub: [u8; 32],
    },
    /// Any device presenting a direct `share.redeem` grant signed by the anchored hybrid key hash.
    Anchor {
        #[serde(with = "b64url_array_32")]
        signing_pub_hash: [u8; HYBRID_SIGNING_HASH_LEN],
    },
}

impl ShareAudience {
    /// Canonical lowercase audience name (`any`, `claim`, `device`, `anchor`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Claim { .. } => "claim",
            Self::Device { .. } => "device",
            Self::Anchor { .. } => "anchor",
        }
    }

    /// Base64url-encoded 32-byte subject for `Device` or `Anchor`, else `None`.
    #[must_use]
    pub fn subject_b64(&self) -> Option<String> {
        match self {
            Self::Any | Self::Claim { .. } => None,
            Self::Device { static_pub } => Some(b64url_encode(static_pub)),
            Self::Anchor { signing_pub_hash } => Some(b64url_encode(signing_pub_hash)),
        }
    }

    /// Claim device limit when `Claim`, else `None`.
    #[must_use]
    pub const fn max_devices(&self) -> Option<u8> {
        match self {
            Self::Claim { max_devices } => Some(*max_devices),
            _ => None,
        }
    }

    /// Validates audience parameters (`max_devices` bounds and Curve25519 key order).
    pub fn validate(&self) -> Result<(), CoreError> {
        match self {
            Self::Any | Self::Anchor { .. } => Ok(()),
            Self::Claim { max_devices } => {
                if !(1..=MAX_SHARE_CLAIM_DEVICES).contains(max_devices) {
                    return Err(CoreError::InvalidShareUri(
                        "claim max_devices must be 1..=16".into(),
                    ));
                }
                Ok(())
            }
            Self::Device { static_pub } => {
                if !is_valid_x25519_public_key(static_pub) {
                    return Err(CoreError::InvalidShareUri(
                        "invalid or low-order device static key".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// URI-level audience parsed from a [`ShareUri`] (`max_devices` is host-side only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ShareUriAudience {
    Any,
    Claim,
    Device {
        #[serde(with = "b64url_array_32")]
        static_pub: [u8; 32],
    },
    Anchor {
        #[serde(with = "b64url_array_32")]
        signing_pub_hash: [u8; HYBRID_SIGNING_HASH_LEN],
    },
}

impl ShareUriAudience {
    /// Canonical lowercase audience name (`any`, `claim`, `device`, `anchor`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Claim => "claim",
            Self::Device { .. } => "device",
            Self::Anchor { .. } => "anchor",
        }
    }

    /// Base64url-encoded 32-byte subject for `Device` or `Anchor`, else `None`.
    #[must_use]
    pub fn subject_b64(&self) -> Option<String> {
        match self {
            Self::Any | Self::Claim => None,
            Self::Device { static_pub } => Some(b64url_encode(static_pub)),
            Self::Anchor { signing_pub_hash } => Some(b64url_encode(signing_pub_hash)),
        }
    }
}

impl From<ShareAudience> for ShareUriAudience {
    fn from(aud: ShareAudience) -> Self {
        match aud {
            ShareAudience::Any => Self::Any,
            ShareAudience::Claim { .. } => Self::Claim,
            ShareAudience::Device { static_pub } => Self::Device { static_pub },
            ShareAudience::Anchor { signing_pub_hash } => Self::Anchor { signing_pub_hash },
        }
    }
}

/// Immutable P2P transport isolation mode chosen for a share at creation time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareP2pMode {
    #[default]
    None,
    Dedicated,
    GuestShared,
}

impl ShareP2pMode {
    /// Canonical lowercase spelling (`none`, `dedicated`, `guest_shared`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Dedicated => "dedicated",
            Self::GuestShared => "guest_shared",
        }
    }
}

/// One claimed device slot recorded under a `ShareAudience::Claim` share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedShareDevice {
    pub device_id: String,
    #[serde(with = "b64url_array_32")]
    pub static_pub: [u8; 32],
    pub signing_pub: HybridSigningPublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub claimed_at: u64,
    #[serde(default)]
    pub kicked: bool,
}

/// Redacted summary of one [`ClaimedShareDevice`] for operator listing APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedShareDeviceSummary {
    pub device_id: String,
    pub name: Option<String>,
    pub claimed_at: u64,
    pub kicked: bool,
}

/// Parameters for creating a new host share in [`ShareTable::create_share`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareCreateParams {
    pub label: Option<String>,
    pub audience: ShareAudience,
    pub caps: Vec<String>,
    pub ttl_secs: Option<u64>,
    pub max_concurrent: Option<u16>,
    pub p2p_active: bool,
}

/// Host-side persisted share record holding redacted secrets and precomputed `msg1` midstate.
#[derive(Clone, Serialize)]
pub struct ShareEntry {
    pub sid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub audience: ShareAudience,
    pub caps: Vec<String>,
    pub created_at: u64,
    pub not_before: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
    pub max_concurrent: u16,
    #[serde(default)]
    pub p2p_mode: ShareP2pMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claimed_devices: Vec<ClaimedShareDevice>,
    #[serde(with = "b64url_zeroizing_32")]
    sk: Zeroizing<[u8; SHARE_SECRET_LEN]>,
    #[serde(with = "b64url_zeroizing_32")]
    transport_seed: Zeroizing<[u8; 32]>,
    #[serde(skip)]
    rv_key: Zeroizing<[u8; 32]>,
    #[serde(skip)]
    rv_midstate: RendezvousMacMidstate,
    #[serde(skip)]
    claim_key: Zeroizing<[u8; 32]>,
}

#[derive(Deserialize)]
struct StoredShareEntry {
    sid: String,
    #[serde(default)]
    label: Option<String>,
    audience: ShareAudience,
    caps: Vec<String>,
    created_at: u64,
    not_before: u64,
    #[serde(default)]
    not_after: Option<u64>,
    max_concurrent: u16,
    #[serde(default)]
    p2p_mode: ShareP2pMode,
    #[serde(default)]
    claimed_devices: Vec<ClaimedShareDevice>,
    #[serde(with = "b64url_zeroizing_32")]
    sk: Zeroizing<[u8; SHARE_SECRET_LEN]>,
    #[serde(with = "b64url_zeroizing_32")]
    transport_seed: Zeroizing<[u8; 32]>,
}

impl TryFrom<StoredShareEntry> for ShareEntry {
    type Error = CoreError;

    fn try_from(stored: StoredShareEntry) -> Result<Self, Self::Error> {
        let sid_bytes = parse_share_id(&stored.sid)?;
        if let Some(ref label) = stored.label {
            validate_share_label(label)?;
        }
        stored.audience.validate()?;
        validate_share_caps(&stored.caps)?;
        if !(1..=MAX_SHARE_CONCURRENT_CEIL).contains(&stored.max_concurrent) {
            return Err(CoreError::InvalidShareUri(
                "max_concurrent must be 1..=32".into(),
            ));
        }
        if let Some(exp) = stored.not_after
            && (!(1..=MAX_SHARE_URI_EXP).contains(&exp) || exp <= stored.not_before)
        {
            return Err(CoreError::InvalidShareUri(
                "share not_after out of range".into(),
            ));
        }
        for dev in &stored.claimed_devices {
            if !is_valid_x25519_public_key(&dev.static_pub) {
                return Err(CoreError::InvalidShareUri(
                    "invalid claimed device static key".into(),
                ));
            }
            if let Some(ref name) = dev.name {
                validate_share_label(name)?;
            }
        }
        let rv_key = derive_share_rendezvous_key(&stored.sk, &sid_bytes);
        let rv_midstate = RendezvousMacMidstate::new(&rv_key);
        let claim_key = derive_share_claim_key(&stored.sk, &sid_bytes);
        Ok(Self {
            sid: stored.sid,
            label: stored.label,
            audience: stored.audience,
            caps: stored.caps,
            created_at: stored.created_at,
            not_before: stored.not_before,
            not_after: stored.not_after,
            max_concurrent: stored.max_concurrent,
            p2p_mode: stored.p2p_mode,
            claimed_devices: stored.claimed_devices,
            sk: stored.sk,
            transport_seed: stored.transport_seed,
            rv_key,
            rv_midstate,
            claim_key,
        })
    }
}

impl<'de> Deserialize<'de> for ShareEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = StoredShareEntry::deserialize(deserializer)?;
        Self::try_from(stored).map_err(serde::de::Error::custom)
    }
}

impl fmt::Debug for ShareEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareEntry")
            .field("sid", &self.sid)
            .field("label", &self.label)
            .field("audience", &self.audience)
            .field("caps", &self.caps)
            .field("created_at", &self.created_at)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("max_concurrent", &self.max_concurrent)
            .field("p2p_mode", &self.p2p_mode)
            .field("claimed_devices", &self.claimed_devices.len())
            .field("sk", &"<redacted>")
            .field("transport_seed", &"<redacted>")
            .field("rv_key", &"<redacted>")
            .field("rv_midstate", &"<redacted>")
            .field("claim_key", &"<redacted>")
            .finish()
    }
}

impl ShareEntry {
    /// Reports whether this share is live at `now_unix` (`not_before <= now_unix < not_after`).
    #[must_use]
    pub const fn is_live_at(&self, now_unix: u64) -> bool {
        if now_unix < self.not_before {
            return false;
        }
        match self.not_after {
            Some(exp) => now_unix < exp,
            None => true,
        }
    }

    /// Returns the share's expiry Unix timestamp, if bounded.
    #[must_use]
    pub const fn expires_at(&self) -> Option<u64> {
        self.not_after
    }

    /// Returns the bearer secret `sk` for building the share URI on the host.
    #[must_use]
    pub fn sk(&self) -> &[u8; SHARE_SECRET_LEN] {
        &self.sk
    }

    /// Returns the host-private `transport_seed` for deriving isolated relay/P2P keys.
    #[must_use]
    pub fn transport_seed(&self) -> &[u8; 32] {
        &self.transport_seed
    }

    /// Returns the decoded 8-byte `sid_bytes`.
    pub fn sid_bytes(&self) -> Result<[u8; SHARE_ID_BYTES_LEN], CoreError> {
        parse_share_id(&self.sid)
    }

    /// Returns the cached Wire v2 rendezvous key `derive_share_rendezvous_key(sk, sid_bytes)`.
    #[must_use]
    pub fn rv_key(&self) -> &[u8; 32] {
        &self.rv_key
    }

    /// Returns the precomputed HMAC midstate for constant-time `msg1` scanning.
    #[must_use]
    pub const fn rv_midstate(&self) -> &RendezvousMacMidstate {
        &self.rv_midstate
    }

    /// Returns the cached `ShareClaim.proof` HMAC key `derive_share_claim_key(sk, sid_bytes)`.
    #[must_use]
    pub fn claim_key(&self) -> &[u8; 32] {
        &self.claim_key
    }

    /// Derives this share's isolated `/v1/relay` Ed25519 signing keypair.
    pub fn relay_keypair(&self) -> Result<SigningKey, CoreError> {
        let sid_bytes = self.sid_bytes()?;
        Ok(derive_share_relay_keypair(&self.transport_seed, &sid_bytes))
    }

    /// Derives this share's isolated `/v1/relay` Ed25519 public key (`rp`).
    pub fn relay_pub(&self) -> Result<[u8; 32], CoreError> {
        Ok(self.relay_keypair()?.verifying_key().to_bytes())
    }

    /// Derives this share's isolated `iroh` P2P Ed25519 seed.
    pub fn p2p_seed(&self) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        let sid_bytes = self.sid_bytes()?;
        Ok(derive_share_p2p_seed(&self.transport_seed, &sid_bytes))
    }

    /// Builds a redacted [`ShareSummary`] omitting `sk` and `transport_seed`.
    #[must_use]
    pub fn summary(&self) -> ShareSummary {
        ShareSummary {
            share_id: self.sid.clone(),
            label: self.label.clone(),
            audience: self.audience.as_str().to_string(),
            subject_b64: self.audience.subject_b64(),
            caps: self.caps.clone(),
            created_at: self.created_at,
            expires_at: self.not_after,
            max_devices: self.audience.max_devices(),
            max_concurrent: self.max_concurrent,
            p2p_mode: self.p2p_mode,
            claimed_devices: self
                .claimed_devices
                .iter()
                .map(|d| ClaimedShareDeviceSummary {
                    device_id: d.device_id.clone(),
                    name: d.name.clone(),
                    claimed_at: d.claimed_at,
                    kicked: d.kicked,
                })
                .collect(),
        }
    }
}

/// Public summary of a host share returned by listing APIs (never includes `sk` or `transport_seed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareSummary {
    pub share_id: String,
    pub label: Option<String>,
    pub audience: String,
    pub subject_b64: Option<String>,
    pub caps: Vec<String>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub max_devices: Option<u8>,
    pub max_concurrent: u16,
    pub p2p_mode: ShareP2pMode,
    pub claimed_devices: Vec<ClaimedShareDeviceSummary>,
}

/// Wire v2 `SessionHello.share_claim` redemption payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareClaim {
    pub sid: String,
    pub proof: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub signing_pub: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub key_proof: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::group::deserialize_some"
    )]
    pub anchor_grant: Option<Grant>,
}

impl ShareClaim {
    /// Validates structural syntax of `sid`, `proof`, and optional `name`.
    pub fn validate(&self) -> Result<(), CoreError> {
        parse_share_id(&self.sid)
            .map_err(|_| CoreError::InvalidInnerFramePayload("invalid share_claim sid format"))?;
        if self.proof.len() != B64URL_32_LEN
            || !self.proof.bytes().all(is_b64url_char)
            || b64url_decode_array::<32>(&self.proof).is_err()
        {
            return Err(CoreError::InvalidInnerFramePayload(
                "invalid share_claim proof encoding",
            ));
        }
        if let Some(ref name) = self.name
            && (name.is_empty() || name.len() > MAX_SHARE_LABEL_LEN || has_control_chars(name))
        {
            return Err(CoreError::InvalidInnerFramePayload(
                "share_claim name must be 1..=64 bytes without control chars",
            ));
        }
        Ok(())
    }
}

/// Authenticated share-session context stored on a responder session admitted via a share link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareSessionAuth {
    pub sid: String,
    pub peer_static_pub: [u8; 32],
    pub peer_device_id: String,
    pub peer_name: Option<String>,
    /// Peer hybrid signing key when admitted via `Claim`, else `None`.
    pub peer_signing_pub: Option<HybridSigningPublicKey>,
    /// Verified anchor signing key when admitted via `Anchor`, else `None`.
    pub anchor_signing_pub: Option<HybridSigningPublicKey>,
    /// Verified direct `share.redeem` grant when admitted via `Anchor`, else `None`.
    pub anchor_grant: Option<Grant>,
    /// Effective session expiry `min(share.not_after, anchor_grant.not_after)` when bounded.
    pub expires_at: Option<u64>,
}

/// Optional client parameters supplied to [`crate::v2::V2SessionInitiator::new_share`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareConnectOptions {
    /// Optional human-readable display name sent in `ShareClaim.name` (`1..=64` B).
    pub name: Option<String>,
    /// Request `stream/v1` upgrade capability.
    pub stream: bool,
    /// Anchor hybrid signing public key (required for `ShareUriAudience::Anchor`).
    pub anchor_signing_pub: Option<HybridSigningPublicKey>,
    /// Direct signed grant covering `share.redeem` or `share.redeem:<sid>` (required for `Anchor`).
    pub anchor_grant: Option<Grant>,
}

/// Host table of active revocable share links tracked inside [`Roster`].
#[derive(Clone, Default, Serialize)]
pub struct ShareTable {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    entries: BTreeMap<String, ShareEntry>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "b64url_opt_zeroizing_32"
    )]
    guest_p2p_seed: Option<Zeroizing<[u8; 32]>>,
}

#[derive(Deserialize)]
struct StoredShareTable {
    #[serde(default)]
    entries: BTreeMap<String, ShareEntry>,
    #[serde(default, with = "b64url_opt_zeroizing_32")]
    guest_p2p_seed: Option<Zeroizing<[u8; 32]>>,
}

impl TryFrom<StoredShareTable> for ShareTable {
    type Error = CoreError;

    fn try_from(stored: StoredShareTable) -> Result<Self, Self::Error> {
        if stored.entries.len() > MAX_ACTIVE_SHARES {
            return Err(CoreError::ShareLimitReached);
        }
        for (key, entry) in &stored.entries {
            if key != &entry.sid {
                return Err(CoreError::InvalidShareUri(
                    "share table key does not match entry sid".into(),
                ));
            }
        }
        Ok(Self {
            entries: stored.entries,
            guest_p2p_seed: stored.guest_p2p_seed,
        })
    }
}

impl<'de> Deserialize<'de> for ShareTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = StoredShareTable::deserialize(deserializer)?;
        Self::try_from(stored).map_err(serde::de::Error::custom)
    }
}

impl fmt::Debug for ShareTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareTable")
            .field("count", &self.entries.len())
            .field("sids", &self.entries.keys().collect::<Vec<_>>())
            .field(
                "guest_p2p_seed",
                &if self.guest_p2p_seed.is_some() {
                    "<redacted>"
                } else {
                    "none"
                },
            )
            .finish()
    }
}

impl ShareTable {
    /// Creates an empty share table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when the table holds neither entries nor a persisted guest P2P seed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.guest_p2p_seed.is_none()
    }

    /// Returns the number of stored share entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Looks up a share entry by `sid`.
    #[must_use]
    pub fn get(&self, sid: &str) -> Option<&ShareEntry> {
        self.entries.get(sid)
    }

    /// Iterates over all stored share entries ordered by `sid`.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &ShareEntry)> {
        self.entries.iter()
    }

    /// Iterates over stored share entries by value reference.
    pub fn values(&self) -> impl Iterator<Item = &ShareEntry> {
        self.entries.values()
    }

    /// Returns the persisted shared guest P2P seed, if present.
    #[must_use]
    pub fn guest_p2p_seed(&self) -> Option<&[u8; 32]> {
        self.guest_p2p_seed.as_deref()
    }

    /// Ensures the shared guest P2P seed exists, generating it with the OS CSPRNG if absent.
    pub fn ensure_guest_p2p_seed(&mut self) -> Result<&[u8; 32], CoreError> {
        if self.guest_p2p_seed.is_none() {
            let seed = Zeroizing::new(random_bytes::<32>()?);
            self.guest_p2p_seed = Some(seed);
        }
        Ok(self
            .guest_p2p_seed
            .as_deref()
            .expect("guest_p2p_seed initialized above"))
    }

    /// Clears and zeroizes `guest_p2p_seed` when no `GuestShared` share entries remain.
    pub fn clear_guest_p2p_seed_if_unused(&mut self) {
        let has_guest_shared = self
            .entries
            .values()
            .any(|e| e.p2p_mode == ShareP2pMode::GuestShared);
        if !has_guest_shared {
            self.guest_p2p_seed = None;
        }
    }

    /// Reports whether both tables make the exact same share admission and capability decisions.
    #[must_use]
    pub fn admits_as(&self, other: &Self) -> bool {
        self.entries.len() == other.entries.len()
            && self
                .entries
                .iter()
                .zip(other.entries.iter())
                .all(|((ka, a), (kb, b))| {
                    ka == kb
                        && a.sid == b.sid
                        && a.not_before == b.not_before
                        && a.not_after == b.not_after
                        && a.audience == b.audience
                        && a.caps == b.caps
                        && a.claimed_devices.len() == b.claimed_devices.len()
                        && a.claimed_devices
                            .iter()
                            .zip(b.claimed_devices.iter())
                            .all(|(da, db)| {
                                da.static_pub == db.static_pub
                                    && da.signing_pub == db.signing_pub
                                    && da.kicked == db.kicked
                            })
                })
    }

    /// Creates and stores a new share link using fresh CSPRNG `sid`, `sk`, and `transport_seed`.
    pub fn create_share(
        &mut self,
        params: ShareCreateParams,
        now_unix: u64,
    ) -> Result<&ShareEntry, CoreError> {
        let sid = generate_share_id()?;
        let sk = Zeroizing::new(random_bytes::<SHARE_SECRET_LEN>()?);
        let transport_seed = Zeroizing::new(random_bytes::<32>()?);
        self.create_share_with_secrets(sid, *sk, *transport_seed, params, now_unix)
    }

    /// Creates and stores a new share link with caller-provided deterministic secrets.
    pub fn create_share_with_secrets(
        &mut self,
        sid: String,
        sk: [u8; SHARE_SECRET_LEN],
        transport_seed: [u8; 32],
        params: ShareCreateParams,
        now_unix: u64,
    ) -> Result<&ShareEntry, CoreError> {
        let sid_bytes = parse_share_id(&sid)?;
        if let Some(ref label) = params.label {
            validate_share_label(label)?;
        }
        params.audience.validate()?;
        validate_share_caps(&params.caps)?;
        let max_concurrent = params
            .max_concurrent
            .unwrap_or(MAX_SHARE_CONCURRENT_DEFAULT);
        if !(1..=MAX_SHARE_CONCURRENT_CEIL).contains(&max_concurrent) {
            return Err(CoreError::InvalidShareUri(
                "max_concurrent must be 1..=32".into(),
            ));
        }
        let not_after = match params.ttl_secs {
            None => None,
            Some(0) => {
                return Err(CoreError::InvalidShareUri(
                    "ttl_secs must be at least 1".into(),
                ));
            }
            Some(ttl) => {
                let exp = now_unix
                    .checked_add(ttl)
                    .filter(|&e| (1..=MAX_SHARE_URI_EXP).contains(&e))
                    .ok_or_else(|| {
                        CoreError::InvalidShareUri("share expiry out of range".into())
                    })?;
                Some(exp)
            }
        };

        self.prune_expired(now_unix);
        if self.entries.contains_key(&sid) {
            return Err(CoreError::InvalidShareUri("duplicate share id".into()));
        }
        if self.entries.len() >= MAX_ACTIVE_SHARES {
            return Err(CoreError::ShareLimitReached);
        }

        let p2p_mode = if !params.p2p_active {
            ShareP2pMode::None
        } else {
            let dedicated_count = self
                .entries
                .values()
                .filter(|e| e.p2p_mode == ShareP2pMode::Dedicated && e.is_live_at(now_unix))
                .count();
            if dedicated_count < MAX_DEDICATED_SHARE_P2P {
                ShareP2pMode::Dedicated
            } else {
                self.ensure_guest_p2p_seed()?;
                ShareP2pMode::GuestShared
            }
        };

        let sk = Zeroizing::new(sk);
        let transport_seed = Zeroizing::new(transport_seed);
        let rv_key = derive_share_rendezvous_key(&sk, &sid_bytes);
        let rv_midstate = RendezvousMacMidstate::new(&rv_key);
        let claim_key = derive_share_claim_key(&sk, &sid_bytes);

        let entry = ShareEntry {
            sid: sid.clone(),
            label: params.label,
            audience: params.audience,
            caps: params.caps,
            created_at: now_unix,
            not_before: now_unix,
            not_after,
            max_concurrent,
            p2p_mode,
            claimed_devices: Vec::new(),
            sk,
            transport_seed,
            rv_key,
            rv_midstate,
            claim_key,
        };
        self.entries.insert(sid.clone(), entry);
        Ok(&self.entries[&sid])
    }

    /// Withdraws a share immediately and clears `guest_p2p_seed` if no `GuestShared` share remains.
    pub fn withdraw_share(&mut self, sid: &str) -> Result<ShareEntry, CoreError> {
        let removed = self
            .entries
            .remove(sid)
            .ok_or_else(|| CoreError::ShareNotFound(sid.to_string()))?;
        self.clear_guest_p2p_seed_if_unused();
        Ok(removed)
    }

    /// Marks `device_id` as kicked on a `Claim` share, keeping its slot counted against `max_devices`.
    pub fn kick_share_device(&mut self, sid: &str, device_id: &str) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get_mut(sid)
            .ok_or_else(|| CoreError::ShareNotFound(sid.to_string()))?;
        let Some(dev) = entry
            .claimed_devices
            .iter_mut()
            .find(|d| d.device_id == device_id)
        else {
            return Err(CoreError::PeerNotFound(device_id.to_string()));
        };
        dev.kicked = true;
        Ok(())
    }

    /// Atomically records (or idempotently verifies) a claimed device slot on a `Claim` share.
    ///
    /// Checks kicked entries FIRST so a kicked device or signing key can never reclaim a slot,
    /// verifies `signing_pub` equality on reconnect, rejects signing-key collisions across
    /// distinct devices, and counts kicked slots against `max_devices`.
    pub fn record_claimed_device(
        &mut self,
        sid: &str,
        device: ClaimedShareDevice,
    ) -> Result<(), CoreError> {
        let entry = self
            .entries
            .get_mut(sid)
            .ok_or_else(|| CoreError::ShareNotFound(sid.to_string()))?;
        let ShareAudience::Claim { max_devices } = entry.audience else {
            return Err(CoreError::ProtocolViolation(
                "share does not use claim audience",
            ));
        };
        if !is_valid_x25519_public_key(&device.static_pub) {
            return Err(CoreError::ProtocolViolation(
                "invalid claimed device static key",
            ));
        }
        if let Some(ref name) = device.name {
            validate_share_label(name)
                .map_err(|_| CoreError::ProtocolViolation("invalid claimed device name"))?;
        }

        // Kicked check FIRST across static_pub, device_id, and signing key identity.
        let is_kicked = entry.claimed_devices.iter().any(|d| {
            d.kicked
                && (d.static_pub == device.static_pub
                    || d.device_id == device.device_id
                    || signing_keys_share_identity(&d.signing_pub, &device.signing_pub))
        });
        if is_kicked {
            return Err(CoreError::ShareDeviceKicked);
        }

        // Existing non-kicked match by static key: idempotent only if signing_pub matches.
        if let Some(existing) = entry
            .claimed_devices
            .iter()
            .find(|d| d.static_pub == device.static_pub)
        {
            if existing.signing_pub != device.signing_pub {
                return Err(CoreError::ProtocolViolation(
                    "claimed share device signing_pub mismatch",
                ));
            }
            return Ok(());
        }

        // Reject signing-key reuse across distinct devices on the same share.
        let signing_collides = entry
            .claimed_devices
            .iter()
            .any(|d| signing_keys_share_identity(&d.signing_pub, &device.signing_pub));
        if signing_collides {
            return Err(CoreError::ProtocolViolation(
                "share claim signing key already bound to another device",
            ));
        }

        // Kicked slots remain in `claimed_devices` and stay counted against `max_devices`.
        if entry.claimed_devices.len() >= usize::from(max_devices) {
            return Err(CoreError::ShareClaimLimitReached);
        }
        entry.claimed_devices.push(device);
        Ok(())
    }

    /// Removes all shares whose `not_after <= now_unix` and clears unused `guest_p2p_seed`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| entry.not_after.is_none_or(|exp| now_unix < exp));
        let removed = before - self.entries.len();
        if removed > 0 {
            self.clear_guest_p2p_seed_if_unused();
        }
        removed
    }

    /// Returns redacted summaries of all stored shares ordered by `sid`.
    #[must_use]
    pub fn list_summaries(&self) -> Vec<ShareSummary> {
        self.entries.values().map(ShareEntry::summary).collect()
    }

    /// Returns redacted summaries of shares live at `now_unix`, ordered by `sid`.
    #[must_use]
    pub fn list_live_summaries(&self, now_unix: u64) -> Vec<ShareSummary> {
        self.entries
            .values()
            .filter(|e| e.is_live_at(now_unix))
            .map(ShareEntry::summary)
            .collect()
    }

    /// Authorizes `requested_cap` against share `sid`'s capabilities at `now_unix`.
    pub fn authorize(
        &self,
        sid: &str,
        subject: &str,
        requested_cap: &str,
        now_unix: u64,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.authorize_inner(sid, subject, requested_cap, None, now_unix)
    }

    /// Authorizes path-scoped `action` on `raw_path` after strict canonicalization.
    pub fn authorize_path(
        &self,
        sid: &str,
        subject: &str,
        action: &str,
        raw_path: &str,
        now_unix: u64,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.authorize_inner(sid, subject, action, Some(raw_path), now_unix)
    }

    fn authorize_inner(
        &self,
        sid: &str,
        subject: &str,
        action_or_cap: &str,
        raw_path: Option<&str>,
        now_unix: u64,
    ) -> (Result<(), CoreError>, AuditEvent) {
        let audit_cap = match raw_path {
            Some(path) => format!("{action_or_cap}:{path}"),
            None => action_or_cap.to_string(),
        };
        let deny = |err: CoreError, cap_label: String| -> (Result<(), CoreError>, AuditEvent) {
            (
                Err(err.clone()),
                AuditEvent {
                    ts: now_unix,
                    subject: subject.to_string(),
                    cap: cap_label,
                    grant_nonce: Some(sid.to_string()),
                    allow: false,
                    reason: err.to_string(),
                },
            )
        };

        let Some(entry) = self.entries.get(sid) else {
            return deny(CoreError::ShareNotFound(sid.to_string()), audit_cap);
        };
        if !entry.is_live_at(now_unix) {
            return deny(CoreError::ShareExpired, audit_cap);
        }
        let granted = match parse_caps(&entry.caps) {
            Ok(caps) => caps,
            Err(err) => return deny(err, audit_cap),
        };

        let (req, effective_cap_label, path_mode) = match raw_path {
            Some(path) => {
                if action_or_cap.contains(':') {
                    return deny(CoreError::InvalidCapability(audit_cap.clone()), audit_cap);
                }
                let canon = match canonicalize_capability_path(path) {
                    Ok(p) => p,
                    Err(err) => return deny(err, audit_cap),
                };
                let canonical_cap = format!("{action_or_cap}:{canon}");
                let parsed = match Capability::parse(&canonical_cap) {
                    Ok(c) => c,
                    Err(err) => return deny(err, canonical_cap),
                };
                (parsed, canonical_cap, true)
            }
            None => {
                let parsed = match Capability::parse(action_or_cap) {
                    Ok(c) => c,
                    Err(err) => return deny(err, audit_cap),
                };
                (parsed, audit_cap, false)
            }
        };

        let allowed = if path_mode {
            granted.iter().any(|c| c.covers_path(&req))
        } else {
            granted.iter().any(|c| c.covers(&req))
        };
        if allowed {
            (
                Ok(()),
                AuditEvent {
                    ts: now_unix,
                    subject: subject.to_string(),
                    cap: effective_cap_label,
                    grant_nonce: Some(sid.to_string()),
                    allow: true,
                    reason: "allowed".to_string(),
                },
            )
        } else {
            deny(
                CoreError::GrantDenied(format!(
                    "capability {effective_cap_label} not granted by share {sid}"
                )),
                effective_cap_label,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Anchor Verification and Live Share Session Admission Check
// ---------------------------------------------------------------------------

fn check_anchor_key_crl(
    roster: &Roster,
    anchor_pub: &HybridSigningPublicKey,
    subject_id: &str,
    anchor_id: &str,
    grant_nonce: &str,
) -> Result<(), CoreError> {
    if let Some(crl) = roster
        .crls()
        .filter(|list| list.v == 1 && verify_crl_signature(list, anchor_pub).is_ok())
        .max_by_key(|list| list.seq)
        && (crl
            .revoked_devices
            .iter()
            .any(|d| d == subject_id || d == anchor_id)
            || crl.revoked_nonces.iter().any(|n| n == grant_nonce))
    {
        return Err(CoreError::GrantDenied("anchor grant revoked".to_string()));
    }
    Ok(())
}

/// Verifies an `Anchor` share claim's presented hybrid signing key and direct grant.
///
/// Enforces:
/// - constant-time `SHA-256(anchor_pub) == expected_signing_pub_hash`
/// - direct grant only (`delegated_from.is_empty()`, `uses.is_none()`, `machine.is_none()`,
///   size `<= 32,768` B, valid `anchor_id = &grant.issuer`)
/// - anchor revocation check against `Revoked` `TrustAnchor`s, `Revoked` `RosterEntry`s
///   (via `signing_keys_share_identity`), and `roster.crl_revokes_widely(anchor_id)`
/// - foreign-CRL-safe CRL selection filtering `roster.crls()` by `verify_crl_signature(list, anchor_pub)`
/// - full `verify_grant_with_chain` plus capability check for `share.redeem` or `share.redeem:<sid>`.
///
/// Returns the grant's `not_after` Unix timestamp on success.
pub fn verify_anchor_share_grant(
    roster: &Roster,
    sid: &str,
    expected_signing_pub_hash: &[u8; HYBRID_SIGNING_HASH_LEN],
    anchor_pub: &HybridSigningPublicKey,
    grant: &Grant,
    peer_static_pub: &[u8; 32],
    now_unix: u64,
) -> Result<u64, CoreError> {
    if !bool::from(anchor_pub.sha256_hash().ct_eq(expected_signing_pub_hash)) {
        return Err(CoreError::HostKeyUnverified);
    }
    if !grant.delegated_from.is_empty() {
        return Err(CoreError::DelegationDenied(
            "anchor share grant must be a direct grant without delegation".to_string(),
        ));
    }
    if grant.uses.is_some() || grant.machine.is_some() {
        return Err(CoreError::GrantDenied(
            "enrollment-only fields forbidden on anchor share grant".to_string(),
        ));
    }
    check_delivered_size(grant)?;

    let anchor_id = grant.issuer.as_str();
    if anchor_id.is_empty()
        || anchor_id == "*"
        || anchor_id.len() > MAX_HOST_ID_LEN
        || has_control_chars(anchor_id)
    {
        return Err(CoreError::GrantDenied(
            "invalid anchor_id in anchor share grant".to_string(),
        ));
    }

    if roster.is_anchor_revoked(anchor_pub, anchor_id) {
        return Err(CoreError::PeerRevoked(anchor_id.to_string()));
    }

    let subject_id = device_id(peer_static_pub);
    check_anchor_key_crl(roster, anchor_pub, &subject_id, anchor_id, &grant.nonce)?;

    let matching_crl = roster
        .crls()
        .filter(|list| {
            list.v == 1
                && list.issuer == anchor_id
                && verify_crl_signature(list, anchor_pub).is_ok()
        })
        .max_by_key(|list| list.seq);

    verify_grant_with_chain(
        grant,
        &subject_id,
        anchor_id,
        now_unix,
        matching_crl,
        |id| (id == anchor_id).then(|| anchor_pub.clone()),
    )?;

    let caps = parse_caps(&grant.caps)?;
    let broad = Capability::parse("share.redeem")?;
    let scoped = Capability::parse(&format!("share.redeem:{sid}"))?;
    if !caps.iter().any(|c| c.covers(&broad) || c.covers(&scoped)) {
        return Err(CoreError::GrantDenied(format!(
            "anchor grant lacks share.redeem capability for {sid}"
        )));
    }

    parse_rfc3339_utc(&grant.not_after)
}

/// Checks whether a previously admitted share session remains admitted under `roster`.
///
/// When `now_unix` is `Some(ts)`, also enforces share TTL expiry and `Anchor` grant/CRL validity.
pub fn check_share_session_active(
    auth: &ShareSessionAuth,
    roster: &Roster,
    now_unix: Option<u64>,
) -> Result<(), CoreError> {
    let entry = roster
        .shares()
        .get(&auth.sid)
        .ok_or_else(|| CoreError::ShareNotFound(auth.sid.clone()))?;

    if let Some(now) = now_unix {
        if !entry.is_live_at(now) {
            return Err(CoreError::ShareExpired);
        }
        if auth.expires_at.is_some_and(|exp| now >= exp) {
            return Err(CoreError::ShareExpired);
        }
    }

    let peer_signing_hash = auth
        .peer_signing_pub
        .as_ref()
        .map(HybridSigningPublicKey::sha256_hash);
    if matches!(
        roster.resolve_static(&auth.peer_static_pub),
        StaticResolution::Revoked(_)
    ) || roster.revokes_device(
        &auth.peer_device_id,
        &auth.peer_static_pub,
        auth.peer_signing_pub
            .as_ref()
            .map(HybridSigningPublicKey::ed25519_bytes),
        peer_signing_hash.as_ref(),
    ) {
        return Err(CoreError::PeerRevoked(auth.peer_device_id.clone()));
    }

    match entry.audience {
        ShareAudience::Any => Ok(()),
        ShareAudience::Device { static_pub } => {
            if !bool::from(auth.peer_static_pub.ct_eq(&static_pub)) {
                return Err(CoreError::HostKeyUnverified);
            }
            Ok(())
        }
        ShareAudience::Claim { .. } => {
            let kicked = entry.claimed_devices.iter().any(|d| {
                d.kicked
                    && (d.static_pub == auth.peer_static_pub
                        || d.device_id == auth.peer_device_id
                        || auth
                            .peer_signing_pub
                            .as_ref()
                            .is_some_and(|s| signing_keys_share_identity(s, &d.signing_pub)))
            });
            if kicked {
                return Err(CoreError::ShareDeviceKicked);
            }
            let Some(existing) = entry
                .claimed_devices
                .iter()
                .find(|d| d.static_pub == auth.peer_static_pub)
            else {
                return Err(CoreError::ShareDeviceKicked);
            };
            let existing_hash = existing.signing_pub.sha256_hash();
            if roster.revokes_device(
                &auth.peer_device_id,
                &auth.peer_static_pub,
                Some(existing.signing_pub.ed25519_bytes()),
                Some(&existing_hash),
            ) {
                return Err(CoreError::PeerRevoked(auth.peer_device_id.clone()));
            }
            Ok(())
        }
        ShareAudience::Anchor { signing_pub_hash } => {
            let (Some(anchor_pub), Some(grant)) =
                (auth.anchor_signing_pub.as_ref(), auth.anchor_grant.as_ref())
            else {
                return Err(CoreError::HostKeyUnverified);
            };
            if let Some(now) = now_unix {
                verify_anchor_share_grant(
                    roster,
                    &auth.sid,
                    &signing_pub_hash,
                    anchor_pub,
                    grant,
                    &auth.peer_static_pub,
                    now,
                )?;
            } else {
                if !bool::from(anchor_pub.sha256_hash().ct_eq(&signing_pub_hash)) {
                    return Err(CoreError::HostKeyUnverified);
                }
                if roster.is_anchor_revoked(anchor_pub, &grant.issuer) {
                    return Err(CoreError::PeerRevoked(grant.issuer.clone()));
                }
                // Honor any valid anchor-signed CRL revoking the device or grant nonce even without clock.
                check_anchor_key_crl(
                    roster,
                    anchor_pub,
                    &auth.peer_device_id,
                    &grant.issuer,
                    &grant.nonce,
                )?;
                if let Some(crl) = roster
                    .crls()
                    .filter(|list| {
                        list.v == 1
                            && list.issuer == grant.issuer
                            && verify_crl_signature(list, anchor_pub).is_ok()
                    })
                    .max_by_key(|list| list.seq)
                    && (crl
                        .revoked_devices
                        .iter()
                        .any(|d| d == &auth.peer_device_id || d == &grant.issuer)
                        || crl.revoked_nonces.iter().any(|n| n == &grant.nonce))
                {
                    return Err(CoreError::GrantDenied("anchor grant revoked".to_string()));
                }
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Mandatory-Signed Canonical ShareUri Codec and Builder
// ---------------------------------------------------------------------------

/// One hint dropped while building a signed share URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareDroppedHint {
    pub hint: String,
    pub reason: String,
}

impl ShareDroppedHint {
    /// Constructs a new dropped-hint entry.
    #[must_use]
    pub fn new(hint: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            hint: hint.into(),
            reason: reason.into(),
        }
    }
}

/// Redacted JSON view of a parsed [`ShareUri`] (strictly omits `sk`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareUriRedacted {
    pub v: u8,
    pub host: String,
    pub sid: String,
    pub k: String,
    pub sh: String,
    pub id: Option<String>,
    pub seq: Option<u64>,
    pub aud: String,
    pub sub: Option<String>,
    pub rp: Option<String>,
    pub ep: Vec<String>,
    pub exp: Option<u64>,
    pub rq: u64,
    pub rs: String,
}

/// Parsed, structurally validated, mandatory-signed `tendril://share?v=1&...` URI.
///
/// The bearer secret `sk` and raw signed prefix are kept private and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct ShareUri {
    pub host_name: String,
    pub sid: String,
    sk: Zeroizing<[u8; SHARE_SECRET_LEN]>,
    pub host_static_pub: [u8; 32],
    pub host_signing_pub_hash: [u8; HYBRID_SIGNING_HASH_LEN],
    pub host_id: Option<String>,
    pub rotation_seq: Option<u64>,
    pub audience: ShareUriAudience,
    pub relay_pub: Option<[u8; 32]>,
    pub endpoints: Vec<String>,
    pub expires_at: Option<u64>,
    pub route_seq: u64,
    route_sig: [u8; 64],
    signed_prefix: Zeroizing<String>,
}

impl fmt::Debug for ShareUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareUri")
            .field("host_name", &self.host_name)
            .field("sid", &self.sid)
            .field("sk", &"<redacted>")
            .field("host_static_pub", &b64url_encode(&self.host_static_pub))
            .field(
                "host_signing_pub_hash",
                &b64url_encode(&self.host_signing_pub_hash),
            )
            .field("host_id", &self.host_id)
            .field("rotation_seq", &self.rotation_seq)
            .field("audience", &self.audience)
            .field("relay_pub", &self.relay_pub.map(|rp| b64url_encode(&rp)))
            .field("endpoints", &self.endpoints)
            .field("expires_at", &self.expires_at)
            .field("route_seq", &self.route_seq)
            .finish_non_exhaustive()
    }
}

/// A freshly built and signed share URI together with QR sizing and dropped hints.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedShareUri {
    pub share_id: String,
    pub uri: String,
    pub parsed: ShareUri,
    pub uri_len: usize,
    pub qr_version_m: u8,
    pub route_seq: u64,
    pub expires_at: Option<u64>,
    pub audience: ShareAudience,
    pub caps: Vec<String>,
    pub dropped: Vec<ShareDroppedHint>,
}

impl fmt::Debug for IssuedShareUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedShareUri")
            .field("share_id", &self.share_id)
            .field("uri", &"<redacted>")
            .field("uri_len", &self.uri_len)
            .field("qr_version_m", &self.qr_version_m)
            .field("route_seq", &self.route_seq)
            .field("expires_at", &self.expires_at)
            .field("audience", &self.audience)
            .field("caps", &self.caps)
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

impl ShareUri {
    /// Parses and validates a `tendril://share?v=1&...` URI or fragment-wrapped `http(s)://...#...`
    /// / `#tendril://share?...` input.
    ///
    /// Rejects raw inputs over `2,048` B, any wrapper prefix leaking `tendril://share` or `sk=`
    /// (raw or single-pass percent-decoded, case-insensitive), extracted URIs over `1,024` B,
    /// non-canonical parameter ordering, missing `rq`/`rs`, forbidden `/v2/relay` / `iroh://v2` /
    /// IPC hints, and invalid keys or bounds.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw.len() > MAX_SHARE_URI_WRAPPER_LEN {
            return Err(CoreError::InvalidShareUri(
                "share URI input exceeds 2048 bytes".into(),
            ));
        }
        let extracted = extract_wrapped_share_uri(raw)?;
        if extracted.len() > MAX_SHARE_URI_LEN {
            return Err(CoreError::InvalidShareUri(
                "share URI exceeds 1024 bytes".into(),
            ));
        }
        if extracted.contains('#') {
            return Err(CoreError::InvalidShareUri(
                "unexpected fragment delimiter in share URI".into(),
            ));
        }
        Self::parse_extracted(extracted)
    }

    fn parse_extracted(uri: &str) -> Result<Self, CoreError> {
        let query = uri
            .strip_prefix("tendril://share?")
            .ok_or_else(|| CoreError::InvalidShareUri("missing tendril://share? prefix".into()))?;

        let mut params: BTreeMap<&str, &str> = BTreeMap::new();
        let mut prev_idx: Option<usize> = None;
        let mut prev_key: Option<&str> = None;
        let mut last_key = "";

        for pair in query.split('&') {
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| CoreError::InvalidShareUri("malformed query pair".into()))?;
            let Some(idx) = CANONICAL_SHARE_PARAMS.iter().position(|&name| name == k) else {
                return Err(CoreError::InvalidShareUri(
                    "unknown query parameter in share URI".into(),
                ));
            };
            if let Some(prev) = prev_idx
                && idx <= prev
            {
                return Err(CoreError::InvalidShareUri(
                    "share URI parameters out of canonical order or duplicated".into(),
                ));
            }
            if k == "rs" && prev_key != Some("rq") {
                return Err(CoreError::InvalidShareUri(
                    "rq must immediately precede rs".into(),
                ));
            }
            params.insert(k, v);
            prev_idx = Some(idx);
            prev_key = Some(k);
            last_key = k;
        }

        if last_key != "rs" {
            return Err(CoreError::InvalidShareUri(
                "mandatory route signature rs must be the final parameter".into(),
            ));
        }
        let rs_raw = params
            .get("rs")
            .copied()
            .ok_or_else(|| CoreError::InvalidShareUri("missing mandatory rs parameter".into()))?;
        if rs_raw.len() != B64URL_64_LEN || !rs_raw.bytes().all(is_b64url_char) {
            return Err(CoreError::InvalidShareUri(
                "malformed route statement rs".into(),
            ));
        }
        let route_sig = b64url_decode_array::<64>(rs_raw)
            .map_err(|_| CoreError::InvalidShareUri("malformed route statement rs".into()))?;

        let suffix = format!("&rs={rs_raw}");
        let signed_prefix = uri
            .strip_suffix(&suffix)
            .ok_or_else(|| CoreError::InvalidShareUri("malformed rs suffix".into()))?;

        let rq_raw = params
            .get("rq")
            .copied()
            .ok_or_else(|| CoreError::InvalidShareUri("missing mandatory rq parameter".into()))?;
        let route_seq = parse_strict_pos_u64(rq_raw, MAX_ROUTE_SEQ, "invalid rq parameter")?;

        if params.get("v").copied() != Some("1") {
            return Err(CoreError::InvalidShareUri(
                "unsupported or missing share URI version".into(),
            ));
        }

        let host_raw = params
            .get("host")
            .copied()
            .ok_or_else(|| CoreError::InvalidShareUri("missing host parameter".into()))?;
        let host_name = pct_decode(host_raw)?;
        validate_share_label(&host_name)?;

        let sid_raw = params
            .get("sid")
            .copied()
            .ok_or_else(|| CoreError::InvalidShareUri("missing sid parameter".into()))?;
        parse_share_id(sid_raw)?;

        let sk_raw = params
            .get("sk")
            .copied()
            .ok_or_else(|| CoreError::InvalidShareUri("missing sk parameter".into()))?;
        let sk = Zeroizing::new(decode_b64url_32(sk_raw, "invalid sk parameter")?);

        let k_raw = params
            .get("k")
            .copied()
            .ok_or_else(|| CoreError::InvalidShareUri("missing host static key k".into()))?;
        let host_static_pub = decode_b64url_32(k_raw, "invalid host static key k")?;
        if !is_valid_x25519_public_key(&host_static_pub) {
            return Err(CoreError::InvalidShareUri(
                "invalid or low-order host static key k".into(),
            ));
        }

        let sh_raw = params
            .get("sh")
            .copied()
            .ok_or_else(|| CoreError::InvalidShareUri("missing host signing hash sh".into()))?;
        let host_signing_pub_hash = decode_b64url_32(sh_raw, "invalid host signing hash sh")?;

        let host_id = match params.get("id").copied() {
            None => None,
            Some(id_raw) => {
                let decoded = pct_decode(id_raw)?;
                if !is_valid_host_id(&decoded) {
                    return Err(CoreError::InvalidShareUri("invalid id parameter".into()));
                }
                Some(decoded)
            }
        };

        let rotation_seq = match params.get("seq").copied() {
            None => None,
            Some(seq_raw) => Some(parse_strict_u64(seq_raw, "invalid seq parameter")?),
        };

        let aud_raw = params.get("aud").copied();
        let sub_raw = params.get("sub").copied();
        let audience = match aud_raw {
            None | Some("any") => {
                if sub_raw.is_some() {
                    return Err(CoreError::InvalidShareUri(
                        "sub is forbidden for any audience".into(),
                    ));
                }
                ShareUriAudience::Any
            }
            Some("claim") => {
                if sub_raw.is_some() {
                    return Err(CoreError::InvalidShareUri(
                        "sub is forbidden for claim audience".into(),
                    ));
                }
                ShareUriAudience::Claim
            }
            Some("device") => {
                let raw = sub_raw.ok_or_else(|| {
                    CoreError::InvalidShareUri("device audience requires sub parameter".into())
                })?;
                let static_pub = decode_b64url_32(raw, "invalid device sub parameter")?;
                if !is_valid_x25519_public_key(&static_pub) {
                    return Err(CoreError::InvalidShareUri(
                        "invalid or low-order device sub static key".into(),
                    ));
                }
                ShareUriAudience::Device { static_pub }
            }
            Some("anchor") => {
                let raw = sub_raw.ok_or_else(|| {
                    CoreError::InvalidShareUri("anchor audience requires sub parameter".into())
                })?;
                let signing_pub_hash = decode_b64url_32(raw, "invalid anchor sub parameter")?;
                ShareUriAudience::Anchor { signing_pub_hash }
            }
            Some(_) => {
                return Err(CoreError::InvalidShareUri("unknown aud parameter".into()));
            }
        };

        let relay_pub = match params.get("rp").copied() {
            None => None,
            Some(rp_raw) => {
                let rp = decode_b64url_32(rp_raw, "invalid rp parameter")?;
                if !is_valid_ed25519_public_key(&rp) {
                    return Err(CoreError::InvalidShareUri("invalid rp parameter".into()));
                }
                Some(rp)
            }
        };

        let endpoints = match params.get("ep").copied() {
            None => Vec::new(),
            Some("") => {
                return Err(CoreError::InvalidShareUri(
                    "empty ep parameter must be omitted".into(),
                ));
            }
            Some(ep_raw) => {
                let mut list = Vec::new();
                for part in ep_raw.split(',') {
                    if list.len() == MAX_SHARE_URI_HINTS {
                        return Err(CoreError::InvalidShareUri(
                            "too many endpoints in ep list".into(),
                        ));
                    }
                    let dec = pct_decode(part)?;
                    if dec.is_empty()
                        || dec.len() > MAX_PAIRING_ENDPOINT_HINT_LEN
                        || dec.contains('#')
                        || has_control_chars(&dec)
                        || !is_valid_share_endpoint_hint(&dec)
                    {
                        return Err(CoreError::InvalidShareUri(
                            "invalid endpoint in ep list".into(),
                        ));
                    }
                    list.push(dec);
                }
                list
            }
        };

        if endpoints.iter().any(|e| needs_share_relay_pub(e)) != relay_pub.is_some() {
            return Err(CoreError::InvalidShareUri(
                "rp must be present iff a /v1/relay hint is present".into(),
            ));
        }

        let expires_at = match params.get("exp").copied() {
            None => None,
            Some(exp_raw) => Some(parse_strict_pos_u64(
                exp_raw,
                MAX_SHARE_URI_EXP,
                "invalid exp parameter",
            )?),
        };

        Ok(Self {
            host_name,
            sid: sid_raw.to_owned(),
            sk,
            host_static_pub,
            host_signing_pub_hash,
            host_id,
            rotation_seq,
            audience,
            relay_pub,
            endpoints,
            expires_at,
            route_seq,
            route_sig,
            signed_prefix: Zeroizing::new(signed_prefix.to_owned()),
        })
    }

    fn same_fields(&self, other: &Self) -> bool {
        self.host_name == other.host_name
            && self.sid == other.sid
            && *self.sk == *other.sk
            && self.host_static_pub == other.host_static_pub
            && self.host_signing_pub_hash == other.host_signing_pub_hash
            && self.host_id == other.host_id
            && self.rotation_seq == other.rotation_seq
            && self.audience == other.audience
            && self.relay_pub == other.relay_pub
            && self.endpoints == other.endpoints
            && self.expires_at == other.expires_at
            && self.route_seq == other.route_seq
    }

    /// Returns the 32-byte bearer secret `sk`.
    #[must_use]
    pub fn sk(&self) -> &[u8; SHARE_SECRET_LEN] {
        &self.sk
    }

    /// Returns the 8-byte decoded `sid_bytes`.
    pub fn sid_bytes(&self) -> Result<[u8; SHARE_ID_BYTES_LEN], CoreError> {
        parse_share_id(&self.sid)
    }

    /// Returns the 64-byte Ed25519 route signature `rs`.
    #[must_use]
    pub const fn route_sig(&self) -> &[u8; 64] {
        &self.route_sig
    }

    /// Returns the exact URI prefix signed by `rs` (contains `sk`; never log).
    #[must_use]
    pub fn signed_prefix(&self) -> &str {
        self.signed_prefix.as_str()
    }

    /// Re-emits the exact signed `tendril://share?...&rs=...` URI string.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{}&rs={}",
            self.signed_prefix.as_str(),
            b64url_encode(&self.route_sig)
        )
    }

    /// Returns `true` when `exp` is present and `now_unix > exp + 60 s`.
    #[must_use]
    pub const fn is_expired_for_dial(&self, now_unix: u64) -> bool {
        match self.expires_at {
            Some(exp) => now_unix > exp.saturating_add(SHARE_EXPIRY_SKEW_SECS),
            None => false,
        }
    }

    /// Fails with [`CoreError::ShareExpired`] when `now_unix > exp + 60 s`.
    pub const fn check_not_expired_for_dial(&self, now_unix: u64) -> Result<(), CoreError> {
        if self.is_expired_for_dial(now_unix) {
            return Err(CoreError::ShareExpired);
        }
        Ok(())
    }

    /// Verifies `HostHello` identity and optional dual-signed rotation chain against this URI's
    /// `(k, sh, id, seq)` pin, then strictly verifies `rs` under the chain-anchored issuance
    /// Ed25519 signing key.
    ///
    /// Returns the final verified host rotation sequence on success.
    pub fn verify_route_statement_with_chain(
        &self,
        host_id: &str,
        remote_static: &[u8; 32],
        host_signing_pub: &HybridSigningPublicKey,
        rotation: &[RotationRecord],
    ) -> Result<u64, CoreError> {
        let reparsed = Self::parse_extracted(&self.encode())?;
        if !reparsed.same_fields(self) {
            return Err(CoreError::InvalidShareUri(
                "signed share URI fields were modified".into(),
            ));
        }
        if let Some(ref expected_id) = reparsed.host_id
            && expected_id != host_id
        {
            return Err(CoreError::HostKeyUnverified);
        }

        let pin = SigningKeyPin::Hash(reparsed.host_signing_pub_hash);
        let pinned_seq = reparsed.rotation_seq.unwrap_or(0);
        let unrotated = bool::from(remote_static.ct_eq(&reparsed.host_static_pub))
            && pin.matches(host_signing_pub);

        let (final_seq, issuance_ed25519) = if unrotated {
            let seq = if rotation.is_empty() {
                pinned_seq
            } else {
                let anchor_seq = if pinned_seq == 0 && rotation[0].seq == 1 {
                    rotation.last().map_or(0, |r| r.seq)
                } else {
                    pinned_seq
                };
                match verify_rotation_chain_pin(
                    &pin,
                    &reparsed.host_static_pub,
                    anchor_seq,
                    rotation,
                    remote_static,
                    host_signing_pub,
                ) {
                    Ok(seq) => seq,
                    Err(err @ CoreError::RotationForkDetected { .. }) => return Err(err),
                    Err(_) => return Err(CoreError::HostKeyUnverified),
                }
            };
            (seq, *host_signing_pub.ed25519_bytes())
        } else {
            let seq = match verify_rotation_chain_pin(
                &pin,
                &reparsed.host_static_pub,
                pinned_seq,
                rotation,
                remote_static,
                host_signing_pub,
            ) {
                Ok(seq) => seq,
                Err(err @ CoreError::RotationForkDetected { .. }) => return Err(err),
                Err(_) => return Err(CoreError::HostKeyUnverified),
            };
            // Anchor `rs` verification to the chain record whose `prev_signing_pub` hashes to `sh`.
            let issuance_key = rotation
                .iter()
                .find_map(|rec| {
                    let prev = HybridSigningPublicKey::from_b64url(&rec.prev_signing_pub).ok()?;
                    pin.matches(&prev).then_some(prev)
                })
                .ok_or(CoreError::HostKeyUnverified)?;
            (seq, *issuance_key.ed25519_bytes())
        };

        let vk = VerifyingKey::from_bytes(&issuance_ed25519).map_err(|_| {
            CoreError::InvalidShareUri("share route statement rs does not verify".into())
        })?;
        let sig = Ed25519Signature::from_bytes(&self.route_sig);
        vk.verify_strict(
            &share_route_statement_input(self.signed_prefix.as_str()),
            &sig,
        )
        .map_err(|_| {
            CoreError::InvalidShareUri("share route statement rs does not verify".into())
        })?;

        Ok(final_seq)
    }

    /// Builds a redacted [`ShareUriRedacted`] omitting `sk`.
    #[must_use]
    pub fn to_redacted(&self) -> ShareUriRedacted {
        ShareUriRedacted {
            v: 1,
            host: self.host_name.clone(),
            sid: self.sid.clone(),
            k: b64url_encode(&self.host_static_pub),
            sh: b64url_encode(&self.host_signing_pub_hash),
            id: self.host_id.clone(),
            seq: self.rotation_seq,
            aud: self.audience.as_str().to_string(),
            sub: self.audience.subject_b64(),
            rp: self.relay_pub.map(|rp| b64url_encode(&rp)),
            ep: self.endpoints.clone(),
            exp: self.expires_at,
            rq: self.route_seq,
            rs: b64url_encode(&self.route_sig),
        }
    }

    /// Serializes the redacted URI view to compact JSON, strictly omitting `sk`.
    pub fn to_redacted_json(&self) -> Result<String, CoreError> {
        serde_json::to_string(&self.to_redacted()).map_err(|err| CoreError::Json(err.to_string()))
    }
}

/// Validates an endpoint hint for inclusion in a `tendril://share` URI.
///
/// Rejects `/v2/relay`, `iroh://v2`, `local:`, `unix://`, and any hint rejected by
/// [`is_valid_pairing_endpoint_hint`].
#[must_use]
pub fn is_valid_share_endpoint_hint(ep: &str) -> bool {
    if ep.is_empty()
        || ep.len() > MAX_PAIRING_ENDPOINT_HINT_LEN
        || ep.contains('#')
        || has_control_chars(ep)
    {
        return false;
    }
    if is_ipc_hint(ep) || is_v2_relay_hint(ep) || is_v2_p2p_hint(ep) {
        return false;
    }
    is_valid_pairing_endpoint_hint(ep)
}

/// Builds, trims to `<= 1,024` B, and signs a canonical `tendril://share` URI for `entry`.
///
/// Hints are filtered, deduplicated, ranked by provider preference, capped at `6`, and trimmed
/// from lowest rank to fit `1,024` B. When the last `/v1/relay` hint is dropped, `rp` is dropped
/// as well before re-signing `rs`. If the caller supplied at least one hint and zero hints
/// survive filtering/trimming, this fails closed with [`CoreError::InvalidShareUri`].
pub fn build_signed_share_uri(
    identity: &EndpointIdentity,
    entry: &ShareEntry,
    host_name: &str,
    endpoints: &[String],
    route_seq: u64,
) -> Result<IssuedShareUri, CoreError> {
    validate_share_label(host_name)?;
    if !(1..=MAX_ROUTE_SEQ).contains(&route_seq) {
        return Err(CoreError::InvalidShareUri(
            "route_seq must be 1..=2^53 - 1".into(),
        ));
    }
    parse_share_id(&entry.sid)?;
    entry.audience.validate()?;
    if let Some(exp) = entry.not_after
        && !(1..=MAX_SHARE_URI_EXP).contains(&exp)
    {
        return Err(CoreError::InvalidShareUri("invalid exp parameter".into()));
    }
    let host_id = Some(identity.host_id().to_owned()).filter(|id| !id.is_empty());
    if let Some(ref id) = host_id
        && !is_valid_host_id(id)
    {
        return Err(CoreError::InvalidShareUri("invalid host_id".into()));
    }

    let mut dropped = Vec::new();
    let mut seen = BTreeSet::new();
    let mut valid_indexed: Vec<(usize, String)> = Vec::new();
    for (idx, hint) in endpoints.iter().enumerate() {
        if is_ipc_hint(hint) {
            dropped.push(ShareDroppedHint::new(hint.clone(), "ipc_not_advertised"));
        } else if !is_valid_share_endpoint_hint(hint) {
            dropped.push(ShareDroppedHint::new(hint.clone(), "invalid"));
        } else if !seen.insert(hint.as_str()) {
            dropped.push(ShareDroppedHint::new(hint.clone(), "duplicate"));
        } else {
            valid_indexed.push((idx, hint.clone()));
        }
    }

    valid_indexed.sort_by_key(|(idx, hint)| (announce_rank(hint), *idx));
    let mut hints = Vec::new();
    for (_, hint) in valid_indexed {
        if hints.len() >= MAX_SHARE_URI_HINTS {
            dropped.push(ShareDroppedHint::new(hint, "count_cap"));
        } else {
            hints.push(hint);
        }
    }

    let share_rp = entry.relay_pub()?;
    let rotation_seq = (identity.rotation_seq() > 0).then_some(identity.rotation_seq());
    let uri_audience = ShareUriAudience::from(entry.audience);

    let encode_prefix = |current_hints: &[String]| -> String {
        let rp = current_hints
            .iter()
            .any(|h| needs_share_relay_pub(h))
            .then_some(share_rp);
        let mut out = format!(
            "tendril://share?v=1&host={}&sid={}&sk={}&k={}&sh={}",
            pct_encode(host_name),
            entry.sid,
            b64url_encode(entry.sk()),
            b64url_encode(identity.static_key().public_bytes()),
            b64url_encode(&identity.signing_key().signing_pub_hash()),
        );
        if let Some(ref id) = host_id {
            out.push_str("&id=");
            out.push_str(&pct_encode(id));
        }
        if let Some(seq) = rotation_seq {
            out.push_str(&format!("&seq={seq}"));
        }
        match uri_audience {
            ShareUriAudience::Any => {}
            ShareUriAudience::Claim => {
                out.push_str("&aud=claim");
            }
            ShareUriAudience::Device { static_pub } => {
                out.push_str("&aud=device&sub=");
                out.push_str(&b64url_encode(&static_pub));
            }
            ShareUriAudience::Anchor { signing_pub_hash } => {
                out.push_str("&aud=anchor&sub=");
                out.push_str(&b64url_encode(&signing_pub_hash));
            }
        }
        if let Some(rp_bytes) = rp {
            out.push_str("&rp=");
            out.push_str(&b64url_encode(&rp_bytes));
        }
        if !current_hints.is_empty() {
            let joined = current_hints
                .iter()
                .map(|h| pct_encode(h))
                .collect::<Vec<_>>()
                .join(",");
            out.push_str("&ep=");
            out.push_str(&joined);
        }
        if let Some(exp) = entry.not_after {
            out.push_str(&format!("&exp={exp}"));
        }
        out.push_str(&format!("&rq={route_seq}"));
        out
    };

    let prefix = loop {
        let candidate = encode_prefix(&hints);
        let total_len = candidate.len() + "&rs=".len() + B64URL_64_LEN;
        if total_len <= MAX_SHARE_URI_LEN {
            break candidate;
        }
        let Some(popped) = hints.pop() else {
            return Err(CoreError::InvalidShareUri(
                "share URI exceeds 1024 bytes".into(),
            ));
        };
        dropped.push(ShareDroppedHint::new(popped, "size_cap"));
    };

    if !endpoints.is_empty() && hints.is_empty() {
        return Err(CoreError::InvalidShareUri(
            "no endpoint hints survived share URI filtering and size trimming".into(),
        ));
    }

    let sig = sign_share_route_statement(identity, &prefix);
    let uri = format!("{prefix}&rs={}", b64url_encode(&sig));
    let parsed = ShareUri::parse(&uri)?;
    let uri_len = uri.len();

    Ok(IssuedShareUri {
        share_id: entry.sid.clone(),
        uri,
        parsed,
        uri_len,
        qr_version_m: qr_version_m(uri_len),
        route_seq,
        expires_at: entry.not_after,
        audience: entry.audience,
        caps: entry.caps.clone(),
        dropped,
    })
}

// ---------------------------------------------------------------------------
// Internal URI Parsing & Validation Helpers
// ---------------------------------------------------------------------------

fn validate_share_label(label: &str) -> Result<(), CoreError> {
    if label.is_empty() || label.len() > MAX_SHARE_LABEL_LEN || has_control_chars(label) {
        return Err(CoreError::InvalidShareUri(
            "share label or host name must be 1..=64 UTF-8 bytes without control chars".into(),
        ));
    }
    Ok(())
}

fn extract_wrapped_share_uri(raw: &str) -> Result<&str, CoreError> {
    let is_wrapper = raw.starts_with('#')
        || raw
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || raw
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if !is_wrapper {
        return Ok(raw);
    }
    let Some((prefix, fragment)) = raw.split_once('#') else {
        return Err(CoreError::InvalidShareUri(
            "wrapper URL missing # fragment".into(),
        ));
    };
    if wrapper_prefix_leaks_secret(prefix) {
        return Err(CoreError::InvalidShareUri(
            "share URI or sk leaked before # fragment".into(),
        ));
    }
    Ok(fragment)
}

fn wrapper_prefix_leaks_secret(prefix: &str) -> bool {
    let lower_raw = prefix.to_ascii_lowercase();
    if lower_raw.contains("tendril://share") || lower_raw.contains("sk=") {
        return true;
    }
    let decoded = pct_decode_lossy_single_pass(prefix);
    let lower_dec = decoded.to_ascii_lowercase();
    lower_dec.contains("tendril://share") || lower_dec.contains("sk=")
}

fn pct_decode_lossy_single_pass(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Ok(hi), Ok(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn needs_share_relay_pub(ep: &str) -> bool {
    let url = ep.strip_prefix("relay:").unwrap_or(ep);
    let Some(rest) = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
    else {
        return false;
    };
    let path = if let Ok(parsed) = url::Url::parse(url) {
        parsed.path().to_owned()
    } else {
        rest.find(['/', '?', '#'])
            .map_or("", |i| &rest[i..])
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    path != "/v2/relay"
}

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn decode_b64url_32(raw: &str, msg: &str) -> Result<[u8; 32], CoreError> {
    if raw.len() != B64URL_32_LEN || !raw.bytes().all(is_b64url_char) {
        return Err(CoreError::InvalidShareUri(msg.into()));
    }
    b64url_decode_array::<32>(raw).map_err(|_| CoreError::InvalidShareUri(msg.into()))
}

fn parse_strict_pos_u64(raw: &str, max: u64, msg: &str) -> Result<u64, CoreError> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidShareUri(msg.into()));
    }
    let val = raw
        .parse::<u64>()
        .map_err(|_| CoreError::InvalidShareUri(msg.into()))?;
    if val == 0 || val > max {
        return Err(CoreError::InvalidShareUri(msg.into()));
    }
    Ok(val)
}

fn parse_strict_u64(raw: &str, msg: &str) -> Result<u64, CoreError> {
    if raw == "0" {
        return Ok(0);
    }
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidShareUri(msg.into()));
    }
    raw.parse::<u64>()
        .map_err(|_| CoreError::InvalidShareUri(msg.into()))
}

fn pct_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper((b >> 4) & 0x0F));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'A' + (nibble - 10)) as char,
    }
}

fn pct_decode(input: &str) -> Result<String, CoreError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CoreError::InvalidShareUri(
                    "truncated percent encoding".into(),
                ));
            }
            let hi = from_hex(bytes[i + 1])?;
            let lo = from_hex(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|err| CoreError::InvalidShareUri(format!("invalid UTF-8: {err}")))
}

fn from_hex(b: u8) -> Result<u8, CoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(10 + (b - b'a')),
        b'A'..=b'F' => Ok(10 + (b - b'A')),
        _ => Err(CoreError::InvalidShareUri(
            "invalid hex digit in percent encoding".into(),
        )),
    }
}
