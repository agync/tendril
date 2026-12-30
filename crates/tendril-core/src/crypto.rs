//! Deterministic cryptographic primitives, key encodings, SAS, and pairing MACs.

use std::fmt;
use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use fips203::ml_kem_768;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as MlDsaKeyGen, SerDes as MlDsaSerDes, Signer as _, Verifier as _};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::CoreError;

type HmacSha256 = Hmac<Sha256>;

/// Unambiguous 31-character alphabet used to generate pairing codes.
pub const CODE_ALPHABET: &[u8; 31] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

/// ASCII domain separation label for pairing `code_mac`.
pub const PAIR_MAC_LABEL: &[u8] = b"tendril-pair-v1";

/// ASCII domain separation label for post-`msg2` pairing SAS.
pub const SAS_LABEL: &[u8] = b"tendril-sas-v1";

/// HKDF-SHA256 domain separation label for deriving the host P2P routing seed.
pub const P2P_IDENTITY_HKDF_LABEL: &[u8] = b"tendril/p2p/iroh-identity/v1";

/// Argon2id memory cost in KiB (64 MiB).
pub const ARGON2_MEMORY_KIB: u32 = 65_536;

/// Argon2id time cost (iterations).
pub const ARGON2_TIME: u32 = 3;

/// Argon2id lane count (parallelism).
pub const ARGON2_PARALLELISM: u32 = 1;

/// Argon2id output key length in bytes.
pub const ARGON2_KEY_LEN: usize = 32;

/// Number of leading handshake-hash bytes used as the Argon2id salt.
pub const SALT_LEN: usize = 16;

/// Byte length of an Ed25519 verifying public key.
pub const ED25519_PUBLIC_LEN: usize = 32;

/// Byte length of an Ed25519 signature.
pub const ED25519_SIG_LEN: usize = 64;

/// Byte length of an ML-DSA-65 public key.
pub const MLDSA65_PUBLIC_LEN: usize = ml_dsa_65::PK_LEN;

/// Byte length of an ML-DSA-65 signature.
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

/// Byte length of a concatenated `Ed25519 || ML-DSA-65` hybrid signing public key (`1984`).
pub const HYBRID_SIGNING_PUB_LEN: usize = ED25519_PUBLIC_LEN + MLDSA65_PUBLIC_LEN;

/// Byte length of a concatenated `Ed25519 || ML-DSA-65` hybrid signature (`3373`).
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// Byte length of the SHA-256 hash of a [`HybridSigningPublicKey`].
pub const HYBRID_SIGNING_HASH_LEN: usize = 32;

/// Byte length of an ML-KEM-768 encapsulation key (`1184`).
pub const MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN;

/// Byte length of an ML-KEM-768 ciphertext (`1088`).
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN;

/// FIPS 204 ML-DSA-65 context string binding all Tendril hybrid signatures.
pub const HYBRID_MLDSA_CTX: &[u8] = b"tendril-hybrid-v1";

/// Encodes arbitrary bytes as unpadded URL-safe base64 (RFC 4648 Section 5).
#[must_use]
pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded URL-safe base64 into raw bytes.
pub fn b64url_decode(encoded: &str) -> Result<Vec<u8>, CoreError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|err| CoreError::Base64Decode(err.to_string()))
}

/// Decodes unpadded URL-safe base64 expecting an exact fixed byte array length.
pub fn b64url_decode_array<const N: usize>(encoded: &str) -> Result<[u8; N], CoreError> {
    let bytes = b64url_decode(encoded)?;
    let actual = bytes.len();
    bytes.try_into().map_err(|_| CoreError::InvalidLength {
        expected: N,
        actual,
    })
}

/// Decodes unpadded URL-safe base64 into a heap-boxed fixed byte array.
pub fn b64url_decode_boxed<const N: usize>(encoded: &str) -> Result<Box<[u8; N]>, CoreError> {
    let bytes = b64url_decode(encoded)?;
    let actual = bytes.len();
    bytes
        .into_boxed_slice()
        .try_into()
        .map_err(|_| CoreError::InvalidLength {
            expected: N,
            actual,
        })
}

/// Derives the X25519 public key from a raw 32-byte private scalar.
#[must_use]
pub fn x25519_public_from_scalar(scalar: &[u8; 32]) -> [u8; 32] {
    let secret = X25519StaticSecret::from(*scalar);
    X25519PublicKey::from(&secret).to_bytes()
}

/// Every encoding of a small-order point on Curve25519 and its twist, without the top bit, which
/// X25519 ignores: 0, 1, the two points of order 8, then p - 1, p and p + 1.
const X25519_SMALL_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    x25519_edge(0x01, 0x00, 0x00),
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    x25519_edge(0xec, 0xff, 0x7f),
    x25519_edge(0xed, 0xff, 0x7f),
    x25519_edge(0xee, 0xff, 0x7f),
];

const fn x25519_edge(first: u8, middle: u8, last: u8) -> [u8; 32] {
    let mut key = [middle; 32];
    key[0] = first;
    key[31] = last;
    key
}

/// Validates that `pub_bytes` is a full-order Curve25519 public key (not in any small-order subgroup).
///
/// A DH with such a key gives zero whatever the secret is. This compares encodings, as sessions
/// look a peer up for every frame and a DH is far slower.
#[must_use]
pub fn is_valid_x25519_public_key(pub_bytes: &[u8; 32]) -> bool {
    let mut key = *pub_bytes;
    key[31] &= 0x7f;
    !X25519_SMALL_ORDER.contains(&key)
}

/// Validates that `pub_bytes` decodes as a non-zero, non-weak Ed25519 verifying key.
#[must_use]
pub fn is_valid_ed25519_public_key(pub_bytes: &[u8; 32]) -> bool {
    !bool::from(pub_bytes.ct_eq(&[0u8; 32]))
        && VerifyingKey::from_bytes(pub_bytes).is_ok_and(|vk| !vk.is_weak())
}

/// Concatenated `Ed25519 (32 B) || ML-DSA-65 (1952 B)` hybrid signing public key (`1984` B).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridSigningPublicKey(Box<[u8; HYBRID_SIGNING_PUB_LEN]>);

impl HybridSigningPublicKey {
    /// Parses and validates a 1984-byte `Ed25519 || ML-DSA-65` public key slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let actual = bytes.len();
        let boxed: Box<[u8; HYBRID_SIGNING_PUB_LEN]> = bytes
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| CoreError::InvalidLength {
                expected: HYBRID_SIGNING_PUB_LEN,
                actual,
            })?;
        Self::from_boxed(boxed)
    }

    /// Parses and validates a heap-boxed `1984`-byte `Ed25519 || ML-DSA-65` public key.
    pub fn from_boxed(bytes: Box<[u8; HYBRID_SIGNING_PUB_LEN]>) -> Result<Self, CoreError> {
        let mut ed = [0u8; ED25519_PUBLIC_LEN];
        ed.copy_from_slice(&bytes[..ED25519_PUBLIC_LEN]);
        if !is_valid_ed25519_public_key(&ed) {
            return Err(CoreError::InvalidSignature);
        }
        let mldsa: &[u8; MLDSA65_PUBLIC_LEN] = bytes[ED25519_PUBLIC_LEN..]
            .try_into()
            .expect("1952-byte ML-DSA-65 suffix");
        validate_mldsa65_public_key(mldsa)?;
        Ok(Self(bytes))
    }

    /// Parses and validates a URL-safe unpadded base64 hybrid signing public key.
    pub fn from_b64url(encoded: &str) -> Result<Self, CoreError> {
        let boxed = b64url_decode_boxed::<HYBRID_SIGNING_PUB_LEN>(encoded)?;
        Self::from_boxed(boxed)
    }

    /// Encodes the full 1984-byte hybrid public key as URL-safe unpadded base64.
    #[must_use]
    pub fn to_b64url(&self) -> String {
        b64url_encode(&self.0[..])
    }

    /// Returns the raw 1984-byte `Ed25519 || ML-DSA-65` slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_SIGNING_PUB_LEN] {
        &self.0
    }

    /// Returns the 32-byte Ed25519 verifying key prefix (also used as relay control `relay_pub`).
    #[must_use]
    pub fn ed25519_bytes(&self) -> &[u8; ED25519_PUBLIC_LEN] {
        self.0[..ED25519_PUBLIC_LEN]
            .try_into()
            .expect("32-byte Ed25519 prefix")
    }

    /// Returns the 1952-byte ML-DSA-65 public key suffix.
    #[must_use]
    pub fn mldsa65_bytes(&self) -> &[u8; MLDSA65_PUBLIC_LEN] {
        self.0[ED25519_PUBLIC_LEN..]
            .try_into()
            .expect("1952-byte ML-DSA-65 suffix")
    }

    /// Computes `SHA-256(Ed25519 || ML-DSA-65)` used for QR `sh=` hash pinning.
    #[must_use]
    pub fn sha256_hash(&self) -> [u8; HYBRID_SIGNING_HASH_LEN] {
        Sha256::digest(&self.0[..]).into()
    }

    /// Verifies only the Ed25519 prefix of a `3373`-byte hybrid signature.
    pub fn verify_ed25519(&self, message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
        if signature.len() != HYBRID_SIG_LEN {
            return Err(CoreError::InvalidSignature);
        }
        let ed_vk = VerifyingKey::from_bytes(self.ed25519_bytes())
            .map_err(|_| CoreError::InvalidSignature)?;
        let ed_sig = Ed25519Signature::from_slice(&signature[..ED25519_SIG_LEN])
            .map_err(|_| CoreError::InvalidSignature)?;
        ed_vk
            .verify_strict(message, &ed_sig)
            .map_err(|_| CoreError::InvalidSignature)?;
        Ok(())
    }

    /// Verifies only the ML-DSA-65 suffix of a `3373`-byte hybrid signature.
    pub fn verify_mldsa65(&self, message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
        if signature.len() != HYBRID_SIG_LEN {
            return Err(CoreError::InvalidSignature);
        }
        let mldsa_sig: &[u8; MLDSA65_SIG_LEN] = signature[ED25519_SIG_LEN..]
            .try_into()
            .map_err(|_| CoreError::InvalidSignature)?;
        let mldsa_pk = parse_mldsa65_public_key(self.mldsa65_bytes())?;
        if !verify_mldsa65_inner(&mldsa_pk, message, mldsa_sig) {
            return Err(CoreError::InvalidSignature);
        }
        Ok(())
    }

    /// Verifies a `3373`-byte `Ed25519 || ML-DSA-65` hybrid signature; BOTH components must pass.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
        self.verify_ed25519(message, signature)?;
        self.verify_mldsa65(message, signature)
    }
}

impl fmt::Debug for HybridSigningPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSigningPublicKey")
            .field("hash", &b64url_encode(&self.sha256_hash()))
            .finish()
    }
}

impl Serialize for HybridSigningPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_b64url())
    }
}

impl<'de> Deserialize<'de> for HybridSigningPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        Self::from_b64url(&encoded).map_err(serde::de::Error::custom)
    }
}

/// Validates and decodes a raw byte slice as a [`HybridSigningPublicKey`].
#[must_use]
pub fn is_valid_hybrid_signing_public_key(bytes: &[u8]) -> bool {
    HybridSigningPublicKey::from_bytes(bytes).is_ok()
}

/// Computes `SHA-256` of a 1984-byte [`HybridSigningPublicKey`].
#[must_use]
pub fn signing_key_hash(key: &HybridSigningPublicKey) -> [u8; HYBRID_SIGNING_HASH_LEN] {
    key.sha256_hash()
}

/// Derives the canonical `device_id` (`"dev_" + hex_lower(SHA-256(static_pub)[..8])`).
#[must_use]
pub fn device_id(static_pub: &[u8; 32]) -> String {
    let sum = Sha256::digest(static_pub);
    format!("dev_{}", hex::encode(&sum[..8]))
}

/// Renders the host static public key fingerprint (`xxxx xxxx xxxx xxxx`, lowercase base32).
#[must_use]
pub fn fingerprint_host(static_pub: &[u8; 32]) -> String {
    let sum = Sha256::digest(static_pub);
    let encoded = BASE32_NOPAD.encode(&sum).to_ascii_lowercase();
    group4_first16(&encoded)
}

/// Renders the device static public key fingerprint (`XXXX XXXX XXXX XXXX`, uppercase hex).
#[must_use]
pub fn fingerprint_device(static_pub: &[u8; 32]) -> String {
    let sum = Sha256::digest(static_pub);
    let encoded = hex::encode_upper(sum);
    group4_first16(&encoded)
}

/// Derives the canonical post-`msg2` transcript SAS (`xxxx xxxx xxxx xxxx`, lowercase base32).
#[must_use]
pub fn pairing_sas(handshake_hash: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SAS_LABEL);
    hasher.update(handshake_hash);
    let sum = hasher.finalize();
    let encoded = BASE32_NOPAD.encode(&sum).to_ascii_lowercase();
    group4_first16(&encoded)
}

fn group4_first16(s: &str) -> String {
    let chars = &s.as_bytes()[..16];
    let mut out = String::with_capacity(19);
    for (idx, chunk) in chars.chunks_exact(4).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
    }
    out
}

fn normalize_code_into(code: &str, out: &mut String) {
    for ch in code.chars() {
        if ch != '-' {
            out.push(ch.to_ascii_uppercase());
        }
    }
}

/// Normalizes a user-entered pairing code: ASCII uppercase with all hyphens stripped.
#[must_use]
pub fn normalize_code(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    normalize_code_into(code, &mut out);
    out
}

/// Derives the 32-byte pairing HMAC key using Argon2id v1.3 salted by `handshake_hash[..16]`.
pub fn argon2id_pairing_key(
    code: &str,
    handshake_hash: &[u8; 32],
) -> Result<Zeroizing<[u8; ARGON2_KEY_LEN]>, CoreError> {
    let mut normalized = Zeroizing::new(String::with_capacity(code.len()));
    normalize_code_into(code, &mut normalized);
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME,
        ARGON2_PARALLELISM,
        Some(ARGON2_KEY_LEN),
    )
    .map_err(|err| CoreError::Argon2(err.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; ARGON2_KEY_LEN]);
    argon2
        .hash_password_into(
            normalized.as_bytes(),
            &handshake_hash[..SALT_LEN],
            &mut *out,
        )
        .map_err(|err| CoreError::Argon2(err.to_string()))?;
    Ok(out)
}

/// Computes `HMAC-SHA256(argon2id(code, h[..16]), "tendril-pair-v1" || h)`.
pub fn compute_code_mac(code: &str, handshake_hash: &[u8; 32]) -> Result<[u8; 32], CoreError> {
    let key = argon2id_pairing_key(code, handshake_hash)?;
    let mut mac =
        HmacSha256::new_from_slice(&*key).map_err(|err| CoreError::Argon2(err.to_string()))?;
    mac.update(PAIR_MAC_LABEL);
    mac.update(handshake_hash);
    Ok(mac.finalize().into_bytes().into())
}

/// Verifies `candidate` against the expected `code_mac` in constant time.
pub fn verify_code_mac(
    code: &str,
    handshake_hash: &[u8; 32],
    candidate: &[u8; 32],
) -> Result<bool, CoreError> {
    let expected = compute_code_mac(code, handshake_hash)?;
    Ok(bool::from(expected.ct_eq(candidate)))
}

/// Fills a fixed-size buffer using the platform CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CoreError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|err| CoreError::Rng(err.to_string()))?;
    Ok(out)
}

/// X25519 static keypair whose private scalar is zeroized on drop and redacted from `Debug`.
#[derive(Clone)]
pub struct StaticKeypair {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl StaticKeypair {
    /// Generates a fresh X25519 static keypair using the platform CSPRNG.
    pub fn generate() -> Result<Self, CoreError> {
        let mut scalar = Zeroizing::new(random_bytes::<32>()?);
        let secret = X25519StaticSecret::from(*scalar);
        let public = X25519PublicKey::from(&secret).to_bytes();
        // Zeroize intermediate copy; `secret` wrapper holds the final clamped or raw scalar.
        scalar.as_mut().copy_from_slice(&secret.to_bytes());
        Ok(Self {
            secret: scalar,
            public,
        })
    }

    /// Constructs a static keypair from an existing 32-byte private scalar.
    #[must_use]
    pub fn from_scalar(scalar: [u8; 32]) -> Self {
        let public = x25519_public_from_scalar(&scalar);
        Self {
            secret: Zeroizing::new(scalar),
            public,
        }
    }

    /// Returns the raw 32-byte private scalar.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Returns the 32-byte X25519 public key.
    #[must_use]
    pub const fn public_bytes(&self) -> &[u8; 32] {
        &self.public
    }

    /// Returns the canonical `device_id` derived from this public key.
    #[must_use]
    pub fn device_id(&self) -> String {
        device_id(&self.public)
    }

    /// Returns the `4x4` lowercase base32 host fingerprint for this static key.
    #[must_use]
    pub fn host_fingerprint(&self) -> String {
        fingerprint_host(&self.public)
    }

    /// Returns the `4x4` uppercase hex device fingerprint for this static key.
    #[must_use]
    pub fn device_fingerprint(&self) -> String {
        fingerprint_device(&self.public)
    }
}

impl fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("device_id", &self.device_id())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// External ML-DSA-65 signer boundary (for example, hardware Secure Enclave custody).
///
/// Implementations supply the 1952-byte FIPS 204 public key, produce 3309-byte ML-DSA-65
/// signatures for the requested message and context, and MUST zeroize any temporary key,
/// handle, or session material on `Drop`.
///
/// Callers MUST always sign through [`SigningKeypair::sign`] rather than calling
/// [`ExternalMlDsaSigner::sign`] directly so the Ed25519 co-signature and mandatory post-sign
/// [`HybridSigningPublicKey::verify`] self-check run before any signature is emitted.
pub trait ExternalMlDsaSigner: Send + Sync {
    /// Returns the raw 1952-byte ML-DSA-65 public key.
    fn public_bytes(&self) -> &[u8; MLDSA65_PUBLIC_LEN];

    /// Signs `message` using FIPS 204 ML-DSA-65 with `context`.
    fn sign(&self, message: &[u8], context: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], CoreError>;
}

#[derive(Clone)]
enum MlDsaSigningKey {
    Software(Zeroizing<[u8; 32]>),
    External(Arc<dyn ExternalMlDsaSigner>),
}

/// Hybrid `Ed25519 + ML-DSA-65` signing keypair whose seeds are zeroized on drop.
#[derive(Clone)]
pub struct SigningKeypair {
    ed25519_seed: Zeroizing<[u8; 32]>,
    mldsa: MlDsaSigningKey,
    public: HybridSigningPublicKey,
}

impl SigningKeypair {
    /// Generates a fresh hybrid signing keypair using independent OS CSPRNG entropy.
    pub fn generate() -> Result<Self, CoreError> {
        let ed_seed = Zeroizing::new(random_bytes::<32>()?);
        let mldsa_seed = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self::from_seeds(*ed_seed, *mldsa_seed))
    }

    /// Constructs a hybrid signing keypair from independent 32-byte Ed25519 and ML-DSA-65 seeds.
    #[must_use]
    pub fn from_seeds(ed25519_seed: [u8; 32], mldsa_seed: [u8; 32]) -> Self {
        let ed25519_seed = Zeroizing::new(ed25519_seed);
        let mldsa_seed = Zeroizing::new(mldsa_seed);
        let ed_sk = SigningKey::from_bytes(&ed25519_seed);
        let ed_pub = ed_sk.verifying_key().to_bytes();

        let mut combined = boxed_zero_array::<HYBRID_SIGNING_PUB_LEN>();
        combined[..ED25519_PUBLIC_LEN].copy_from_slice(&ed_pub);
        let mldsa_out: &mut [u8; MLDSA65_PUBLIC_LEN] = (&mut combined[ED25519_PUBLIC_LEN..])
            .try_into()
            .expect("1952-byte ML-DSA-65 suffix");
        write_mldsa65_public_bytes(&mldsa_seed, mldsa_out);
        Self {
            ed25519_seed,
            mldsa: MlDsaSigningKey::Software(mldsa_seed),
            public: HybridSigningPublicKey(combined),
        }
    }

    /// Constructs a hybrid signing keypair using an Ed25519 seed and an external ML-DSA-65 signer.
    pub fn from_ed25519_and_external(
        ed25519_seed: [u8; 32],
        mldsa: Arc<dyn ExternalMlDsaSigner>,
    ) -> Result<Self, CoreError> {
        let ed25519_seed = Zeroizing::new(ed25519_seed);
        let ed_sk = SigningKey::from_bytes(&ed25519_seed);
        let ed_pub = ed_sk.verifying_key().to_bytes();

        let mut combined = boxed_zero_array::<HYBRID_SIGNING_PUB_LEN>();
        combined[..ED25519_PUBLIC_LEN].copy_from_slice(&ed_pub);
        combined[ED25519_PUBLIC_LEN..].copy_from_slice(mldsa.public_bytes());
        let public = HybridSigningPublicKey::from_boxed(combined)?;

        Ok(Self {
            ed25519_seed,
            mldsa: MlDsaSigningKey::External(mldsa),
            public,
        })
    }

    /// Deterministic single-seed constructor for tests and fixtures.
    ///
    /// Production identities MUST use [`SigningKeypair::generate`] or [`SigningKeypair::from_seeds`].
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"tendril-test-mldsa65-seed-v1");
        hasher.update(seed);
        let mldsa_seed: [u8; 32] = hasher.finalize().into();
        Self::from_seeds(seed, mldsa_seed)
    }

    /// Builds the `ed25519_dalek::SigningKey` strictly for untrusted relay control authentication.
    #[must_use]
    pub fn ed25519_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.ed25519_seed)
    }

    /// Returns the 32-byte Ed25519 signing seed.
    #[must_use]
    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.ed25519_seed
    }

    /// Returns the 32-byte ML-DSA-65 seed `xi`, or `None` when custody is external.
    #[must_use]
    pub fn mldsa_seed_bytes_opt(&self) -> Option<&[u8; 32]> {
        match &self.mldsa {
            MlDsaSigningKey::Software(seed) => Some(seed),
            MlDsaSigningKey::External(_) => None,
        }
    }

    /// Reports whether ML-DSA-65 signing is delegated to an external signer.
    #[must_use]
    pub fn is_external_mldsa(&self) -> bool {
        matches!(self.mldsa, MlDsaSigningKey::External(_))
    }

    /// Returns the 32-byte ML-DSA-65 seed `xi`.
    ///
    /// Panics if this keypair uses external ML-DSA-65 custody; prefer [`Self::mldsa_seed_bytes_opt`].
    #[must_use]
    #[track_caller]
    pub fn mldsa_seed_bytes(&self) -> &[u8; 32] {
        self.mldsa_seed_bytes_opt()
            .expect("ML-DSA-65 seed is unavailable when using ExternalMlDsaSigner custody")
    }

    /// Returns the full 1984-byte [`HybridSigningPublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &HybridSigningPublicKey {
        &self.public
    }

    /// Returns the full 1984-byte `Ed25519 || ML-DSA-65` public key bytes.
    #[must_use]
    pub fn public_bytes(&self) -> &[u8; HYBRID_SIGNING_PUB_LEN] {
        self.public.as_bytes()
    }

    /// Returns the 32-byte Ed25519 verifying key prefix (used as relay control `relay_pub`).
    #[must_use]
    pub fn ed25519_public_bytes(&self) -> &[u8; ED25519_PUBLIC_LEN] {
        self.public.ed25519_bytes()
    }

    /// Returns the SHA-256 hash of the 1984-byte [`HybridSigningPublicKey`].
    #[must_use]
    pub fn signing_pub_hash(&self) -> [u8; HYBRID_SIGNING_HASH_LEN] {
        self.public.sha256_hash()
    }

    /// Signs `message` with hedged randomness (`Ed25519 || ML-DSA-65`, `3373` bytes).
    ///
    /// External ML-DSA-65 signatures are verified against [`Self::public_key`] before returning.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        match &self.mldsa {
            MlDsaSigningKey::Software(mldsa_seed) => {
                let hedging = Zeroizing::new(random_bytes::<32>()?);
                self.sign_software_with_rnd(message, mldsa_seed, &hedging)
            }
            MlDsaSigningKey::External(signer) => {
                let out = self.sign_external(signer.as_ref(), message)?;
                self.public.verify(message, &out)?;
                Ok(out)
            }
        }
    }

    /// Deterministically signs `message` (`Ed25519 || ML-DSA-65` with zero ML-DSA hedging seed).
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        match &self.mldsa {
            MlDsaSigningKey::Software(mldsa_seed) => {
                self.sign_software_with_rnd(message, mldsa_seed, &[0u8; 32])
            }
            MlDsaSigningKey::External(_) => Err(CoreError::ProtocolViolation(
                "deterministic signing requires software ML-DSA seed",
            )),
        }
    }

    #[inline(never)]
    fn sign_external(
        &self,
        signer: &dyn ExternalMlDsaSigner,
        message: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let mldsa_sig = signer.sign(message, HYBRID_MLDSA_CTX)?;
        Ok(self.assemble_hybrid_signature(message, &mldsa_sig))
    }

    #[inline(never)]
    fn sign_software_with_rnd(
        &self,
        message: &[u8],
        mldsa_seed: &[u8; 32],
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>, CoreError> {
        // Derive and drop keygen temporaries before entering sign_internal's stack frame.
        let mldsa_sk = derive_mldsa65_private_key(mldsa_seed);
        let mut out = vec![0u8; HYBRID_SIG_LEN];
        let mldsa_out: &mut [u8; MLDSA65_SIG_LEN] = (&mut out[ED25519_SIG_LEN..])
            .try_into()
            .expect("3309-byte ML-DSA-65 suffix");
        sign_mldsa65_with_seed(&mldsa_sk, rnd, message, mldsa_out)?;
        drop(mldsa_sk);
        let ed_sk = SigningKey::from_bytes(&self.ed25519_seed);
        out[..ED25519_SIG_LEN].copy_from_slice(&ed_sk.sign(message).to_bytes());
        Ok(out)
    }

    fn assemble_hybrid_signature(
        &self,
        message: &[u8],
        mldsa_sig: &[u8; MLDSA65_SIG_LEN],
    ) -> Vec<u8> {
        let ed_sk = SigningKey::from_bytes(&self.ed25519_seed);
        let ed_sig = ed_sk.sign(message);

        let mut out = Vec::with_capacity(HYBRID_SIG_LEN);
        out.extend_from_slice(&ed_sig.to_bytes());
        out.extend_from_slice(mldsa_sig);
        out
    }
}

impl fmt::Debug for SigningKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mldsa = match &self.mldsa {
            MlDsaSigningKey::Software(_) => "<redacted>",
            MlDsaSigningKey::External(_) => "external",
        };
        f.debug_struct("SigningKeypair")
            .field("public_hash", &b64url_encode(&self.signing_pub_hash()))
            .field("ed25519_seed", &"<redacted>")
            .field("mldsa", &mldsa)
            .finish()
    }
}

fn boxed_zero_array<const N: usize>() -> Box<[u8; N]> {
    vec![0u8; N]
        .into_boxed_slice()
        .try_into()
        .expect("allocated slice has exact length N")
}

// Keep fips204 ML-DSA-65 frames separate so keygen, decode, sign, and verify do not overlap on
// 512 KiB worker stacks. PublicKey and PrivateKey implement ZeroizeOnDrop, so Box drop wipes them.
#[inline(never)]
fn validate_mldsa65_public_key(bytes: &[u8; MLDSA65_PUBLIC_LEN]) -> Result<(), CoreError> {
    ml_dsa_65::PublicKey::try_from_bytes(*bytes)
        .map(drop)
        .map_err(|_| CoreError::InvalidSignature)
}

#[inline(never)]
fn parse_mldsa65_public_key(
    bytes: &[u8; MLDSA65_PUBLIC_LEN],
) -> Result<Box<ml_dsa_65::PublicKey>, CoreError> {
    match ml_dsa_65::PublicKey::try_from_bytes(*bytes) {
        Ok(pk) => Ok(Box::new(pk)),
        Err(_) => Err(CoreError::InvalidSignature),
    }
}

#[inline(never)]
fn verify_mldsa65_inner(
    pk: &ml_dsa_65::PublicKey,
    message: &[u8],
    sig: &[u8; MLDSA65_SIG_LEN],
) -> bool {
    pk.verify(message, sig, HYBRID_MLDSA_CTX)
}

#[inline(never)]
fn write_mldsa65_public_bytes(seed: &[u8; 32], out: &mut [u8; MLDSA65_PUBLIC_LEN]) {
    let (mldsa_pk, mldsa_sk) = ml_dsa_65::KG::keygen_from_seed(seed);
    drop(mldsa_sk);
    let bytes = mldsa_pk.into_bytes();
    out.copy_from_slice(&bytes);
}

#[inline(never)]
fn derive_mldsa65_private_key(seed: &[u8; 32]) -> Box<ml_dsa_65::PrivateKey> {
    let (mldsa_pk, mldsa_sk) = ml_dsa_65::KG::keygen_from_seed(seed);
    drop(mldsa_pk);
    Box::new(mldsa_sk)
}

#[inline(never)]
fn sign_mldsa65_with_seed(
    sk: &ml_dsa_65::PrivateKey,
    rnd: &[u8; 32],
    message: &[u8],
    out: &mut [u8; MLDSA65_SIG_LEN],
) -> Result<(), CoreError> {
    let sig = sk
        .try_sign_with_seed(rnd, message, HYBRID_MLDSA_CTX)
        .map_err(|_| CoreError::InvalidSignature)?;
    out.copy_from_slice(&sig);
    Ok(())
}

/// Derives a 32-byte subkey using single-block RFC 5869 HKDF-SHA256.
#[must_use]
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let mut extract =
        HmacSha256::new_from_slice(effective_salt).expect("HMAC-SHA256 accepts any salt length");
    extract.update(ikm);
    let prk: Zeroizing<[u8; 32]> = Zeroizing::new(extract.finalize().into_bytes().into());

    let mut expand =
        HmacSha256::new_from_slice(&*prk).expect("HMAC-SHA256 accepts 32-byte PRK key");
    expand.update(info);
    expand.update(&[0x01u8]);
    Zeroizing::new(expand.finalize().into_bytes().into())
}

/// Reports whether `s` contains ASCII control bytes (`0x00..=0x1F` or `0x7F`).
#[must_use]
pub(crate) fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_keys_are_refused_exactly_when_a_dh_gives_zero() {
        let secret = X25519StaticSecret::from([0; 32]);
        let dh_accepts = |key: [u8; 32]| {
            let shared = secret.diffie_hellman(&X25519PublicKey::from(key));
            shared.was_contributory()
        };
        let mut keys = X25519_SMALL_ORDER.to_vec();
        for low in 0..=u8::MAX {
            // Around 0, and from below p to 2^255 - 1.
            keys.push(x25519_edge(low, 0x00, 0x00));
            keys.push(x25519_edge(low, 0xff, 0x7f));
        }
        for small in X25519_SMALL_ORDER {
            for bit in 0..255 {
                let mut near = small;
                near[bit / 8] ^= 1 << (bit % 8);
                keys.push(near);
            }
        }
        keys.extend((0..3_000).map(|_| random_bytes::<32>().unwrap()));
        for key in keys {
            let mut flipped = key;
            flipped[31] ^= 0x80;
            for key in [key, flipped] {
                let valid = is_valid_x25519_public_key(&key);
                assert_eq!(valid, dh_accepts(key), "{key:02x?}");
            }
        }
        for small in X25519_SMALL_ORDER {
            assert!(!is_valid_x25519_public_key(&small), "{small:02x?}");
        }
    }

    #[test]
    fn hkdf_sha256_32_matches_rfc5869_vectors() {
        // RFC 5869 Appendix A.1 (first 32 bytes of 42-byte OKM).
        let ikm1 = [0x0bu8; 22];
        let salt1 = hex::decode("000102030405060708090a0b0c").unwrap();
        let info1 = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm1 = hkdf_sha256_32(&ikm1, &salt1, &info1);
        assert_eq!(
            hex::encode(*okm1),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );

        // RFC 5869 Appendix A.3 (empty salt, empty info, first 32 bytes of OKM).
        let ikm3 = [0x0bu8; 22];
        let okm3 = hkdf_sha256_32(&ikm3, &[], &[]);
        assert_eq!(
            hex::encode(*okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        );
    }

    #[test]
    fn hybrid_signing_and_half_tamper_rejection() {
        let kp = SigningKeypair::from_seeds([0x11; 32], [0x22; 32]);
        assert_eq!(kp.public_bytes().len(), HYBRID_SIGNING_PUB_LEN);
        assert_eq!(kp.ed25519_public_bytes(), &kp.public_bytes()[..32]);

        let sig = kp.sign_deterministic(b"tendril-hybrid-msg").unwrap();
        assert_eq!(sig.len(), HYBRID_SIG_LEN);
        kp.public_key().verify(b"tendril-hybrid-msg", &sig).unwrap();

        let mut bad_ed = sig.clone();
        bad_ed[0] ^= 0x01;
        assert_eq!(
            kp.public_key().verify(b"tendril-hybrid-msg", &bad_ed),
            Err(CoreError::InvalidSignature)
        );

        let mut bad_mldsa = sig.clone();
        bad_mldsa[ED25519_SIG_LEN + 10] ^= 0x01;
        assert_eq!(
            kp.public_key().verify(b"tendril-hybrid-msg", &bad_mldsa),
            Err(CoreError::InvalidSignature)
        );

        let json = serde_json::to_string(kp.public_key()).unwrap();
        let parsed: HybridSigningPublicKey = serde_json::from_str(&json).unwrap();
        assert_eq!(&parsed, kp.public_key());
    }

    #[derive(Clone)]
    enum CryptoMockFault {
        None,
        FlipLastBit,
        WrongContext,
        WrongKey,
        Fail(&'static str),
    }

    struct CryptoMockExternalSigner {
        mldsa_seed: [u8; 32],
        pub_bytes: [u8; MLDSA65_PUBLIC_LEN],
        fault: CryptoMockFault,
    }

    impl CryptoMockExternalSigner {
        fn new(mldsa_seed: [u8; 32], fault: CryptoMockFault) -> Self {
            let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa_seed);
            Self {
                mldsa_seed,
                pub_bytes: pk.into_bytes(),
                fault,
            }
        }
    }

    impl ExternalMlDsaSigner for CryptoMockExternalSigner {
        fn public_bytes(&self) -> &[u8; MLDSA65_PUBLIC_LEN] {
            &self.pub_bytes
        }

        fn sign(&self, message: &[u8], context: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], CoreError> {
            assert_eq!(context, HYBRID_MLDSA_CTX);
            let rnd = random_bytes::<32>()?;
            match self.fault {
                CryptoMockFault::None => {
                    let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&self.mldsa_seed);
                    sk.try_sign_with_seed(&rnd, message, context)
                        .map_err(|_| CoreError::InvalidSignature)
                }
                CryptoMockFault::FlipLastBit => {
                    let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&self.mldsa_seed);
                    let mut sig = sk
                        .try_sign_with_seed(&rnd, message, context)
                        .map_err(|_| CoreError::InvalidSignature)?;
                    sig[MLDSA65_SIG_LEN - 1] ^= 0x01;
                    Ok(sig)
                }
                CryptoMockFault::WrongContext => {
                    let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&self.mldsa_seed);
                    sk.try_sign_with_seed(&rnd, message, b"wrong-ctx")
                        .map_err(|_| CoreError::InvalidSignature)
                }
                CryptoMockFault::WrongKey => {
                    let mut other = self.mldsa_seed;
                    other[0] ^= 0xFF;
                    let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&other);
                    sk.try_sign_with_seed(&rnd, message, context)
                        .map_err(|_| CoreError::InvalidSignature)
                }
                CryptoMockFault::Fail(msg) => Err(CoreError::ProtocolViolation(msg)),
            }
        }
    }

    struct InvalidPubkeySigner {
        dummy_pub: [u8; MLDSA65_PUBLIC_LEN],
        mismatch_seed: [u8; 32],
    }

    impl ExternalMlDsaSigner for InvalidPubkeySigner {
        fn public_bytes(&self) -> &[u8; MLDSA65_PUBLIC_LEN] {
            &self.dummy_pub
        }

        fn sign(&self, message: &[u8], context: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], CoreError> {
            let rnd = random_bytes::<32>()?;
            let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&self.mismatch_seed);
            sk.try_sign_with_seed(&rnd, message, context)
                .map_err(|_| CoreError::InvalidSignature)
        }
    }

    #[test]
    fn external_mldsa_custody_validates_signs_verifies_and_fails_closed() {
        let ed_seed = [0x31; 32];
        let mldsa_seed = [0x42; 32];

        // A dummy 1952-byte pubkey that does not match the signer's real signature fails closed
        // via post-sign HybridSigningPublicKey::verify inside SigningKeypair::sign.
        let dummy_pub = Arc::new(InvalidPubkeySigner {
            dummy_pub: [0xFF; MLDSA65_PUBLIC_LEN],
            mismatch_seed: [0x77; 32],
        });
        let dummy_kp = SigningKeypair::from_ed25519_and_external(ed_seed, dummy_pub).unwrap();
        assert_eq!(dummy_kp.sign(b"msg"), Err(CoreError::InvalidSignature));

        let signer = Arc::new(CryptoMockExternalSigner::new(
            mldsa_seed,
            CryptoMockFault::None,
        ));
        let kp = SigningKeypair::from_ed25519_and_external(ed_seed, signer).unwrap();
        let soft = SigningKeypair::from_seeds(ed_seed, mldsa_seed);

        assert!(kp.is_external_mldsa());
        assert!(!soft.is_external_mldsa());
        assert!(kp.mldsa_seed_bytes_opt().is_none());
        assert_eq!(soft.mldsa_seed_bytes_opt(), Some(&mldsa_seed));
        assert_eq!(kp.public_bytes(), soft.public_bytes());

        let dbg = format!("{kp:?}");
        assert!(dbg.contains("external"));
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&hex::encode(ed_seed)));

        let msg = b"external-mldsa-test-message";
        let sig = kp.sign(msg).unwrap();
        assert_eq!(sig.len(), HYBRID_SIG_LEN);
        kp.public_key().verify(msg, &sig).unwrap();
        soft.public_key().verify(msg, &sig).unwrap();

        assert_eq!(
            kp.sign_deterministic(msg),
            Err(CoreError::ProtocolViolation(
                "deterministic signing requires software ML-DSA seed"
            ))
        );

        for fault in [
            CryptoMockFault::FlipLastBit,
            CryptoMockFault::WrongContext,
            CryptoMockFault::WrongKey,
        ] {
            let bad_kp = SigningKeypair::from_ed25519_and_external(
                ed_seed,
                Arc::new(CryptoMockExternalSigner::new(mldsa_seed, fault)),
            )
            .unwrap();
            assert_eq!(bad_kp.sign(msg), Err(CoreError::InvalidSignature));
        }

        let err_kp = SigningKeypair::from_ed25519_and_external(
            ed_seed,
            Arc::new(CryptoMockExternalSigner::new(
                mldsa_seed,
                CryptoMockFault::Fail("sep unavailable"),
            )),
        )
        .unwrap();
        assert_eq!(
            err_kp.sign(msg),
            Err(CoreError::ProtocolViolation("sep unavailable"))
        );
    }

    #[test]
    #[should_panic(expected = "ExternalMlDsaSigner")]
    fn mldsa_seed_bytes_panics_on_external_custody() {
        let signer = Arc::new(CryptoMockExternalSigner::new(
            [0x43; 32],
            CryptoMockFault::None,
        ));
        let kp = SigningKeypair::from_ed25519_and_external([0x33; 32], signer).unwrap();
        let _ = kp.mldsa_seed_bytes();
    }

    // Unoptimized debug fips204 frames exceed 512 KiB; verify the stack bound in release builds.
    #[cfg(not(debug_assertions))]
    #[test]
    fn mldsa65_keygen_sign_verify_fit_on_512kib_stack() {
        std::thread::Builder::new()
            .name("mldsa65-512kib".to_owned())
            .stack_size(512 * 1024)
            .spawn(|| {
                let msg = b"tendril-stack-headroom-check";
                let kp = SigningKeypair::from_seeds([0x51; 32], [0x62; 32]);
                let parsed = HybridSigningPublicKey::from_bytes(kp.public_bytes()).unwrap();
                assert_eq!(&parsed, kp.public_key());

                let sig = kp.sign(msg).unwrap();
                parsed.verify(msg, &sig).unwrap();

                let det_sig = kp.sign_deterministic(msg).unwrap();
                parsed.verify(msg, &det_sig).unwrap();
            })
            .expect("spawn 512 KiB worker thread")
            .join()
            .expect("ML-DSA-65 operations must fit on a 512 KiB stack");
    }
}
