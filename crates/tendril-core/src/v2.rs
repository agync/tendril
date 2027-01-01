//! Wire v2 (`0x02`) privacy profile primitives (`ADR 0003` + `Phase 7`).
//!
//! Includes:
//! - Anti-downgrade version enforcement (`min_wire_version`)
//! - Blinded 1-hour epoch relay mailbox derivation, canonical host checks, and replay guards
//! - Pseudonymous paired reconnect hiding `HostHello`, rotations, and decoy static keys
//! - Hybrid `Argon2id` PAKE + `ML-KEM-768` pairing (`flags = 0x01`)
//! - Bucketed inner frame padding (`0x09 PADDED`) and cover traffic (`0x08 PADDING`)
//! - CSPRNG-jittered keepalive and rekey scheduling (`ScheduleJitterPolicy`, `SealedSession`)

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    ARGON2_KEY_LEN, HYBRID_SIG_LEN, HybridSigningPublicKey, SigningKeypair, StaticKeypair,
    b64url_decode, b64url_decode_array, b64url_encode, device_id, fingerprint_device,
    has_control_chars, hkdf_sha256_32, is_valid_ed25519_public_key, is_valid_x25519_public_key,
    normalize_code, pairing_sas, random_bytes,
};
use crate::error::{CoreError, RefusalReason};
use crate::grants::{
    AuditEvent, Grant, RevocationList, authorize_grant, authorize_path_capability,
    verify_grant_with_chain,
};
use crate::group::{
    GroupManifest, GroupRendezvousFrame, GroupSeq, decode_group_rendezvous_frame,
    validate_group_seqs,
};
use crate::group_v2::{
    GroupBundleArtifact, GroupBundleKind, GroupEdgeBootstrapFrame, GroupMemberMode, GroupSeqV2,
    GroupV2SessionState, QuorumGrant, encode_group_edge_bootstrap_frame,
};
use crate::identity::{
    EndpointIdentity, RotationRecord, SigningKeyPin, is_valid_host_id, parse_rfc3339_utc,
    sign_host_key_proof, verify_host_key_proof, verify_rotation_chain_pin,
};
use crate::meeting::MeetingCode;
use crate::noise::{MSG1_LEN, NoiseHfsHandshake, NoiseHfsHandshakeBuilder, NoiseTransport};
#[cfg(any(test, feature = "test-utils"))]
use crate::pairing::KeyClaimTamper;
use crate::pairing::{
    PairRouteBinding, PairRouteVerdict, PairingManager, PairingPathKind, PairingUri, PersistPlan,
    PinnedHost, VerifiedHost, VerifiedRouteStatement, check_host_id_is_not_local, claim_route_seq,
    human_key_claim, verify_human_key_claim,
};
use crate::refusal::{RefusalLimiter, RefusalMode, RefusalReplayCache};
use crate::roster::{
    HostSlot, PairMergeOutcome, PeerState, Roster, RosterEntry, StaticResolution, V2PeerSecrets,
    signing_keys_share_identity,
};
use crate::routes::RouteSet;
use crate::session::{
    GrantRestore, IgnoredGrant, NO_MESSAGES, NO_STREAM, REKEY_MAX_AGE_MS, REKEY_MAX_FRAMES,
    RekeyDirection, RouteExpectation, SESSION_CLOSING, STREAM_PATH_UPGRADE, SessionCloseCode,
    SessionPeer, SessionRole, StreamClose, check_route_seq, check_route_set_send, close_payload,
    receive_route_set, receive_stream_data, refusal_decision, refuse_message_on_stream,
    verify_session_host,
};
use crate::share::{
    ClaimedShareDevice, MAX_SHARE_LABEL_LEN, ShareAudience, ShareClaim, ShareConnectOptions,
    ShareSessionAuth, ShareUri, ShareUriAudience, check_share_session_active,
    derive_share_claim_key, derive_share_rendezvous_key, parse_share_id, share_claim_mac,
    sign_share_key_proof, verify_anchor_share_grant, verify_share_claim_mac,
    verify_share_key_proof,
};
use crate::stream::{ByteStream, ResetCode, StreamError, StreamFrame, StreamIntake};
use crate::wire::{
    AEAD_TAG_LEN, FLAG_PAKE_PAIR, HostHello, InnerFrameType, Intent, MAX_FRAME_LEN,
    MAX_TRANSPORT_PLAINTEXT, PREAMBLE_FLAG_NONE, PREAMBLE_LEN, PairClaim, PairResponse,
    PathUpgradeMsg, PathUpgradeState, Preamble, ResumableFrameReader, STREAM_EXCLUSIVE,
    SessionHello, UPGRADE_CAP_STREAM_V1, WIRE_VERSION, WIRE_VERSION_V2, check_stream_request,
    decode_inner_frame, encode_frame, encode_inner_frame, negotiate_upgrade_caps, split_stream_cap,
    validate_inner_payload, validate_upgrade_caps,
};

type HmacSha256 = Hmac<Sha256>;

/// Duration in seconds of one `/v2/relay` blinded mailbox epoch (`1` hour).
pub const RELAY_V2_EPOCH_SECS: u64 = 3600;

/// Duration in seconds of one `iroh://v2` ephemeral P2P epoch (`1` hour).
pub const P2P_V2_EPOCH_SECS: u64 = 3600;

/// Boundary overlap in seconds around each `iroh://v2` epoch edge (`+-300 s`).
pub const P2P_V2_BOUNDARY_OVERLAP_SECS: u64 = 300;

/// Maximum bounded replay cache entries for `/v2/relay` dial tokens.
pub const MAX_RELAY_DIAL_REPLAY_ENTRIES: usize = 4096;

/// Maximum bounded replay cache entries for v2 rendezvous nonces.
pub const MAX_RENDEZVOUS_REPLAY_ENTRIES: usize = 4096;

/// Maximum allowed clock skew in seconds (`+-300 s`) for v2 `msg1` rendezvous timestamps.
pub const V2_RENDEZVOUS_MAX_SKEW_SECS: u64 = 300;

/// Fixed minimum byte length of a standard v2 `msg2` sealed `HostHello` / decoy envelope.
pub const V2_MSG2_ENVELOPE_LEN: usize = 8192;

/// Byte length of the v2 `msg1` rendezvous proof (`16 B nonce || 8 B ts_be || 32 B HMAC`).
pub const V2_RENDEZVOUS_PROOF_LEN: usize = 56;

/// Byte length of the v2 PAKE `msg1` channel salt (`16 B`).
pub const V2_PAKE_SALT_LEN: usize = 16;

/// Byte length of the v2 PAKE `msg1` payload (`16 B channel_salt || 32 B init_mac`).
pub const V2_PAKE_MSG1_PAYLOAD_LEN: usize = V2_PAKE_SALT_LEN + 32;

/// Production Argon2id memory cost in KiB (`19 MiB`) for v2 PAKE key derivation.
pub const PAKE_ARGON2_MEMORY_KIB: u32 = 19_456;

/// Production Argon2id iteration count for v2 PAKE key derivation.
pub const PAKE_ARGON2_TIME: u32 = 2;

/// Production Argon2id lane count for v2 PAKE key derivation.
pub const PAKE_ARGON2_PARALLELISM: u32 = 1;

/// Fixed minimum number of `Argon2id` derivations run on v2 PAKE `msg1` to prevent live-code count timing leaks.
pub const V2_PAKE_FIXED_ARGON2_PASSES: usize = 4;

/// Default keepalive base interval (`25` seconds) for [`ScheduleJitterPolicy`].
pub const DEFAULT_PING_INTERVAL_MS: u64 = 25_000;

/// Default keepalive jitter (`+-25%`, `2500` basis points) for [`ScheduleJitterPolicy`].
pub const DEFAULT_PING_JITTER_BPS: u16 = 2_500;

/// Low-power mobile keepalive base interval (`75` seconds; `60..=90 s` bounds, `< 1/3` of the
/// `300 s` relay idle timeout) for [`ScheduleJitterPolicy::low_power`].
pub const LOW_POWER_PING_INTERVAL_MS: u64 = 75_000;

/// Low-power mobile keepalive jitter (`+-20%`, `2000` basis points) for
/// [`ScheduleJitterPolicy::low_power`].
pub const LOW_POWER_PING_JITTER_BPS: u16 = 2_000;

/// Default minimum rekey threshold fraction (`75%`, `7500` basis points).
pub const DEFAULT_REKEY_MIN_PCT_BPS: u16 = 7_500;

/// Hard upper bound on `RekeyThresholds::max_frames` (`2^32`) preventing Noise nonce exhaustion.
pub const MAX_REKEY_FRAMES_CEILING: u64 = 1u64 << 32;

/// Hard upper bound on `RekeyThresholds::max_age_ms` (`7` days).
pub const MAX_REKEY_AGE_MS_CEILING: u64 = 7 * 24 * 3_600 * 1_000;

/// Maximum inner payload length carried inside a `0x09 PADDED` envelope (`65503 - 4 = 65499`).
pub const MAX_PADDED_PAYLOAD_LEN: usize = MAX_TRANSPORT_PLAINTEXT - 4;

/// Standard v2 bucket sizes (in total inner plaintext bytes before AEAD tag).
pub const V2_PADDING_BUCKETS: [usize; 9] = [
    256,
    512,
    1024,
    2048,
    4096,
    8192,
    16_384,
    32_768,
    MAX_TRANSPORT_PLAINTEXT,
];

const V2_HANDSHAKE_BUCKETS: [usize; 5] = [4096, 8192, 16_384, 32_768, 63_488];
const V2_MSG3_BUCKETS: [usize; 8] = [512, 1024, 2048, 4096, 8192, 16_384, 32_768, 63_488];

const RELAY_V2_ED25519_INFO: &[u8] = b"tendril-relay-v2-ed25519";
const RELAY_V2_DIAL_AUTH_INFO: &[u8] = b"tendril-relay-v2-dial-auth";
/// HKDF info label for deriving per-epoch `iroh://v2` Ed25519 identities.
pub const P2P_V2_ED25519_INFO: &[u8] = b"tendril-p2p-v2-ed25519";
const RELAY_V2_REG_DOMAIN: &[u8] = b"tendril-relay-reg-v2\0";
const RELAY_V2_DIAL_DOMAIN: &[u8] = b"tendril-relay-v2-dial\0";
const RELAY_V2_ACCEPT_DOMAIN: &[u8] = b"tendril-relay-accept-v2\0";

const RENDEZVOUS_DOMAIN: &[u8] = b"tendril-v2-rendezvous\0";
const HELLO_SEAL_INFO: &[u8] = b"tendril-v2-hello-seal";
const REFUSAL_SEAL_INFO: &[u8] = b"tendril-v2-refusal-seal";
const REFUSAL_BODY_VERSION: u8 = 0x01;
const REFUSAL_BODY_LEN: usize = 3;
const PAKE_PROLOGUE_INFO: &[u8] = b"tendril-v2-pake-prologue";
const PAKE_INIT_KEY_INFO: &[u8] = b"tendril-v2-pake-init-key";
const PAKE_HELLO_INFO: &[u8] = b"tendril-v2-pake-hello";
const PAKE_CONFIRM_INFO: &[u8] = b"tendril-v2-pake-confirm";
const PAKE_CONTEXT_INFO: &[u8] = b"tendril-v2-pake-context";
const PAKE_MSG1_MAC_DOMAIN: &[u8] = b"tendril-v2-pake-msg1\0";
const PAKE_RESP_MAC_DOMAIN: &[u8] = b"tendril-v2-pake-resp\0";
const PAKE_INIT_MAC_DOMAIN: &[u8] = b"tendril-v2-pake-init\0";

// ---------------------------------------------------------------------------
// 1. Anti-Downgrade & Atomic Roster Helpers
// ---------------------------------------------------------------------------

/// Enforces that `negotiated` meets `min_wire_version`, failing closed with [`CoreError::VersionDowngrade`].
pub fn check_wire_version(min_wire_version: u8, negotiated: u8) -> Result<(), CoreError> {
    if min_wire_version > negotiated {
        return Err(CoreError::VersionDowngrade {
            peer_min: min_wire_version,
            negotiated,
        });
    }
    Ok(())
}

/// Out-of-band pinned host record carrying an explicit `min_wire_version` anti-downgrade floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2PinnedHost {
    pub pinned: PinnedHost,
    min_wire_version: u8,
}

impl V2PinnedHost {
    /// Wraps a [`PinnedHost`] with a validated minimum required wire version (`1` or `2`).
    pub fn new(pinned: PinnedHost, min_wire_version: u8) -> Result<Self, CoreError> {
        if min_wire_version != WIRE_VERSION && min_wire_version != WIRE_VERSION_V2 {
            return Err(CoreError::UnsupportedVersion(min_wire_version));
        }
        Ok(Self {
            pinned,
            min_wire_version,
        })
    }

    /// Returns the persisted minimum wire version floor (`1` or `2`).
    #[must_use]
    pub const fn min_wire_version(&self) -> u8 {
        self.min_wire_version
    }

    /// Enforces `self.min_wire_version` against `negotiated`.
    pub fn enforce_version(&self, negotiated: u8) -> Result<(), CoreError> {
        check_wire_version(self.min_wire_version, negotiated)
    }
}

impl From<PinnedHost> for V2PinnedHost {
    fn from(pinned: PinnedHost) -> Self {
        Self {
            pinned,
            min_wire_version: WIRE_VERSION,
        }
    }
}

impl Roster {
    /// Atomically persists a verified v2 pairing initiator outcome (`Pending` or `Active` if
    /// `host_pin_verified`, with `min_wire_version >= 2` and `v2_secrets`).
    pub fn apply_v2_pair_initiator_outcome(
        &mut self,
        outcome: &V2PairOutcome,
        host_name: impl Into<String>,
        relay_hints: Vec<String>,
    ) -> Result<String, CoreError> {
        self.apply_initiator_outcome(outcome, host_name.into(), relay_hints, false)
    }

    /// Persists the outcome of a meeting pairing (`spec/pairing-v1.md` Section 8).
    ///
    /// The unconfirmed host claim it records always carries `sas_required`, so `pair.confirm`
    /// needs a matching SAS. A host that is already `Active` with the same keys stays `Active`
    /// and is never flagged. A [`MeetingPairOutcome`] is accepted by no other apply method, so
    /// a caller of the meeting APIs does not choose the requirement.
    pub fn apply_meeting_pair_outcome(
        &mut self,
        outcome: &MeetingPairOutcome,
        host_name: impl Into<String>,
        relay_hints: Vec<String>,
    ) -> Result<String, CoreError> {
        self.apply_initiator_outcome(&outcome.outcome, host_name.into(), relay_hints, true)
    }

    fn apply_initiator_outcome(
        &mut self,
        outcome: &V2PairOutcome,
        name: String,
        relay_hints: Vec<String>,
        requiring_sas: bool,
    ) -> Result<String, CoreError> {
        let V2PairOutcome::InitiatorPending {
            host_id,
            host_static_pub,
            host_signing_pub,
            host_rotation_seq,
            pairing_sas,
            host_pin_verified,
            v2_secrets,
            ..
        } = outcome
        else {
            return Err(CoreError::ProtocolViolation(
                "expected V2PairOutcome::InitiatorPending",
            ));
        };
        let mut staged = self.clone();
        let slot = if *host_pin_verified {
            staged.insert_pinned_host(
                host_id.clone(),
                name,
                *host_static_pub,
                Some(host_signing_pub.clone()),
                *host_rotation_seq,
                relay_hints,
            )?;
            staged.record_pairing_sas(host_id, pairing_sas)?;
            HostSlot::Entry(host_id.clone())
        } else {
            staged.record_pending_host_slot_with(
                host_id.clone(),
                name,
                *host_static_pub,
                host_signing_pub.clone(),
                *host_rotation_seq,
                pairing_sas.clone(),
                relay_hints,
                requiring_sas,
            )?
        };
        staged.with_host_slot(&slot, |r, id| r.upgrade_peer_to_v2(id, v2_secrets.clone()))?;
        *self = staged;
        Ok(host_id.clone())
    }

    /// Atomically persists a verified v2 pairing initiator outcome with its route plan.
    ///
    /// As [`Self::apply_v2_pair_initiator_outcome`], but writes no legacy `relay_hints`: the
    /// pin is staged as [`Self::insert_pinned_host_with_plan`] (pin verified) or
    /// [`Self::record_pending_host_with_plan`] would, the entry is upgraded to Wire v2, and then
    /// `plan` is merged under the route high-water rule, so an operator `/v2/relay` route is
    /// accepted on a first v2 pairing. On any error the roster is unchanged. Returns the host id
    /// and the merge outcome.
    pub fn apply_v2_pair_initiator_outcome_with_plan(
        &mut self,
        outcome: &V2PairOutcome,
        host_name: impl Into<String>,
        plan: &PersistPlan,
    ) -> Result<(String, PairMergeOutcome), CoreError> {
        self.apply_initiator_outcome_with_plan(outcome, host_name.into(), plan, false)
    }

    /// [`Self::apply_meeting_pair_outcome`] with a route plan, merged as
    /// [`Self::apply_v2_pair_initiator_outcome_with_plan`] merges it.
    pub fn apply_meeting_pair_outcome_with_plan(
        &mut self,
        outcome: &MeetingPairOutcome,
        host_name: impl Into<String>,
        plan: &PersistPlan,
    ) -> Result<(String, PairMergeOutcome), CoreError> {
        self.apply_initiator_outcome_with_plan(&outcome.outcome, host_name.into(), plan, true)
    }

    fn apply_initiator_outcome_with_plan(
        &mut self,
        outcome: &V2PairOutcome,
        name: String,
        plan: &PersistPlan,
        requiring_sas: bool,
    ) -> Result<(String, PairMergeOutcome), CoreError> {
        let V2PairOutcome::InitiatorPending {
            host_id,
            host_static_pub,
            host_signing_pub,
            host_rotation_seq,
            pairing_sas,
            host_pin_verified,
            v2_secrets,
            ..
        } = outcome
        else {
            return Err(CoreError::ProtocolViolation(
                "expected V2PairOutcome::InitiatorPending",
            ));
        };
        let mut staged = self.clone();
        let slot = if *host_pin_verified {
            staged.insert_pinned_host(
                host_id.clone(),
                name,
                *host_static_pub,
                Some(host_signing_pub.clone()),
                *host_rotation_seq,
                Vec::new(),
            )?;
            staged.record_pairing_sas(host_id, pairing_sas)?;
            HostSlot::Entry(host_id.clone())
        } else {
            staged.record_pending_host_slot_with(
                host_id.clone(),
                name,
                *host_static_pub,
                host_signing_pub.clone(),
                *host_rotation_seq,
                pairing_sas.clone(),
                Vec::new(),
                requiring_sas,
            )?
        };
        // Upgrade before the merge so an operator `/v2/relay` route in the plan sees the
        // Wire v2 secrets this pairing produced.
        let merged = staged.with_host_slot(&slot, |r, id| {
            r.upgrade_peer_to_v2(id, v2_secrets.clone())?;
            r.merge_pair_plan(id, plan)
        })?;
        *self = staged;
        Ok((host_id.clone(), merged))
    }
}

// ---------------------------------------------------------------------------
// 2. Blinded Epoch Relay Mailbox Tokens
// ---------------------------------------------------------------------------

/// Computes the 1-hour `/v2/relay` epoch index for `unix_secs`.
#[must_use]
pub const fn epoch_for_unix(unix_secs: u64) -> u64 {
    unix_secs / RELAY_V2_EPOCH_SECS
}

/// Reports whether `claimed_epoch` falls within the `+-1` hour clock-skew window around `server_epoch`.
#[must_use]
pub const fn epoch_within_skew(server_epoch: u64, claimed_epoch: u64) -> bool {
    server_epoch.abs_diff(claimed_epoch) <= 1
}

/// Derives the shared 32-byte `mailbox_secret` from session/handshake secret key material `ikm`.
#[must_use]
pub fn derive_mailbox_secret(ikm: &[u8], host_static_pub: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf_sha256_32(ikm, b"tendril-mailbox-v2", host_static_pub)
}

/// Derives the shared 32-byte `reconnect_secret` from session/handshake secret key material `ikm`.
#[must_use]
pub fn derive_reconnect_secret(ikm: &[u8], host_static_pub: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf_sha256_32(ikm, b"tendril-reconnect-v2", host_static_pub)
}

/// Canonicalizes a relay host name (lowercase ASCII, strips trailing dot, rejects ports/paths/userinfo).
pub fn canonical_relay_host(host: &str) -> Result<String, CoreError> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 253
        || has_control_chars(trimmed)
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
        || trimmed.contains(['/', '?', '#', '@'])
    {
        return Err(CoreError::ProtocolViolation("invalid relay host"));
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip: Ipv6Addr = inner
            .parse()
            .map_err(|_| CoreError::ProtocolViolation("invalid IPv6 relay host"))?;
        return Ok(format!("[{ip}]"));
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(trimmed.to_ascii_lowercase());
    }
    if trimmed.contains(':')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(CoreError::ProtocolViolation("invalid relay host"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Canonicalized relay host verified against the dialed endpoint host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelayHost(String);

impl VerifiedRelayHost {
    /// Validates and canonicalizes a dialed relay hostname (excluding port).
    pub fn new(expected_host: &str) -> Result<Self, CoreError> {
        Ok(Self(canonical_relay_host(expected_host)?))
    }

    /// Parses and verifies `challenge_host` against `expected_host` after canonicalization.
    pub fn from_challenge(expected_host: &str, challenge_host: &str) -> Result<Self, CoreError> {
        let verified = verify_v2_relay_challenge_host(expected_host, challenge_host)?;
        Ok(Self(verified))
    }

    /// Canonical lowercase ASCII host without port.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Enforces that `challenge_host` matches the expected dialed `expected_host` after canonicalization.
pub fn verify_v2_relay_challenge_host(
    expected_host: &str,
    challenge_host: &str,
) -> Result<String, CoreError> {
    let expected = canonical_relay_host(expected_host)?;
    let actual = canonical_relay_host(challenge_host)?;
    if expected != actual {
        return Err(CoreError::ProtocolViolation(
            "relay challenge host mismatch",
        ));
    }
    Ok(actual)
}

/// Bounded replay cache rejecting repeated `(epoch, dial_nonce, conn_id)` dial notifications.
///
/// Only entries strictly below `min_valid_epoch` are evicted; when the live window is at
/// capacity, additional entries fail closed (`false`) rather than evicting live entries.
#[derive(Debug, Default)]
pub struct RelayDialReplayCache {
    seen: BTreeSet<(u64, [u8; 32], [u8; 16])>,
}

impl RelayDialReplayCache {
    /// Creates an empty bounded dial replay cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns current number of tracked `(epoch, dial_nonce, conn_id)` entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` if no entries are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Checks and records `(epoch, dial_nonce, conn_id)`, pruning entries older than `min_valid_epoch`.
    ///
    /// Returns `true` if fresh and recorded, or `false` on replay or when the live window is full.
    pub fn check_and_record(
        &mut self,
        epoch: u64,
        dial_nonce: &[u8; 32],
        conn_id: &[u8; 16],
        min_valid_epoch: u64,
    ) -> bool {
        while let Some(first) = self.seen.first() {
            if first.0 < min_valid_epoch {
                self.seen.pop_first();
            } else {
                break;
            }
        }
        let key = (epoch, *dial_nonce, *conn_id);
        if self.seen.contains(&key) {
            return false;
        }
        if self.seen.len() >= MAX_RELAY_DIAL_REPLAY_ENTRIES {
            return false;
        }
        self.seen.insert(key);
        true
    }
}

/// Verifies a `/v2/relay` `dial_token` across `window` for `verified_host` BEFORE recording `(epoch, dial_nonce, conn_id)` in `cache`.
///
/// Unauthenticated or out-of-window notifications fail closed (`CoreError::InvalidSignature`)
/// without mutating `cache`. Replays or capacity saturation fail closed (`CoreError::ProtocolViolation`).
#[allow(clippy::too_many_arguments)]
pub fn verify_and_record_v2_relay_dial<'a>(
    cache: &mut RelayDialReplayCache,
    window: &'a RelayEpochWindow,
    verified_host: &VerifiedRelayHost,
    epoch: u64,
    dial_nonce: &[u8; 32],
    conn_id: &[u8; 16],
    dial_token: &[u8; 32],
) -> Result<&'a DerivedMailbox, CoreError> {
    let mailbox = verify_v2_relay_dial_in_window(
        window,
        epoch,
        verified_host.as_str(),
        dial_nonce,
        conn_id,
        dial_token,
    )?;
    let min_valid_epoch = window
        .mailboxes()
        .iter()
        .map(|m| m.epoch)
        .min()
        .unwrap_or(epoch);
    if !cache.check_and_record(epoch, dial_nonce, conn_id, min_valid_epoch) {
        return Err(CoreError::ProtocolViolation(
            "replayed or overflowing v2 relay dial notification",
        ));
    }
    Ok(mailbox)
}

/// Per-epoch unlinkable Ed25519 mailbox identity and dial authentication subkey.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedMailbox {
    #[zeroize(skip)]
    pub epoch: u64,
    #[zeroize(skip)]
    pub mailbox_id: [u8; 32],
    epoch_signing_seed: [u8; 32],
    dial_auth_key: [u8; 32],
}

impl DerivedMailbox {
    /// Returns the unpadded URL-safe base64 representation of `mailbox_id`.
    #[must_use]
    pub fn mailbox_id_b64url(&self) -> String {
        b64url_encode(&self.mailbox_id)
    }

    /// Constructs the ephemeral Ed25519 signing key for this epoch's mailbox.
    #[must_use]
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.epoch_signing_seed)
    }

    /// Returns the 32-byte dial capability MAC key for this epoch.
    #[must_use]
    pub const fn dial_auth_key(&self) -> &[u8; 32] {
        &self.dial_auth_key
    }
}

impl fmt::Debug for DerivedMailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedMailbox")
            .field("epoch", &self.epoch)
            .field("mailbox_id", &self.mailbox_id_b64url())
            .field("secrets", &"<redacted>")
            .finish()
    }
}

/// Sliding epoch window `(epoch - 1, epoch, epoch + 1)` covering clock-skew transitions.
#[derive(Debug, Clone)]
pub struct RelayEpochWindow {
    pub center_epoch: u64,
    pub prev: Option<DerivedMailbox>,
    pub current: DerivedMailbox,
    pub next: Option<DerivedMailbox>,
}

impl RelayEpochWindow {
    /// Returns all active derived mailboxes in the window in chronological order.
    #[must_use]
    pub fn mailboxes(&self) -> Vec<&DerivedMailbox> {
        let mut out = Vec::with_capacity(3);
        if let Some(ref prev) = self.prev {
            out.push(prev);
        }
        out.push(&self.current);
        if let Some(ref next) = self.next {
            out.push(next);
        }
        out
    }

    /// Looks up the derived mailbox matching `epoch`.
    #[must_use]
    pub fn find_by_epoch(&self, epoch: u64) -> Option<&DerivedMailbox> {
        self.mailboxes().into_iter().find(|m| m.epoch == epoch)
    }

    /// Looks up a derived mailbox by `mailbox_id` using constant-time byte comparison.
    #[must_use]
    pub fn find_by_mailbox_id(&self, mailbox_id: &[u8; 32]) -> Option<&DerivedMailbox> {
        let mut found: Option<&DerivedMailbox> = None;
        for m in self.mailboxes() {
            if bool::from(m.mailbox_id.ct_eq(mailbox_id)) {
                found = Some(m);
            }
        }
        found
    }
}

/// Derives the unlinkable Ed25519 mailbox identity and dial auth key for `epoch`.
#[must_use]
pub fn derive_epoch_mailbox(mailbox_secret: &[u8; 32], epoch: u64) -> DerivedMailbox {
    let salt = epoch.to_be_bytes();
    let epoch_seed = hkdf_sha256_32(mailbox_secret, &salt, RELAY_V2_ED25519_INFO);
    let dial_auth_key = hkdf_sha256_32(mailbox_secret, &salt, RELAY_V2_DIAL_AUTH_INFO);
    let sk = SigningKey::from_bytes(&epoch_seed);
    let mailbox_id = sk.verifying_key().to_bytes();
    DerivedMailbox {
        epoch,
        mailbox_id,
        epoch_signing_seed: *epoch_seed,
        dial_auth_key: *dial_auth_key,
    }
}

/// Derives the `(epoch - 1, epoch, epoch + 1)` relay mailbox window for `unix_secs`.
#[must_use]
pub fn derive_epoch_mailbox_window(mailbox_secret: &[u8; 32], unix_secs: u64) -> RelayEpochWindow {
    let center_epoch = epoch_for_unix(unix_secs);
    let prev = center_epoch
        .checked_sub(1)
        .map(|e| derive_epoch_mailbox(mailbox_secret, e));
    let current = derive_epoch_mailbox(mailbox_secret, center_epoch);
    let next = center_epoch
        .checked_add(1)
        .map(|e| derive_epoch_mailbox(mailbox_secret, e));
    RelayEpochWindow {
        center_epoch,
        prev,
        current,
        next,
    }
}

/// Per-epoch unlinkable Ed25519 P2P identity (`iroh://v2`) derived from pairwise `mailbox_secret`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedP2pEpoch {
    #[zeroize(skip)]
    pub epoch: u64,
    #[zeroize(skip)]
    pub endpoint_id: [u8; 32],
    epoch_signing_seed: [u8; 32],
}

impl DerivedP2pEpoch {
    /// Returns a zeroizing copy of the 32-byte Ed25519 secret seed for `iroh::SecretKey::from_bytes`.
    #[must_use]
    pub fn secret_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.epoch_signing_seed)
    }

    /// Constructs the ephemeral Ed25519 signing key for this epoch's P2P identity.
    #[must_use]
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.epoch_signing_seed)
    }

    /// Returns the lowercase 64-character hex encoding of `endpoint_id`.
    #[must_use]
    pub fn endpoint_id_hex(&self) -> String {
        hex::encode(self.endpoint_id)
    }
}

impl fmt::Debug for DerivedP2pEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedP2pEpoch")
            .field("epoch", &self.epoch)
            .field("endpoint_id", &self.endpoint_id_hex())
            .field("secret_seed", &"<redacted>")
            .finish()
    }
}

/// Active `iroh://v2` identity window at `unix_secs` with `+-300 s` hour-boundary overlap.
#[derive(Debug, Clone)]
pub struct P2pEpochWindow {
    pub center_epoch: u64,
    pub prev: Option<DerivedP2pEpoch>,
    pub current: DerivedP2pEpoch,
    pub next: Option<DerivedP2pEpoch>,
}

impl P2pEpochWindow {
    /// Returns all active derived identities in chronological order (`prev`, `current`, `next`).
    #[must_use]
    pub fn epochs(&self) -> Vec<&DerivedP2pEpoch> {
        let mut out = Vec::with_capacity(2);
        if let Some(ref prev) = self.prev {
            out.push(prev);
        }
        out.push(&self.current);
        if let Some(ref next) = self.next {
            out.push(next);
        }
        out
    }

    /// Returns active derived identities ordered with `current` first, then any overlap epoch.
    #[must_use]
    pub fn current_first(&self) -> Vec<&DerivedP2pEpoch> {
        let mut out = Vec::with_capacity(2);
        out.push(&self.current);
        if let Some(ref prev) = self.prev {
            out.push(prev);
        }
        if let Some(ref next) = self.next {
            out.push(next);
        }
        out
    }
}

/// Derives the unlinkable Ed25519 `iroh://v2` identity for `epoch = unix_secs / 3600`.
#[must_use]
pub fn derive_epoch_p2p_identity(mailbox_secret: &[u8; 32], epoch: u64) -> DerivedP2pEpoch {
    let salt = epoch.to_be_bytes();
    let epoch_seed = hkdf_sha256_32(mailbox_secret, &salt, P2P_V2_ED25519_INFO);
    let sk = SigningKey::from_bytes(&epoch_seed);
    let endpoint_id = sk.verifying_key().to_bytes();
    DerivedP2pEpoch {
        epoch,
        endpoint_id,
        epoch_signing_seed: *epoch_seed,
    }
}

/// Derives the active `iroh://v2` identity window for `unix_secs` with `+-300 s` boundary overlap.
#[must_use]
pub fn derive_epoch_p2p_window(mailbox_secret: &[u8; 32], unix_secs: u64) -> P2pEpochWindow {
    let center_epoch = unix_secs / P2P_V2_EPOCH_SECS;
    let offset = unix_secs % P2P_V2_EPOCH_SECS;
    let prev = (offset < P2P_V2_BOUNDARY_OVERLAP_SECS)
        .then(|| center_epoch.checked_sub(1))
        .flatten()
        .map(|e| derive_epoch_p2p_identity(mailbox_secret, e));
    let current = derive_epoch_p2p_identity(mailbox_secret, center_epoch);
    let next = (offset >= P2P_V2_EPOCH_SECS - P2P_V2_BOUNDARY_OVERLAP_SECS)
        .then(|| center_epoch.checked_add(1))
        .flatten()
        .map(|e| derive_epoch_p2p_identity(mailbox_secret, e));
    P2pEpochWindow {
        center_epoch,
        prev,
        current,
        next,
    }
}

fn relay_register_bytes(relay_host: &str, challenge_nonce: &[u8; 32], epoch: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_V2_REG_DOMAIN.len() + relay_host.len() + 32 + 8);
    out.extend_from_slice(RELAY_V2_REG_DOMAIN);
    out.extend_from_slice(relay_host.as_bytes());
    out.extend_from_slice(challenge_nonce);
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

fn relay_dial_bytes(
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    mailbox_id: &[u8; 32],
    conn_id: &[u8; 16],
    epoch: u64,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(RELAY_V2_DIAL_DOMAIN.len() + relay_host.len() + 32 + 32 + 16 + 8);
    out.extend_from_slice(RELAY_V2_DIAL_DOMAIN);
    out.extend_from_slice(relay_host.as_bytes());
    out.extend_from_slice(challenge_nonce);
    out.extend_from_slice(mailbox_id);
    out.extend_from_slice(conn_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

fn relay_accept_bytes(
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    conn_id: &[u8; 16],
    epoch: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_V2_ACCEPT_DOMAIN.len() + relay_host.len() + 32 + 16 + 8);
    out.extend_from_slice(RELAY_V2_ACCEPT_DOMAIN);
    out.extend_from_slice(relay_host.as_bytes());
    out.extend_from_slice(challenge_nonce);
    out.extend_from_slice(conn_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

/// Builds the exact signed byte string for `/v2/relay` `register`.
pub fn v2_relay_register_signed_bytes(
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    epoch: u64,
) -> Result<Vec<u8>, CoreError> {
    let host = canonical_relay_host(relay_host)?;
    Ok(relay_register_bytes(&host, challenge_nonce, epoch))
}

/// Builds the exact HMAC input byte string for `/v2/relay` `dial`.
pub fn v2_relay_dial_signed_bytes(
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    mailbox_id: &[u8; 32],
    conn_id: &[u8; 16],
    epoch: u64,
) -> Result<Vec<u8>, CoreError> {
    let host = canonical_relay_host(relay_host)?;
    Ok(relay_dial_bytes(
        &host,
        challenge_nonce,
        mailbox_id,
        conn_id,
        epoch,
    ))
}

/// Builds the exact signed byte string for `/v2/relay` `accept`.
pub fn v2_relay_accept_signed_bytes(
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    conn_id: &[u8; 16],
    epoch: u64,
) -> Result<Vec<u8>, CoreError> {
    let host = canonical_relay_host(relay_host)?;
    Ok(relay_accept_bytes(&host, challenge_nonce, conn_id, epoch))
}

/// Signs a `/v2/relay` `register` challenge proof using the epoch Ed25519 mailbox key.
pub fn sign_v2_relay_register(
    mailbox: &DerivedMailbox,
    relay_host: &str,
    challenge_nonce: &[u8; 32],
) -> Result<[u8; 64], CoreError> {
    let host = canonical_relay_host(relay_host)?;
    let msg = relay_register_bytes(&host, challenge_nonce, mailbox.epoch);
    Ok(mailbox.signing_key().sign(&msg).to_bytes())
}

/// Verifies a `/v2/relay` `register` Ed25519 signature strictly against `mailbox_id`.
pub fn verify_v2_relay_register(
    mailbox_id: &[u8; 32],
    epoch: u64,
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    sig: &[u8; 64],
) -> Result<(), CoreError> {
    let host = canonical_relay_host(relay_host)?;
    if !is_valid_ed25519_public_key(mailbox_id) {
        return Err(CoreError::InvalidSignature);
    }
    let vk = VerifyingKey::from_bytes(mailbox_id).map_err(|_| CoreError::InvalidSignature)?;
    let ed_sig = Ed25519Signature::from_bytes(sig);
    let msg = relay_register_bytes(&host, challenge_nonce, epoch);
    vk.verify_strict(&msg, &ed_sig)
        .map_err(|_| CoreError::InvalidSignature)
}

/// Computes the 32-byte `HMAC-SHA256` `dial_token` binding `relay_host`, `challenge_nonce`,
/// `mailbox_id`, `conn_id`, and `epoch`.
pub fn sign_v2_relay_dial(
    mailbox: &DerivedMailbox,
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    conn_id: &[u8; 16],
) -> Result<[u8; 32], CoreError> {
    let host = canonical_relay_host(relay_host)?;
    let msg = relay_dial_bytes(
        &host,
        challenge_nonce,
        &mailbox.mailbox_id,
        conn_id,
        mailbox.epoch,
    );
    let mut mac = HmacSha256::new_from_slice(mailbox.dial_auth_key())
        .map_err(|_| CoreError::InvalidSignature)?;
    mac.update(&msg);
    Ok(mac.finalize().into_bytes().into())
}

/// Verifies a `/v2/relay` `dial_token` in constant time against `mailbox`.
pub fn verify_v2_relay_dial(
    mailbox: &DerivedMailbox,
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    conn_id: &[u8; 16],
    dial_token: &[u8; 32],
) -> Result<(), CoreError> {
    let expected = sign_v2_relay_dial(mailbox, relay_host, challenge_nonce, conn_id)?;
    if !bool::from(expected.ct_eq(dial_token)) {
        return Err(CoreError::InvalidSignature);
    }
    Ok(())
}

/// Verifies an incoming `/v2/relay` `dial_token` against any epoch inside `window`.
pub fn verify_v2_relay_dial_in_window<'a>(
    window: &'a RelayEpochWindow,
    epoch: u64,
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    conn_id: &[u8; 16],
    dial_token: &[u8; 32],
) -> Result<&'a DerivedMailbox, CoreError> {
    let host = canonical_relay_host(relay_host)?;
    let mut matched: Option<&'a DerivedMailbox> = None;
    for candidate in window.mailboxes() {
        let ok = verify_v2_relay_dial(candidate, &host, challenge_nonce, conn_id, dial_token)
            .is_ok()
            && candidate.epoch == epoch;
        if ok {
            matched = Some(candidate);
        }
    }
    matched.ok_or(CoreError::InvalidSignature)
}

/// Signs a `/v2/relay` `accept` proof binding `relay_host`, `challenge_nonce`, `conn_id`, and `epoch`.
pub fn sign_v2_relay_accept(
    mailbox: &DerivedMailbox,
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    conn_id: &[u8; 16],
) -> Result<[u8; 64], CoreError> {
    let host = canonical_relay_host(relay_host)?;
    let msg = relay_accept_bytes(&host, challenge_nonce, conn_id, mailbox.epoch);
    Ok(mailbox.signing_key().sign(&msg).to_bytes())
}

/// Verifies a `/v2/relay` `accept` signature strictly against `mailbox_id`.
pub fn verify_v2_relay_accept(
    mailbox_id: &[u8; 32],
    epoch: u64,
    relay_host: &str,
    challenge_nonce: &[u8; 32],
    conn_id: &[u8; 16],
    sig: &[u8; 64],
) -> Result<(), CoreError> {
    let host = canonical_relay_host(relay_host)?;
    if !is_valid_ed25519_public_key(mailbox_id) {
        return Err(CoreError::InvalidSignature);
    }
    let vk = VerifyingKey::from_bytes(mailbox_id).map_err(|_| CoreError::InvalidSignature)?;
    let ed_sig = Ed25519Signature::from_bytes(sig);
    let msg = relay_accept_bytes(&host, challenge_nonce, conn_id, epoch);
    vk.verify_strict(&msg, &ed_sig)
        .map_err(|_| CoreError::InvalidSignature)
}

// ---------------------------------------------------------------------------
// 3. Bucketed Inner Frame Padding & Cover Frames
// ---------------------------------------------------------------------------

/// Opt-in bucketed inner frame padding configuration for [`SealedSession`].
///
/// Fields are private so all instances uphold ascending, in-range bucket invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingPolicy {
    enabled: bool,
    buckets: Vec<usize>,
    require_padded_rx: bool,
}

impl Default for PaddingPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl PaddingPolicy {
    /// Legacy v1 unpadded transport framing (`enabled = false`).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            buckets: Vec::new(),
            require_padded_rx: false,
        }
    }

    /// Standard Wire v2 padding policy using [`V2_PADDING_BUCKETS`].
    #[must_use]
    pub fn v2_default() -> Self {
        Self {
            enabled: true,
            buckets: V2_PADDING_BUCKETS.to_vec(),
            require_padded_rx: false,
        }
    }

    /// Strict Wire v2 padding policy rejecting unpadded `0x01..=0x07` inbound frames.
    #[must_use]
    pub fn v2_strict() -> Self {
        Self {
            enabled: true,
            buckets: V2_PADDING_BUCKETS.to_vec(),
            require_padded_rx: true,
        }
    }

    /// Constructs a custom padding policy after validating strictly ascending bucket sizes.
    pub fn with_buckets(buckets: Vec<usize>, require_padded_rx: bool) -> Result<Self, CoreError> {
        if buckets.is_empty() {
            return Err(CoreError::InvalidInnerFramePayload(
                "padding bucket list cannot be empty",
            ));
        }
        let mut prev = 0usize;
        for &b in &buckets {
            if !(4..=MAX_TRANSPORT_PLAINTEXT).contains(&b) || b <= prev {
                return Err(CoreError::InvalidInnerFramePayload(
                    "padding buckets must be strictly increasing within 4..=65503",
                ));
            }
            prev = b;
        }
        Ok(Self {
            enabled: true,
            buckets,
            require_padded_rx,
        })
    }

    /// Reports whether outbound v2 bucketed padding is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the configured ascending bucket sizes.
    #[must_use]
    pub fn buckets(&self) -> &[usize] {
        &self.buckets
    }

    /// Reports whether inbound unpadded `0x01..=0x07` frames are rejected.
    #[must_use]
    pub const fn require_padded_rx(&self) -> bool {
        self.require_padded_rx
    }
}

/// Pads an inner `0x01..=0x07` or `0x0A..=0x0F` frame into a `0x09 PADDED` envelope aligned to
/// `policy.buckets()`, failing with `FrameTooLarge` when no bucket holds `4 + payload.len()`.
pub fn pad_inner_frame(
    kind: InnerFrameType,
    payload: &[u8],
    policy: &PaddingPolicy,
) -> Result<Vec<u8>, CoreError> {
    if !policy.enabled {
        return Err(CoreError::InvalidInnerFramePayload(
            "pad_inner_frame requires an enabled PaddingPolicy",
        ));
    }
    if matches!(kind, InnerFrameType::Padding | InnerFrameType::Padded) {
        return Err(CoreError::InvalidInnerFramePayload(
            "cannot wrap PADDING or PADDED inside PADDED",
        ));
    }
    validate_inner_payload(kind, payload)?;
    if payload.len() > MAX_PADDED_PAYLOAD_LEN {
        return Err(CoreError::FrameTooLarge {
            len: 4 + payload.len(),
            max: MAX_TRANSPORT_PLAINTEXT,
        });
    }
    let needed = 4 + payload.len();
    let bucket = policy
        .buckets
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .ok_or(CoreError::FrameTooLarge {
            len: needed,
            max: policy
                .buckets
                .last()
                .copied()
                .unwrap_or(MAX_TRANSPORT_PLAINTEXT),
        })?;
    let real_len = u16::try_from(payload.len()).map_err(|_| CoreError::FrameTooLarge {
        len: needed,
        max: MAX_TRANSPORT_PLAINTEXT,
    })?;
    let mut out = vec![0u8; bucket];
    out[0] = InnerFrameType::Padded as u8;
    out[1] = kind as u8;
    out[2..4].copy_from_slice(&real_len.to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    Ok(out)
}

/// Unpads a `0x09 PADDED` inner plaintext frame, validating zero padding in constant time.
pub fn unpad_inner_frame(plaintext: &[u8]) -> Result<(InnerFrameType, Vec<u8>), CoreError> {
    if plaintext.is_empty() {
        return Err(CoreError::EmptyInnerFrame);
    }
    if plaintext.len() > MAX_TRANSPORT_PLAINTEXT {
        return Err(CoreError::FrameTooLarge {
            len: plaintext.len(),
            max: MAX_TRANSPORT_PLAINTEXT,
        });
    }
    if plaintext[0] != InnerFrameType::Padded as u8 {
        return Err(CoreError::InvalidInnerFramePayload(
            "expected 0x09 PADDED frame tag",
        ));
    }
    if plaintext.len() < 4 {
        return Err(CoreError::InvalidInnerFramePayload(
            "truncated 0x09 PADDED header",
        ));
    }
    let padded_body = &plaintext[1..];
    let inner_kind = InnerFrameType::try_from(padded_body[0])?;
    if matches!(inner_kind, InnerFrameType::Padding | InnerFrameType::Padded) {
        return Err(CoreError::InvalidInnerFramePayload(
            "nested PADDED or cover frame inside PADDED is disallowed",
        ));
    }
    let real_len = usize::from(u16::from_be_bytes([padded_body[1], padded_body[2]]));
    if real_len > padded_body.len() - 3 {
        return Err(CoreError::InvalidInnerFramePayload(
            "PADDED real_payload_len exceeds frame body",
        ));
    }
    let body = &padded_body[3..];
    let mut nonzero = 0u8;
    for &b in &body[real_len..] {
        nonzero |= b;
    }
    if !bool::from(nonzero.ct_eq(&0u8)) {
        return Err(CoreError::InvalidInnerFramePayload(
            "non-zero padding byte in PADDED frame",
        ));
    }
    let payload = &body[..real_len];
    validate_inner_payload(inner_kind, payload)?;
    Ok((inner_kind, payload.to_vec()))
}

/// Encodes a pure `0x08 PADDING` cover frame of exactly `bucket_size` plaintext bytes.
pub fn encode_dummy_cover_frame(bucket_size: usize) -> Result<Vec<u8>, CoreError> {
    if bucket_size == 0 || bucket_size > MAX_TRANSPORT_PLAINTEXT {
        return Err(CoreError::InvalidInnerFramePayload(
            "cover frame bucket size out of range 1..=65503",
        ));
    }
    let mut out = vec![0u8; bucket_size];
    out[0] = InnerFrameType::Padding as u8;
    Ok(out)
}

/// Decoded inner frame from a v2 transport plaintext.
#[derive(Clone, PartialEq, Eq)]
pub enum V2InnerFrame {
    /// A decoded frame. The payload is wiped on drop because `0x0B` carries a group key.
    Frame {
        kind: InnerFrameType,
        payload: Zeroizing<Vec<u8>>,
    },
    DummyCover {
        plaintext_len: usize,
    },
}

impl fmt::Debug for V2InnerFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame { kind, .. }
                if matches!(
                    *kind,
                    InnerFrameType::GroupRendezvous | InnerFrameType::GroupEdgeBootstrap
                ) =>
            {
                f.debug_struct("Frame")
                    .field("kind", kind)
                    .field("payload", &"<redacted>")
                    .finish()
            }
            Self::Frame { kind, payload } => f
                .debug_struct("Frame")
                .field("kind", kind)
                .field("payload", payload)
                .finish(),
            Self::DummyCover { plaintext_len } => f
                .debug_struct("DummyCover")
                .field("plaintext_len", plaintext_len)
                .finish(),
        }
    }
}

/// Frames valid only inside `0x09 PADDED`: never sealed or accepted bare.
const fn is_padded_only_frame(kind: InnerFrameType) -> bool {
    matches!(
        kind,
        InnerFrameType::GroupManifest
            | InnerFrameType::GroupRendezvous
            | InnerFrameType::RouteSet
            | InnerFrameType::PathUpgrade
            | InnerFrameType::GroupBundle
            | InnerFrameType::GroupEdgeBootstrap
    )
}

/// Decodes a decrypted transport plaintext supporting `0x08` cover frames, `0x09` padded envelopes,
/// and optionally unpadded v1 `0x01..=0x07` frames.
pub fn decode_v2_inner_frame(
    plaintext: &[u8],
    allow_unpadded_v1: bool,
) -> Result<V2InnerFrame, CoreError> {
    if plaintext.is_empty() {
        return Err(CoreError::EmptyInnerFrame);
    }
    if plaintext.len() > MAX_TRANSPORT_PLAINTEXT {
        return Err(CoreError::FrameTooLarge {
            len: plaintext.len(),
            max: MAX_TRANSPORT_PLAINTEXT,
        });
    }
    match plaintext[0] {
        x if x == InnerFrameType::Padding as u8 => {
            let mut nonzero = 0u8;
            for &b in &plaintext[1..] {
                nonzero |= b;
            }
            if !bool::from(nonzero.ct_eq(&0u8)) {
                return Err(CoreError::InvalidInnerFramePayload(
                    "non-zero byte inside 0x08 cover frame",
                ));
            }
            Ok(V2InnerFrame::DummyCover {
                plaintext_len: plaintext.len(),
            })
        }
        x if x == InnerFrameType::Padded as u8 => {
            let (kind, payload) = unpad_inner_frame(plaintext)?;
            Ok(V2InnerFrame::Frame {
                kind,
                payload: Zeroizing::new(payload),
            })
        }
        other => {
            if !allow_unpadded_v1 || !(0x01..=0x07).contains(&other) {
                return Err(CoreError::UnknownInnerFrameType(other));
            }
            let (kind, payload) = decode_inner_frame(plaintext)?;
            Ok(V2InnerFrame::Frame {
                kind,
                payload: Zeroizing::new(payload.to_vec()),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Jittered Keepalive & Rekey Scheduling + SealedSession
// ---------------------------------------------------------------------------

/// Per-epoch rekey frame count and age thresholds, bounded below Noise nonce exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RekeyThresholds {
    pub max_frames: u64,
    pub max_age_ms: u64,
}

impl Default for RekeyThresholds {
    fn default() -> Self {
        Self {
            max_frames: REKEY_MAX_FRAMES,
            max_age_ms: REKEY_MAX_AGE_MS,
        }
    }
}

impl RekeyThresholds {
    /// Validates and constructs bounded [`RekeyThresholds`].
    pub fn new(max_frames: u64, max_age_ms: u64) -> Result<Self, CoreError> {
        if max_frames == 0
            || max_frames > MAX_REKEY_FRAMES_CEILING
            || max_age_ms == 0
            || max_age_ms > MAX_REKEY_AGE_MS_CEILING
        {
            return Err(CoreError::ProtocolViolation(
                "rekey thresholds out of safe bounds",
            ));
        }
        Ok(Self {
            max_frames,
            max_age_ms,
        })
    }
}

/// Bounded CSPRNG jitter policy for v2 keepalive pings and `0x04 REKEY` thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleJitterPolicy {
    pub ping_interval_ms: u64,
    pub ping_jitter_bps: u16,
    pub rekey_max_frames: u64,
    pub rekey_max_age_secs: u64,
    pub rekey_min_pct_bps: u16,
}

impl Default for ScheduleJitterPolicy {
    fn default() -> Self {
        Self {
            ping_interval_ms: DEFAULT_PING_INTERVAL_MS,
            ping_jitter_bps: DEFAULT_PING_JITTER_BPS,
            rekey_max_frames: REKEY_MAX_FRAMES,
            rekey_max_age_secs: REKEY_MAX_AGE_MS / 1_000,
            rekey_min_pct_bps: DEFAULT_REKEY_MIN_PCT_BPS,
        }
    }
}

impl ScheduleJitterPolicy {
    /// Returns the mobile battery-conscious keepalive and rekey policy (`60..=90 s` pings).
    #[must_use]
    pub const fn low_power() -> Self {
        Self {
            ping_interval_ms: LOW_POWER_PING_INTERVAL_MS,
            ping_jitter_bps: LOW_POWER_PING_JITTER_BPS,
            rekey_max_frames: REKEY_MAX_FRAMES,
            rekey_max_age_secs: REKEY_MAX_AGE_MS / 1_000,
            rekey_min_pct_bps: DEFAULT_REKEY_MIN_PCT_BPS,
        }
    }

    /// Validates and constructs a [`ScheduleJitterPolicy`].
    pub fn new(
        ping_interval_ms: u64,
        ping_jitter_bps: u16,
        rekey_max_frames: u64,
        rekey_max_age_secs: u64,
        rekey_min_pct_bps: u16,
    ) -> Result<Self, CoreError> {
        if ping_interval_ms == 0
            || rekey_max_frames == 0
            || rekey_max_frames > MAX_REKEY_FRAMES_CEILING
            || rekey_max_age_secs == 0
            || rekey_max_age_secs.saturating_mul(1_000) > MAX_REKEY_AGE_MS_CEILING
        {
            return Err(CoreError::ProtocolViolation(
                "schedule intervals and thresholds out of safe bounds",
            ));
        }
        if ping_jitter_bps > 10_000 || rekey_min_pct_bps == 0 || rekey_min_pct_bps > 10_000 {
            return Err(CoreError::ProtocolViolation(
                "basis-point jitter parameters out of bounds",
            ));
        }
        Ok(Self {
            ping_interval_ms,
            ping_jitter_bps,
            rekey_max_frames,
            rekey_max_age_secs,
            rekey_min_pct_bps,
        })
    }

    /// Returns inclusive `[min_ms, max_ms]` keepalive delay bounds.
    #[must_use]
    pub fn ping_bounds_ms(&self) -> (u64, u64) {
        let bps = u128::from(self.ping_jitter_bps.min(10_000));
        let delta = ((u128::from(self.ping_interval_ms) * bps) / 10_000) as u64;
        let min_ms = self.ping_interval_ms.saturating_sub(delta).max(1);
        let max_ms = self.ping_interval_ms.saturating_add(delta).max(min_ms);
        (min_ms, max_ms)
    }

    /// Returns inclusive `[min_frames, max_frames]` rekey frame bounds.
    #[must_use]
    pub fn rekey_frame_bounds(&self) -> (u64, u64) {
        let max_f = self.rekey_max_frames.clamp(1, MAX_REKEY_FRAMES_CEILING);
        let pct = u128::from(self.rekey_min_pct_bps.clamp(1, 10_000));
        let min_f = ((u128::from(max_f) * pct) / 10_000).max(1) as u64;
        (min_f, max_f.max(min_f))
    }

    /// Returns inclusive `[min_age_ms, max_age_ms]` rekey duration bounds.
    #[must_use]
    pub fn rekey_age_bounds_ms(&self) -> (u64, u64) {
        let max_ms = self
            .rekey_max_age_secs
            .saturating_mul(1_000)
            .clamp(1, MAX_REKEY_AGE_MS_CEILING);
        let pct = u128::from(self.rekey_min_pct_bps.clamp(1, 10_000));
        let min_ms = ((u128::from(max_ms) * pct) / 10_000).max(1) as u64;
        (min_ms, max_ms.max(min_ms))
    }

    /// Samples the next jittered keepalive ping delay in milliseconds using the platform CSPRNG.
    pub fn next_ping_delay_ms(&self) -> Result<u64, CoreError> {
        let (min_ms, max_ms) = self.ping_bounds_ms();
        sample_uniform_range(min_ms, max_ms, || {
            Ok(u64::from_le_bytes(random_bytes::<8>()?))
        })
    }

    /// Deterministically samples the next jittered keepalive ping delay from `(seed, counter)`.
    #[must_use]
    pub fn next_ping_delay_ms_from_seed(&self, seed: &[u8; 32], counter: u64) -> u64 {
        let (min_ms, max_ms) = self.ping_bounds_ms();
        sample_uniform_seeded(seed, b"tendril-v2-ping-jitter", counter, min_ms, max_ms)
    }

    /// Samples jittered per-epoch [`RekeyThresholds`] using the platform CSPRNG.
    pub fn sample_rekey_thresholds(&self) -> Result<RekeyThresholds, CoreError> {
        let (min_f, max_f) = self.rekey_frame_bounds();
        let (min_a, max_a) = self.rekey_age_bounds_ms();
        Ok(RekeyThresholds {
            max_frames: sample_uniform_range(min_f, max_f, || {
                Ok(u64::from_le_bytes(random_bytes::<8>()?))
            })?,
            max_age_ms: sample_uniform_range(min_a, max_a, || {
                Ok(u64::from_le_bytes(random_bytes::<8>()?))
            })?,
        })
    }

    /// Deterministically samples [`RekeyThresholds`] from `(seed, epoch)`.
    #[must_use]
    pub fn sample_rekey_thresholds_from_seed(
        &self,
        seed: &[u8; 32],
        epoch: u64,
    ) -> RekeyThresholds {
        let (min_f, max_f) = self.rekey_frame_bounds();
        let (min_a, max_a) = self.rekey_age_bounds_ms();
        RekeyThresholds {
            max_frames: sample_uniform_seeded(
                seed,
                b"tendril-v2-rekey-frames",
                epoch,
                min_f,
                max_f,
            ),
            max_age_ms: sample_uniform_seeded(seed, b"tendril-v2-rekey-age", epoch, min_a, max_a),
        }
    }
}

fn sample_uniform_range<F>(min: u64, max: u64, mut next_u64: F) -> Result<u64, CoreError>
where
    F: FnMut() -> Result<u64, CoreError>,
{
    if min >= max {
        return Ok(min);
    }
    let span = u128::from(max - min) + 1;
    let total = 1u128 << 64;
    let zone = total - (total % span);
    loop {
        let raw = u128::from(next_u64()?);
        if raw < zone {
            return Ok(min + (raw % span) as u64);
        }
    }
}

fn sample_uniform_seeded(seed: &[u8; 32], label: &[u8], counter: u64, min: u64, max: u64) -> u64 {
    let mut attempt = 0u64;
    sample_uniform_range(min, max, || {
        let mut mac = HmacSha256::new_from_slice(seed).expect("HMAC-SHA256 accepts 32-byte key");
        mac.update(label);
        mac.update(&counter.to_be_bytes());
        mac.update(&attempt.to_be_bytes());
        let digest: [u8; 32] = mac.finalize().into_bytes().into();
        attempt = attempt.wrapping_add(1);
        Ok(u64::from_le_bytes(digest[..8].try_into().expect("8 bytes")))
    })
    .expect("infallible seeded sampler")
}

/// Indicates whether the current epoch has reached its frame or age rekey boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RekeyStatus {
    Ok,
    RekeyDue,
}

/// Ciphertext and rekey status produced by [`SealedSession::seal`] and [`SealedSession::seal_dummy_cover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealOutcome {
    pub ciphertext: Vec<u8>,
    pub rekey_status: RekeyStatus,
}

/// Sans-I/O sealed transport wrapper supporting v1 unpadded mode and v2 bucketed padding,
/// cover frames, and jittered rekey thresholds.
pub struct SealedSession {
    transport: NoiseTransport,
    padding: PaddingPolicy,
    rekey: RekeyThresholds,
    jitter: Option<ScheduleJitterPolicy>,
    frames_sent: u64,
    last_rekey_ms: u64,
    closing: Closing,
    stream_mode: bool,
    refusal_mode: RefusalMode,
    /// End of the stream found while sealing, for the next [`SealedSession::drain_stream`].
    stream_end: Option<StreamError>,
    /// `RESET` this side sealed, for the next call that has the intake.
    reset_sent: Option<ResetCode>,
    /// True when established via a share link (`ADR-0008`), gating `0x02`/`0x03`/`0x0A..=0x0F`.
    share_session: bool,
}

/// Progress of the one close recorded by [`SealedSession::request_close`].
#[derive(Clone, Copy)]
enum Closing {
    No,
    Pending(StreamClose),
    Sealed,
}

impl SealedSession {
    /// Creates a [`SealedSession`] with v1 defaults (no inner padding, standard fixed rekey limits).
    #[must_use]
    pub fn new(transport: NoiseTransport) -> Self {
        Self {
            transport,
            padding: PaddingPolicy::disabled(),
            rekey: RekeyThresholds::default(),
            jitter: None,
            frames_sent: 0,
            last_rekey_ms: 0,
            closing: Closing::No,
            stream_mode: false,
            refusal_mode: RefusalMode::Off,
            stream_end: None,
            reset_sent: None,
            share_session: false,
        }
    }

    /// Creates a [`SealedSession`] configured with explicit v2 padding and rekey policies.
    ///
    /// Clamps `rekey` thresholds below [`MAX_REKEY_FRAMES_CEILING`] and [`MAX_REKEY_AGE_MS_CEILING`].
    #[must_use]
    pub fn with_v2_policies(
        transport: NoiseTransport,
        padding: PaddingPolicy,
        rekey: RekeyThresholds,
        jitter: Option<ScheduleJitterPolicy>,
        now_ms: u64,
    ) -> Self {
        Self {
            transport,
            padding,
            rekey: RekeyThresholds {
                max_frames: rekey.max_frames.clamp(1, MAX_REKEY_FRAMES_CEILING),
                max_age_ms: rekey.max_age_ms.clamp(1, MAX_REKEY_AGE_MS_CEILING),
            },
            jitter,
            frames_sent: 0,
            last_rekey_ms: now_ms,
            closing: Closing::No,
            stream_mode: false,
            refusal_mode: RefusalMode::Off,
            stream_end: None,
            reset_sent: None,
            share_session: false,
        }
    }

    /// Records what the handshake settled about this session.
    const fn with_modes(mut self, stream_mode: bool, refusal_mode: RefusalMode) -> Self {
        self.stream_mode = stream_mode;
        self.refusal_mode = refusal_mode;
        self
    }

    /// Marks this session as established via a share link, enforcing bilateral transport gating.
    const fn with_share_session(mut self, share_session: bool) -> Self {
        self.share_session = share_session;
        self
    }

    /// `true` when this session was established via a revocable share link (`ADR-0008`).
    #[must_use]
    pub const fn is_share_session(&self) -> bool {
        self.share_session
    }

    /// `true` when every `0x01 DATA` payload of this session is a stream frame.
    #[must_use]
    pub const fn stream_mode(&self) -> bool {
        self.stream_mode
    }

    /// The mode this session was accepted under, for [`SessionPeer::inactive_close_code`].
    #[must_use]
    pub const fn refusal_mode(&self) -> RefusalMode {
        self.refusal_mode
    }

    /// Connects the application's `stream` to `intake`, once; see [`StreamIntake::attach`] for
    /// the errors. `intake` is the one [`V2SessionInitiator::into_sealed_parts`] or
    /// [`V2SessionResponder::into_sealed_parts`] returned with this session.
    ///
    /// A violation received before this has already recorded its close.
    pub fn attach_stream(
        &mut self,
        intake: &mut StreamIntake,
        stream: &mut ByteStream,
    ) -> Result<(), StreamError> {
        self.settle(intake);
        intake.attach(stream)
    }

    /// Moves received payloads, then a recorded end, into the attached `stream`. Call it after
    /// every [`Self::receive_stream_data`], after a failed [`Self::seal_stream_frame`] and at the
    /// end of input.
    ///
    /// On a violation `stream` has failed and the `1002` close is recorded
    /// ([`Self::pending_close`]).
    pub fn drain_stream(
        &mut self,
        intake: &mut StreamIntake,
        stream: &mut ByteStream,
    ) -> Result<(), StreamError> {
        self.settle(intake);
        let res = intake.drain(stream);
        if let Err(err @ StreamError::Protocol(_)) = res {
            self.request_close(StreamClose::violation(err));
        }
        res
    }

    /// Takes one unsealed `0x01 DATA` payload of a stream session: checks that `roster` still
    /// admits `peer`, then hands the payload to `intake`.
    ///
    /// On a violation or an inactive peer `intake` holds the cause and the close is recorded
    /// ([`Self::pending_close`]).
    pub fn receive_stream_data(
        &mut self,
        intake: &mut StreamIntake,
        payload: Vec<u8>,
        peer: SessionPeer<'_>,
        roster: &Roster,
        now_unix: u64,
    ) {
        self.settle(intake);
        let mode = self.refusal_mode;
        if let Err(close) = receive_stream_data(intake, payload, peer, roster, now_unix, mode) {
            self.request_close(close);
        }
    }

    /// Seals one stream frame after checking that `roster` still admits `peer`, with a
    /// `0x04 REKEY` before it when one is due. Write both or abandon the transport.
    ///
    /// When the peer is not active, this seals nothing, records [`StreamError::PeerRevoked`] for
    /// the next [`Self::drain_stream`], records the close ([`Self::pending_close`]) and returns
    /// the roster error.
    pub fn seal_stream_frame(
        &mut self,
        frame: &[u8],
        peer: SessionPeer<'_>,
        roster: &Roster,
        now_unix: u64,
        now_ms: u64,
    ) -> Result<(Option<Vec<u8>>, SealOutcome), CoreError> {
        if !self.stream_mode {
            return Err(NO_STREAM);
        }
        self.check_not_closing()?;
        if let Err(err) = peer.check_active_at(roster, now_unix) {
            self.stream_end.get_or_insert(StreamError::PeerRevoked);
            self.request_close(peer.inactive_close(roster, now_unix, self.refusal_mode));
            return Err(err);
        }
        let plaintext = self.encode_plaintext(InnerFrameType::Data, frame)?;
        let sealed = self.seal_plaintext_auto_rekey(&plaintext, now_ms)?;
        if let Ok(StreamFrame::Reset(code)) = StreamFrame::decode(frame) {
            self.reset_sent.get_or_insert(code);
        }
        Ok(sealed)
    }

    /// Tells `intake` what sealing found out about the stream.
    fn settle(&self, intake: &mut StreamIntake) {
        // Nothing but the close can follow the `RESET`, so it is the first cause.
        if let Some(code) = self.reset_sent {
            intake.reset_sent(code);
        }
        if let Some(err) = self.stream_end {
            intake.fail(err);
        }
    }

    /// Records the `0x07 CLOSE` that ends this session, without sealing it. The first one stays.
    ///
    /// From then on [`Self::unseal`] and every seal fail, except the one
    /// [`Self::seal_pending_close`], which the caller runs under the lock that orders its writes.
    pub const fn request_close(&mut self, close: StreamClose) {
        if matches!(self.closing, Closing::No) {
            self.closing = Closing::Pending(close);
        }
    }

    /// The recorded close that [`Self::seal_pending_close`] has not sealed yet.
    #[must_use]
    pub const fn pending_close(&self) -> Option<StreamClose> {
        match self.closing {
            Closing::Pending(close) => Some(close),
            Closing::No | Closing::Sealed => None,
        }
    }

    /// Seals the recorded close as the last frame of the session. Works once.
    pub fn seal_pending_close(&mut self) -> Result<Vec<u8>, CoreError> {
        let close = self
            .pending_close()
            .ok_or(CoreError::NotReady("no close is pending"))?;
        let payload = close_payload(close.code, close.reason);
        let plaintext = self.prepare_inner_plaintext(InnerFrameType::Close, &payload)?;
        self.closing = Closing::Sealed;
        self.stream_end.get_or_insert(StreamError::Closed);
        self.transport.write_message_vec(&plaintext)
    }

    const fn check_not_closing(&self) -> Result<(), CoreError> {
        match self.closing {
            Closing::No => Ok(()),
            Closing::Pending(_) | Closing::Sealed => Err(SESSION_CLOSING),
        }
    }

    /// Returns the active [`RekeyThresholds`] for this cipher epoch.
    #[must_use]
    pub const fn rekey_thresholds(&self) -> RekeyThresholds {
        self.rekey
    }

    /// Returns the count of transport frames sealed in the current outgoing key epoch.
    #[must_use]
    pub const fn frames_sent(&self) -> u64 {
        self.frames_sent
    }

    /// Returns the current outgoing AEAD nonce counter.
    #[must_use]
    pub const fn tx_nonce(&self) -> u64 {
        self.transport.tx_nonce()
    }

    /// Returns the current incoming AEAD nonce counter.
    #[must_use]
    pub const fn rx_nonce(&self) -> u64 {
        self.transport.rx_nonce()
    }

    /// Evaluates whether an outgoing `0x04 REKEY` is currently due at `now_ms`.
    #[must_use]
    pub fn rekey_status(&self, now_ms: u64) -> RekeyStatus {
        if self.frames_sent >= self.rekey.max_frames
            || now_ms.saturating_sub(self.last_rekey_ms) >= self.rekey.max_age_ms
        {
            RekeyStatus::RekeyDue
        } else {
            RekeyStatus::Ok
        }
    }

    /// Derives `(reconnect_secret, mailbox_secret)` bound to `host_static_pub`.
    #[must_use]
    pub fn export_v2_secrets(
        &self,
        host_static_pub: &[u8; 32],
    ) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        self.transport.export_v2_secrets(host_static_pub)
    }

    /// Returns the active [`PaddingPolicy`] governing this session.
    #[must_use]
    pub const fn padding(&self) -> &PaddingPolicy {
        &self.padding
    }

    /// Pre-validates and encodes (with padding when enabled) an inner frame without mutating TX state.
    ///
    /// Refuses `Data` on a stream session: use [`Self::seal_stream_frame`].
    pub fn prepare_inner_plaintext(
        &self,
        kind: InnerFrameType,
        payload: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.stream_mode && kind == InnerFrameType::Data {
            return Err(NO_MESSAGES);
        }
        self.encode_plaintext(kind, payload)
    }

    fn encode_plaintext(
        &self,
        kind: InnerFrameType,
        payload: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.share_session && is_share_forbidden_frame(kind) {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        if matches!(
            kind,
            InnerFrameType::Rekey | InnerFrameType::Padding | InnerFrameType::Padded
        ) {
            return Err(CoreError::InvalidInnerFramePayload(
                "use seal_rekey() or seal_dummy_cover() for Rekey/Padding frames",
            ));
        }
        if self.padding.enabled {
            Ok(Zeroizing::new(pad_inner_frame(
                kind,
                payload,
                &self.padding,
            )?))
        } else if is_padded_only_frame(kind) {
            Err(CoreError::UnknownInnerFrameType(kind as u8))
        } else {
            Ok(Zeroizing::new(encode_inner_frame(kind, payload)?))
        }
    }

    fn prepare_dummy_plaintext(&self, bucket: usize) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if !self.padding.enabled {
            return Err(CoreError::InvalidInnerFramePayload(
                "0x08 cover frames require an enabled PaddingPolicy",
            ));
        }
        if !self.padding.buckets.contains(&bucket) {
            return Err(CoreError::InvalidInnerFramePayload(
                "cover bucket not in PaddingPolicy buckets",
            ));
        }
        Ok(Zeroizing::new(encode_dummy_cover_frame(bucket)?))
    }

    fn seal_prepared_plaintext(
        &mut self,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<SealOutcome, CoreError> {
        self.check_not_closing()?;
        if self.frames_sent >= MAX_REKEY_FRAMES_CEILING {
            return Err(CoreError::ProtocolViolation(
                "hard rekey frame ceiling reached; call seal_rekey()",
            ));
        }
        let ciphertext = self.transport.write_message_vec(plaintext)?;
        self.frames_sent = self.frames_sent.saturating_add(1);
        let rekey_status = self.rekey_status(now_ms);
        Ok(SealOutcome {
            ciphertext,
            rekey_status,
        })
    }

    /// Seals one inner frame (`0x01..=0x03`, `0x05..=0x07`, or `0x0A..=0x0F` when padding is
    /// enabled), applying `PaddingPolicy` when enabled.
    ///
    /// Rejects `Rekey`, `Padding`, and `Padded` (use [`Self::seal_rekey`] and
    /// [`Self::seal_dummy_cover`]), the padded-only `0x0A..=0x0F` without padding, and a frame no
    /// bucket fits (`FrameTooLarge`); every failure leaves TX nonce and frame counters unchanged.
    pub fn seal(
        &mut self,
        kind: InnerFrameType,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<SealOutcome, CoreError> {
        let plaintext = self.prepare_inner_plaintext(kind, payload)?;
        self.seal_prepared_plaintext(&plaintext, now_ms)
    }

    /// Seals one pure `0x08 PADDING` cover frame sized to `bucket`.
    pub fn seal_dummy_cover(
        &mut self,
        bucket: usize,
        now_ms: u64,
    ) -> Result<SealOutcome, CoreError> {
        let plaintext = self.prepare_dummy_plaintext(bucket)?;
        self.seal_prepared_plaintext(&plaintext, now_ms)
    }

    /// Seals a `0x04 REKEY` frame and advances the outgoing Noise cipher key and rekey epoch.
    ///
    /// Pre-pads the `REKEY` frame and samples the next epoch's thresholds BEFORE mutating the
    /// outgoing cipher state so any failure leaves TX keys and nonces unchanged.
    pub fn seal_rekey(&mut self, now_ms: u64) -> Result<Vec<u8>, CoreError> {
        self.check_not_closing()?;
        let plaintext = if self.padding.enabled {
            Zeroizing::new(pad_inner_frame(InnerFrameType::Rekey, &[], &self.padding)?)
        } else {
            Zeroizing::new(encode_inner_frame(InnerFrameType::Rekey, &[])?)
        };
        let next_thresholds = match self.jitter {
            Some(ref policy) => Some(policy.sample_rekey_thresholds()?),
            None => None,
        };
        let ciphertext = self.transport.write_message_vec(&plaintext)?;
        self.transport.rekey_outgoing()?;
        self.frames_sent = 0;
        self.last_rekey_ms = now_ms;
        if let Some(next) = next_thresholds {
            self.rekey = next;
        }
        Ok(ciphertext)
    }

    /// Atomically validates/pads `(kind, payload)`, triggers `seal_rekey()` if due, and seals the frame.
    ///
    /// If validation or padding fails, neither `seal_rekey()` nor `seal()` mutates TX state.
    pub fn seal_auto_rekey(
        &mut self,
        kind: InnerFrameType,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<(Option<Vec<u8>>, SealOutcome), CoreError> {
        let plaintext = self.prepare_inner_plaintext(kind, payload)?;
        self.seal_plaintext_auto_rekey(&plaintext, now_ms)
    }

    fn seal_plaintext_auto_rekey(
        &mut self,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<(Option<Vec<u8>>, SealOutcome), CoreError> {
        if plaintext.len().saturating_add(AEAD_TAG_LEN) > MAX_FRAME_LEN {
            return Err(CoreError::FrameTooLarge {
                len: plaintext.len().saturating_add(AEAD_TAG_LEN),
                max: MAX_FRAME_LEN,
            });
        }
        let rekey_ct = if self.rekey_status(now_ms) == RekeyStatus::RekeyDue {
            Some(self.seal_rekey(now_ms)?)
        } else {
            None
        };
        let outcome = self.seal_prepared_plaintext(plaintext, now_ms)?;
        Ok((rekey_ct, outcome))
    }

    /// Atomically validates `bucket`, triggers `seal_rekey()` if due, and seals a `0x08` cover frame.
    pub fn seal_dummy_cover_auto_rekey(
        &mut self,
        bucket: usize,
        now_ms: u64,
    ) -> Result<(Option<Vec<u8>>, SealOutcome), CoreError> {
        let plaintext = self.prepare_dummy_plaintext(bucket)?;
        let rekey_ct = if self.rekey_status(now_ms) == RekeyStatus::RekeyDue {
            Some(self.seal_rekey(now_ms)?)
        } else {
            None
        };
        let outcome = self.seal_prepared_plaintext(&plaintext, now_ms)?;
        Ok((rekey_ct, outcome))
    }

    /// Decrypts and decodes an incoming transport frame.
    ///
    /// In v1 mode (`!padding.is_enabled()`), rejects `0x08`, `0x09`, and the padded-only frames
    /// `0x0A..=0x0F` (`UnknownInnerFrameType`), which travel only inside `0x09 PADDED`.
    ///
    /// A returned `0x0B GROUP_RENDEZVOUS` payload carries the group rendezvous key. Callers MUST
    /// treat it as secret and wipe it (for example by moving it into `Zeroizing`) after decoding.
    /// In v2 mode, handles `0x08` cover and `0x09` padded frames, and automatically calls
    /// `rekey_incoming()` on `0x04 REKEY`.
    pub fn unseal(&mut self, ciphertext: &[u8]) -> Result<V2InnerFrame, CoreError> {
        self.check_not_closing()?;
        let plaintext = self.transport.read_message_vec(ciphertext)?;
        let decoded = if !self.padding.enabled {
            let (kind, payload) = decode_inner_frame(&plaintext)?;
            if matches!(kind, InnerFrameType::Padding | InnerFrameType::Padded)
                || is_padded_only_frame(kind)
            {
                return Err(CoreError::UnknownInnerFrameType(kind as u8));
            }
            V2InnerFrame::Frame {
                kind,
                payload: Zeroizing::new(payload.to_vec()),
            }
        } else {
            decode_v2_inner_frame(&plaintext, !self.padding.require_padded_rx)?
        };
        if self.share_session
            && let V2InnerFrame::Frame { kind, .. } = decoded
            && is_share_forbidden_frame(kind)
        {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        if let V2InnerFrame::Frame {
            kind: InnerFrameType::Rekey,
            ..
        } = decoded
        {
            self.transport.rekey_incoming()?;
        }
        Ok(decoded)
    }
}

impl fmt::Debug for SealedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSession")
            .field("padding_enabled", &self.padding.enabled)
            .field("frames_sent", &self.frames_sent)
            .field("rekey", &self.rekey)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// 5. Pseudonymous Paired Reconnect (`intent = 0x01`, `version = 0x02`)
// ---------------------------------------------------------------------------

/// Computes the 32-byte `HMAC-SHA256` pseudonymous rendezvous tag carried in v2 `msg1`.
#[must_use]
pub fn compute_rendezvous_mac(
    reconnect_secret: &[u8; 32],
    preamble: &[u8; PREAMBLE_LEN],
    e_i_pub: &[u8; 32],
    ekem_i_hash: &[u8; 32],
    rendezvous_nonce: &[u8; 16],
    ts_unix: u64,
) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(reconnect_secret).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(RENDEZVOUS_DOMAIN);
    mac.update(preamble);
    mac.update(e_i_pub);
    mac.update(ekem_i_hash);
    mac.update(rendezvous_nonce);
    mac.update(&ts_unix.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// Verifies a v2 `msg1` rendezvous MAC in constant time.
#[must_use]
pub fn verify_rendezvous_mac(
    reconnect_secret: &[u8; 32],
    preamble: &[u8; PREAMBLE_LEN],
    e_i_pub: &[u8; 32],
    ekem_i_hash: &[u8; 32],
    rendezvous_nonce: &[u8; 16],
    ts_unix: u64,
    candidate_mac: &[u8; 32],
) -> bool {
    let expected = compute_rendezvous_mac(
        reconnect_secret,
        preamble,
        e_i_pub,
        ekem_i_hash,
        rendezvous_nonce,
        ts_unix,
    );
    bool::from(expected.ct_eq(candidate_mac))
}

/// Length in bytes of [`RendezvousMacInput`]:
/// `preamble (6) || e_i_pub (32) || ekem_i_hash (32) || rendezvous_nonce (16) || ts_be (8)`.
const RENDEZVOUS_MAC_INPUT_LEN: usize = PREAMBLE_LEN + 32 + 32 + 16 + 8;
const _: () = assert!(RENDEZVOUS_MAC_INPUT_LEN == 94);

/// Packed `msg1` input bytes fed to [`RendezvousMacMidstate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RendezvousMacInput([u8; 94]);

impl RendezvousMacInput {
    /// Packs `preamble || e_i_pub || ekem_i_hash || rendezvous_nonce || ts_unix.to_be_bytes()`.
    #[must_use]
    pub fn new(
        preamble: &[u8; PREAMBLE_LEN],
        e_i_pub: &[u8; 32],
        ekem_i_hash: &[u8; 32],
        rendezvous_nonce: &[u8; 16],
        ts_unix: u64,
    ) -> Self {
        let mut buf = [0u8; 94];
        buf[..6].copy_from_slice(preamble);
        buf[6..38].copy_from_slice(e_i_pub);
        buf[38..70].copy_from_slice(ekem_i_hash);
        buf[70..86].copy_from_slice(rendezvous_nonce);
        buf[86..94].copy_from_slice(&ts_unix.to_be_bytes());
        Self(buf)
    }
}

/// Precomputed SHA-256 `ipad`/`opad` HMAC midstate for v2 `msg1` rendezvous scanning.
#[derive(Clone)]
pub struct RendezvousMacMidstate {
    ipad: Sha256,
    opad: Sha256,
}

impl RendezvousMacMidstate {
    /// Precomputes `ipad` (including `RENDEZVOUS_DOMAIN`) and `opad` blocks for `reconnect_secret`.
    #[must_use]
    pub fn new(reconnect_secret: &[u8; 32]) -> Self {
        let mut ipad_block = Zeroizing::new([0x36u8; 64]);
        let mut opad_block = Zeroizing::new([0x5cu8; 64]);
        for i in 0..32 {
            ipad_block[i] ^= reconnect_secret[i];
            opad_block[i] ^= reconnect_secret[i];
        }
        let mut ipad = Sha256::new();
        ipad.update(ipad_block.as_slice());
        ipad.update(RENDEZVOUS_DOMAIN);
        let mut opad = Sha256::new();
        opad.update(opad_block.as_slice());
        Self { ipad, opad }
    }

    /// Computes the 32-byte rendezvous MAC for a pre-packed [`RendezvousMacInput`].
    #[must_use]
    pub fn compute_input(&self, input: &RendezvousMacInput) -> [u8; 32] {
        let mut inner_hasher = self.ipad.clone();
        inner_hasher.update(input.0);
        let inner: Zeroizing<[u8; 32]> = Zeroizing::new(inner_hasher.finalize().into());
        let mut outer_hasher = self.opad.clone();
        outer_hasher.update(inner.as_slice());
        outer_hasher.finalize().into()
    }

    /// Verifies `candidate_mac` against `input` in constant time.
    #[must_use]
    pub fn verify_input(&self, input: &RendezvousMacInput, candidate_mac: &[u8; 32]) -> bool {
        bool::from(self.compute_input(input).ct_eq(candidate_mac))
    }

    /// Computes the 32-byte rendezvous MAC from unpacked `msg1` fields.
    #[must_use]
    pub fn compute(
        &self,
        preamble: &[u8; PREAMBLE_LEN],
        e_i_pub: &[u8; 32],
        ekem_i_hash: &[u8; 32],
        rendezvous_nonce: &[u8; 16],
        ts_unix: u64,
    ) -> [u8; 32] {
        self.compute_input(&RendezvousMacInput::new(
            preamble,
            e_i_pub,
            ekem_i_hash,
            rendezvous_nonce,
            ts_unix,
        ))
    }

    /// Verifies `candidate_mac` from unpacked `msg1` fields in constant time.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn verify(
        &self,
        preamble: &[u8; PREAMBLE_LEN],
        e_i_pub: &[u8; 32],
        ekem_i_hash: &[u8; 32],
        rendezvous_nonce: &[u8; 16],
        ts_unix: u64,
        candidate_mac: &[u8; 32],
    ) -> bool {
        self.verify_input(
            &RendezvousMacInput::new(preamble, e_i_pub, ekem_i_hash, rendezvous_nonce, ts_unix),
            candidate_mac,
        )
    }
}

impl fmt::Debug for RendezvousMacMidstate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousMacMidstate")
            .field("ipad", &"<redacted>")
            .field("opad", &"<redacted>")
            .finish()
    }
}

impl ZeroizeOnDrop for RendezvousMacMidstate {}

const _: fn(&Sha256) = |v| {
    let _: &dyn ZeroizeOnDrop = v;
};

/// Bounded replay cache rejecting repeated `rendezvous_nonce` values within the skew window.
#[derive(Debug, Default)]
pub struct RendezvousReplayCache {
    seen: BTreeSet<[u8; 16]>,
    by_expiry: BTreeSet<(u64, [u8; 16])>,
}

impl RendezvousReplayCache {
    /// Creates an empty bounded rendezvous replay cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now_unix: u64) {
        let cutoff = now_unix.saturating_sub(V2_RENDEZVOUS_MAX_SKEW_SECS);
        while let Some(&(ts, nonce)) = self.by_expiry.first() {
            if ts < cutoff {
                self.by_expiry.pop_first();
                self.seen.remove(&nonce);
            } else {
                break;
            }
        }
    }

    /// Returns current number of cached nonces (including unexpired entries).
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_expiry.len()
    }

    /// Returns `true` if no nonces are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_expiry.is_empty()
    }

    /// Checks whether `nonce` has already been seen in the active window.
    pub fn contains(&mut self, nonce: &[u8; 16], now_unix: u64) -> bool {
        self.prune(now_unix);
        self.seen.contains(nonce)
    }

    /// Returns `true` only if `nonce` is unseen and the active window has spare capacity.
    pub fn can_accept(&mut self, nonce: &[u8; 16], now_unix: u64) -> bool {
        self.prune(now_unix);
        !self.seen.contains(nonce) && self.by_expiry.len() < MAX_RENDEZVOUS_REPLAY_ENTRIES
    }

    /// Records an authenticated `nonce` at `ts_unix`, failing closed (`false`) if replayed or full.
    pub fn record(&mut self, nonce: [u8; 16], ts_unix: u64, now_unix: u64) -> bool {
        self.prune(now_unix);
        if self.seen.contains(&nonce) {
            return false;
        }
        if self.by_expiry.len() >= MAX_RENDEZVOUS_REPLAY_ENTRIES {
            return false;
        }
        self.seen.insert(nonce);
        self.by_expiry.insert((ts_unix, nonce));
        true
    }
}

/// Selects the smallest `V2_HANDSHAKE_BUCKETS` size that accommodates `needed` bytes.
pub fn select_handshake_bucket(needed: usize) -> Result<usize, CoreError> {
    V2_HANDSHAKE_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .ok_or(CoreError::FrameTooLarge {
            len: needed,
            max: *V2_HANDSHAKE_BUCKETS.last().unwrap_or(&63_488),
        })
}

/// Seals `host_hello_json` into a padded ChaCha20-Poly1305 envelope for v2 `msg2`.
pub fn seal_v2_hello_envelope(
    reconnect_secret: &[u8; 32],
    rendezvous_nonce: &[u8; 16],
    h_pre: &[u8; 32],
    host_hello_json: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let needed = (2 + host_hello_json.len() + AEAD_TAG_LEN).max(V2_MSG2_ENVELOPE_LEN);
    let bucket = select_handshake_bucket(needed)?;
    let pt_len = bucket - AEAD_TAG_LEN;
    let json_len = u16::try_from(host_hello_json.len()).map_err(|_| CoreError::FrameTooLarge {
        len: needed,
        max: *V2_HANDSHAKE_BUCKETS.last().unwrap_or(&63_488),
    })?;
    let mut pt = Zeroizing::new(vec![0u8; pt_len]);
    pt[..2].copy_from_slice(&json_len.to_be_bytes());
    pt[2..2 + host_hello_json.len()].copy_from_slice(host_hello_json);

    let key = hkdf_sha256_32(reconnect_secret, rendezvous_nonce, HELLO_SEAL_INFO);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|err| CoreError::Noise(format!("hello seal init: {err}")))?;
    let mut buf = pt.to_vec();
    cipher
        .encrypt_in_place(&Nonce::from([0u8; 12]), h_pre, &mut buf)
        .map_err(|_| CoreError::Noise("hello envelope seal failed".into()))?;
    Ok(buf)
}

/// Unseals and constant-time-padding-checks a v2 `msg2` `HostHello` envelope.
pub fn unseal_v2_hello_envelope(
    reconnect_secret: &[u8; 32],
    rendezvous_nonce: &[u8; 16],
    h_pre: &[u8; 32],
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if envelope.len() < 2 + AEAD_TAG_LEN {
        return Err(CoreError::HostKeyUnverified);
    }
    let key = hkdf_sha256_32(reconnect_secret, rendezvous_nonce, HELLO_SEAL_INFO);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|err| CoreError::Noise(format!("hello unseal init: {err}")))?;
    let mut pt = Zeroizing::new(envelope.to_vec());
    cipher
        .decrypt_in_place(&Nonce::from([0u8; 12]), h_pre, &mut *pt)
        .map_err(|_| CoreError::HostKeyUnverified)?;
    if pt.len() < 2 {
        return Err(CoreError::HostKeyUnverified);
    }
    let json_len = usize::from(u16::from_be_bytes([pt[0], pt[1]]));
    if json_len > pt.len() - 2 {
        return Err(CoreError::ProtocolViolation(
            "invalid sealed HostHello length",
        ));
    }
    let mut nonzero = 0u8;
    for &b in &pt[2 + json_len..] {
        nonzero |= b;
    }
    if !bool::from(nonzero.ct_eq(&0u8)) {
        return Err(CoreError::ProtocolViolation(
            "non-zero padding in HostHello envelope",
        ));
    }
    Ok(Zeroizing::new(pt[2..2 + json_len].to_vec()))
}

/// Derives `refusal_seal_key` from the pair's `reconnect_secret` and the initiator's
/// `rendezvous_nonce` (`spec/wire-v2.md` Section 3.1.5).
#[must_use]
pub fn derive_refusal_seal_key(
    reconnect_secret: &[u8; 32],
    rendezvous_nonce: &[u8; 16],
) -> Zeroizing<[u8; 32]> {
    hkdf_sha256_32(reconnect_secret, rendezvous_nonce, REFUSAL_SEAL_INFO)
}

/// Seals a refusal for v2 `msg2` in place of the sealed `HostHello` (`spec/wire-v2.md`
/// Section 3.1.5): `uint16_be(3) || 0x01 || code_be16`, zero-padded so the envelope is exactly
/// `bucket` bytes. `bucket` must be one of the v2 handshake buckets.
pub fn seal_v2_refusal_envelope(
    reconnect_secret: &[u8; 32],
    rendezvous_nonce: &[u8; 16],
    h_pre: &[u8; 32],
    bucket: usize,
    reason: RefusalReason,
) -> Result<Vec<u8>, CoreError> {
    if !V2_HANDSHAKE_BUCKETS.contains(&bucket) {
        return Err(CoreError::ProtocolViolation(
            "refusal envelope must fill a v2 handshake bucket",
        ));
    }
    let mut buf = vec![0u8; bucket - AEAD_TAG_LEN];
    buf[..2].copy_from_slice(&(REFUSAL_BODY_LEN as u16).to_be_bytes());
    buf[2] = REFUSAL_BODY_VERSION;
    buf[3..5].copy_from_slice(&reason.close_code().to_be_bytes());
    let key = derive_refusal_seal_key(reconnect_secret, rendezvous_nonce);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|err| CoreError::Noise(format!("refusal seal init: {err}")))?;
    cipher
        .encrypt_in_place(&Nonce::from([0u8; 12]), h_pre, &mut buf)
        .map_err(|_| CoreError::Noise("refusal envelope seal failed".into()))?;
    Ok(buf)
}

/// Opens a v2 `msg2` envelope under `refusal_seal_key` (`spec/wire-v2.md` Section 3.1.4 step 2).
///
/// Returns [`CoreError::HostKeyUnverified`] when the AEAD open fails. An envelope that opens
/// but is not a well-formed refusal (length outside the v2 handshake buckets, a low-order
/// `remote_static`, non-zero padding, `len != 3`, `version != 0x01`, or a code that is not a
/// refusal code) is [`CoreError::ProtocolViolation`].
pub fn open_v2_refusal_envelope(
    reconnect_secret: &[u8; 32],
    rendezvous_nonce: &[u8; 16],
    h_pre: &[u8; 32],
    envelope: &[u8],
    remote_static: &[u8; 32],
) -> Result<RefusalReason, CoreError> {
    if envelope.len() < AEAD_TAG_LEN {
        return Err(CoreError::HostKeyUnverified);
    }
    let key = derive_refusal_seal_key(reconnect_secret, rendezvous_nonce);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|err| CoreError::Noise(format!("refusal open init: {err}")))?;
    let mut pt = Zeroizing::new(envelope.to_vec());
    cipher
        .decrypt_in_place(&Nonce::from([0u8; 12]), h_pre, &mut *pt)
        .map_err(|_| CoreError::HostKeyUnverified)?;
    let malformed = CoreError::ProtocolViolation("malformed v2 refusal envelope");
    if !V2_HANDSHAKE_BUCKETS.contains(&envelope.len())
        || !is_valid_x25519_public_key(remote_static)
        || pt.len() < 2 + REFUSAL_BODY_LEN
        || usize::from(u16::from_be_bytes([pt[0], pt[1]])) != REFUSAL_BODY_LEN
    {
        return Err(malformed);
    }
    let mut nonzero = 0u8;
    for &b in &pt[2 + REFUSAL_BODY_LEN..] {
        nonzero |= b;
    }
    if !bool::from(nonzero.ct_eq(&0u8)) || pt[2] != REFUSAL_BODY_VERSION {
        return Err(malformed);
    }
    RefusalReason::from_close_code(u16::from_be_bytes([pt[3], pt[4]])).ok_or(malformed)
}

fn pad_len_prefixed(buckets: &[usize], json: &[u8]) -> Result<Vec<u8>, CoreError> {
    let needed = 2 + json.len();
    let max = *buckets.last().unwrap_or(&63_488);
    let bucket = buckets
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .ok_or(CoreError::FrameTooLarge { len: needed, max })?;
    let json_len =
        u16::try_from(json.len()).map_err(|_| CoreError::FrameTooLarge { len: needed, max })?;
    let mut out = vec![0u8; bucket];
    out[..2].copy_from_slice(&json_len.to_be_bytes());
    out[2..2 + json.len()].copy_from_slice(json);
    Ok(out)
}

fn unpad_len_prefixed<'a>(
    buckets: &[usize],
    padded: &'a [u8],
    what: &'static str,
) -> Result<&'a [u8], CoreError> {
    if padded.len() < 2 {
        return Err(CoreError::ProtocolViolation(what));
    }
    if !buckets.contains(&padded.len()) {
        return Err(CoreError::ProtocolViolation(what));
    }
    let json_len = usize::from(u16::from_be_bytes([padded[0], padded[1]]));
    if json_len > padded.len() - 2 {
        return Err(CoreError::ProtocolViolation(what));
    }
    let mut nonzero = 0u8;
    for &b in &padded[2 + json_len..] {
        nonzero |= b;
    }
    if !bool::from(nonzero.ct_eq(&0u8)) {
        return Err(CoreError::ProtocolViolation(what));
    }
    Ok(&padded[2..2 + json_len])
}

/// Pads a v2 `msg3` `SessionHello` JSON payload into the smallest `V2_MSG3_BUCKETS` bucket.
pub fn pad_msg3_payload(json: &[u8]) -> Result<Vec<u8>, CoreError> {
    pad_len_prefixed(&V2_MSG3_BUCKETS, json)
}

/// Unpads a v2 `msg3` `SessionHello` payload, enforcing `V2_MSG3_BUCKETS` membership and
/// constant-time zero padding.
pub fn unpad_msg3_payload(padded: &[u8]) -> Result<&[u8], CoreError> {
    unpad_len_prefixed(&V2_MSG3_BUCKETS, padded, "invalid v2 msg3 payload")
}

/// Pads a v2 PAKE `PairResponse` JSON payload into the smallest `V2_HANDSHAKE_BUCKETS` bucket.
///
/// `Success` (which embeds a hybrid signing key) and `Error` responses therefore share the same
/// minimum wire length and cannot be told apart by an observer.
pub fn pad_v2_pair_response(json: &[u8]) -> Result<Vec<u8>, CoreError> {
    pad_len_prefixed(&V2_HANDSHAKE_BUCKETS, json)
}

/// Unpads a v2 PAKE `PairResponse` payload, enforcing `V2_HANDSHAKE_BUCKETS` membership and
/// constant-time zero padding.
pub fn unpad_v2_pair_response(padded: &[u8]) -> Result<&[u8], CoreError> {
    unpad_len_prefixed(
        &V2_HANDSHAKE_BUCKETS,
        padded,
        "invalid v2 pair response payload",
    )
}

/// Pads a v2 PAKE `msg3` plaintext as `init_mac (32 B) || uint16_be(len) || claim_json || 0x00...`
/// rounded up to the smallest `V2_HANDSHAKE_BUCKETS` size, hiding `PairClaim` length.
pub fn pad_pake_msg3_payload(init_mac: &[u8; 32], claim_json: &[u8]) -> Result<Vec<u8>, CoreError> {
    let needed = 32 + 2 + claim_json.len();
    let bucket = select_handshake_bucket(needed)?;
    let claim_len = u16::try_from(claim_json.len()).map_err(|_| CoreError::FrameTooLarge {
        len: needed,
        max: *V2_HANDSHAKE_BUCKETS.last().unwrap_or(&63_488),
    })?;
    let mut out = vec![0u8; bucket];
    out[..32].copy_from_slice(init_mac);
    out[32..34].copy_from_slice(&claim_len.to_be_bytes());
    out[34..34 + claim_json.len()].copy_from_slice(claim_json);
    Ok(out)
}

/// Unpads a v2 PAKE `msg3` plaintext, returning `(init_mac, claim_json)` after enforcing a
/// bucket-sized payload and constant-time zero padding.
pub fn unpad_pake_msg3_payload(padded: &[u8]) -> Result<([u8; 32], &[u8]), CoreError> {
    if padded.len() < 34 || !V2_HANDSHAKE_BUCKETS.contains(&padded.len()) {
        return Err(CoreError::PairingAuthFailed);
    }
    let claim_len = usize::from(u16::from_be_bytes([padded[32], padded[33]]));
    if claim_len > padded.len() - 34 {
        return Err(CoreError::PairingAuthFailed);
    }
    let mut nonzero = 0u8;
    for &b in &padded[34 + claim_len..] {
        nonzero |= b;
    }
    if !bool::from(nonzero.ct_eq(&0u8)) {
        return Err(CoreError::PairingAuthFailed);
    }
    let mut init_mac = [0u8; 32];
    init_mac.copy_from_slice(&padded[..32]);
    Ok((init_mac, &padded[34..34 + claim_len]))
}

/// Outbound bytes and protocol events produced by [`V2SessionInitiator`] and [`V2SessionResponder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2SessionAction {
    WriteBytes(Vec<u8>),
    Established {
        peer_device_id: String,
        peer_static_pub: [u8; 32],
        final_handshake_hash: [u8; 32],
    },
    AppData(Vec<u8>),
    GrantUpdated(Grant),
    /// A grant failed its check and counts as no grant; the session goes on. `reason` is
    /// [`CoreError::code`].
    GrantRejected {
        reason: &'static str,
    },
    RevocationUpdated {
        issuer: String,
        seq: u64,
    },
    /// Received `0x0A` manifest, parsed but not verified or ingested.
    GroupManifestReceived(Box<GroupManifest>),
    /// Received `0x0B` rendezvous frame, not yet authorized or ingested.
    GroupRendezvousReceived(GroupRendezvousFrame),
    /// Received `0x0D PATH_UPGRADE` signaling frame after directional and capability checks.
    PathUpgradeReceived(PathUpgradeMsg),
    /// Received reassembled `0x0E GROUP_BUNDLE` artifact, not yet verified or ingested.
    GroupBundleReceived(Box<GroupBundleArtifact>),
    /// Received `0x0F GROUP_EDGE_BOOTSTRAP` frame, not yet authorized or ingested.
    GroupEdgeBootstrapReceived(GroupEdgeBootstrapFrame),
    Rekeyed {
        direction: RekeyDirection,
    },
    PongReceived(u64),
    Audit(AuditEvent),
    CloseTransport {
        code: u16,
        reason: String,
    },
    /// The responder refused a known revoked or pending peer.
    ///
    /// With `at_msg2`, the refusal replaced the sealed `HostHello` (`spec/wire-v2.md` Section
    /// 3.1.3.3): the session stays on the decoy path, so the caller keeps the connection and its
    /// half-open slot until `msg3` (rejected as `HostKeyUnverified`) or the handshake timeout,
    /// exactly as for a decoy. Without it, the entry changed state before `msg3` (Section
    /// 3.1.4): the preceding `WriteBytes` carries one sealed `0x07 CLOSE`, the session is closed,
    /// and the caller runs the refusal close sequence (`spec/wire-v1.md` Section 5.4.4).
    Refused {
        peer_device_id: String,
        code: u16,
        at_msg2: bool,
    },
}

/// Endpoint-wide refusal state a v2 listener shares across its connections
/// (`spec/wire-v2.md` Section 3.1.3.2). The caller owns both, beside its
/// [`RendezvousReplayCache`].
#[derive(Debug)]
pub struct V2RefusalCaches<'a> {
    pub replay: &'a mut RefusalReplayCache,
    pub limiter: &'a mut RefusalLimiter,
}

enum V2InitPhase {
    Init(Box<NoiseHfsHandshake>),
    AwaitMsg2 {
        hs: Box<NoiseHfsHandshake>,
        rendezvous_nonce: [u8; 16],
    },
    Transport(Box<SealedSession>),
    Closed,
}

struct ShareInitiatorState {
    uri: ShareUri,
    local_static_pub: [u8; 32],
    local_signing_key: SigningKeypair,
    options: ShareConnectOptions,
    verified_host_id: Option<String>,
    verified_host_signing_pub: Option<HybridSigningPublicKey>,
    effective_expires_at: Option<u64>,
}

/// Wire v2 (`0x02`) pseudonymous paired reconnect initiator with full grant/CRL enforcement.
pub struct V2SessionInitiator {
    phase: V2InitPhase,
    reader: ResumableFrameReader,
    #[cfg(any(test, feature = "test-utils"))]
    local_static_priv: Zeroizing<[u8; 32]>,
    local_host_id: String,
    local_device_id: String,
    target_host_id: String,
    reconnect_secret: Zeroizing<[u8; 32]>,
    initial_grant: Option<Grant>,
    /// `initial_grant` came from storage, so it is checked again before the hello is built.
    grant_is_held: bool,
    ignored_grant: IgnoredGrant,
    /// Why a check dropped the active grant, until it is reported.
    rejected_grant: Option<&'static str>,
    initial_crl_seq: Option<u64>,
    initial_groups: Option<Vec<GroupSeq>>,
    active_grant: Option<Grant>,
    padding: PaddingPolicy,
    jitter: ScheduleJitterPolicy,
    applied_rotation: Vec<RotationRecord>,
    peer_static_pub: Option<[u8; 32]>,
    exported_secrets: Option<V2PeerSecrets>,
    route_expectation: Option<RouteExpectation>,
    local_route_seq: Option<u64>,
    presented_rotation: Vec<RotationRecord>,
    verified_recovery: Option<VerifiedRouteStatement>,
    route_sets: Vec<RouteSet>,
    local_upgrade_caps: Vec<String>,
    peer_upgrade_caps: Vec<String>,
    upgrade_state: PathUpgradeState,
    local_group_v2: Option<bool>,
    local_groups_v2: Option<Vec<GroupSeqV2>>,
    local_quorum_grant: Option<QuorumGrant>,
    group_v2: GroupV2SessionState,
    remote_refusal: Option<u16>,
    stream: StreamIntake,
    share_state: Option<Box<ShareInitiatorState>>,
    #[cfg(any(test, feature = "test-utils"))]
    fixed_rendezvous_nonce: Option<[u8; 16]>,
}

impl fmt::Debug for V2SessionInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2SessionInitiator")
            .field("target_host_id", &self.target_host_id)
            .field("established", &self.is_established())
            .field("share_session", &self.is_share_session())
            .field("reconnect_secret", &"<redacted>")
            .finish()
    }
}

impl V2SessionInitiator {
    /// Creates a v2 session initiator using `reconnect_secret` for pseudonymous rendezvous.
    pub fn new(
        local_identity: &EndpointIdentity,
        target_host_id: impl Into<String>,
        reconnect_secret: [u8; 32],
        initial_grant: Option<Grant>,
        crl_seq: Option<u64>,
    ) -> Result<Self, CoreError> {
        let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
        let hs = NoiseHfsHandshakeBuilder::new()
            .local_private_key(local_identity.static_key().secret_bytes())
            .prologue(&preamble)
            .build_initiator()?;
        Ok(Self {
            phase: V2InitPhase::Init(Box::new(hs)),
            reader: ResumableFrameReader::new(),
            #[cfg(any(test, feature = "test-utils"))]
            local_static_priv: Zeroizing::new(*local_identity.static_key().secret_bytes()),
            local_host_id: local_identity.host_id().to_string(),
            local_device_id: local_identity.device_id(),
            target_host_id: target_host_id.into(),
            reconnect_secret: Zeroizing::new(reconnect_secret),
            initial_grant: initial_grant.clone(),
            grant_is_held: false,
            ignored_grant: IgnoredGrant::default(),
            rejected_grant: None,
            initial_crl_seq: crl_seq,
            initial_groups: None,
            active_grant: initial_grant,
            padding: PaddingPolicy::v2_default(),
            jitter: ScheduleJitterPolicy::default(),
            applied_rotation: Vec::new(),
            peer_static_pub: None,
            exported_secrets: None,
            route_expectation: None,
            local_route_seq: None,
            presented_rotation: Vec::new(),
            verified_recovery: None,
            route_sets: Vec::new(),
            local_upgrade_caps: Vec::new(),
            peer_upgrade_caps: Vec::new(),
            upgrade_state: PathUpgradeState::new(true),
            local_group_v2: None,
            local_groups_v2: None,
            local_quorum_grant: None,
            group_v2: GroupV2SessionState::new(true),
            remote_refusal: None,
            stream: StreamIntake::new(false),
            share_state: None,
            #[cfg(any(test, feature = "test-utils"))]
            fixed_rendezvous_nonce: None,
        })
    }

    /// Creates a Wire v2 share-link initiator from a parsed signed [`ShareUri`] (`ADR-0008`).
    ///
    /// Enforces pre-dial expiry (`now_unix > exp + 60 s`), validates client options, derives the
    /// share rendezvous key from `(uri.sk, sid_bytes)`, and never mutates the caller's [`Roster`].
    pub fn new_share(
        local_identity: &EndpointIdentity,
        share_uri: ShareUri,
        options: ShareConnectOptions,
        now_unix: u64,
    ) -> Result<Self, CoreError> {
        share_uri.check_not_expired_for_dial(now_unix)?;
        if let Some(ref name) = options.name
            && (name.is_empty() || name.len() > MAX_SHARE_LABEL_LEN || has_control_chars(name))
        {
            return Err(CoreError::InvalidShareUri(
                "share client name must be 1..=64 UTF-8 bytes without control chars".into(),
            ));
        }
        match share_uri.audience {
            ShareUriAudience::Anchor { .. } => {
                if options.anchor_signing_pub.is_none() || options.anchor_grant.is_none() {
                    return Err(CoreError::InvalidShareUri(
                        "anchor share requires both anchor_signing_pub and anchor_grant".into(),
                    ));
                }
            }
            ShareUriAudience::Any | ShareUriAudience::Claim | ShareUriAudience::Device { .. } => {
                if options.anchor_signing_pub.is_some() || options.anchor_grant.is_some() {
                    return Err(CoreError::InvalidShareUri(
                        "anchor credentials are only valid for anchor share URIs".into(),
                    ));
                }
            }
        }

        let sid_bytes = parse_share_id(&share_uri.sid)?;
        let rv_key = derive_share_rendezvous_key(share_uri.sk(), &sid_bytes);
        let grant_exp = options
            .anchor_grant
            .as_ref()
            .map(|g| parse_rfc3339_utc(&g.not_after))
            .transpose()?;
        let effective_expires_at = match (share_uri.expires_at, grant_exp) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let local_upgrade_caps = if options.stream {
            vec![UPGRADE_CAP_STREAM_V1.to_string()]
        } else {
            Vec::new()
        };
        let target_host_id = share_uri.host_id.clone().unwrap_or_default();
        let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
        let hs = NoiseHfsHandshakeBuilder::new()
            .local_private_key(local_identity.static_key().secret_bytes())
            .prologue(&preamble)
            .build_initiator()?;

        Ok(Self {
            phase: V2InitPhase::Init(Box::new(hs)),
            reader: ResumableFrameReader::new(),
            #[cfg(any(test, feature = "test-utils"))]
            local_static_priv: Zeroizing::new(*local_identity.static_key().secret_bytes()),
            local_host_id: local_identity.host_id().to_string(),
            local_device_id: local_identity.device_id(),
            target_host_id,
            reconnect_secret: rv_key,
            initial_grant: None,
            grant_is_held: false,
            ignored_grant: IgnoredGrant::default(),
            rejected_grant: None,
            initial_crl_seq: None,
            initial_groups: None,
            active_grant: None,
            padding: PaddingPolicy::v2_default(),
            jitter: ScheduleJitterPolicy::default(),
            applied_rotation: Vec::new(),
            peer_static_pub: None,
            exported_secrets: None,
            route_expectation: None,
            local_route_seq: None,
            presented_rotation: Vec::new(),
            verified_recovery: None,
            route_sets: Vec::new(),
            local_upgrade_caps,
            peer_upgrade_caps: Vec::new(),
            upgrade_state: PathUpgradeState::new(true),
            local_group_v2: None,
            local_groups_v2: None,
            local_quorum_grant: None,
            group_v2: GroupV2SessionState::new(true),
            remote_refusal: None,
            stream: StreamIntake::new(false),
            share_state: Some(Box::new(ShareInitiatorState {
                uri: share_uri,
                local_static_pub: *local_identity.static_key().public_bytes(),
                local_signing_key: local_identity.signing_key().clone(),
                options,
                verified_host_id: None,
                verified_host_signing_pub: None,
                effective_expires_at,
            })),
            #[cfg(any(test, feature = "test-utils"))]
            fixed_rendezvous_nonce: None,
        })
    }

    /// Reports whether this initiator was constructed for a revocable share link (`ADR-0008`).
    #[must_use]
    pub const fn is_share_session(&self) -> bool {
        self.share_state.is_some()
    }

    /// Returns the target share identifier when this is a share session.
    #[must_use]
    pub fn share_sid(&self) -> Option<&str> {
        self.share_state.as_deref().map(|s| s.uri.sid.as_str())
    }

    /// Returns the effective share expiry Unix timestamp when this is a bounded share session.
    #[must_use]
    pub fn share_expires_at(&self) -> Option<u64> {
        self.share_state
            .as_deref()
            .and_then(|s| s.effective_expires_at)
    }

    /// Returns the verified host signing key learned from `HostHello` on a share session.
    #[must_use]
    pub fn share_verified_host_signing_pub(&self) -> Option<&HybridSigningPublicKey> {
        self.share_state
            .as_deref()
            .and_then(|s| s.verified_host_signing_pub.as_ref())
    }

    /// Returns the verified `host_id` learned from `HostHello` on a share session.
    #[must_use]
    pub fn share_verified_host_id(&self) -> Option<&str> {
        self.share_state
            .as_deref()
            .and_then(|s| s.verified_host_id.as_deref())
    }

    /// Returns the [`SessionPeer`] describing this initiator's remote host.
    #[must_use]
    pub fn session_peer(&self) -> SessionPeer<'_> {
        match self.share_state.as_deref() {
            Some(share) => SessionPeer::ShareHost {
                expires_at: share.effective_expires_at,
            },
            None => SessionPeer::Host(&self.target_host_id),
        }
    }

    fn closed_error(&self) -> CoreError {
        CoreError::SessionClosed {
            code: self.remote_refusal.unwrap_or(SessionCloseCode::NORMAL),
            reason: "v2 session closed".to_string(),
        }
    }

    /// The transport, or `SessionClosed` with the refusal code once a refusal closed the
    /// session (`spec/wire-v1.md` Section 5.4.1).
    fn transport_mut(&mut self) -> Result<&mut SealedSession, CoreError> {
        if self.remote_refusal.is_some() && matches!(self.phase, V2InitPhase::Closed) {
            return Err(self.closed_error());
        }
        match self.phase {
            V2InitPhase::Transport(ref mut sealed) => Ok(sealed),
            _ => Err(CoreError::NotReady("v2 session not established")),
        }
    }

    /// Sets the gossip summary advertised in the initiator `SessionHello` (before `msg3`).
    pub fn set_local_groups(&mut self, groups: Vec<GroupSeq>) -> Result<(), CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "groups are disallowed on share sessions",
            ));
        }
        if !groups.is_empty()
            && (self.local_groups_v2.is_some() || self.local_quorum_grant.is_some())
        {
            return Err(CoreError::InvalidInnerFramePayload(
                "groups_v2 cannot coexist with v1 groups",
            ));
        }
        validate_group_seqs(&groups)?;
        self.initial_groups = (!groups.is_empty()).then_some(groups);
        Ok(())
    }

    /// Overrides ephemeral Noise randomness strictly in tests.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_fixed_ephemeral_for_testing_only(
        mut self,
        eph_seed: [u8; 32],
    ) -> Result<Self, CoreError> {
        let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
        let hs = NoiseHfsHandshakeBuilder::new()
            .local_private_key(&self.local_static_priv)
            .prologue(&preamble)
            .fixed_ephemeral_for_testing_only(eph_seed)
            .build_initiator()?;
        self.phase = V2InitPhase::Init(Box::new(hs));
        Ok(self)
    }

    /// Overrides the random `rendezvous_nonce` strictly in tests.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_rendezvous_nonce_for_testing_only(mut self, nonce: [u8; 16]) -> Self {
        self.fixed_rendezvous_nonce = Some(nonce);
        self
    }

    /// Overrides the v2 padding policy used once the session enters transport mode.
    #[must_use]
    pub fn with_padding_policy(mut self, padding: PaddingPolicy) -> Self {
        self.padding = padding;
        self
    }

    /// Sets the route expectation checked against `HostHello` before `msg3` (before
    /// [`Self::start`]).
    pub fn with_route_expectation(
        mut self,
        expectation: RouteExpectation,
    ) -> Result<Self, CoreError> {
        self.require_unstarted()?;
        self.route_expectation = Some(expectation);
        Ok(self)
    }

    /// Sets `SessionHello.route_seq` (before [`Self::start`]). `Some` opts in to `0x0C
    /// ROUTE_SET` frames, which arrive only inside `0x09 PADDED`.
    pub fn with_route_seq(mut self, route_seq: Option<u64>) -> Result<Self, CoreError> {
        self.require_unstarted()?;
        if self.is_share_session() && route_seq.is_some() {
            return Err(CoreError::ProtocolViolation(
                "route_seq is disallowed on share sessions",
            ));
        }
        check_route_seq(route_seq)?;
        self.local_route_seq = route_seq;
        Ok(self)
    }

    fn require_unstarted(&self) -> Result<(), CoreError> {
        if !matches!(self.phase, V2InitPhase::Init(_)) {
            return Err(CoreError::NotReady(
                "route options are set on an initiator before start()",
            ));
        }
        Ok(())
    }

    /// Returns the `HostHello.rotation` records the host presented, kept on every outcome.
    #[must_use]
    pub fn presented_rotation(&self) -> &[RotationRecord] {
        &self.presented_rotation
    }

    /// Returns the recovery URI's route statement verified under the presented host key.
    #[must_use]
    pub const fn verified_recovery_statement(&self) -> Option<&VerifiedRouteStatement> {
        self.verified_recovery.as_ref()
    }

    /// Drains the decoded, not yet verified `0x0C` route sets received so far.
    pub fn take_route_sets(&mut self) -> Vec<RouteSet> {
        std::mem::take(&mut self.route_sets)
    }

    /// Configures advertised upgrade capabilities before [`Self::start`].
    pub fn with_upgrade_caps(mut self, caps: Vec<String>) -> Result<Self, CoreError> {
        self.require_unstarted()?;
        validate_upgrade_caps(&caps)?;
        if self.is_share_session()
            && (caps.len() > 1 || caps.iter().any(|c| c != UPGRADE_CAP_STREAM_V1))
        {
            return Err(CoreError::ProtocolViolation(
                "share sessions allow at most stream/v1 upgrade capability",
            ));
        }
        self.local_upgrade_caps = caps;
        Ok(self)
    }

    /// Returns the negotiated path upgrade capabilities for this session.
    #[must_use]
    pub fn negotiated_upgrade_caps(&self) -> &[String] {
        self.upgrade_state.negotiated_caps()
    }

    /// `true` when both sides negotiated `stream/v1`: every `0x01 DATA` payload is a stream
    /// frame and never [`V2SessionAction::AppData`].
    #[must_use]
    pub const fn stream_mode(&self) -> bool {
        self.stream.is_stream()
    }

    /// Why the stream is over, if it is. A driver reads it when the session ended before
    /// [`Self::into_sealed_parts`].
    #[must_use]
    pub fn stream_error(&self) -> Option<StreamError> {
        self.stream.error()
    }

    /// Returns the raw upgrade capabilities advertised by the host in `HostHello`.
    #[must_use]
    pub fn peer_upgrade_caps(&self) -> &[String] {
        &self.peer_upgrade_caps
    }

    /// Seals an encrypted `0x0D PATH_UPGRADE` offer inside `0x09 PADDED`.
    pub fn send_path_upgrade(
        &mut self,
        msg: &PathUpgradeMsg,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        if self.remote_refusal.is_some() && matches!(self.phase, V2InitPhase::Closed) {
            return Err(self.closed_error());
        }
        let V2InitPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        let payload = self.upgrade_state.prepare_send(msg)?;
        let actions = seal_transport_action(sealed, InnerFrameType::PathUpgrade, &payload, now_ms)?;
        self.upgrade_state.commit_send(msg);
        Ok(actions)
    }

    /// Returns true once the v2 handshake has completed and entered [`SealedSession`] transport mode.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        matches!(self.phase, V2InitPhase::Transport(_))
    }

    /// Returns true once the v2 session has closed.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.phase, V2InitPhase::Closed)
    }

    /// Returns the verified host rotation records applied during `msg2`.
    #[must_use]
    pub fn applied_rotation(&self) -> &[RotationRecord] {
        &self.applied_rotation
    }

    /// Returns the currently verified capability grant associated with this session, if any.
    #[must_use]
    pub const fn active_grant(&self) -> Option<&Grant> {
        self.active_grant.as_ref()
    }

    /// Returns the newly exported v2 `(reconnect_secret, mailbox_secret)` once established.
    #[must_use]
    pub const fn exported_v2_secrets(&self) -> Option<&V2PeerSecrets> {
        self.exported_secrets.as_ref()
    }

    /// Configures `SessionHello.group_v2` opt-in before [`Self::start`].
    pub fn with_group_v2_opt_in(mut self, enabled: bool) -> Result<Self, CoreError> {
        self.require_unstarted()?;
        if self.is_share_session() && enabled {
            return Err(CoreError::ProtocolViolation(
                "group_v2 is disallowed on share sessions",
            ));
        }
        if enabled {
            self.local_group_v2 = Some(true);
        } else {
            self.local_group_v2 = None;
            self.local_groups_v2 = None;
            self.local_quorum_grant = None;
        }
        Ok(self)
    }

    /// Configures a single-group v2 dial in `SessionHello` before [`Self::start`].
    pub fn with_groups_v2(
        mut self,
        seq: GroupSeqV2,
        quorum_grant: Option<QuorumGrant>,
    ) -> Result<Self, CoreError> {
        self.require_unstarted()?;
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "groups_v2 is disallowed on share sessions",
            ));
        }
        let hello = SessionHello {
            device_id: self.local_device_id.clone(),
            grant: self.initial_grant.clone(),
            crl_seq: self.initial_crl_seq,
            groups: self.initial_groups.clone(),
            route_seq: self.local_route_seq,
            upgrade: self.local_upgrade_caps.clone(),
            group_v2: Some(true),
            groups_v2: Some(vec![seq]),
            quorum_grant,
            share_claim: None,
        };
        hello.validate()?;
        self.local_group_v2 = hello.group_v2;
        self.local_groups_v2 = hello.groups_v2;
        self.local_quorum_grant = hello.quorum_grant;
        Ok(self)
    }

    /// Configures group-v2 `msg1` candidates (no-op on initiators).
    #[must_use]
    pub fn with_group_v2_candidates(self, _candidates: Vec<V2GroupMsg1Candidate>) -> Self {
        self
    }

    /// Returns `false` on initiators (group-v2 `msg1` matching applies only to responders).
    #[must_use]
    pub const fn matched_via_group_v2(&self) -> bool {
        false
    }

    /// Returns `None` on initiators (group-v2 `msg1` matching applies only to responders).
    #[must_use]
    pub const fn matched_group_v2_index(&self) -> Option<usize> {
        None
    }

    /// Returns the session's [`GroupV2SessionState`].
    #[must_use]
    pub const fn group_v2_state(&self) -> &GroupV2SessionState {
        &self.group_v2
    }

    /// Moves the session's [`GroupV2SessionState`] out, leaving a fresh initiator state behind.
    pub fn take_group_v2_state(&mut self) -> GroupV2SessionState {
        std::mem::replace(&mut self.group_v2, GroupV2SessionState::new(true))
    }

    /// Binds the group ID and endpoint modes enforced on `0x0B`, `0x0E`, and `0x0F`.
    pub fn set_group_session_binding(
        &mut self,
        group_id: Option<String>,
        local_mode: Option<GroupMemberMode>,
        peer_mode: Option<GroupMemberMode>,
    ) {
        self.group_v2
            .set_group_session_binding(group_id, local_mode, peer_mode);
    }

    /// Overrides whether groups-v2 framing is considered negotiated on this session.
    pub fn set_group_v2_supported(&mut self, supported: bool) {
        self.group_v2.set_group_v2_supported(supported);
    }

    /// Reports whether groups-v2 framing is negotiated on this session.
    #[must_use]
    pub const fn supports_group_v2(&self) -> bool {
        self.group_v2.supports_group_v2()
    }

    /// Returns `None` on initiators (only responders receive peer `SessionHello`).
    #[must_use]
    pub const fn peer_group_v2(&self) -> Option<bool> {
        None
    }

    /// Returns `None` on initiators (only responders receive peer `SessionHello`).
    #[must_use]
    pub const fn peer_groups_v2(&self) -> Option<&[GroupSeqV2]> {
        None
    }

    /// Returns `None` on initiators (only responders receive peer `SessionHello`).
    #[must_use]
    pub const fn peer_quorum_grant(&self) -> Option<&QuorumGrant> {
        None
    }

    /// Closes the session with [`CoreError::GroupBundleTimeout`] if an incomplete `0x0E` bundle expired.
    pub fn check_bundle_timeout(&mut self, now_ms: u64) -> Result<(), CoreError> {
        if let Err(err) = self.group_v2.check_timeout(now_ms) {
            self.phase = V2InitPhase::Closed;
            return Err(err);
        }
        Ok(())
    }

    /// Chunks and seals a `0x0E GROUP_BUNDLE` inside `0x09 PADDED`, pre-validating before sealing chunk 0.
    pub fn seal_group_bundle(
        &mut self,
        kind: GroupBundleKind,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        if self.remote_refusal.is_some() && matches!(self.phase, V2InitPhase::Closed) {
            return Err(self.closed_error());
        }
        let V2InitPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        if !sealed.padding.is_enabled() {
            return Err(CoreError::UnknownInnerFrameType(
                InnerFrameType::GroupBundle as u8,
            ));
        }
        let max_bucket = sealed.padding.buckets().last().copied();
        let chunks = self
            .group_v2
            .prepare_send_bundle(kind, payload, max_bucket, now_ms)?;
        for chunk in &chunks {
            sealed.prepare_inner_plaintext(InnerFrameType::GroupBundle, chunk)?;
        }
        let mut actions = Vec::new();
        for chunk in &chunks {
            match seal_transport_action(sealed, InnerFrameType::GroupBundle, chunk, now_ms) {
                Ok(mut chunk_actions) => actions.append(&mut chunk_actions),
                Err(err) => {
                    if !actions.is_empty() {
                        self.phase = V2InitPhase::Closed;
                    }
                    return Err(err);
                }
            }
        }
        self.group_v2.commit_send_bundle(kind, now_ms);
        Ok(actions)
    }

    /// Seals a 60-byte `0x0F GROUP_EDGE_BOOTSTRAP` frame inside `0x09 PADDED`.
    pub fn seal_group_edge_bootstrap(
        &mut self,
        frame: &GroupEdgeBootstrapFrame,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        if self.remote_refusal.is_some() && matches!(self.phase, V2InitPhase::Closed) {
            return Err(self.closed_error());
        }
        let V2InitPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        if !self.group_v2.supports_group_v2() {
            return Err(CoreError::NotReady("peer did not negotiate group_v2"));
        }
        self.group_v2
            .check_bound_edge_bootstrap_group(&frame.group_id)?;
        if !sealed.padding.is_enabled() {
            return Err(CoreError::UnknownInnerFrameType(
                InnerFrameType::GroupEdgeBootstrap as u8,
            ));
        }
        let encoded = encode_group_edge_bootstrap_frame(frame)?;
        seal_transport_action(
            sealed,
            InnerFrameType::GroupEdgeBootstrap,
            &encoded[..],
            now_ms,
        )
    }

    /// Emits the 6-byte v2 preamble + `msg1` carrying the 56-byte timestamped rendezvous proof.
    pub fn start(&mut self, now_unix: u64) -> Result<Vec<V2SessionAction>, CoreError> {
        if let Some(ref share) = self.share_state {
            share.uri.check_not_expired_for_dial(now_unix)?;
        }
        let prev = std::mem::replace(&mut self.phase, V2InitPhase::Closed);
        let V2InitPhase::Init(mut hs) = prev else {
            return Err(CoreError::NotReady("v2 initiator already started"));
        };
        if !self.padding.is_enabled()
            && (self.local_groups_v2.is_some() || self.local_quorum_grant.is_some())
        {
            return Err(CoreError::ProtocolViolation(
                "groups_v2 requires padding enabled",
            ));
        }
        let has_groups = self.initial_groups.is_some()
            || self.local_group_v2.is_some()
            || self.local_groups_v2.is_some()
            || self.local_quorum_grant.is_some();
        check_stream_request(&self.local_upgrade_caps, has_groups)?;
        let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
        #[cfg(any(test, feature = "test-utils"))]
        let rendezvous_nonce = match self.fixed_rendezvous_nonce {
            Some(n) => n,
            None => random_bytes::<16>()?,
        };
        #[cfg(not(any(test, feature = "test-utils")))]
        let rendezvous_nonce = random_bytes::<16>()?;
        let secret = &self.reconnect_secret;
        let msg1 = hs.write_msg1_with_payload(|e_pub, ek_bytes| {
            let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
            let mac = compute_rendezvous_mac(
                secret,
                &preamble,
                e_pub,
                &ek_hash,
                &rendezvous_nonce,
                now_unix,
            );
            let mut payload = Vec::with_capacity(V2_RENDEZVOUS_PROOF_LEN);
            payload.extend_from_slice(&rendezvous_nonce);
            payload.extend_from_slice(&now_unix.to_be_bytes());
            payload.extend_from_slice(&mac);
            Ok(payload)
        })?;
        let frame = encode_frame(&msg1)?;
        let mut wire = Vec::with_capacity(preamble.len() + frame.len());
        wire.extend_from_slice(&preamble);
        wire.extend_from_slice(&frame);
        self.group_v2.set_group_v2_supported(
            self.padding.is_enabled()
                && (self.local_group_v2 == Some(true) || self.local_groups_v2.is_some()),
        );
        if self.group_v2.bound_group_id().is_none()
            && let Some([entry]) = self.local_groups_v2.as_deref()
        {
            self.group_v2
                .set_group_session_binding(Some(entry.group_id.clone()), None, None);
        }
        self.phase = V2InitPhase::AwaitMsg2 {
            hs,
            rendezvous_nonce,
        };
        Ok(vec![V2SessionAction::WriteBytes(wire)])
    }

    /// Feeds inbound transport bytes into the v2 initiator state machine.
    ///
    /// Does nothing while a close is pending ([`Self::pending_close`]), as [`Self::tick`].
    pub fn feed_bytes(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if matches!(self.phase, V2InitPhase::Closed) {
            return Err(self.closed_error());
        }
        if self.pending_close().is_some() {
            return Ok(Vec::new());
        }
        if let Err(err) = self.reader.push(chunk) {
            self.phase = V2InitPhase::Closed;
            self.stream.disconnect(StreamError::Reset);
            return Err(err);
        }
        let mut actions = Vec::new();
        loop {
            let body = match self.reader.next_frame() {
                Ok(Some(body)) => body,
                Ok(None) => return Ok(actions),
                Err(err) => {
                    self.phase = V2InitPhase::Closed;
                    self.stream.disconnect(StreamError::Reset);
                    return Err(err);
                }
            };
            if let Err(err) = self.handle_frame(&body, now_unix, now_ms, roster, &mut actions) {
                self.phase = V2InitPhase::Closed;
                self.stream.session_failed(&err);
                return Err(err);
            }
            if matches!(self.phase, V2InitPhase::Closed) || self.pending_close().is_some() {
                return Ok(actions);
            }
        }
    }

    fn handle_frame(
        &mut self,
        body: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        actions: &mut Vec<V2SessionAction>,
    ) -> Result<(), CoreError> {
        let phase = std::mem::replace(&mut self.phase, V2InitPhase::Closed);
        match phase {
            V2InitPhase::AwaitMsg2 {
                mut hs,
                rendezvous_nonce,
            } => {
                if self.share_state.is_some() {
                    return self.handle_share_msg2(hs, rendezvous_nonce, body, now_ms, actions);
                }
                let (outer_env, h_pre) = hs.read_msg2_with_pre_payload_hash(body)?;
                let hello_json = match unseal_v2_hello_envelope(
                    &self.reconnect_secret,
                    &rendezvous_nonce,
                    &h_pre,
                    &outer_env,
                ) {
                    Ok(json) => json,
                    Err(CoreError::HostKeyUnverified) => {
                        let remote_static = hs.get_remote_static().copied().unwrap_or([0u8; 32]);
                        let reason = open_v2_refusal_envelope(
                            &self.reconnect_secret,
                            &rendezvous_nonce,
                            &h_pre,
                            &outer_env,
                            &remote_static,
                        )?;
                        return Err(CoreError::PeerRefused { reason });
                    }
                    Err(err) => return Err(err),
                };
                let host_hello: HostHello = serde_json::from_slice(&hello_json)
                    .map_err(|err| CoreError::Json(err.to_string()))?;
                if host_hello.proto_version != WIRE_VERSION_V2 {
                    return Err(CoreError::UnsupportedVersion(host_hello.proto_version));
                }
                if host_hello.host_id != self.target_host_id
                    || !is_valid_host_id(&host_hello.host_id)
                {
                    return Err(CoreError::HostKeyUnverified);
                }
                let host_signing_pub = HybridSigningPublicKey::from_b64url(&host_hello.signing_pub)
                    .map_err(|_| CoreError::HostKeyUnverified)?;
                let peer_static: [u8; 32] =
                    *hs.get_remote_static().ok_or(CoreError::HostKeyUnverified)?;
                if !is_valid_x25519_public_key(&peer_static) {
                    return Err(CoreError::HostKeyUnverified);
                }

                let key_proof = b64url_decode(&host_hello.key_proof)
                    .map_err(|_| CoreError::ProtocolViolation("invalid key_proof in HostHello"))?;
                verify_host_key_proof(&host_signing_pub, &h_pre, &peer_static, &key_proof)?;
                self.presented_rotation.clone_from(&host_hello.rotation);

                let verified = verify_session_host(
                    roster,
                    &self.target_host_id,
                    &host_hello.rotation,
                    &peer_static,
                    &host_signing_pub,
                    WIRE_VERSION_V2,
                    self.route_expectation.as_ref(),
                )?;
                if verified.rotation_applied {
                    self.applied_rotation = host_hello.rotation;
                }
                self.verified_recovery = verified.recovery_statement;
                roster.set_peer_min_wire_version(&self.target_host_id, WIRE_VERSION_V2)?;

                // `0x0C` arrives only inside `0x09 PADDED`: without padding there is no opt-in, and
                // the receive gate reads the same stored value.
                if !self.padding.is_enabled() {
                    self.local_route_seq = None;
                    self.local_upgrade_caps.clear();
                    self.local_group_v2 = None;
                    self.local_groups_v2 = None;
                    self.local_quorum_grant = None;
                    self.group_v2.set_group_v2_supported(false);
                }
                let negotiated_upgrade =
                    negotiate_upgrade_caps(&self.local_upgrade_caps, &host_hello.upgrade);
                self.peer_upgrade_caps = host_hello.upgrade;
                if self.grant_is_held
                    && self.initial_grant.as_ref().is_some_and(|grant| {
                        !roster.may_present_grant(
                            grant,
                            &self.target_host_id,
                            &self.local_device_id,
                            now_unix,
                        )
                    })
                {
                    self.initial_grant = None;
                    self.active_grant = None;
                }
                let (stream_mode, path_caps) = split_stream_cap(negotiated_upgrade.clone());
                self.stream = StreamIntake::new(stream_mode);
                self.upgrade_state.set_negotiated(path_caps);
                let hello = SessionHello {
                    device_id: self.local_device_id.clone(),
                    grant: self.initial_grant.clone(),
                    crl_seq: self.initial_crl_seq,
                    groups: self.initial_groups.clone(),
                    route_seq: self.local_route_seq,
                    upgrade: negotiated_upgrade,
                    group_v2: self.local_group_v2,
                    groups_v2: self.local_groups_v2.clone(),
                    quorum_grant: self.local_quorum_grant.clone(),
                    share_claim: None,
                };
                hello.validate()?;
                self.group_v2.set_group_v2_supported(
                    self.padding.is_enabled()
                        && (hello.group_v2 == Some(true) || hello.groups_v2.is_some()),
                );
                let hello_bytes = Zeroizing::new(
                    serde_json::to_vec(&hello).map_err(|err| CoreError::Json(err.to_string()))?,
                );
                let msg3_payload = Zeroizing::new(pad_msg3_payload(&hello_bytes)?);
                let msg3 = hs.write_message_vec(&msg3_payload)?;
                let final_hash = *hs.get_handshake_hash();
                let transport = hs.into_transport_mode()?;
                let (next_reconnect, next_mailbox) = transport.export_v2_secrets(&peer_static);
                self.exported_secrets = Some(V2PeerSecrets::new(*next_reconnect, *next_mailbox));
                let thresholds = self.jitter.sample_rekey_thresholds()?;
                let sealed = SealedSession::with_v2_policies(
                    transport,
                    self.padding.clone(),
                    thresholds,
                    Some(self.jitter),
                    now_ms,
                )
                .with_modes(stream_mode, RefusalMode::Off);
                self.peer_static_pub = Some(peer_static);
                self.phase = V2InitPhase::Transport(Box::new(sealed));

                actions.push(V2SessionAction::WriteBytes(encode_frame(&msg3)?));
                actions.push(V2SessionAction::Established {
                    peer_device_id: self.target_host_id.clone(),
                    peer_static_pub: peer_static,
                    final_handshake_hash: final_hash,
                });
                Ok(())
            }
            V2InitPhase::Transport(mut sealed) => {
                let decoded = sealed.unseal(body)?;
                self.phase = V2InitPhase::Transport(sealed);
                self.handle_transport_frame(decoded, now_unix, now_ms, roster, actions)
            }
            V2InitPhase::Init(_) => Err(CoreError::NotReady("v2 initiator must call start()")),
            V2InitPhase::Closed => Err(self.closed_error()),
        }
    }

    fn handle_share_msg2(
        &mut self,
        mut hs: Box<NoiseHfsHandshake>,
        rendezvous_nonce: [u8; 16],
        body: &[u8],
        now_ms: u64,
        actions: &mut Vec<V2SessionAction>,
    ) -> Result<(), CoreError> {
        let mut share = self
            .share_state
            .take()
            .ok_or(CoreError::NotReady("share initiator state missing"))?;
        let res = (|| -> Result<(), CoreError> {
            let (outer_env, h_pre) = hs.read_msg2_with_pre_payload_hash(body)?;
            let h_post_msg2 = *hs.get_handshake_hash();
            let hello_json = unseal_v2_hello_envelope(
                &self.reconnect_secret,
                &rendezvous_nonce,
                &h_pre,
                &outer_env,
            )?;
            let host_hello: HostHello = serde_json::from_slice(&hello_json)
                .map_err(|err| CoreError::Json(err.to_string()))?;
            if host_hello.proto_version != WIRE_VERSION_V2 {
                return Err(CoreError::UnsupportedVersion(host_hello.proto_version));
            }
            if !is_valid_host_id(&host_hello.host_id) {
                return Err(CoreError::HostKeyUnverified);
            }
            let host_signing_pub = HybridSigningPublicKey::from_b64url(&host_hello.signing_pub)
                .map_err(|_| CoreError::HostKeyUnverified)?;
            let peer_static: [u8; 32] =
                *hs.get_remote_static().ok_or(CoreError::HostKeyUnverified)?;
            if !is_valid_x25519_public_key(&peer_static) {
                return Err(CoreError::HostKeyUnverified);
            }

            let key_proof = b64url_decode(&host_hello.key_proof)
                .map_err(|_| CoreError::ProtocolViolation("invalid key_proof in HostHello"))?;
            verify_host_key_proof(&host_signing_pub, &h_pre, &peer_static, &key_proof)?;
            self.presented_rotation.clone_from(&host_hello.rotation);

            share.uri.verify_route_statement_with_chain(
                &host_hello.host_id,
                &peer_static,
                &host_signing_pub,
                &host_hello.rotation,
            )?;
            let rotated = !bool::from(peer_static.ct_eq(&share.uri.host_static_pub))
                || !SigningKeyPin::Hash(share.uri.host_signing_pub_hash).matches(&host_signing_pub);
            if rotated {
                self.applied_rotation = host_hello.rotation;
            }
            share.verified_host_id = Some(host_hello.host_id.clone());
            share.verified_host_signing_pub = Some(host_signing_pub);
            self.target_host_id = host_hello.host_id;

            let local_share_caps: Vec<String> = if self.padding.is_enabled() {
                self.local_upgrade_caps
                    .iter()
                    .filter(|c| c.as_str() == UPGRADE_CAP_STREAM_V1)
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let negotiated_upgrade = negotiate_upgrade_caps(&local_share_caps, &host_hello.upgrade);
            self.peer_upgrade_caps = host_hello.upgrade;
            let (stream_mode, path_caps) = split_stream_cap(negotiated_upgrade.clone());
            self.stream = StreamIntake::new(stream_mode);
            self.upgrade_state.set_negotiated(path_caps);

            let sid_bytes = parse_share_id(&share.uri.sid)?;
            let claim_key = derive_share_claim_key(share.uri.sk(), &sid_bytes);
            let proof = share_claim_mac(
                &claim_key,
                &h_post_msg2,
                &share.local_static_pub,
                &share.uri.sid,
            );
            let (signing_pub, key_proof_b64, anchor_grant) = match share.uri.audience {
                ShareUriAudience::Any | ShareUriAudience::Device { .. } => (None, None, None),
                ShareUriAudience::Claim => {
                    let sig = sign_share_key_proof(
                        &share.local_signing_key,
                        &h_post_msg2,
                        &share.local_static_pub,
                        &share.uri.sid,
                    )?;
                    (
                        Some(share.local_signing_key.public_key().to_b64url()),
                        Some(b64url_encode(&sig)),
                        None,
                    )
                }
                ShareUriAudience::Anchor { .. } => (
                    share
                        .options
                        .anchor_signing_pub
                        .as_ref()
                        .map(HybridSigningPublicKey::to_b64url),
                    None,
                    share.options.anchor_grant.clone(),
                ),
            };
            let share_claim = ShareClaim {
                sid: share.uri.sid.clone(),
                proof: b64url_encode(&proof),
                name: share.options.name.clone(),
                signing_pub,
                key_proof: key_proof_b64,
                anchor_grant,
            };
            let hello = SessionHello {
                device_id: self.local_device_id.clone(),
                grant: None,
                crl_seq: None,
                groups: None,
                route_seq: None,
                upgrade: negotiated_upgrade,
                group_v2: None,
                groups_v2: None,
                quorum_grant: None,
                share_claim: Some(share_claim),
            };
            hello.validate()?;
            let hello_bytes = Zeroizing::new(
                serde_json::to_vec(&hello).map_err(|err| CoreError::Json(err.to_string()))?,
            );
            let msg3_payload = Zeroizing::new(pad_msg3_payload(&hello_bytes)?);
            let msg3 = hs.write_message_vec(&msg3_payload)?;
            let final_hash = *hs.get_handshake_hash();
            let transport = hs.into_transport_mode()?;
            let thresholds = self.jitter.sample_rekey_thresholds()?;
            let sealed = SealedSession::with_v2_policies(
                transport,
                self.padding.clone(),
                thresholds,
                Some(self.jitter),
                now_ms,
            )
            .with_modes(stream_mode, RefusalMode::Off)
            .with_share_session(true);
            self.peer_static_pub = Some(peer_static);
            self.phase = V2InitPhase::Transport(Box::new(sealed));

            actions.push(V2SessionAction::WriteBytes(encode_frame(&msg3)?));
            actions.push(V2SessionAction::Established {
                peer_device_id: self.target_host_id.clone(),
                peer_static_pub: peer_static,
                final_handshake_hash: final_hash,
            });
            Ok(())
        })();
        self.share_state = Some(share);
        res
    }

    fn handle_transport_frame(
        &mut self,
        decoded: V2InnerFrame,
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        actions: &mut Vec<V2SessionAction>,
    ) -> Result<(), CoreError> {
        match decoded {
            V2InnerFrame::DummyCover { .. } => {}
            V2InnerFrame::Frame { kind, mut payload } => {
                if self.is_share_session() && is_share_forbidden_frame(kind) {
                    return Err(CoreError::ProtocolViolation(
                        "frame disallowed on share session",
                    ));
                }
                match kind {
                    InnerFrameType::Data if self.stream_mode() => {
                        let peer = match self.share_state.as_deref() {
                            Some(share) => SessionPeer::ShareHost {
                                expires_at: share.effective_expires_at,
                            },
                            None => SessionPeer::Host(&self.target_host_id),
                        };
                        let payload = std::mem::take(&mut *payload);
                        if let Err(close) = receive_stream_data(
                            &mut self.stream,
                            payload,
                            peer,
                            roster,
                            now_unix,
                            RefusalMode::Off,
                        ) {
                            self.request_close(close);
                        }
                    }
                    InnerFrameType::Data => {
                        actions.push(V2SessionAction::AppData(std::mem::take(&mut *payload)));
                    }
                    InnerFrameType::Grant => {
                        let grant: Grant = serde_json::from_slice(&payload)
                            .map_err(|err| CoreError::Json(err.to_string()))?;
                        let root_id = &self.target_host_id;
                        let verdict = verify_grant_with_chain(
                            &grant,
                            &self.local_device_id,
                            root_id,
                            now_unix,
                            roster.crl(root_id),
                            |issuer| roster.lookup_active_signing_key(issuer),
                        );
                        match verdict {
                            Ok(()) => {
                                self.active_grant = Some(grant.clone());
                                actions.push(V2SessionAction::GrantUpdated(grant));
                            }
                            // A grant that does not verify is ignored; the previous one stays.
                            Err(err) => self.ignored_grant.note(err),
                        }
                    }
                    InnerFrameType::Revocation => {
                        // A host with this host's own label: that slot holds the list signed here.
                        if self.target_host_id == self.local_host_id {
                            return Ok(());
                        }
                        let crl: RevocationList = serde_json::from_slice(&payload)
                            .map_err(|err| CoreError::Json(err.to_string()))?;
                        let root_id = self.target_host_id.clone();
                        let root_pub = roster
                            .lookup_active_signing_key(&root_id)
                            .ok_or_else(|| CoreError::IncompletePin(root_id.clone()))?;
                        let seq = crl.seq;
                        if !roster.ingest_received_crl(crl, &root_id, &root_pub)? {
                            return Ok(());
                        }
                        actions.push(V2SessionAction::RevocationUpdated {
                            issuer: root_id,
                            seq,
                        });
                        self.recheck_authority(now_unix, roster)?;
                        actions.extend(
                            self.take_rejected_grant()
                                .map(|reason| V2SessionAction::GrantRejected { reason }),
                        );
                    }
                    InnerFrameType::GroupManifest => {
                        let manifest = GroupManifest::from_wire_bytes(&payload)?;
                        actions.push(V2SessionAction::GroupManifestReceived(Box::new(manifest)));
                    }
                    InnerFrameType::GroupRendezvous => {
                        let frame = decode_group_rendezvous_frame(&payload)?;
                        self.group_v2
                            .check_bound_rendezvous_group(&frame.group_id)?;
                        actions.push(V2SessionAction::GroupRendezvousReceived(frame));
                    }
                    InnerFrameType::GroupBundle => {
                        if let Some(artifact) =
                            self.group_v2.receive_bundle_chunk(&payload, now_ms)?
                        {
                            actions.push(V2SessionAction::GroupBundleReceived(Box::new(artifact)));
                        }
                    }
                    InnerFrameType::GroupEdgeBootstrap => {
                        if let Some(frame) = self.group_v2.receive_edge_bootstrap(&payload)? {
                            actions.push(V2SessionAction::GroupEdgeBootstrapReceived(frame));
                        }
                    }
                    InnerFrameType::Rekey => {
                        self.recheck_authority(now_unix, roster)?;
                        actions.extend(
                            self.take_rejected_grant()
                                .map(|reason| V2SessionAction::GrantRejected { reason }),
                        );
                        actions.push(V2SessionAction::Rekeyed {
                            direction: RekeyDirection::Incoming,
                        });
                    }
                    InnerFrameType::Ping => {
                        let cookie: [u8; 8] = payload.as_slice().try_into().map_err(|_| {
                            CoreError::InvalidInnerFramePayload("PING must be 8 bytes")
                        })?;
                        let V2InitPhase::Transport(ref mut sealed) = self.phase else {
                            return Err(CoreError::NotReady("v2 session not established"));
                        };
                        let mut reply =
                            seal_transport_action(sealed, InnerFrameType::Pong, &cookie, now_ms)?;
                        actions.append(&mut reply);
                    }
                    InnerFrameType::Pong => {
                        let cookie: [u8; 8] = payload.as_slice().try_into().map_err(|_| {
                            CoreError::InvalidInnerFramePayload("PONG must be 8 bytes")
                        })?;
                        actions.push(V2SessionAction::PongReceived(u64::from_be_bytes(cookie)));
                    }
                    InnerFrameType::Close => {
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        let reason = String::from_utf8(payload[2..].to_vec()).map_err(|_| {
                            CoreError::InvalidInnerFramePayload("CLOSE reason must be UTF-8")
                        })?;
                        self.phase = V2InitPhase::Closed;
                        if RefusalReason::from_close_code(code).is_some() {
                            self.remote_refusal = Some(code);
                        }
                        self.stream
                            .disconnect(StreamError::from_close(code, SessionRole::Initiator));
                        actions.push(V2SessionAction::CloseTransport { code, reason });
                    }
                    InnerFrameType::RouteSet => receive_route_set(
                        SessionRole::Initiator,
                        self.local_route_seq.is_some(),
                        &payload,
                        &mut self.route_sets,
                    )?,
                    InnerFrameType::PathUpgrade if self.stream_mode() => {
                        self.stream.fail(StreamError::Protocol(STREAM_PATH_UPGRADE));
                        self.request_close(StreamClose {
                            code: SessionCloseCode::PROTOCOL_ERROR,
                            reason: STREAM_PATH_UPGRADE,
                        });
                    }
                    InnerFrameType::PathUpgrade => {
                        let msg = self.upgrade_state.receive(&payload)?;
                        actions.push(V2SessionAction::PathUpgradeReceived(msg));
                    }
                    InnerFrameType::Padding | InnerFrameType::Padded => {
                        return Err(CoreError::UnknownInnerFrameType(kind as u8));
                    }
                }
            }
        }
        Ok(())
    }

    /// Fails when the authenticated peer is no longer an active, unrevoked roster entry, or
    /// when the root revocation list revokes this device.
    ///
    /// On share sessions the host is never stored in the client's [`Roster`], so this succeeds
    /// while established.
    pub fn check_peer_active(&self, roster: &Roster) -> Result<(), CoreError> {
        if self.is_share_session() {
            return Ok(());
        }
        SessionPeer::Host(&self.target_host_id).check_active(roster)?;
        let crl = roster.crl(&self.target_host_id);
        let local_revoked = crl.is_some_and(|list| {
            list.revoked_devices
                .iter()
                .any(|d| d == &self.local_device_id)
        });
        if local_revoked {
            return Err(CoreError::PeerRevoked(self.local_device_id.clone()));
        }
        Ok(())
    }

    fn check_peer(&self, roster: &Roster) -> Result<(), CoreError> {
        self.check_peer_active(roster)
    }

    /// Fails when the peer is no longer admitted. A grant that no longer verifies is dropped and
    /// left for [`Self::take_rejected_grant`]; the session goes on without it.
    fn recheck_authority(&mut self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        if let Some(ref share) = self.share_state {
            if share
                .effective_expires_at
                .is_some_and(|exp| now_unix >= exp)
            {
                return Err(CoreError::ShareExpired);
            }
            return Ok(());
        }
        self.check_peer(roster)?;
        if let Some(ref grant) = self.active_grant
            && let Err(err) = verify_grant_with_chain(
                grant,
                &self.local_device_id,
                &self.target_host_id,
                now_unix,
                roster.crl(&self.target_host_id),
                |issuer| roster.lookup_active_signing_key(issuer),
            )
        {
            self.active_grant = None;
            self.rejected_grant = Some(err.code());
        }
        Ok(())
    }

    /// Authorizes `requested_cap` against the verified session grant, roster, and active CRL (default-deny).
    pub fn authorize(
        &self,
        requested_cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.authorize_inner(requested_cap, None, now_unix, roster)
    }

    /// Authorizes path-scoped `action` on `raw_path` after strict canonicalization (default-deny).
    pub fn authorize_path(
        &self,
        action: &str,
        raw_path: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.authorize_inner(action, Some(raw_path), now_unix, roster)
    }

    fn authorize_inner(
        &self,
        action_or_cap: &str,
        raw_path: Option<&str>,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        let audit_cap = match raw_path {
            Some(path) => format!("{action_or_cap}:{path}"),
            None => action_or_cap.to_string(),
        };
        let deny = |err: CoreError| -> (Result<(), CoreError>, AuditEvent) {
            (
                Err(err.clone()),
                AuditEvent {
                    ts: now_unix,
                    subject: self.local_device_id.clone(),
                    cap: audit_cap.clone(),
                    grant_nonce: self.active_grant.as_ref().map(|g| g.nonce.clone()),
                    allow: false,
                    reason: err.to_string(),
                },
            )
        };
        if !self.is_established() {
            return deny(CoreError::NotReady("v2 session not established"));
        }
        if let Err(err) = self.check_peer(roster) {
            return deny(err);
        }
        let crl = roster.crl(&self.target_host_id);
        match raw_path {
            Some(path) => authorize_path_capability(
                self.active_grant.as_ref(),
                &self.local_device_id,
                &self.target_host_id,
                action_or_cap,
                path,
                now_unix,
                crl,
                |issuer| roster.lookup_active_signing_key(issuer),
            ),
            None => authorize_grant(
                self.active_grant.as_ref(),
                &self.local_device_id,
                &self.target_host_id,
                action_or_cap,
                now_unix,
                crl,
                |issuer| roster.lookup_active_signing_key(issuer),
            ),
        }
    }

    /// Seals an application `0x01 DATA` frame under the v2 padded [`SealedSession`].
    pub fn seal_data(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        refuse_message_on_stream(&self.stream)?;
        let sealed = self.transport_mut()?;
        seal_transport_action(sealed, InnerFrameType::Data, payload, now_ms)
    }

    /// Presents a grant this device holds from the target host, as
    /// [`crate::session::SessionMachine::set_held_grant`] does (before [`Self::start`]).
    pub fn set_held_grant(&mut self, grant: Grant) -> Result<(), CoreError> {
        self.require_unstarted()?;
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "held grants are disallowed on share sessions",
            ));
        }
        if self.initial_grant.is_none() || self.grant_is_held {
            self.initial_grant = Some(grant.clone());
            self.active_grant = Some(grant);
            self.grant_is_held = true;
        }
        Ok(())
    }

    /// Why the first delivered grant that did not verify was ignored, as
    /// [`crate::session::SessionMachine::take_ignored_grant`] reports it.
    pub fn take_ignored_grant(&mut self) -> Option<CoreError> {
        self.ignored_grant.take()
    }

    /// Why [`Self::tick`] dropped the active grant, as
    /// [`crate::session::SessionMachine::take_rejected_grant`] reports it.
    pub const fn take_rejected_grant(&mut self) -> Option<&'static str> {
        self.rejected_grant.take()
    }

    /// Seals a `0x02 GRANT` update frame.
    pub fn seal_grant(
        &mut self,
        grant: &Grant,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let sealed = self.transport_mut()?;
        let json = Zeroizing::new(
            serde_json::to_vec(grant).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        seal_transport_action(sealed, InnerFrameType::Grant, &json, now_ms)
    }

    /// Seals a `0x03 REVOCATION` CRL update frame.
    pub fn seal_revocation(
        &mut self,
        crl: &RevocationList,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let sealed = self.transport_mut()?;
        let json = Zeroizing::new(
            serde_json::to_vec(crl).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        seal_transport_action(sealed, InnerFrameType::Revocation, &json, now_ms)
    }

    /// Seals a `0x0A GROUP_MANIFEST` frame.
    pub fn seal_group_manifest(
        &mut self,
        manifest: &GroupManifest,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let sealed = self.transport_mut()?;
        let json = manifest.to_wire_bytes()?;
        seal_transport_action(sealed, InnerFrameType::GroupManifest, &json, now_ms)
    }

    /// Seals a `0x0B GROUP_RENDEZVOUS` frame carrying exactly 60 bytes.
    pub fn seal_group_rendezvous(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let sealed = self.transport_mut()?;
        seal_transport_action(sealed, InnerFrameType::GroupRendezvous, payload, now_ms)
    }

    /// Seals a `0x08 PADDING` cover frame sized to `bucket`.
    pub fn seal_dummy_cover(
        &mut self,
        bucket: usize,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        let sealed = self.transport_mut()?;
        seal_cover_action(sealed, bucket, now_ms)
    }

    /// Explicitly initiates a Noise `0x04 REKEY` transition on the outgoing cipher state.
    pub fn seal_rekey(&mut self, now_ms: u64) -> Result<Vec<V2SessionAction>, CoreError> {
        let sealed = self.transport_mut()?;
        seal_rekey_actions(sealed, now_ms)
    }

    /// Seals an encrypted `0x05 PING` keepalive probe with an 8-byte `cookie`.
    pub fn seal_ping(
        &mut self,
        cookie: u64,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        let sealed = self.transport_mut()?;
        seal_transport_action(sealed, InnerFrameType::Ping, &cookie.to_be_bytes(), now_ms)
    }

    /// Seals an encrypted `0x07 CLOSE` frame and transitions to terminal closed state.
    pub fn seal_close(
        &mut self,
        code: u16,
        reason: &str,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        let sealed = self.transport_mut()?;
        let actions = seal_close_payload(sealed, code, reason, now_ms)?;
        self.phase = V2InitPhase::Closed;
        self.stream.fail(StreamError::Closed);
        Ok(actions)
    }

    /// Records the close that ends this session; see [`SealedSession::request_close`]. A stream
    /// violation or a revoked peer found while receiving does the same.
    pub fn request_close(&mut self, close: StreamClose) {
        if let V2InitPhase::Transport(ref mut sealed) = self.phase {
            sealed.request_close(close);
        }
    }

    /// The recorded close that [`Self::seal_pending_close`] has not sealed yet. It moves with
    /// [`Self::into_sealed_session`] and [`Self::into_sealed_parts`].
    #[must_use]
    pub fn pending_close(&self) -> Option<StreamClose> {
        match self.phase {
            V2InitPhase::Transport(ref sealed) => sealed.pending_close(),
            _ => None,
        }
    }

    /// Seals the recorded close as the last frame and closes the session. Works once.
    pub fn seal_pending_close(&mut self) -> Result<Vec<V2SessionAction>, CoreError> {
        let Some(close) = self.pending_close() else {
            return Err(CoreError::NotReady("no close is pending"));
        };
        let V2InitPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        self.stream.fail(StreamError::Closed);
        let frame = encode_frame(&sealed.seal_pending_close()?)?;
        self.phase = V2InitPhase::Closed;
        Ok(close_actions(frame, close.code, close.reason))
    }

    /// Samples the next jittered keepalive ping delay in milliseconds using the platform CSPRNG.
    pub fn next_ping_delay_ms(&self) -> Result<u64, CoreError> {
        self.jitter.next_ping_delay_ms()
    }

    /// Advances virtual timers: fails closed if the peer is no longer admitted, and drops a grant
    /// that no longer verifies ([`Self::take_rejected_grant`]).
    pub fn tick(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if !self.is_established() || self.pending_close().is_some() {
            return Ok(Vec::new());
        }
        if let Err(err) = self.recheck_authority(now_unix, roster) {
            self.phase = V2InitPhase::Closed;
            self.stream.session_failed(&err);
            return Err(err);
        }
        self.check_bundle_timeout(now_ms)?;
        let V2InitPhase::Transport(ref mut sealed) = self.phase else {
            return Ok(Vec::new());
        };
        if sealed.rekey_status(now_ms) == RekeyStatus::RekeyDue {
            return seal_rekey_actions(sealed, now_ms);
        }
        Ok(Vec::new())
    }

    /// Extracts the underlying [`SealedSession`] once the handshake is established.
    ///
    /// Fails on a stream session, whose receive side would be lost: use
    /// [`Self::into_sealed_parts`].
    pub fn into_sealed_session(self) -> Result<SealedSession, CoreError> {
        match self.into_sealed_parts()? {
            (_, intake) if intake.is_stream() => Err(CoreError::NotReady(
                "a stream session needs into_sealed_parts",
            )),
            (sealed, _) => Ok(sealed),
        }
    }

    /// Extracts the [`SealedSession`] and the receive side of its stream. On a message session
    /// [`StreamIntake::is_stream`] is `false`.
    pub fn into_sealed_parts(self) -> Result<(SealedSession, StreamIntake), CoreError> {
        match self.phase {
            V2InitPhase::Transport(sealed) => Ok((*sealed, self.stream)),
            _ => Err(CoreError::NotReady("v2 session not established")),
        }
    }
}

/// Group-v2 `msg1` rendezvous candidate scanned in constant time alongside the roster.
///
/// Group-v2 candidates always classify as genuine and never trigger `Msg1Class::Refusal`.
#[derive(Clone)]
pub struct V2GroupMsg1Candidate {
    secret: Zeroizing<[u8; 32]>,
    midstate: RendezvousMacMidstate,
    expected_static_pub: Option<[u8; 32]>,
}

impl V2GroupMsg1Candidate {
    /// Builds a candidate from a precomputed [`RendezvousMacMidstate`] and optional pinned static key.
    #[must_use]
    pub fn new(
        secret: Zeroizing<[u8; 32]>,
        midstate: RendezvousMacMidstate,
        expected_static_pub: Option<[u8; 32]>,
    ) -> Self {
        Self {
            secret,
            midstate,
            expected_static_pub,
        }
    }

    /// Builds a candidate and computes its HMAC midstate from `secret`.
    #[must_use]
    pub fn from_secret(secret: [u8; 32], expected_static_pub: Option<[u8; 32]>) -> Self {
        let midstate = RendezvousMacMidstate::new(&secret);
        Self {
            secret: Zeroizing::new(secret),
            midstate,
            expected_static_pub,
        }
    }

    /// Returns the candidate's 32-byte rendezvous secret.
    #[must_use]
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Returns the candidate's precomputed HMAC midstate.
    #[must_use]
    pub const fn midstate(&self) -> &RendezvousMacMidstate {
        &self.midstate
    }

    /// Returns the expected initiator X25519 static key, or `None` for `edge_bootstrap`.
    #[must_use]
    pub const fn expected_static_pub(&self) -> Option<&[u8; 32]> {
        self.expected_static_pub.as_ref()
    }
}

impl fmt::Debug for V2GroupMsg1Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2GroupMsg1Candidate")
            .field("secret", &"<redacted>")
            .field("midstate", &"<redacted>")
            .field("expected_static_pub", &self.expected_static_pub.is_some())
            .finish()
    }
}

/// The roster entry, group-v2 candidate, or share entry whose secret authenticated a genuine `msg1`.
struct MatchedPeer {
    device_id: String,
    static_pub: Option<[u8; 32]>,
    roster_key: String,
    via_alternate: bool,
    group_v2_index: Option<usize>,
    share_sid: Option<String>,
}

/// Class of a verified `msg1` candidate (`spec/wire-v2.md` Section 3.1.3.1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Msg1Class {
    Genuine,
    Refusal(RefusalReason),
    Silent,
}

impl Msg1Class {
    /// Strict merge order `Silent > Refusal(4001) > Genuine > Refusal(4004)`.
    const fn rank(self) -> u8 {
        match self {
            Self::Silent => 3,
            Self::Refusal(RefusalReason::Revoked | RefusalReason::Other(_)) => 2,
            Self::Genuine => 1,
            Self::Refusal(RefusalReason::Pending) => 0,
        }
    }
}

struct Msg1Candidate {
    class: Msg1Class,
    revoked_entry: bool,
    peer: MatchedPeer,
    secret: Zeroizing<[u8; 32]>,
}

/// Where a classified `msg1` goes once the replay caches and limiter have been consulted.
enum Msg1Route {
    Genuine(MatchedPeer, Zeroizing<[u8; 32]>),
    Refusal(RefusalReason, String, Zeroizing<[u8; 32]>),
    Decoy,
}

enum V2RespPhase {
    AwaitPreamble,
    AwaitMsg1 {
        preamble: [u8; PREAMBLE_LEN],
    },
    AwaitMsg3 {
        hs: Box<NoiseHfsHandshake>,
        authenticated_peer: Option<MatchedPeer>,
    },
    Transport(Box<SealedSession>),
    Closed,
}

/// Wire v2 (`0x02`) pseudonymous paired reconnect responder with replay protection, ephemeral decoy
/// static keys, matching bucket decoys, and full grant/CRL enforcement.
pub struct V2SessionResponder {
    phase: V2RespPhase,
    reader: ResumableFrameReader,
    local_static_priv: Zeroizing<[u8; 32]>,
    local_static_pub: [u8; 32],
    local_host_id: String,
    local_signing_pub: HybridSigningPublicKey,
    local_signing_key: SigningKeypair,
    local_rotation_chain: Vec<RotationRecord>,
    padding: PaddingPolicy,
    jitter: ScheduleJitterPolicy,
    replay_cache: RendezvousReplayCache,
    peer_device_id: Option<String>,
    peer_static_pub: Option<[u8; 32]>,
    peer_crl_seq: Option<u64>,
    peer_groups: Option<Vec<GroupSeq>>,
    peer_route_seq: Option<u64>,
    active_grant: Option<Grant>,
    /// Marks the latest grant delivery, for [`GrantRestore`].
    latest_delivery: Arc<()>,
    /// Why a check dropped the active grant, until it is reported.
    rejected_grant: Option<&'static str>,
    exported_secrets: Option<V2PeerSecrets>,
    matched_rendezvous_secret: Option<Zeroizing<[u8; 32]>>,
    group_v2_candidates: Vec<V2GroupMsg1Candidate>,
    matched_via_group_v2: bool,
    matched_group_v2_index: Option<usize>,
    local_upgrade_caps: Vec<String>,
    peer_upgrade_caps: Vec<String>,
    upgrade_state: PathUpgradeState,
    peer_group_v2: Option<bool>,
    peer_groups_v2: Option<Vec<GroupSeqV2>>,
    peer_quorum_grant: Option<QuorumGrant>,
    group_v2: GroupV2SessionState,
    refusal_mode: RefusalMode,
    stream: StreamIntake,
    matched_share_sid: Option<String>,
    share_auth: Option<Box<ShareSessionAuth>>,
    pending_claimed_device: Option<(String, ClaimedShareDevice)>,
    #[cfg(any(test, feature = "test-utils"))]
    fixed_ephemeral: Option<[u8; 32]>,
}

impl fmt::Debug for V2SessionResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2SessionResponder")
            .field("local_host_id", &self.local_host_id)
            .field("established", &self.is_established())
            .field("peer_device_id", &self.peer_device_id)
            .field("matched_share_sid", &self.matched_share_sid)
            .finish()
    }
}

impl V2SessionResponder {
    /// Creates a new v2 session responder bound to `local_identity`.
    ///
    /// Never refuses: a known revoked or pending peer gets the decoy, as with
    /// [`RefusalMode::Off`].
    pub fn new(local_identity: &EndpointIdentity) -> Result<Self, CoreError> {
        Self::new_with_refusal(local_identity, RefusalMode::Off)
    }

    /// Creates a v2 session responder whose listener may refuse known revoked or pending peers
    /// (`spec/wire-v1.md` Section 5.4.3).
    ///
    /// With [`RefusalMode::Enabled`], refusals are sent only when the session is fed through
    /// [`Self::feed_bytes_with_caches`]; the other feed methods keep the decoy.
    pub fn new_with_refusal(
        local_identity: &EndpointIdentity,
        refusal_mode: RefusalMode,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            phase: V2RespPhase::AwaitPreamble,
            reader: ResumableFrameReader::with_preamble(),
            local_static_priv: Zeroizing::new(*local_identity.static_key().secret_bytes()),
            local_static_pub: *local_identity.static_key().public_bytes(),
            local_host_id: local_identity.host_id().to_string(),
            local_signing_pub: local_identity.signing_key().public_key().clone(),
            local_signing_key: local_identity.signing_key().clone(),
            local_rotation_chain: local_identity.rotation_chain().to_vec(),
            padding: PaddingPolicy::v2_default(),
            jitter: ScheduleJitterPolicy::default(),
            replay_cache: RendezvousReplayCache::new(),
            peer_device_id: None,
            peer_static_pub: None,
            peer_crl_seq: None,
            peer_groups: None,
            peer_route_seq: None,
            active_grant: None,
            latest_delivery: Arc::default(),
            rejected_grant: None,
            exported_secrets: None,
            matched_rendezvous_secret: None,
            group_v2_candidates: Vec::new(),
            matched_via_group_v2: false,
            matched_group_v2_index: None,
            local_upgrade_caps: Vec::new(),
            peer_upgrade_caps: Vec::new(),
            upgrade_state: PathUpgradeState::new(false),
            peer_group_v2: None,
            peer_groups_v2: None,
            peer_quorum_grant: None,
            group_v2: GroupV2SessionState::new(false),
            refusal_mode,
            stream: StreamIntake::new(false),
            matched_share_sid: None,
            share_auth: None,
            pending_claimed_device: None,
            #[cfg(any(test, feature = "test-utils"))]
            fixed_ephemeral: None,
        })
    }

    /// Reports whether this responder matched a revocable share link (`ADR-0008`).
    #[must_use]
    pub const fn is_share_session(&self) -> bool {
        self.matched_share_sid.is_some()
    }

    /// Returns the share identifier matched during `msg1`, if any.
    #[must_use]
    pub fn matched_share_sid(&self) -> Option<&str> {
        self.matched_share_sid.as_deref()
    }

    /// Returns the authenticated share-session context once established on a share link.
    #[must_use]
    pub fn share_auth(&self) -> Option<&ShareSessionAuth> {
        self.share_auth.as_deref()
    }

    /// Returns the effective expiry Unix timestamp for an established share session, if bounded.
    #[must_use]
    pub fn share_expires_at(&self) -> Option<u64> {
        self.share_auth.as_deref().and_then(|a| a.expires_at)
    }

    /// Returns the newly claimed `Claim` device slot awaiting atomic store persistence, if any.
    #[must_use]
    pub fn pending_claimed_device(&self) -> Option<(&str, &ClaimedShareDevice)> {
        self.pending_claimed_device
            .as_ref()
            .map(|(sid, dev)| (sid.as_str(), dev))
    }

    /// Takes the newly claimed `Claim` device slot for atomic store-backed persistence.
    pub fn take_pending_claimed_device(&mut self) -> Option<(String, ClaimedShareDevice)> {
        self.pending_claimed_device.take()
    }

    /// Returns the [`SessionPeer`] describing this responder's authenticated peer.
    pub fn session_peer(&self) -> Result<SessionPeer<'_>, CoreError> {
        if let Some(ref auth) = self.share_auth {
            return Ok(SessionPeer::Share(auth));
        }
        self.peer_static_pub
            .as_ref()
            .map(SessionPeer::Device)
            .ok_or(CoreError::NotReady("v2 session not established"))
    }

    /// Checks whether the authenticated peer (paired device or share guest) remains admitted
    /// under `roster` at `now_unix`.
    pub fn check_peer_active(&self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        self.check_peer(now_unix, roster)
    }

    /// Overrides ephemeral Noise randomness strictly in tests.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_fixed_ephemeral_for_testing_only(mut self, eph_seed: [u8; 32]) -> Self {
        self.fixed_ephemeral = Some(eph_seed);
        self
    }

    /// Returns the reconnect secret under which the initiator's `msg1` rendezvous MAC verified.
    ///
    /// Lets a caller tell which of a peer's candidate secrets (its own `v2_secrets` or a
    /// registered alternate) admitted the session. The value is secret.
    #[must_use]
    pub fn matched_rendezvous_secret(&self) -> Option<&[u8; 32]> {
        self.matched_rendezvous_secret.as_deref()
    }

    /// Overrides the v2 padding policy used once established.
    #[must_use]
    pub fn with_padding_policy(mut self, padding: PaddingPolicy) -> Self {
        self.padding = padding;
        self
    }

    /// Returns true once the v2 handshake has completed and entered transport mode.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        matches!(self.phase, V2RespPhase::Transport(_))
    }

    /// Returns true once the v2 session has closed.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.phase, V2RespPhase::Closed)
    }

    /// Returns the authenticated peer `device_id` once established.
    #[must_use]
    pub fn peer_device_id(&self) -> Option<&str> {
        self.peer_device_id.as_deref()
    }

    /// Returns the `crl_seq` advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_crl_seq(&self) -> Option<u64> {
        self.peer_crl_seq
    }

    /// Returns the group gossip summary advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub fn peer_groups(&self) -> Option<&[GroupSeq]> {
        self.peer_groups.as_deref()
    }

    /// Returns the `route_seq` the initiator sent in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_route_seq(&self) -> Option<u64> {
        self.peer_route_seq
    }

    /// Configures advertised upgrade capabilities before handshake begins.
    pub fn with_upgrade_caps(mut self, caps: Vec<String>) -> Result<Self, CoreError> {
        if !matches!(self.phase, V2RespPhase::AwaitPreamble) {
            return Err(CoreError::NotReady(
                "upgrade capabilities must be set before handshake starts",
            ));
        }
        validate_upgrade_caps(&caps)?;
        self.local_upgrade_caps = caps;
        Ok(self)
    }

    fn effective_local_upgrade_caps(&self) -> &[String] {
        if self.padding.is_enabled() {
            &self.local_upgrade_caps
        } else {
            &[]
        }
    }

    /// Returns the negotiated path upgrade capabilities for this session.
    #[must_use]
    pub fn negotiated_upgrade_caps(&self) -> &[String] {
        self.upgrade_state.negotiated_caps()
    }

    /// `true` when both sides negotiated `stream/v1`: every `0x01 DATA` payload is a stream
    /// frame and never [`V2SessionAction::AppData`].
    #[must_use]
    pub const fn stream_mode(&self) -> bool {
        self.stream.is_stream()
    }

    /// Why the stream is over, if it is. A driver reads it when the session ended before
    /// [`Self::into_sealed_parts`].
    #[must_use]
    pub fn stream_error(&self) -> Option<StreamError> {
        self.stream.error()
    }

    /// Returns the raw upgrade capabilities sent by the initiator in `SessionHello`.
    #[must_use]
    pub fn peer_upgrade_caps(&self) -> &[String] {
        &self.peer_upgrade_caps
    }

    /// Seals an encrypted `0x0D PATH_UPGRADE` answer or reject inside `0x09 PADDED`.
    pub fn send_path_upgrade(
        &mut self,
        msg: &PathUpgradeMsg,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        let payload = self.upgrade_state.prepare_send(msg)?;
        let actions = seal_transport_action(sealed, InnerFrameType::PathUpgrade, &payload, now_ms)?;
        self.upgrade_state.commit_send(msg);
        Ok(actions)
    }

    /// Seals a `0x0C ROUTE_SET` payload inside `0x09 PADDED` for an initiator that sent
    /// `SessionHello.route_seq`. The payload must decode as a [`RouteSet`].
    ///
    /// Fails without state change, leaving the session open, with `FrameTooLarge` when no
    /// padding bucket holds `4 + payload.len()` bytes and with `UnknownInnerFrameType` when
    /// padding is disabled.
    pub fn send_route_set(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        check_route_set_send(self.peer_route_seq, payload)?;
        seal_transport_action(sealed, InnerFrameType::RouteSet, payload, now_ms)
    }

    /// Installs group-v2 `msg1` candidates scanned in constant time alongside the roster.
    #[must_use]
    pub fn with_group_v2_candidates(mut self, candidates: Vec<V2GroupMsg1Candidate>) -> Self {
        self.group_v2_candidates = candidates;
        self
    }

    /// Reports whether the accepted `msg1` matched a [`V2GroupMsg1Candidate`].
    #[must_use]
    pub const fn matched_via_group_v2(&self) -> bool {
        self.matched_via_group_v2
    }

    /// Returns the index into the configured group-v2 candidate slice that matched `msg1`.
    #[must_use]
    pub const fn matched_group_v2_index(&self) -> Option<usize> {
        self.matched_group_v2_index
    }

    /// Returns the session's [`GroupV2SessionState`].
    #[must_use]
    pub const fn group_v2_state(&self) -> &GroupV2SessionState {
        &self.group_v2
    }

    /// Moves the session's [`GroupV2SessionState`] out, leaving a fresh responder state behind.
    pub fn take_group_v2_state(&mut self) -> GroupV2SessionState {
        std::mem::replace(&mut self.group_v2, GroupV2SessionState::new(false))
    }

    /// Binds the group ID and endpoint modes enforced on `0x0B`, `0x0E`, and `0x0F`.
    pub fn set_group_session_binding(
        &mut self,
        group_id: Option<String>,
        local_mode: Option<GroupMemberMode>,
        peer_mode: Option<GroupMemberMode>,
    ) {
        self.group_v2
            .set_group_session_binding(group_id, local_mode, peer_mode);
    }

    /// Overrides whether groups-v2 framing is considered negotiated on this session.
    pub fn set_group_v2_supported(&mut self, supported: bool) {
        self.group_v2.set_group_v2_supported(supported);
    }

    /// Reports whether groups-v2 framing is negotiated on this session.
    #[must_use]
    pub const fn supports_group_v2(&self) -> bool {
        self.group_v2.supports_group_v2()
    }

    /// Returns the `group_v2` flag advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_group_v2(&self) -> Option<bool> {
        self.peer_group_v2
    }

    /// Returns the `groups_v2` state advertised by the initiator in `SessionHello`, if any.
    #[must_use]
    pub fn peer_groups_v2(&self) -> Option<&[GroupSeqV2]> {
        self.peer_groups_v2.as_deref()
    }

    /// Returns the `quorum_grant` presented by the initiator in `SessionHello`, if any.
    #[must_use]
    pub const fn peer_quorum_grant(&self) -> Option<&QuorumGrant> {
        self.peer_quorum_grant.as_ref()
    }

    /// Closes the session with [`CoreError::GroupBundleTimeout`] if an incomplete `0x0E` bundle expired.
    pub fn check_bundle_timeout(&mut self, now_ms: u64) -> Result<(), CoreError> {
        if let Err(err) = self.group_v2.check_timeout(now_ms) {
            self.phase = V2RespPhase::Closed;
            return Err(err);
        }
        Ok(())
    }

    /// Chunks and seals a `0x0E GROUP_BUNDLE` inside `0x09 PADDED`, pre-validating before sealing chunk 0.
    pub fn seal_group_bundle(
        &mut self,
        kind: GroupBundleKind,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        if !sealed.padding.is_enabled() {
            return Err(CoreError::UnknownInnerFrameType(
                InnerFrameType::GroupBundle as u8,
            ));
        }
        let max_bucket = sealed.padding.buckets().last().copied();
        let chunks = self
            .group_v2
            .prepare_send_bundle(kind, payload, max_bucket, now_ms)?;
        for chunk in &chunks {
            sealed.prepare_inner_plaintext(InnerFrameType::GroupBundle, chunk)?;
        }
        let mut actions = Vec::new();
        for chunk in &chunks {
            match seal_transport_action(sealed, InnerFrameType::GroupBundle, chunk, now_ms) {
                Ok(mut chunk_actions) => actions.append(&mut chunk_actions),
                Err(err) => {
                    if !actions.is_empty() {
                        self.phase = V2RespPhase::Closed;
                    }
                    return Err(err);
                }
            }
        }
        self.group_v2.commit_send_bundle(kind, now_ms);
        Ok(actions)
    }

    /// Seals a 60-byte `0x0F GROUP_EDGE_BOOTSTRAP` frame inside `0x09 PADDED`.
    pub fn seal_group_edge_bootstrap(
        &mut self,
        frame: &GroupEdgeBootstrapFrame,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        if !self.group_v2.supports_group_v2() {
            return Err(CoreError::NotReady("peer did not negotiate group_v2"));
        }
        self.group_v2
            .check_bound_edge_bootstrap_group(&frame.group_id)?;
        if !sealed.padding.is_enabled() {
            return Err(CoreError::UnknownInnerFrameType(
                InnerFrameType::GroupEdgeBootstrap as u8,
            ));
        }
        let encoded = encode_group_edge_bootstrap_frame(frame)?;
        seal_transport_action(
            sealed,
            InnerFrameType::GroupEdgeBootstrap,
            &encoded[..],
            now_ms,
        )
    }

    /// Returns the currently verified capability grant associated with this session, if any.
    #[must_use]
    pub const fn active_grant(&self) -> Option<&Grant> {
        self.active_grant.as_ref()
    }

    /// Returns the newly exported v2 `(reconnect_secret, mailbox_secret)` once established.
    #[must_use]
    pub const fn exported_v2_secrets(&self) -> Option<&V2PeerSecrets> {
        self.exported_secrets.as_ref()
    }

    fn build_host_hello_json(&self, key_proof: String) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let hello = HostHello {
            host_id: self.local_host_id.clone(),
            proto_version: WIRE_VERSION_V2,
            signing_pub: self.local_signing_pub.to_b64url(),
            key_proof,
            rotation: self.local_rotation_chain.clone(),
            upgrade: self.effective_local_upgrade_caps().to_vec(),
        };
        Ok(Zeroizing::new(
            serde_json::to_vec(&hello).map_err(|err| CoreError::Json(err.to_string()))?,
        ))
    }

    fn host_hello_bucket_size(&self) -> Result<usize, CoreError> {
        let placeholder = b64url_encode(&[0u8; HYBRID_SIG_LEN]);
        let hello_json = self.build_host_hello_json(placeholder)?;
        select_handshake_bucket((2 + hello_json.len() + AEAD_TAG_LEN).max(V2_MSG2_ENVELOPE_LEN))
    }

    /// Feeds raw transport bytes into the v2 responder state machine using an internal replay cache.
    ///
    /// Does nothing while a close is pending ([`Self::pending_close`]), as [`Self::tick`].
    pub fn feed_bytes(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        let mut cache = std::mem::take(&mut self.replay_cache);
        let res = self.feed_bytes_with_replay_cache(chunk, now_unix, now_ms, roster, &mut cache);
        self.replay_cache = cache;
        res
    }

    /// Feeds raw transport bytes using a caller-owned shared [`RendezvousReplayCache`].
    ///
    /// Never refuses; see [`Self::feed_bytes_with_caches`].
    pub fn feed_bytes_with_replay_cache(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        replay_cache: &mut RendezvousReplayCache,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        self.feed_inner(chunk, now_unix, now_ms, roster, replay_cache, None)
    }

    /// Feeds raw transport bytes using the caller-owned shared replay cache and the listener's
    /// refusal caches (`spec/wire-v2.md` Section 3.1.3.2). The refusal decision is made against
    /// them before `msg2` is built.
    pub fn feed_bytes_with_caches(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        replay_cache: &mut RendezvousReplayCache,
        refusal: V2RefusalCaches<'_>,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        self.feed_inner(chunk, now_unix, now_ms, roster, replay_cache, Some(refusal))
    }

    fn feed_inner(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        replay_cache: &mut RendezvousReplayCache,
        mut refusal: Option<V2RefusalCaches<'_>>,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if matches!(self.phase, V2RespPhase::Closed) {
            return Err(CoreError::SessionClosed {
                code: SessionCloseCode::NORMAL,
                reason: "v2 session closed".to_string(),
            });
        }
        if self.pending_close().is_some() {
            return Ok(Vec::new());
        }
        if let Err(err) = self.reader.push(chunk) {
            self.phase = V2RespPhase::Closed;
            self.stream.disconnect(StreamError::Reset);
            return Err(err);
        }
        let mut actions = Vec::new();
        if matches!(self.phase, V2RespPhase::AwaitPreamble) {
            match self.reader.take_preamble() {
                Ok(Some(preamble)) => {
                    if preamble.version != WIRE_VERSION_V2 {
                        self.phase = V2RespPhase::Closed;
                        return Err(CoreError::UnsupportedVersion(preamble.version));
                    }
                    if preamble.intent != Intent::Session || preamble.flags != PREAMBLE_FLAG_NONE {
                        self.phase = V2RespPhase::Closed;
                        return Err(CoreError::ProtocolViolation("expected v2 session preamble"));
                    }
                    self.phase = V2RespPhase::AwaitMsg1 {
                        preamble: preamble.encode(),
                    };
                }
                Ok(None) => return Ok(actions),
                Err(err) => {
                    self.phase = V2RespPhase::Closed;
                    self.stream.disconnect(StreamError::Reset);
                    return Err(err);
                }
            }
        }

        loop {
            let body = match self.reader.next_frame() {
                Ok(Some(body)) => body,
                Ok(None) => return Ok(actions),
                Err(err) => {
                    self.phase = V2RespPhase::Closed;
                    self.stream.disconnect(StreamError::Reset);
                    return Err(err);
                }
            };
            if let Err(err) = self.handle_frame(
                &body,
                now_unix,
                now_ms,
                roster,
                replay_cache,
                refusal.as_mut(),
                &mut actions,
            ) {
                self.phase = V2RespPhase::Closed;
                self.stream.session_failed(&err);
                return Err(err);
            }
            if matches!(self.phase, V2RespPhase::Closed) || self.pending_close().is_some() {
                return Ok(actions);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_frame(
        &mut self,
        body: &[u8],
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        replay_cache: &mut RendezvousReplayCache,
        mut refusal: Option<&mut V2RefusalCaches<'_>>,
        actions: &mut Vec<V2SessionAction>,
    ) -> Result<(), CoreError> {
        let phase = std::mem::replace(&mut self.phase, V2RespPhase::Closed);
        match phase {
            V2RespPhase::AwaitMsg1 { preamble } => {
                if body.len() < MSG1_LEN {
                    return Err(CoreError::Noise("truncated XXhfs msg1".into()));
                }
                let mut re_i = [0u8; 32];
                re_i.copy_from_slice(&body[..32]);
                let ek_hash: [u8; 32] = Sha256::digest(&body[32..MSG1_LEN]).into();
                let payload = &body[MSG1_LEN..];

                let mut r_nonce = [0u8; 16];
                let mut ts_unix = 0u64;
                let mut candidate_mac = [0u8; 32];
                let payload_valid_len = payload.len() == V2_RENDEZVOUS_PROOF_LEN;

                if payload_valid_len {
                    r_nonce.copy_from_slice(&payload[..16]);
                    ts_unix = u64::from_be_bytes(payload[16..24].try_into().expect("8-byte ts"));
                    candidate_mac.copy_from_slice(&payload[24..56]);
                }
                let ts_fresh =
                    payload_valid_len && ts_unix.abs_diff(now_unix) <= V2_RENDEZVOUS_MAX_SKEW_SECS;

                roster.prune_expired_refusal_notices(now_unix);
                let mac_input =
                    RendezvousMacInput::new(&preamble, &re_i, &ek_hash, &r_nonce, ts_unix);
                let mut verified = classify_msg1(
                    roster,
                    self.refusal_mode.is_enabled() && refusal.is_some(),
                    now_unix,
                    |secret| {
                        gated_rendezvous_check(payload_valid_len, || {
                            RendezvousMacMidstate::new(secret)
                                .verify_input(&mac_input, &candidate_mac)
                        })
                    },
                );
                scan_share_msg1_candidates(
                    roster,
                    now_unix,
                    payload_valid_len,
                    &mac_input,
                    &candidate_mac,
                    &mut verified,
                );
                for (idx, cand) in self.group_v2_candidates.iter().enumerate() {
                    let ok = gated_rendezvous_check(payload_valid_len, || {
                        cand.midstate.verify_input(&mac_input, &candidate_mac)
                    });
                    if ok {
                        verified.push(Msg1Candidate {
                            class: Msg1Class::Genuine,
                            revoked_entry: false,
                            peer: MatchedPeer {
                                device_id: cand
                                    .expected_static_pub
                                    .map(|pk| device_id(&pk))
                                    .unwrap_or_default(),
                                static_pub: cand.expected_static_pub,
                                roster_key: String::new(),
                                via_alternate: true,
                                group_v2_index: Some(idx),
                                share_sid: None,
                            },
                            secret: cand.secret.clone(),
                        });
                    }
                }
                let route = match merge_msg1_candidates(verified) {
                    Some((Msg1Class::Genuine, c))
                        if ts_fresh
                            && replay_cache.can_accept(&r_nonce, now_unix)
                            && refusal
                                .as_ref()
                                .is_none_or(|r| !r.replay.contains(&r_nonce, now_unix))
                            && replay_cache.record(r_nonce, ts_unix, now_unix) =>
                    {
                        let mut peer = c.peer;
                        // Each entry of a two-way pair has its own secret, and `msg3` compares
                        // ids: name the peer as its static key resolves.
                        if peer.group_v2_index.is_none()
                            && peer.share_sid.is_none()
                            && let Some(pk) = peer.static_pub
                            && let StaticResolution::Active(entry) = roster.resolve_static(&pk)
                        {
                            peer.device_id.clone_from(&entry.device_id);
                        }
                        Msg1Route::Genuine(peer, c.secret)
                    }
                    Some((Msg1Class::Refusal(reason), c))
                        if ts_fresh
                            && c.peer.static_pub.is_some_and(|pk| {
                                admit_refusal(
                                    refusal.as_deref_mut(),
                                    replay_cache,
                                    &r_nonce,
                                    ts_unix,
                                    now_unix,
                                    &device_id(&pk),
                                )
                            }) =>
                    {
                        let peer_id = device_id(&c.peer.static_pub.expect("checked above"));
                        Msg1Route::Refusal(reason, peer_id, c.secret)
                    }
                    _ => Msg1Route::Decoy,
                };

                let decoy_bucket = self.host_hello_bucket_size()?;

                let decoy_static = StaticKeypair::generate()?;
                let hs_priv: &[u8; 32] = if matches!(route, Msg1Route::Genuine(..)) {
                    &self.local_static_priv
                } else {
                    decoy_static.secret_bytes()
                };

                let builder = NoiseHfsHandshakeBuilder::new()
                    .local_private_key(hs_priv)
                    .prologue(&preamble);
                #[cfg(any(test, feature = "test-utils"))]
                let builder = match self.fixed_ephemeral {
                    Some(eph) => builder.fixed_ephemeral_for_testing_only(eph),
                    None => builder,
                };
                let mut hs = builder.build_responder()?;
                hs.read_message_vec(body)?;

                let mut refused = None;
                let (msg2, authenticated_peer) = match route {
                    Msg1Route::Genuine(peer, secret) => {
                        let msg2 = hs.write_msg2_with_hash(|h_pre| {
                            let proof = sign_host_key_proof(
                                &self.local_signing_key,
                                h_pre,
                                &self.local_static_pub,
                            )?;
                            let hello_json = self.build_host_hello_json(b64url_encode(&proof))?;
                            seal_v2_hello_envelope(&secret, &r_nonce, h_pre, &hello_json)
                        })?;
                        if let Some(idx) = peer.group_v2_index {
                            self.matched_via_group_v2 = true;
                            self.matched_group_v2_index = Some(idx);
                        }
                        if let Some(ref sid) = peer.share_sid {
                            self.matched_share_sid = Some(sid.clone());
                        }
                        self.matched_rendezvous_secret = Some(secret);
                        (msg2, Some(peer))
                    }
                    Msg1Route::Refusal(reason, peer_device_id, secret) => {
                        let msg2 = hs.write_msg2_with_hash(|h_pre| {
                            seal_v2_refusal_envelope(&secret, &r_nonce, h_pre, decoy_bucket, reason)
                        })?;
                        refused = Some(V2SessionAction::Refused {
                            peer_device_id,
                            code: reason.close_code(),
                            at_msg2: true,
                        });
                        (msg2, None)
                    }
                    Msg1Route::Decoy => {
                        let mut decoy = vec![0u8; decoy_bucket];
                        getrandom::fill(&mut decoy)
                            .map_err(|err| CoreError::Rng(err.to_string()))?;
                        let msg2 = hs.write_message_vec(&decoy)?;
                        (msg2, None)
                    }
                };

                actions.push(V2SessionAction::WriteBytes(encode_frame(&msg2)?));
                actions.extend(refused);
                self.phase = V2RespPhase::AwaitMsg3 {
                    hs: Box::new(hs),
                    authenticated_peer,
                };
                Ok(())
            }
            V2RespPhase::AwaitMsg3 {
                mut hs,
                authenticated_peer,
            } => {
                let h_post_msg2 = *hs.get_handshake_hash();
                let pt = hs.read_message_vec(body)?;
                let Some(matched) = authenticated_peer else {
                    return Err(CoreError::HostKeyUnverified);
                };
                let peer_static: [u8; 32] = *hs.get_remote_static().ok_or(
                    CoreError::ProtocolViolation("missing initiator static key in msg3"),
                )?;
                let static_ok = match matched.static_pub {
                    Some(expected) => {
                        is_valid_x25519_public_key(&peer_static)
                            && bool::from(peer_static.ct_eq(&expected))
                    }
                    None => is_valid_x25519_public_key(&peer_static),
                };
                if !static_ok {
                    return Err(CoreError::HostKeyUnverified);
                }
                let json_bytes = unpad_msg3_payload(&pt)?;
                let hello: SessionHello = serde_json::from_slice(json_bytes)
                    .map_err(|err| CoreError::Json(err.to_string()))?;
                if hello.device_id != device_id(&peer_static) {
                    return Err(CoreError::ProtocolViolation(
                        "SessionHello device_id does not match static key",
                    ));
                }
                let effective_caps = self.effective_local_upgrade_caps();
                if hello.upgrade.iter().any(|c| !effective_caps.contains(c)) {
                    return Err(CoreError::ProtocolViolation(
                        "unoffered upgrade capability in session hello",
                    ));
                }
                if hello.share_claim.is_some() != matched.share_sid.is_some() {
                    return Err(CoreError::ProtocolViolation(
                        "share_claim presence must match share msg1 rendezvous",
                    ));
                }
                let mixes_stream = hello.mixes_stream();

                if let Some(matched_sid) = matched.share_sid {
                    let claim = hello.share_claim.ok_or(CoreError::ProtocolViolation(
                        "missing share_claim in SessionHello",
                    ))?;
                    if mixes_stream {
                        return Err(CoreError::ProtocolViolation(STREAM_EXCLUSIVE));
                    }
                    if claim.sid != matched_sid {
                        return Err(CoreError::ProtocolViolation("share_claim sid mismatch"));
                    }
                    let canonical_peer_id = device_id(&peer_static);

                    let (
                        effective_expires_at,
                        verified_peer_signing,
                        verified_anchor_pub,
                        verified_anchor_grant,
                        new_claimed_device,
                    ) = {
                        let entry = roster
                            .shares()
                            .get(&matched_sid)
                            .ok_or_else(|| CoreError::ShareNotFound(matched_sid.clone()))?;
                        if !entry.is_live_at(now_unix) {
                            return Err(CoreError::ShareExpired);
                        }
                        let proof_bytes: [u8; 32] =
                            b64url_decode_array(&claim.proof).map_err(|_| {
                                CoreError::ProtocolViolation("invalid share_claim proof")
                            })?;
                        if !verify_share_claim_mac(
                            entry.claim_key(),
                            &h_post_msg2,
                            &peer_static,
                            &matched_sid,
                            &proof_bytes,
                        ) {
                            return Err(CoreError::HostKeyUnverified);
                        }

                        // Exact per-audience field presence and cryptographic PoP checks.
                        let (claim_signing, anchor_pub) = match entry.audience {
                            ShareAudience::Any | ShareAudience::Device { .. } => {
                                if claim.signing_pub.is_some()
                                    || claim.key_proof.is_some()
                                    || claim.anchor_grant.is_some()
                                {
                                    return Err(CoreError::ProtocolViolation(
                                        "unexpected auth fields in share_claim",
                                    ));
                                }
                                (None, None)
                            }
                            ShareAudience::Claim { .. } => {
                                if claim.anchor_grant.is_some() {
                                    return Err(CoreError::ProtocolViolation(
                                        "anchor_grant disallowed on claim share",
                                    ));
                                }
                                match (claim.signing_pub.as_deref(), claim.key_proof.as_deref()) {
                                    (None, None) => (None, None),
                                    (Some(sp_b64), Some(kp_b64)) => {
                                        let sp = HybridSigningPublicKey::from_b64url(sp_b64)
                                            .map_err(|_| {
                                                CoreError::ProtocolViolation(
                                                    "invalid signing_pub in share_claim",
                                                )
                                            })?;
                                        let kp = b64url_decode(kp_b64).map_err(|_| {
                                            CoreError::ProtocolViolation(
                                                "invalid key_proof in share_claim",
                                            )
                                        })?;
                                        verify_share_key_proof(
                                            &sp,
                                            &h_post_msg2,
                                            &peer_static,
                                            &matched_sid,
                                            &kp,
                                        )?;
                                        (Some(sp), None)
                                    }
                                    _ => {
                                        return Err(CoreError::ProtocolViolation(
                                            "claim share requires signing_pub and key_proof together",
                                        ));
                                    }
                                }
                            }
                            ShareAudience::Anchor { .. } => {
                                if claim.key_proof.is_some() {
                                    return Err(CoreError::ProtocolViolation(
                                        "key_proof disallowed on anchor share",
                                    ));
                                }
                                let (Some(sp_b64), Some(_)) =
                                    (claim.signing_pub.as_deref(), claim.anchor_grant.as_ref())
                                else {
                                    return Err(CoreError::ProtocolViolation(
                                        "anchor share requires signing_pub and anchor_grant",
                                    ));
                                };
                                let ap =
                                    HybridSigningPublicKey::from_b64url(sp_b64).map_err(|_| {
                                        CoreError::ProtocolViolation(
                                            "invalid anchor signing_pub in share_claim",
                                        )
                                    })?;
                                (None, Some(ap))
                            }
                        };

                        // Local revocation check across static key, device_id, and signing key.
                        let claim_signing_hash = claim_signing
                            .as_ref()
                            .map(HybridSigningPublicKey::sha256_hash);
                        if matches!(
                            roster.resolve_static(&peer_static),
                            StaticResolution::Revoked(_)
                        ) || roster.revokes_device(
                            &canonical_peer_id,
                            &peer_static,
                            claim_signing
                                .as_ref()
                                .map(HybridSigningPublicKey::ed25519_bytes),
                            claim_signing_hash.as_ref(),
                        ) {
                            return Err(CoreError::PeerRevoked(canonical_peer_id));
                        }

                        // Audience evaluation.
                        let mut effective_expires_at = entry.not_after;
                        let mut verified_peer_signing = None;
                        let mut verified_anchor_pub = None;
                        let mut verified_anchor_grant = None;
                        let mut new_claimed_device = None;

                        match entry.audience {
                            ShareAudience::Any => {}
                            ShareAudience::Device { static_pub } => {
                                if !bool::from(peer_static.ct_eq(&static_pub)) {
                                    return Err(CoreError::HostKeyUnverified);
                                }
                            }
                            ShareAudience::Claim { max_devices } => {
                                let is_kicked = entry.claimed_devices.iter().any(|d| {
                                    d.kicked
                                        && (d.static_pub == peer_static
                                            || d.device_id == canonical_peer_id
                                            || claim_signing.as_ref().is_some_and(|s| {
                                                signing_keys_share_identity(s, &d.signing_pub)
                                            }))
                                });
                                if is_kicked {
                                    return Err(CoreError::ShareDeviceKicked);
                                }
                                if let Some(existing) = entry
                                    .claimed_devices
                                    .iter()
                                    .find(|d| d.static_pub == peer_static)
                                {
                                    if let Some(ref sp) = claim_signing
                                        && *sp != existing.signing_pub
                                    {
                                        return Err(CoreError::ProtocolViolation(
                                            "claimed share device signing_pub mismatch",
                                        ));
                                    }
                                    let existing_hash = existing.signing_pub.sha256_hash();
                                    if roster.revokes_device(
                                        &canonical_peer_id,
                                        &peer_static,
                                        Some(existing.signing_pub.ed25519_bytes()),
                                        Some(&existing_hash),
                                    ) {
                                        return Err(CoreError::PeerRevoked(canonical_peer_id));
                                    }
                                    verified_peer_signing = Some(existing.signing_pub.clone());
                                } else {
                                    if entry.claimed_devices.len() >= usize::from(max_devices) {
                                        return Err(CoreError::ShareClaimLimitReached);
                                    }
                                    let sp = claim_signing.ok_or(CoreError::ProtocolViolation(
                                        "new share claim requires signing_pub and key_proof",
                                    ))?;
                                    if entry
                                        .claimed_devices
                                        .iter()
                                        .any(|d| signing_keys_share_identity(&sp, &d.signing_pub))
                                    {
                                        return Err(CoreError::ProtocolViolation(
                                            "share claim signing key already bound to another device",
                                        ));
                                    }
                                    let claimed = ClaimedShareDevice {
                                        device_id: canonical_peer_id.clone(),
                                        static_pub: peer_static,
                                        signing_pub: sp.clone(),
                                        name: claim.name.clone(),
                                        claimed_at: now_unix,
                                        kicked: false,
                                    };
                                    verified_peer_signing = Some(sp);
                                    new_claimed_device = Some(claimed);
                                }
                            }
                            ShareAudience::Anchor { signing_pub_hash } => {
                                let anchor_pub = anchor_pub.ok_or(CoreError::ProtocolViolation(
                                    "missing anchor signing_pub",
                                ))?;
                                let grant = claim
                                    .anchor_grant
                                    .clone()
                                    .ok_or(CoreError::ProtocolViolation("missing anchor_grant"))?;
                                let grant_not_after = verify_anchor_share_grant(
                                    roster,
                                    &matched_sid,
                                    &signing_pub_hash,
                                    &anchor_pub,
                                    &grant,
                                    &peer_static,
                                    now_unix,
                                )?;
                                effective_expires_at = match effective_expires_at {
                                    Some(share_exp) => Some(share_exp.min(grant_not_after)),
                                    None => Some(grant_not_after),
                                };
                                verified_anchor_pub = Some(anchor_pub);
                                verified_anchor_grant = Some(grant);
                            }
                        }

                        (
                            effective_expires_at,
                            verified_peer_signing,
                            verified_anchor_pub,
                            verified_anchor_grant,
                            new_claimed_device,
                        )
                    };

                    let final_hash = *hs.get_handshake_hash();
                    let transport = hs.into_transport_mode()?;
                    let thresholds = self.jitter.sample_rekey_thresholds()?;
                    let (stream_mode, path_caps) = split_stream_cap(hello.upgrade.clone());
                    let sealed = SealedSession::with_v2_policies(
                        transport,
                        self.padding.clone(),
                        thresholds,
                        Some(self.jitter),
                        now_ms,
                    )
                    .with_modes(stream_mode, RefusalMode::Off)
                    .with_share_session(true);

                    if let Some(ref claimed) = new_claimed_device {
                        roster
                            .shares_mut()
                            .record_claimed_device(&matched_sid, claimed.clone())?;
                        self.pending_claimed_device = Some((matched_sid.clone(), claimed.clone()));
                    }

                    self.peer_upgrade_caps = hello.upgrade;
                    self.stream = StreamIntake::new(stream_mode);
                    self.upgrade_state.set_negotiated(path_caps);
                    self.peer_device_id = Some(canonical_peer_id.clone());
                    self.peer_static_pub = Some(peer_static);
                    self.share_auth = Some(Box::new(ShareSessionAuth {
                        sid: matched_sid,
                        peer_static_pub: peer_static,
                        peer_device_id: canonical_peer_id.clone(),
                        peer_name: claim.name,
                        peer_signing_pub: verified_peer_signing,
                        anchor_signing_pub: verified_anchor_pub,
                        anchor_grant: verified_anchor_grant,
                        expires_at: effective_expires_at,
                    }));
                    self.phase = V2RespPhase::Transport(Box::new(sealed));

                    actions.push(V2SessionAction::Established {
                        peer_device_id: canonical_peer_id,
                        peer_static_pub: peer_static,
                        final_handshake_hash: final_hash,
                    });
                    return Ok(());
                }
                if !self.padding.is_enabled()
                    && (hello.group_v2.is_some()
                        || hello.groups_v2.is_some()
                        || hello.quorum_grant.is_some())
                {
                    return Err(CoreError::ProtocolViolation(
                        "groups_v2 requires padding enabled",
                    ));
                }
                if hello.group_v2.is_some()
                    || hello.groups_v2.is_some()
                    || hello.quorum_grant.is_some()
                {
                    hello.validate()?;
                }

                if self.matched_via_group_v2 {
                    if mixes_stream {
                        return Err(CoreError::ProtocolViolation(STREAM_EXCLUSIVE));
                    }
                    if !self.padding.is_enabled()
                        || hello.group_v2 != Some(true)
                        || !hello.groups_v2.as_ref().is_some_and(|g| g.len() == 1)
                        || hello.grant.is_some()
                        || hello.groups.is_some()
                    {
                        return Err(CoreError::GroupUnauthorized(
                            "group-v2 rendezvous requires single-group groups_v2 hello".to_owned(),
                        ));
                    }
                    let canonical_peer_id = device_id(&peer_static);
                    let final_hash = *hs.get_handshake_hash();
                    let transport = hs.into_transport_mode()?;
                    let (next_reconnect, next_mailbox) =
                        transport.export_v2_secrets(&self.local_static_pub);
                    self.exported_secrets =
                        Some(V2PeerSecrets::new(*next_reconnect, *next_mailbox));
                    let thresholds = self.jitter.sample_rekey_thresholds()?;
                    let sealed = SealedSession::with_v2_policies(
                        transport,
                        self.padding.clone(),
                        thresholds,
                        Some(self.jitter),
                        now_ms,
                    );
                    self.peer_crl_seq = hello.crl_seq;
                    self.peer_groups = None;
                    self.peer_route_seq = hello.route_seq;
                    self.peer_upgrade_caps = hello.upgrade.clone();
                    self.upgrade_state.set_negotiated(hello.upgrade);
                    self.group_v2.set_group_v2_supported(true);
                    self.peer_group_v2 = hello.group_v2;
                    self.peer_groups_v2 = hello.groups_v2;
                    self.peer_quorum_grant = hello.quorum_grant;
                    if self.group_v2.bound_group_id().is_none()
                        && let Some([entry]) = self.peer_groups_v2.as_deref()
                    {
                        self.group_v2.set_group_session_binding(
                            Some(entry.group_id.clone()),
                            None,
                            None,
                        );
                    }
                    self.peer_device_id = Some(canonical_peer_id.clone());
                    self.peer_static_pub = Some(peer_static);
                    self.phase = V2RespPhase::Transport(Box::new(sealed));

                    actions.push(V2SessionAction::Established {
                        peer_device_id: canonical_peer_id,
                        peer_static_pub: peer_static,
                        final_handshake_hash: final_hash,
                    });
                    return Ok(());
                }

                roster.prune_expired_refusal_notices(now_unix);
                let silent = match roster.resolve_static(&peer_static) {
                    StaticResolution::Revoked(entry) => {
                        Some(CoreError::PeerRevoked(entry.device_id.clone()))
                    }
                    StaticResolution::Pending(entry) => {
                        Some(CoreError::PeerPending(entry.device_id.clone()))
                    }
                    StaticResolution::Active(_) | StaticResolution::NotFound => None,
                };
                if let Some(silent) = silent {
                    // The entry changed state after `msg1` (`spec/wire-v2.md` Section 3.1.4).
                    let eligible = hello.groups_v2.is_none()
                        && !matched.via_alternate
                        && !roster.is_manifest_pinned(&matched.roster_key)
                        && roster
                            .get(&matched.roster_key)
                            .is_some_and(|e| e.static_pub == peer_static);
                    let reason = if eligible {
                        refusal_decision(
                            self.refusal_mode,
                            roster,
                            &peer_static,
                            &device_id(&peer_static),
                            now_unix,
                            refusal.as_mut().map(|r| &mut *r.limiter),
                        )
                    } else {
                        None
                    };
                    let Some(reason) = reason else {
                        return Err(silent);
                    };
                    let transport = hs.into_transport_mode()?;
                    let mut sealed = SealedSession::with_v2_policies(
                        transport,
                        self.padding.clone(),
                        RekeyThresholds::default(),
                        None,
                        now_ms,
                    );
                    let code = reason.close_code();
                    let outcome =
                        sealed.seal(InnerFrameType::Close, &code.to_be_bytes(), now_ms)?;
                    actions.push(V2SessionAction::WriteBytes(encode_frame(
                        &outcome.ciphertext,
                    )?));
                    actions.push(V2SessionAction::Refused {
                        peer_device_id: device_id(&peer_static),
                        code,
                        at_msg2: false,
                    });
                    return Ok(());
                }
                let peer_entry = roster.lookup_active_by_static(&peer_static)?;
                check_wire_version(peer_entry.min_wire_version, WIRE_VERSION_V2)?;
                let canonical_peer_id = peer_entry.device_id.clone();
                if canonical_peer_id != matched.device_id {
                    return Err(CoreError::HostKeyUnverified);
                }

                let crl = roster.crl(&self.local_host_id);
                if mixes_stream {
                    // Only an admitted peer learns why: everyone else took a branch above.
                    let mut sealed = SealedSession::with_v2_policies(
                        hs.into_transport_mode()?,
                        self.padding.clone(),
                        RekeyThresholds::default(),
                        None,
                        now_ms,
                    );
                    actions.append(&mut seal_close_payload(
                        &mut sealed,
                        SessionCloseCode::PROTOCOL_ERROR,
                        STREAM_EXCLUSIVE,
                        now_ms,
                    )?);
                    return Ok(());
                }
                let mut rejected = None;
                if let Some(grant) = hello.grant {
                    match verify_grant_with_chain(
                        &grant,
                        &canonical_peer_id,
                        &self.local_host_id,
                        now_unix,
                        crl,
                        |issuer| self.lookup_issuer_key(roster, issuer),
                    ) {
                        Ok(()) => self.active_grant = Some(grant),
                        Err(err) => rejected = Some(err.code()),
                    }
                }
                if hello.groups_v2.is_none() {
                    roster.set_peer_min_wire_version(&canonical_peer_id, WIRE_VERSION_V2)?;
                }

                let final_hash = *hs.get_handshake_hash();
                let transport = hs.into_transport_mode()?;
                let (next_reconnect, next_mailbox) =
                    transport.export_v2_secrets(&self.local_static_pub);
                self.exported_secrets = Some(V2PeerSecrets::new(*next_reconnect, *next_mailbox));
                let thresholds = self.jitter.sample_rekey_thresholds()?;
                let sealed = SealedSession::with_v2_policies(
                    transport,
                    self.padding.clone(),
                    thresholds,
                    Some(self.jitter),
                    now_ms,
                );
                self.peer_crl_seq = hello.crl_seq;
                self.peer_groups = hello.groups;
                self.peer_route_seq = hello.route_seq;
                self.peer_upgrade_caps = hello.upgrade.clone();
                let (stream_mode, path_caps) = split_stream_cap(hello.upgrade);
                self.stream = StreamIntake::new(stream_mode);
                self.upgrade_state.set_negotiated(path_caps);
                self.group_v2.set_group_v2_supported(
                    self.padding.is_enabled()
                        && (hello.group_v2 == Some(true) || hello.groups_v2.is_some()),
                );
                self.peer_group_v2 = hello.group_v2;
                self.peer_groups_v2 = hello.groups_v2;
                self.peer_quorum_grant = hello.quorum_grant;
                if self.group_v2.bound_group_id().is_none()
                    && let Some([entry]) = self.peer_groups_v2.as_deref()
                {
                    self.group_v2.set_group_session_binding(
                        Some(entry.group_id.clone()),
                        None,
                        None,
                    );
                }
                self.peer_device_id = Some(canonical_peer_id.clone());
                self.peer_static_pub = Some(peer_static);
                self.phase = V2RespPhase::Transport(Box::new(
                    sealed.with_modes(stream_mode, self.refusal_mode),
                ));

                actions.push(V2SessionAction::Established {
                    peer_device_id: canonical_peer_id,
                    peer_static_pub: peer_static,
                    final_handshake_hash: final_hash,
                });
                actions.extend(rejected.map(|reason| V2SessionAction::GrantRejected { reason }));
                Ok(())
            }
            V2RespPhase::Transport(mut sealed) => {
                let decoded = sealed.unseal(body)?;
                self.phase = V2RespPhase::Transport(sealed);
                self.handle_transport_frame(decoded, now_unix, now_ms, roster, actions)
            }
            V2RespPhase::AwaitPreamble => Err(CoreError::NotReady("v2 session preamble missing")),
            V2RespPhase::Closed => Err(CoreError::SessionClosed {
                code: SessionCloseCode::NORMAL,
                reason: "v2 session closed".to_string(),
            }),
        }
    }

    fn handle_transport_frame(
        &mut self,
        decoded: V2InnerFrame,
        now_unix: u64,
        now_ms: u64,
        roster: &mut Roster,
        actions: &mut Vec<V2SessionAction>,
    ) -> Result<(), CoreError> {
        match decoded {
            V2InnerFrame::DummyCover { .. } => {}
            V2InnerFrame::Frame { kind, mut payload } => {
                if self.is_share_session() && is_share_forbidden_frame(kind) {
                    return Err(CoreError::ProtocolViolation(
                        "frame disallowed on share session",
                    ));
                }
                match kind {
                    InnerFrameType::Data if self.stream_mode() => {
                        let peer = match self.share_auth.as_deref() {
                            Some(auth) => SessionPeer::Share(auth),
                            None => SessionPeer::Device(
                                self.peer_static_pub
                                    .as_ref()
                                    .ok_or(CoreError::NotReady("peer static missing"))?,
                            ),
                        };
                        let payload = std::mem::take(&mut *payload);
                        if let Err(close) = receive_stream_data(
                            &mut self.stream,
                            payload,
                            peer,
                            roster,
                            now_unix,
                            self.refusal_mode,
                        ) {
                            self.request_close(close);
                        }
                    }
                    InnerFrameType::Data => {
                        actions.push(V2SessionAction::AppData(std::mem::take(&mut *payload)));
                    }
                    InnerFrameType::Grant => {
                        let grant: Grant = serde_json::from_slice(&payload)
                            .map_err(|err| CoreError::Json(err.to_string()))?;
                        let root_id = self.local_host_id.clone();
                        let subject = self
                            .peer_device_id
                            .as_deref()
                            .ok_or(CoreError::NotReady("missing peer device_id"))?
                            .to_string();
                        let verdict = verify_grant_with_chain(
                            &grant,
                            &subject,
                            &root_id,
                            now_unix,
                            roster.crl(&root_id),
                            |issuer| self.lookup_issuer_key(roster, issuer),
                        );
                        match verdict {
                            Ok(()) => {
                                self.active_grant = Some(grant.clone());
                                self.latest_delivery = Arc::default();
                                actions.push(V2SessionAction::GrantUpdated(grant));
                            }
                            Err(err) => {
                                actions.push(V2SessionAction::GrantRejected { reason: err.code() });
                            }
                        }
                    }
                    InnerFrameType::Revocation => {
                        let crl: RevocationList = serde_json::from_slice(&payload)
                            .map_err(|err| CoreError::Json(err.to_string()))?;
                        let root_id = self.local_host_id.clone();
                        let root_pub = self.local_signing_pub.clone();
                        let seq = crl.seq;
                        roster.ingest_crl(crl, &root_id, &root_pub)?;
                        actions.push(V2SessionAction::RevocationUpdated {
                            issuer: root_id,
                            seq,
                        });
                        self.recheck_authority(now_unix, roster)?;
                        actions.extend(
                            self.take_rejected_grant()
                                .map(|reason| V2SessionAction::GrantRejected { reason }),
                        );
                    }
                    InnerFrameType::GroupManifest => {
                        let manifest = GroupManifest::from_wire_bytes(&payload)?;
                        actions.push(V2SessionAction::GroupManifestReceived(Box::new(manifest)));
                    }
                    InnerFrameType::GroupRendezvous => {
                        let frame = decode_group_rendezvous_frame(&payload)?;
                        self.group_v2
                            .check_bound_rendezvous_group(&frame.group_id)?;
                        actions.push(V2SessionAction::GroupRendezvousReceived(frame));
                    }
                    InnerFrameType::GroupBundle => {
                        if let Some(artifact) =
                            self.group_v2.receive_bundle_chunk(&payload, now_ms)?
                        {
                            actions.push(V2SessionAction::GroupBundleReceived(Box::new(artifact)));
                        }
                    }
                    InnerFrameType::GroupEdgeBootstrap => {
                        if let Some(frame) = self.group_v2.receive_edge_bootstrap(&payload)? {
                            actions.push(V2SessionAction::GroupEdgeBootstrapReceived(frame));
                        }
                    }
                    InnerFrameType::Rekey => {
                        self.recheck_authority(now_unix, roster)?;
                        actions.extend(
                            self.take_rejected_grant()
                                .map(|reason| V2SessionAction::GrantRejected { reason }),
                        );
                        actions.push(V2SessionAction::Rekeyed {
                            direction: RekeyDirection::Incoming,
                        });
                    }
                    InnerFrameType::Ping => {
                        let cookie: [u8; 8] = payload.as_slice().try_into().map_err(|_| {
                            CoreError::InvalidInnerFramePayload("PING must be 8 bytes")
                        })?;
                        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
                            return Err(CoreError::NotReady("v2 session not established"));
                        };
                        let mut reply =
                            seal_transport_action(sealed, InnerFrameType::Pong, &cookie, now_ms)?;
                        actions.append(&mut reply);
                    }
                    InnerFrameType::Pong => {
                        let cookie: [u8; 8] = payload.as_slice().try_into().map_err(|_| {
                            CoreError::InvalidInnerFramePayload("PONG must be 8 bytes")
                        })?;
                        actions.push(V2SessionAction::PongReceived(u64::from_be_bytes(cookie)));
                    }
                    InnerFrameType::Close => {
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        let reason = String::from_utf8(payload[2..].to_vec()).map_err(|_| {
                            CoreError::InvalidInnerFramePayload("CLOSE reason must be UTF-8")
                        })?;
                        self.phase = V2RespPhase::Closed;
                        self.stream
                            .disconnect(StreamError::from_close(code, SessionRole::Responder));
                        actions.push(V2SessionAction::CloseTransport { code, reason });
                    }
                    InnerFrameType::RouteSet => {
                        return Err(CoreError::InvalidInnerFramePayload(
                            "route set from initiator",
                        ));
                    }
                    InnerFrameType::PathUpgrade if self.stream_mode() => {
                        self.stream.fail(StreamError::Protocol(STREAM_PATH_UPGRADE));
                        self.request_close(StreamClose {
                            code: SessionCloseCode::PROTOCOL_ERROR,
                            reason: STREAM_PATH_UPGRADE,
                        });
                    }
                    InnerFrameType::PathUpgrade => {
                        let msg = self.upgrade_state.receive(&payload)?;
                        actions.push(V2SessionAction::PathUpgradeReceived(msg));
                    }
                    InnerFrameType::Padding | InnerFrameType::Padded => {
                        return Err(CoreError::UnknownInnerFrameType(kind as u8));
                    }
                }
            }
        }
        Ok(())
    }

    fn lookup_issuer_key(
        &self,
        roster: &Roster,
        issuer_id: &str,
    ) -> Option<HybridSigningPublicKey> {
        if issuer_id == self.local_host_id {
            Some(self.local_signing_pub.clone())
        } else {
            roster.lookup_active_signing_key(issuer_id)
        }
    }

    fn check_peer(&self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        if let Some(ref auth) = self.share_auth {
            return check_share_session_active(auth, roster, Some(now_unix));
        }
        let peer_static = self
            .peer_static_pub
            .ok_or(CoreError::NotReady("peer static missing"))?;
        roster.lookup_active_by_static(&peer_static)?;
        let peer_id = self
            .peer_device_id
            .as_deref()
            .ok_or(CoreError::NotReady("peer device_id missing"))?;
        let local_revoked = roster
            .crl(&self.local_host_id)
            .is_some_and(|list| list.revoked_devices.contains(&self.local_host_id));
        if local_revoked {
            return Err(CoreError::PeerRevoked(peer_id.to_string()));
        }
        Ok(())
    }

    /// Fails when the peer is no longer admitted. A grant that no longer verifies is dropped and
    /// left for [`Self::take_rejected_grant`]; the session goes on without it.
    fn recheck_authority(&mut self, now_unix: u64, roster: &Roster) -> Result<(), CoreError> {
        self.check_peer(now_unix, roster)?;
        if self.share_auth.is_some() {
            return Ok(());
        }
        if let Some(ref grant) = self.active_grant
            && let Err(err) = verify_grant_with_chain(
                grant,
                self.peer_device_id.as_deref().unwrap_or_default(),
                &self.local_host_id,
                now_unix,
                roster.crl(&self.local_host_id),
                |issuer| self.lookup_issuer_key(roster, issuer),
            )
        {
            self.active_grant = None;
            self.latest_delivery = Arc::default();
            self.rejected_grant = Some(err.code());
        }
        Ok(())
    }

    /// Authorizes `requested_cap` against the verified session grant (or share capabilities),
    /// roster, and active CRL (default-deny).
    pub fn authorize(
        &self,
        requested_cap: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.authorize_inner(requested_cap, None, now_unix, roster)
    }

    /// Authorizes path-scoped `action` on `raw_path` after strict canonicalization (default-deny).
    pub fn authorize_path(
        &self,
        action: &str,
        raw_path: &str,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        self.authorize_inner(action, Some(raw_path), now_unix, roster)
    }

    fn authorize_inner(
        &self,
        action_or_cap: &str,
        raw_path: Option<&str>,
        now_unix: u64,
        roster: &Roster,
    ) -> (Result<(), CoreError>, AuditEvent) {
        let audit_subj = self.peer_device_id.as_deref().unwrap_or("");
        let audit_cap = match raw_path {
            Some(path) => format!("{action_or_cap}:{path}"),
            None => action_or_cap.to_string(),
        };
        let deny = |err: CoreError| -> (Result<(), CoreError>, AuditEvent) {
            (
                Err(err.clone()),
                AuditEvent {
                    ts: now_unix,
                    subject: audit_subj.to_string(),
                    cap: audit_cap.clone(),
                    grant_nonce: self
                        .share_auth
                        .as_deref()
                        .map(|a| a.sid.clone())
                        .or_else(|| self.active_grant.as_ref().map(|g| g.nonce.clone())),
                    allow: false,
                    reason: err.to_string(),
                },
            )
        };
        if !self.is_established() {
            return deny(CoreError::NotReady("v2 session not established"));
        }
        if let Err(err) = self.check_peer(now_unix, roster) {
            return deny(err);
        }
        if let Some(ref auth) = self.share_auth {
            return match raw_path {
                Some(path) => roster.shares().authorize_path(
                    &auth.sid,
                    &auth.peer_device_id,
                    action_or_cap,
                    path,
                    now_unix,
                ),
                None => roster.shares().authorize(
                    &auth.sid,
                    &auth.peer_device_id,
                    action_or_cap,
                    now_unix,
                ),
            };
        }
        let crl = roster.crl(&self.local_host_id);
        match raw_path {
            Some(path) => authorize_path_capability(
                self.active_grant.as_ref(),
                audit_subj,
                &self.local_host_id,
                action_or_cap,
                path,
                now_unix,
                crl,
                |issuer| self.lookup_issuer_key(roster, issuer),
            ),
            None => authorize_grant(
                self.active_grant.as_ref(),
                audit_subj,
                &self.local_host_id,
                action_or_cap,
                now_unix,
                crl,
                |issuer| self.lookup_issuer_key(roster, issuer),
            ),
        }
    }

    /// Seals an application `0x01 DATA` frame under the v2 padded [`SealedSession`].
    pub fn seal_data(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        refuse_message_on_stream(&self.stream)?;
        seal_transport_action(sealed, InnerFrameType::Data, payload, now_ms)
    }

    /// Makes `grant` this session's grant and returns the `0x02 GRANT` frame that carries it, as
    /// [`crate::session::SessionMachine::deliver_grant`] does.
    pub fn deliver_grant(
        &mut self,
        grant: &Grant,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<(Vec<V2SessionAction>, GrantRestore), CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "grants are disallowed on share sessions",
            ));
        }
        let (Some(peer_static), Some(peer_id)) = (&self.peer_static_pub, &self.peer_device_id)
        else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        SessionPeer::Device(peer_static).check_delivery(
            grant,
            peer_id,
            &self.local_host_id,
            &self.local_signing_pub,
            now_unix,
            roster,
        )?;
        let actions = self.seal_grant(grant, now_ms)?;
        Ok((
            actions,
            GrantRestore::install(&mut self.active_grant, &mut self.latest_delivery, grant),
        ))
    }

    /// Puts back the grant that was active before a delivery whose frame was not written.
    pub fn restore_grant(&mut self, restore: GrantRestore) {
        restore.undo(&mut self.active_grant, &self.latest_delivery);
    }

    /// Why [`Self::tick`] dropped the active grant, as
    /// [`crate::session::SessionMachine::take_rejected_grant`] reports it.
    pub const fn take_rejected_grant(&mut self) -> Option<&'static str> {
        self.rejected_grant.take()
    }

    /// Seals a `0x02 GRANT` update frame.
    pub fn seal_grant(
        &mut self,
        grant: &Grant,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        let json = Zeroizing::new(
            serde_json::to_vec(grant).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        seal_transport_action(sealed, InnerFrameType::Grant, &json, now_ms)
    }

    /// Seals a `0x03 REVOCATION` CRL update frame.
    pub fn seal_revocation(
        &mut self,
        crl: &RevocationList,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        let json = Zeroizing::new(
            serde_json::to_vec(crl).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        seal_transport_action(sealed, InnerFrameType::Revocation, &json, now_ms)
    }

    /// Seals a `0x0A GROUP_MANIFEST` frame.
    pub fn seal_group_manifest(
        &mut self,
        manifest: &GroupManifest,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        let json = manifest.to_wire_bytes()?;
        seal_transport_action(sealed, InnerFrameType::GroupManifest, &json, now_ms)
    }

    /// Seals a `0x0B GROUP_RENDEZVOUS` frame carrying exactly 60 bytes.
    pub fn seal_group_rendezvous(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if self.is_share_session() {
            return Err(CoreError::ProtocolViolation(
                "frame disallowed on share session",
            ));
        }
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        seal_transport_action(sealed, InnerFrameType::GroupRendezvous, payload, now_ms)
    }

    /// Seals a `0x08 PADDING` cover frame sized to `bucket`.
    pub fn seal_dummy_cover(
        &mut self,
        bucket: usize,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        seal_cover_action(sealed, bucket, now_ms)
    }

    /// Explicitly initiates a Noise `0x04 REKEY` transition on the outgoing cipher state.
    pub fn seal_rekey(&mut self, now_ms: u64) -> Result<Vec<V2SessionAction>, CoreError> {
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        seal_rekey_actions(sealed, now_ms)
    }

    /// Seals an encrypted `0x05 PING` keepalive probe with an 8-byte `cookie`.
    pub fn seal_ping(
        &mut self,
        cookie: u64,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        seal_transport_action(sealed, InnerFrameType::Ping, &cookie.to_be_bytes(), now_ms)
    }

    /// Seals an encrypted `0x07 CLOSE` frame and transitions to terminal closed state.
    pub fn seal_close(
        &mut self,
        code: u16,
        reason: &str,
        now_ms: u64,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        let actions = seal_close_payload(sealed, code, reason, now_ms)?;
        self.phase = V2RespPhase::Closed;
        self.stream.fail(StreamError::Closed);
        Ok(actions)
    }

    /// Records the close that ends this session; see [`SealedSession::request_close`]. A stream
    /// violation or a revoked peer found while receiving does the same.
    pub fn request_close(&mut self, close: StreamClose) {
        if let V2RespPhase::Transport(ref mut sealed) = self.phase {
            sealed.request_close(close);
        }
    }

    /// The recorded close that [`Self::seal_pending_close`] has not sealed yet. It moves with
    /// [`Self::into_sealed_session`] and [`Self::into_sealed_parts`].
    #[must_use]
    pub fn pending_close(&self) -> Option<StreamClose> {
        match self.phase {
            V2RespPhase::Transport(ref sealed) => sealed.pending_close(),
            _ => None,
        }
    }

    /// Seals the recorded close as the last frame and closes the session. Works once.
    pub fn seal_pending_close(&mut self) -> Result<Vec<V2SessionAction>, CoreError> {
        let Some(close) = self.pending_close() else {
            return Err(CoreError::NotReady("no close is pending"));
        };
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Err(CoreError::NotReady("v2 session not established"));
        };
        self.stream.fail(StreamError::Closed);
        let frame = encode_frame(&sealed.seal_pending_close()?)?;
        self.phase = V2RespPhase::Closed;
        Ok(close_actions(frame, close.code, close.reason))
    }

    /// Samples the next jittered keepalive ping delay in milliseconds using the platform CSPRNG.
    pub fn next_ping_delay_ms(&self) -> Result<u64, CoreError> {
        self.jitter.next_ping_delay_ms()
    }

    /// Advances virtual timers: fails closed if the peer is no longer admitted, and drops a grant
    /// that no longer verifies ([`Self::take_rejected_grant`]).
    pub fn tick(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Vec<V2SessionAction>, CoreError> {
        if !self.is_established() || self.pending_close().is_some() {
            return Ok(Vec::new());
        }
        if let Err(err) = self.recheck_authority(now_unix, roster) {
            self.phase = V2RespPhase::Closed;
            self.stream.session_failed(&err);
            return Err(err);
        }
        self.check_bundle_timeout(now_ms)?;
        let V2RespPhase::Transport(ref mut sealed) = self.phase else {
            return Ok(Vec::new());
        };
        if sealed.rekey_status(now_ms) == RekeyStatus::RekeyDue {
            return seal_rekey_actions(sealed, now_ms);
        }
        Ok(Vec::new())
    }

    /// Extracts the underlying [`SealedSession`] once established.
    ///
    /// Fails on a stream session, whose receive side would be lost: use
    /// [`Self::into_sealed_parts`].
    pub fn into_sealed_session(self) -> Result<SealedSession, CoreError> {
        match self.into_sealed_parts()? {
            (_, intake) if intake.is_stream() => Err(CoreError::NotReady(
                "a stream session needs into_sealed_parts",
            )),
            (sealed, _) => Ok(sealed),
        }
    }

    /// Extracts the [`SealedSession`] and the receive side of its stream. On a message session
    /// [`StreamIntake::is_stream`] is `false`.
    pub fn into_sealed_parts(self) -> Result<(SealedSession, StreamIntake), CoreError> {
        match self.phase {
            V2RespPhase::Transport(sealed) => Ok((*sealed, self.stream)),
            _ => Err(CoreError::NotReady("v2 session not established")),
        }
    }
}

/// Classifies every roster entry and runs the rendezvous check over every candidate secret
/// without early exit (`spec/wire-v2.md` Section 3.1.3.1). `verify` returns whether a secret
/// verifies `msg1`; a slot that is not a candidate is checked under a dummy key, so the number
/// of checks depends only on the roster. Returns the verified candidates in roster order.
fn classify_msg1(
    roster: &Roster,
    refusals_on: bool,
    now_unix: u64,
    mut verify: impl FnMut(&[u8; 32]) -> bool,
) -> Vec<Msg1Candidate> {
    let dummy_key = [0u8; 32];
    let policy = roster.refusal_policy();
    let mut verified = Vec::new();
    for (key, entry) in roster.entries() {
        let crl_revoked = roster.crl_revokes_entry(entry);
        let may_refuse = refusals_on && !roster.is_manifest_pinned(key);
        let refusal_or_silent = |reason, enabled: bool| {
            if may_refuse && enabled {
                Msg1Class::Refusal(reason)
            } else {
                Msg1Class::Silent
            }
        };
        let (own_class, alt_class) = match entry.state {
            PeerState::Active if !crl_revoked => {
                (Some(Msg1Class::Genuine), Some(Msg1Class::Genuine))
            }
            PeerState::Active => (
                Some(refusal_or_silent(
                    RefusalReason::Revoked,
                    policy.revoked_notices_enabled(),
                )),
                Some(Msg1Class::Silent),
            ),
            PeerState::Pending => (
                Some(refusal_or_silent(RefusalReason::Pending, policy.pending)),
                None,
            ),
            PeerState::Revoked => (None, None),
        };
        let tombstone = entry
            .refusal_notice()
            .filter(|n| entry.state == PeerState::Revoked && n.is_live(now_unix))
            .map(|_| refusal_or_silent(RefusalReason::Revoked, true));
        let revoked_entry = entry.state == PeerState::Revoked || crl_revoked;

        let has_slot = entry.v2_secrets.is_some()
            || !roster.rendezvous_alternates(key).is_empty()
            || entry.refusal_notice().is_some_and(|n| n.has_secret());
        let mut check = |secret: &[u8; 32], class: Option<Msg1Class>, via_alternate: bool| {
            let key_ref = if class.is_some() { secret } else { &dummy_key };
            let ok = verify(key_ref);
            if let (true, Some(class)) = (ok, class) {
                verified.push(Msg1Candidate {
                    class,
                    revoked_entry,
                    peer: matched_peer(key, entry, via_alternate),
                    secret: Zeroizing::new(*secret),
                });
            }
        };
        if let Some(own) = entry.v2_secrets.as_ref() {
            check(own.reconnect_secret(), own_class, false);
        }
        for alt in roster.rendezvous_alternates(key) {
            check(alt.reconnect_secret(), alt_class, true);
        }
        if let Some(secret) = entry.refusal_notice().and_then(|n| n.secret()) {
            check(secret.expose(), tombstone, false);
        }
        if !has_slot {
            check(&dummy_key, None, false);
        }
    }
    verified
}

/// Runs the rendezvous HMAC first and only then applies the payload length gate, so a
/// malformed `msg1` costs the same number of HMACs as a well-formed one and the candidate count
/// never leaks through timing (`spec/wire-v2.md` Section 3.1.3 step 2).
fn gated_rendezvous_check(payload_valid_len: bool, verify: impl FnOnce() -> bool) -> bool {
    let mac_ok = verify();
    payload_valid_len && mac_ok
}

/// Scans all stored share entries in constant time without early exit, using a dummy HMAC for
/// expired shares and never producing `Msg1Class::Refusal`.
fn scan_share_msg1_candidates(
    roster: &Roster,
    now_unix: u64,
    payload_valid_len: bool,
    mac_input: &RendezvousMacInput,
    candidate_mac: &[u8; 32],
    verified: &mut Vec<Msg1Candidate>,
) {
    let dummy_midstate = RendezvousMacMidstate::new(&[0u8; 32]);
    for (sid, entry) in roster.shares().iter() {
        let live = entry.is_live_at(now_unix);
        let midstate = if live {
            entry.rv_midstate()
        } else {
            &dummy_midstate
        };
        let mac_ok = gated_rendezvous_check(payload_valid_len, || {
            midstate.verify_input(mac_input, candidate_mac)
        });
        let ok = mac_ok && live;
        if ok {
            verified.push(Msg1Candidate {
                class: Msg1Class::Genuine,
                revoked_entry: false,
                peer: MatchedPeer {
                    device_id: String::new(),
                    static_pub: None,
                    roster_key: String::new(),
                    via_alternate: true,
                    group_v2_index: None,
                    share_sid: Some(sid.clone()),
                },
                secret: Zeroizing::new(*entry.rv_key()),
            });
        }
    }
}

/// Returns `true` for transport inner frame types forbidden on share sessions (`0x02`, `0x03`, `0x0A..=0x0F`).
const fn is_share_forbidden_frame(kind: InnerFrameType) -> bool {
    matches!(
        kind,
        InnerFrameType::Grant
            | InnerFrameType::Revocation
            | InnerFrameType::GroupManifest
            | InnerFrameType::GroupRendezvous
            | InnerFrameType::RouteSet
            | InnerFrameType::PathUpgrade
            | InnerFrameType::GroupBundle
            | InnerFrameType::GroupEdgeBootstrap
    )
}

fn matched_peer(key: &str, entry: &RosterEntry, via_alternate: bool) -> MatchedPeer {
    MatchedPeer {
        device_id: entry.device_id.clone(),
        static_pub: Some(entry.static_pub),
        roster_key: key.to_string(),
        via_alternate,
        group_v2_index: None,
        share_sid: None,
    }
}

/// Runs the refusal steps of `spec/wire-v2.md` Section 3.1.3.2 in order: the read-only
/// checks (the nonce is in neither replay cache and the refusal cache has room), then the
/// limiter, then the insert. A replay never charges the limiter. No caches means no refusal.
fn admit_refusal(
    refusal: Option<&mut V2RefusalCaches<'_>>,
    replay_cache: &mut RendezvousReplayCache,
    nonce: &[u8; 16],
    ts_unix: u64,
    now_unix: u64,
    peer_device_id: &str,
) -> bool {
    let Some(r) = refusal else {
        return false;
    };
    !replay_cache.contains(nonce, now_unix)
        && r.replay.can_accept(nonce, now_unix)
        && r.limiter.allow(peer_device_id, now_unix)
        && r.replay.insert(*nonce, ts_unix, now_unix)
}

/// Merges verified candidates: a secret that verifies for a revoked entry and for an entry that
/// is not revoked is an identity collision and `Silent`; otherwise the highest class wins, the
/// last such candidate in roster order on a tie.
fn merge_msg1_candidates(verified: Vec<Msg1Candidate>) -> Option<(Msg1Class, Msg1Candidate)> {
    let collision =
        verified.iter().any(|c| c.revoked_entry) && verified.iter().any(|c| !c.revoked_entry);
    let best = verified.into_iter().reduce(|a, b| {
        if b.class.rank() >= a.class.rank() {
            b
        } else {
            a
        }
    })?;
    let class = if collision {
        Msg1Class::Silent
    } else {
        best.class
    };
    Some((class, best))
}

fn seal_transport_action(
    sealed: &mut SealedSession,
    kind: InnerFrameType,
    payload: &[u8],
    now_ms: u64,
) -> Result<Vec<V2SessionAction>, CoreError> {
    let (rekey_ct, outcome) = sealed.seal_auto_rekey(kind, payload, now_ms)?;
    let mut actions = Vec::new();
    if let Some(ct) = rekey_ct {
        actions.push(V2SessionAction::WriteBytes(encode_frame(&ct)?));
        actions.push(V2SessionAction::Rekeyed {
            direction: RekeyDirection::Outgoing,
        });
    }
    actions.push(V2SessionAction::WriteBytes(encode_frame(
        &outcome.ciphertext,
    )?));
    Ok(actions)
}

fn seal_cover_action(
    sealed: &mut SealedSession,
    bucket: usize,
    now_ms: u64,
) -> Result<Vec<V2SessionAction>, CoreError> {
    let (rekey_ct, outcome) = sealed.seal_dummy_cover_auto_rekey(bucket, now_ms)?;
    let mut actions = Vec::new();
    if let Some(ct) = rekey_ct {
        actions.push(V2SessionAction::WriteBytes(encode_frame(&ct)?));
        actions.push(V2SessionAction::Rekeyed {
            direction: RekeyDirection::Outgoing,
        });
    }
    actions.push(V2SessionAction::WriteBytes(encode_frame(
        &outcome.ciphertext,
    )?));
    Ok(actions)
}

fn seal_rekey_actions(
    sealed: &mut SealedSession,
    now_ms: u64,
) -> Result<Vec<V2SessionAction>, CoreError> {
    let rekey_ct = sealed.seal_rekey(now_ms)?;
    Ok(vec![
        V2SessionAction::WriteBytes(encode_frame(&rekey_ct)?),
        V2SessionAction::Rekeyed {
            direction: RekeyDirection::Outgoing,
        },
    ])
}

fn seal_close_payload(
    sealed: &mut SealedSession,
    code: u16,
    reason: &str,
    now_ms: u64,
) -> Result<Vec<V2SessionAction>, CoreError> {
    let payload = close_payload(code, reason);
    let outcome = sealed.seal(InnerFrameType::Close, &payload, now_ms)?;
    let frame = encode_frame(&outcome.ciphertext)?;
    Ok(close_actions(frame, code, reason))
}

fn close_actions(frame: Vec<u8>, code: u16, reason: &str) -> Vec<V2SessionAction> {
    vec![
        V2SessionAction::WriteBytes(frame),
        V2SessionAction::CloseTransport {
            code,
            reason: reason.to_string(),
        },
    ]
}

// ---------------------------------------------------------------------------
// 6. Hybrid Argon2id PAKE + ML-KEM-768 Pairing (`intent = 0x02, flags = 0x01`)
// ---------------------------------------------------------------------------

/// Tunable `Argon2id` parameters for v2 PAKE pairing.
///
/// Production builds enforce `memory_kib >= 19456`, `time_cost >= 2`, `parallelism >= 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PakeArgon2Params {
    pub memory_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl Default for PakeArgon2Params {
    fn default() -> Self {
        Self::production()
    }
}

impl PakeArgon2Params {
    /// Hardened production parameters (`m = 19456 KiB`, `t = 2`, `p = 1`).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            memory_kib: PAKE_ARGON2_MEMORY_KIB,
            time_cost: PAKE_ARGON2_TIME,
            parallelism: PAKE_ARGON2_PARALLELISM,
        }
    }

    /// Lightweight parameters strictly for fast unit and integration tests.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn for_testing_only() -> Self {
        Self {
            memory_kib: 256,
            time_cost: 1,
            parallelism: 1,
        }
    }
}

/// Zeroizing symmetric PAKE subkeys derived from `(pairing_code, channel_salt)` via Argon2id + HKDF.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PakeKeys {
    pub pake_prologue_key: [u8; 32],
    pub pake_init_key: [u8; 32],
    pub pake_hello_key: [u8; 32],
    pub pake_confirm_key: [u8; 32],
    pub pake_context_tag: [u8; 32],
}

impl fmt::Debug for PakeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PakeKeys")
            .field("keys", &"<redacted>")
            .finish()
    }
}

fn validate_pake_params(params: PakeArgon2Params) -> Result<(), CoreError> {
    #[cfg(not(any(test, feature = "test-utils")))]
    if params.memory_kib < PAKE_ARGON2_MEMORY_KIB
        || params.time_cost < PAKE_ARGON2_TIME
        || params.parallelism < PAKE_ARGON2_PARALLELISM
    {
        return Err(CoreError::Argon2(
            "PAKE Argon2id parameters below production minimum".to_string(),
        ));
    }
    Params::new(
        params.memory_kib,
        params.time_cost,
        params.parallelism,
        Some(ARGON2_KEY_LEN),
    )
    .map_err(|err| CoreError::Argon2(err.to_string()))?;
    Ok(())
}

/// Derives the 32-byte `Argon2id` `master_pake` key from normalized `code` and 16-byte `channel_salt`.
///
/// In production builds (without `test-utils`), rejects `params` below `PAKE_ARGON2_MEMORY_KIB`,
/// `PAKE_ARGON2_TIME`, and `PAKE_ARGON2_PARALLELISM`.
pub fn derive_pake_master(
    code: &str,
    channel_salt: &[u8; V2_PAKE_SALT_LEN],
    params: PakeArgon2Params,
) -> Result<Zeroizing<[u8; ARGON2_KEY_LEN]>, CoreError> {
    validate_pake_params(params)?;
    let normalized = Zeroizing::new(normalize_code(code));
    derive_pake_master_from_bytes(normalized.as_bytes(), channel_salt, params)
}

/// Derives PAKE subkeys from normalized `code` and 16-byte `channel_salt`.
///
/// In production builds (without `test-utils`), rejects `params` below `PAKE_ARGON2_MEMORY_KIB`,
/// `PAKE_ARGON2_TIME`, and `PAKE_ARGON2_PARALLELISM`.
pub fn derive_pake_keys(
    code: &str,
    channel_salt: &[u8; V2_PAKE_SALT_LEN],
    params: PakeArgon2Params,
) -> Result<PakeKeys, CoreError> {
    validate_pake_params(params)?;
    let normalized = Zeroizing::new(normalize_code(code));
    derive_pake_keys_from_bytes(normalized.as_bytes(), channel_salt, params)
}

fn derive_pake_master_from_bytes(
    password_bytes: &[u8],
    channel_salt: &[u8; V2_PAKE_SALT_LEN],
    params: PakeArgon2Params,
) -> Result<Zeroizing<[u8; ARGON2_KEY_LEN]>, CoreError> {
    let argon_params = Params::new(
        params.memory_kib,
        params.time_cost,
        params.parallelism,
        Some(ARGON2_KEY_LEN),
    )
    .map_err(|err| CoreError::Argon2(err.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut master = Zeroizing::new([0u8; ARGON2_KEY_LEN]);
    argon2
        .hash_password_into(password_bytes, channel_salt, &mut *master)
        .map_err(|err| CoreError::Argon2(err.to_string()))?;
    Ok(master)
}

fn derive_pake_keys_from_bytes(
    password_bytes: &[u8],
    channel_salt: &[u8; V2_PAKE_SALT_LEN],
    params: PakeArgon2Params,
) -> Result<PakeKeys, CoreError> {
    let master = derive_pake_master_from_bytes(password_bytes, channel_salt, params)?;

    let pake_prologue_key = hkdf_sha256_32(&*master, channel_salt, PAKE_PROLOGUE_INFO);
    let pake_init_key = hkdf_sha256_32(&*master, channel_salt, PAKE_INIT_KEY_INFO);
    let pake_hello_key = hkdf_sha256_32(&*master, channel_salt, PAKE_HELLO_INFO);
    let pake_confirm_key = hkdf_sha256_32(&*master, channel_salt, PAKE_CONFIRM_INFO);
    let pake_context_tag = hkdf_sha256_32(&*pake_prologue_key, channel_salt, PAKE_CONTEXT_INFO);

    Ok(PakeKeys {
        pake_prologue_key: *pake_prologue_key,
        pake_init_key: *pake_init_key,
        pake_hello_key: *pake_hello_key,
        pake_confirm_key: *pake_confirm_key,
        pake_context_tag: *pake_context_tag,
    })
}

/// Builds the 38-byte PAKE Noise prologue `preamble (6 B) || pake_context_tag (32 B)`.
#[must_use]
pub fn pake_noise_prologue(pake_context_tag: &[u8; 32]) -> [u8; PREAMBLE_LEN + 32] {
    let pre = Preamble::v2_pake_pair().encode();
    let mut out = [0u8; PREAMBLE_LEN + 32];
    out[..PREAMBLE_LEN].copy_from_slice(&pre);
    out[PREAMBLE_LEN..].copy_from_slice(pake_context_tag);
    out
}

/// Computes the 32-byte `HMAC-SHA256` initiator `msg1` PAKE tag.
#[must_use]
pub fn compute_pake_msg1_mac(
    pake_init_key: &[u8; 32],
    preamble: &[u8; PREAMBLE_LEN],
    e_i_pub: &[u8; 32],
    ek_hash: &[u8; 32],
    channel_salt: &[u8; V2_PAKE_SALT_LEN],
) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(pake_init_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(PAKE_MSG1_MAC_DOMAIN);
    mac.update(preamble);
    mac.update(e_i_pub);
    mac.update(ek_hash);
    mac.update(channel_salt);
    mac.finalize().into_bytes().into()
}

/// Computes the 32-byte `HMAC-SHA256` responder `msg2` PAKE confirmation tag.
#[must_use]
pub fn compute_pake_resp_mac(
    pake_confirm_key: &[u8; 32],
    h_pre: &[u8; 32],
    sealed_hello: &[u8],
) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(pake_confirm_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(PAKE_RESP_MAC_DOMAIN);
    mac.update(h_pre);
    mac.update(sealed_hello);
    mac.finalize().into_bytes().into()
}

/// Computes the 32-byte `HMAC-SHA256` initiator `msg3` PAKE confirmation tag.
#[must_use]
pub fn compute_pake_init_mac(
    pake_confirm_key: &[u8; 32],
    post_msg2_hash: &[u8; 32],
    claim_json: &[u8],
) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(pake_confirm_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(PAKE_INIT_MAC_DOMAIN);
    mac.update(post_msg2_hash);
    mac.update(claim_json);
    mac.finalize().into_bytes().into()
}

/// Seals `hello_json` with `ChaCha20Poly1305` under `pake_hello_key` and `aad = h_pre`.
pub fn seal_pake_host_hello(
    pake_hello_key: &[u8; 32],
    h_pre: &[u8; 32],
    hello_json: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let cipher = ChaCha20Poly1305::new_from_slice(pake_hello_key)
        .map_err(|err| CoreError::Noise(format!("pake hello init: {err}")))?;
    let mut buf = Vec::with_capacity(hello_json.len() + AEAD_TAG_LEN);
    buf.extend_from_slice(hello_json);
    cipher
        .encrypt_in_place(&Nonce::from([0u8; 12]), h_pre, &mut buf)
        .map_err(|_| CoreError::PairingAuthFailed)?;
    Ok(buf)
}

/// Unseals a PAKE `msg2` `sealed_host_hello` under `pake_hello_key` and `aad = h_pre`.
pub fn unseal_pake_host_hello(
    pake_hello_key: &[u8; 32],
    h_pre: &[u8; 32],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let cipher = ChaCha20Poly1305::new_from_slice(pake_hello_key)
        .map_err(|err| CoreError::Noise(format!("pake hello unseal init: {err}")))?;
    let mut buf = Zeroizing::new(sealed.to_vec());
    cipher
        .decrypt_in_place(&Nonce::from([0u8; 12]), h_pre, &mut *buf)
        .map_err(|_| CoreError::PairingAuthFailed)?;
    Ok(buf)
}

/// Selects the `V2_HANDSHAKE_BUCKETS` length for a PAKE `msg2` carrying `hello_json_len` bytes.
pub fn pake_msg2_bucket_for_hello_len(hello_json_len: usize) -> Result<usize, CoreError> {
    // 2 B sealed_len + hello_json_len + 16 B tag + 32 B resp_mac
    select_handshake_bucket((2 + hello_json_len + AEAD_TAG_LEN + 32).max(V2_MSG2_ENVELOPE_LEN))
}

/// Actions emitted by [`V2PakePairInitiator`] and [`V2PakePairResponder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2PairAction {
    WriteBytes(Vec<u8>),
    SasReady {
        pairing_sas: String,
        host_id: String,
        host_static_pub: [u8; 32],
    },
    Completed(V2PairOutcome),
    CloseTransport(String),
}

/// Terminal outcome emitted on completion of a v2 PAKE pairing handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2PairOutcome {
    InitiatorPending {
        device_id: String,
        host_id: String,
        host_static_pub: [u8; 32],
        host_signing_pub: HybridSigningPublicKey,
        host_rotation_seq: u64,
        pairing_sas: String,
        host_pin_verified: bool,
        v2_secrets: V2PeerSecrets,
    },
    ResponderPending {
        device_id: String,
        device_static_pub: [u8; 32],
        device_fingerprint: String,
        pairing_sas: String,
        name: String,
        kind: String,
        v2_secrets: V2PeerSecrets,
    },
    Rejected {
        error: String,
    },
}

/// Outcome of a meeting pairing as the initiator (`spec/pairing-v1.md` Section 8).
///
/// Its fields are private and no other `Roster` method takes it, so the claim it records
/// always carries `sas_required`.
///
/// ```compile_fail,E0308
/// use tendril_core::roster::Roster;
/// use tendril_core::v2::MeetingPairOutcome;
/// fn plain_apply(roster: &mut Roster, outcome: &MeetingPairOutcome) {
///     let _ = roster.apply_v2_pair_initiator_outcome(outcome, "Host", Vec::new());
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeetingPairOutcome {
    outcome: V2PairOutcome,
    device_id: String,
    host_id: String,
    host_static_pub: [u8; 32],
    pairing_sas: String,
}

impl MeetingPairOutcome {
    fn from_initiator(outcome: V2PairOutcome) -> Option<Self> {
        let V2PairOutcome::InitiatorPending {
            device_id,
            host_id,
            host_static_pub,
            pairing_sas,
            ..
        } = &outcome
        else {
            return None;
        };
        Some(Self {
            device_id: device_id.clone(),
            host_id: host_id.clone(),
            host_static_pub: *host_static_pub,
            pairing_sas: pairing_sas.clone(),
            outcome,
        })
    }

    /// The device id the host assigned to this initiator.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The unauthenticated `host_id` the host named.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.host_id
    }

    /// The host's static key.
    #[must_use]
    pub const fn host_static_pub(&self) -> &[u8; 32] {
        &self.host_static_pub
    }

    /// The pairing SAS both sides compare.
    #[must_use]
    pub fn pairing_sas(&self) -> &str {
        &self.pairing_sas
    }
}

/// Actions emitted by [`V2MeetingInitiator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeetingPairAction {
    WriteBytes(Vec<u8>),
    SasReady {
        pairing_sas: String,
        host_id: String,
        host_static_pub: [u8; 32],
    },
    Completed(Box<MeetingPairOutcome>),
    /// The host refused the claim with a bounded wire error code.
    Rejected {
        error: String,
    },
    CloseTransport(String),
}

/// Wire v2 PAKE initiator of a meeting pairing, built by [`V2PakePairInitiator::for_meeting`].
pub struct V2MeetingInitiator {
    inner: V2PakePairInitiator,
}

impl fmt::Debug for V2MeetingInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2MeetingInitiator")
            .field("inner", &self.inner)
            .finish()
    }
}

impl V2MeetingInitiator {
    /// Emits the preamble and `msg1`, as [`V2PakePairInitiator::start`].
    pub fn start(&mut self) -> Result<Vec<MeetingPairAction>, CoreError> {
        Self::convert(self.inner.start()?)
    }

    /// Consumes inbound bytes, as [`V2PakePairInitiator::feed_bytes`].
    pub fn feed_bytes(&mut self, chunk: &[u8]) -> Result<Vec<MeetingPairAction>, CoreError> {
        Self::convert(self.inner.feed_bytes(chunk)?)
    }

    fn convert(actions: Vec<V2PairAction>) -> Result<Vec<MeetingPairAction>, CoreError> {
        actions
            .into_iter()
            .map(|action| match action {
                V2PairAction::WriteBytes(bytes) => Ok(MeetingPairAction::WriteBytes(bytes)),
                V2PairAction::SasReady {
                    pairing_sas,
                    host_id,
                    host_static_pub,
                } => Ok(MeetingPairAction::SasReady {
                    pairing_sas,
                    host_id,
                    host_static_pub,
                }),
                V2PairAction::CloseTransport(reason) => {
                    Ok(MeetingPairAction::CloseTransport(reason))
                }
                V2PairAction::Completed(V2PairOutcome::Rejected { error }) => {
                    Ok(MeetingPairAction::Rejected { error })
                }
                V2PairAction::Completed(outcome) => MeetingPairOutcome::from_initiator(outcome)
                    .map(|outcome| MeetingPairAction::Completed(Box::new(outcome)))
                    .ok_or(CoreError::ProtocolViolation(
                        "unexpected responder outcome in a meeting pairing",
                    )),
            })
            .collect()
    }
}

enum PakeInitPhase {
    Init,
    AwaitMsg2 {
        hs: Box<NoiseHfsHandshake>,
        keys: PakeKeys,
    },
    AwaitCommit {
        hs: Box<NoiseHfsHandshake>,
        keys: PakeKeys,
        host: PakeVerifiedHost,
    },
    AwaitResponse {
        transport: Box<NoiseTransport>,
        host_id: String,
        host_static_pub: [u8; 32],
        verified_host_signing_pub: HybridSigningPublicKey,
        verified_seq: Option<u64>,
        presented_rotation: Vec<RotationRecord>,
        pairing_sas: String,
        host_pin_verified: bool,
    },
    Closed,
}

/// Host identity a v2 PAKE initiator verified from the sealed `HostHello`.
struct PakeVerifiedHost {
    host_id: String,
    host_static_pub: [u8; 32],
    verified_host_signing_pub: HybridSigningPublicKey,
    verified_seq: Option<u64>,
    presented_rotation: Vec<RotationRecord>,
    pairing_sas: String,
}

/// Rotation sequence of an unpinned `HostHello.rotation` chain, verified from its first
/// record's previous key (`0` for an empty chain).
fn presented_chain_seq(
    presented_rotation: &[RotationRecord],
    host_static_pub: &[u8; 32],
    host_signing: &HybridSigningPublicKey,
) -> Result<u64, CoreError> {
    let Some(first) = presented_rotation.first() else {
        return Ok(0);
    };
    let root_sig = HybridSigningPublicKey::from_b64url(&first.prev_signing_pub)
        .map_err(|_| CoreError::HostKeyUnverified)?;
    verify_rotation_chain_pin(
        &SigningKeyPin::Full(root_sig),
        host_static_pub,
        first.seq.saturating_sub(1),
        presented_rotation,
        host_static_pub,
        host_signing,
    )
    .map_err(|_| CoreError::HostKeyUnverified)
}

fn verified_host_view(
    host_id: &str,
    host_static_pub: &[u8; 32],
    signing_pub: &HybridSigningPublicKey,
    verified_seq: Option<u64>,
    presented_rotation: &[RotationRecord],
) -> VerifiedHost {
    VerifiedHost {
        host_id: host_id.to_string(),
        static_pub: *host_static_pub,
        signing_pub: signing_pub.clone(),
        rotation_seq: verified_seq.unwrap_or_else(|| {
            presented_chain_seq(presented_rotation, host_static_pub, signing_pub).unwrap_or(0)
        }),
    }
}

/// Wire v2 (`0x02`, `flags = 0x01`) hybrid PAKE + `ML-KEM-768` pairing initiator.
pub struct V2PakePairInitiator {
    phase: PakeInitPhase,
    reader: ResumableFrameReader,
    local_static_priv: Zeroizing<[u8; 32]>,
    local_static_pub: [u8; 32],
    device_name: String,
    device_kind: String,
    code: Zeroizing<String>,
    signing_key: SigningKeypair,
    pinned_host: Option<V2PinnedHost>,
    params: PakeArgon2Params,
    deferred_claim: bool,
    route_binding: PairRouteBinding,
    route_verdict: Option<PairRouteVerdict>,
    #[cfg(any(test, feature = "test-utils"))]
    fixed_ephemeral: Option<[u8; 32]>,
    #[cfg(any(test, feature = "test-utils"))]
    fixed_salt: Option<[u8; V2_PAKE_SALT_LEN]>,
    #[cfg(any(test, feature = "test-utils"))]
    key_claim_tamper: Option<KeyClaimTamper>,
}

impl fmt::Debug for V2PakePairInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2PakePairInitiator")
            .field("device_id", &device_id(&self.local_static_pub))
            .field("credentials", &"<redacted>")
            .finish()
    }
}

impl V2PakePairInitiator {
    /// Creates a new v2 PAKE pairing initiator.
    pub fn new(
        identity: &EndpointIdentity,
        device_name: impl Into<String>,
        device_kind: impl Into<String>,
        code: impl Into<String>,
        pinned_host: Option<V2PinnedHost>,
        params: PakeArgon2Params,
    ) -> Result<Self, CoreError> {
        let device_name = device_name.into();
        let device_kind = device_kind.into();
        if device_name.is_empty()
            || device_kind.is_empty()
            || has_control_chars(&device_name)
            || has_control_chars(&device_kind)
        {
            return Err(CoreError::ProtocolViolation(
                "invalid device metadata in v2 PAKE initiator",
            ));
        }
        validate_pake_params(params)?;
        if let Some(ref pin) = pinned_host {
            pin.enforce_version(WIRE_VERSION_V2)?;
            if !is_valid_x25519_public_key(&pin.pinned.static_pub) {
                return Err(CoreError::IncompletePin(
                    pin.pinned
                        .host_id
                        .clone()
                        .unwrap_or_else(|| "pinned_host".to_string()),
                ));
            }
        }
        Ok(Self {
            phase: PakeInitPhase::Init,
            reader: ResumableFrameReader::new(),
            local_static_priv: Zeroizing::new(*identity.static_key().secret_bytes()),
            local_static_pub: *identity.static_key().public_bytes(),
            device_name,
            device_kind,
            code: Zeroizing::new(code.into()),
            signing_key: identity.signing_key().clone(),
            pinned_host,
            params,
            deferred_claim: false,
            route_binding: PairRouteBinding::default(),
            route_verdict: None,
            #[cfg(any(test, feature = "test-utils"))]
            fixed_ephemeral: None,
            #[cfg(any(test, feature = "test-utils"))]
            fixed_salt: None,
            #[cfg(any(test, feature = "test-utils"))]
            key_claim_tamper: None,
        })
    }

    /// Corrupts the signing key claim in `msg3` strictly in tests.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_key_claim_tamper_for_testing_only(mut self, tamper: KeyClaimTamper) -> Self {
        self.key_claim_tamper = Some(tamper);
        self
    }

    /// Overrides the random 16-byte `channel_salt` strictly in tests.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_channel_salt_for_testing_only(mut self, salt: [u8; V2_PAKE_SALT_LEN]) -> Self {
        self.fixed_salt = Some(salt);
        self
    }

    /// Overrides ephemeral Noise randomness strictly in tests.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_fixed_ephemeral_for_testing_only(mut self, eph_seed: [u8; 32]) -> Self {
        self.fixed_ephemeral = Some(eph_seed);
        self
    }

    /// Creates the initiator of a meeting pairing (`spec/pairing-v1.md` Section 8).
    ///
    /// It takes the typed code by value, pins no host and binds no route. The returned
    /// [`V2MeetingInitiator`] reports its outcome as a [`MeetingPairOutcome`], which only
    /// [`Roster::apply_meeting_pair_outcome`] accepts, so the meeting APIs carry the SAS requirement without the caller choosing it.
    pub fn for_meeting(
        identity: &EndpointIdentity,
        device_name: impl Into<String>,
        device_kind: impl Into<String>,
        code: MeetingCode,
        params: PakeArgon2Params,
    ) -> Result<V2MeetingInitiator, CoreError> {
        let inner = Self::new(
            identity,
            device_name,
            device_kind,
            code.as_str().to_owned(),
            None,
            params,
        )?;
        Ok(V2MeetingInitiator { inner })
    }

    /// Defers `msg3`: a verified `msg2` emits only `SasReady` and parks until
    /// [`Self::commit_claim`].
    #[must_use]
    pub fn with_deferred_claim(mut self) -> Self {
        self.deferred_claim = true;
        self
    }

    /// Binds the pairing URI and operator relay key whose `rp`, operator key and route statement
    /// checks gate `msg3`. A bound URI's host pin is enforced at `msg2`: it is the pin when none
    /// was given, and a different pinned host refuses `msg2` with `HostKeyUnverified`.
    #[must_use]
    pub fn with_route_binding(mut self, binding: PairRouteBinding) -> Self {
        self.route_binding = binding;
        self
    }

    /// Binds `uri` alone, as [`Self::with_route_binding`].
    #[must_use]
    pub fn with_pairing_uri(self, uri: &PairingUri) -> Self {
        self.with_route_binding(PairRouteBinding::from_uri(uri))
    }

    /// Replaces the route binding. Fails with `NotReady` once `msg2` was accepted, and with
    /// `InvalidPairingUri` when the URI's host pin differs from the pinned host.
    pub fn set_route_binding(&mut self, binding: PairRouteBinding) -> Result<(), CoreError> {
        if !matches!(
            self.phase,
            PakeInitPhase::Init | PakeInitPhase::AwaitMsg2 { .. }
        ) {
            return Err(CoreError::NotReady(
                "pairing route binding is set before msg2",
            ));
        }
        binding.check_pin(self.pinned_host.as_ref().map(|p| &p.pinned))?;
        self.route_binding = binding;
        Ok(())
    }

    /// The route verdict of the verified host, from `msg2` acceptance on.
    #[must_use]
    pub const fn route_verdict(&self) -> Option<&PairRouteVerdict> {
        self.route_verdict.as_ref()
    }

    /// Returns `true` while a verified `msg2` waits for [`Self::commit_claim`].
    #[must_use]
    pub const fn is_awaiting_commit(&self) -> bool {
        matches!(self.phase, PakeInitPhase::AwaitCommit { .. })
    }

    /// The host verified from the sealed `HostHello`, once `msg2` has been accepted.
    #[must_use]
    pub fn verified_host(&self) -> Option<VerifiedHost> {
        match &self.phase {
            PakeInitPhase::AwaitCommit { host, .. } => Some(verified_host_view(
                &host.host_id,
                &host.host_static_pub,
                &host.verified_host_signing_pub,
                host.verified_seq,
                &host.presented_rotation,
            )),
            PakeInitPhase::AwaitResponse {
                host_id,
                host_static_pub,
                verified_host_signing_pub,
                verified_seq,
                presented_rotation,
                ..
            } => Some(verified_host_view(
                host_id,
                host_static_pub,
                verified_host_signing_pub,
                *verified_seq,
                presented_rotation,
            )),
            _ => None,
        }
    }

    /// Builds and returns the `msg3` claim (`init_confirm_mac` and key claim) of a deferred
    /// initiator from this handshake's `h`.
    ///
    /// Fails with `NotReady` before a verified `msg2` or when called twice. A failed route
    /// verdict returns its error and closes the initiator without `msg3`.
    pub fn commit_claim(&mut self) -> Result<Vec<V2PairAction>, CoreError> {
        if !self.is_awaiting_commit() {
            return Err(CoreError::NotReady(
                "v2 PAKE initiator is not awaiting commit",
            ));
        }
        let PakeInitPhase::AwaitCommit { hs, keys, host } =
            std::mem::replace(&mut self.phase, PakeInitPhase::Closed)
        else {
            return Err(CoreError::NotReady(
                "v2 PAKE initiator is not awaiting commit",
            ));
        };
        self.route_verdict
            .as_ref()
            .ok_or(CoreError::HostKeyUnverified)?
            .committable()?;
        let mut actions = Vec::new();
        self.write_claim(hs, &keys, host, &mut actions)?;
        Ok(actions)
    }

    fn write_claim(
        &mut self,
        mut hs: Box<NoiseHfsHandshake>,
        keys: &PakeKeys,
        host: PakeVerifiedHost,
        actions: &mut Vec<V2PairAction>,
    ) -> Result<(), CoreError> {
        let h_post = *hs.get_handshake_hash();
        let (signing_pub, enroll_proof) = human_key_claim(
            &self.signing_key,
            &h_post,
            &self.local_static_pub,
            #[cfg(any(test, feature = "test-utils"))]
            self.key_claim_tamper,
        )?;
        let claim = PairClaim {
            name: self.device_name.clone(),
            kind: self.device_kind.clone(),
            code_mac: None,
            enrollment_token: None,
            signing_pub,
            enroll_proof,
            route_seq: claim_route_seq(
                #[cfg(any(test, feature = "test-utils"))]
                self.key_claim_tamper,
            ),
        };
        let claim_json = Zeroizing::new(
            serde_json::to_vec(&claim).map_err(|err| CoreError::Json(err.to_string()))?,
        );
        let init_mac = compute_pake_init_mac(&keys.pake_confirm_key, &h_post, &claim_json);
        let msg3_pt = Zeroizing::new(pad_pake_msg3_payload(&init_mac, &claim_json)?);

        let msg3 = hs.write_message_vec(&msg3_pt)?;
        actions.push(V2PairAction::WriteBytes(encode_frame(&msg3)?));

        let transport = hs.into_transport_mode()?;
        self.phase = PakeInitPhase::AwaitResponse {
            transport: Box::new(transport),
            host_id: host.host_id,
            host_static_pub: host.host_static_pub,
            verified_host_signing_pub: host.verified_host_signing_pub,
            verified_seq: host.verified_seq,
            presented_rotation: host.presented_rotation,
            pairing_sas: host.pairing_sas,
            host_pin_verified: host.verified_seq.is_some(),
        };
        Ok(())
    }

    /// Emits the v2 PAKE preamble (`TND\x02\x02\x01`) + `msg1` carrying `channel_salt || init_mac`.
    pub fn start(&mut self) -> Result<Vec<V2PairAction>, CoreError> {
        let prev = std::mem::replace(&mut self.phase, PakeInitPhase::Closed);
        if !matches!(prev, PakeInitPhase::Init) {
            return Err(CoreError::NotReady("v2 PAKE initiator already started"));
        }
        #[cfg(any(test, feature = "test-utils"))]
        let salt = match self.fixed_salt {
            Some(s) => s,
            None => random_bytes::<V2_PAKE_SALT_LEN>()?,
        };
        #[cfg(not(any(test, feature = "test-utils")))]
        let salt = random_bytes::<V2_PAKE_SALT_LEN>()?;

        let keys = derive_pake_keys(&self.code, &salt, self.params)?;
        let prologue = pake_noise_prologue(&keys.pake_context_tag);
        let builder = NoiseHfsHandshakeBuilder::new()
            .local_private_key(&self.local_static_priv)
            .prologue(&prologue);
        #[cfg(any(test, feature = "test-utils"))]
        let builder = match self.fixed_ephemeral {
            Some(eph) => builder.fixed_ephemeral_for_testing_only(eph),
            None => builder,
        };
        let mut hs = builder.build_initiator()?;
        let pre = Preamble::v2_pake_pair().encode();
        let init_key = keys.pake_init_key;
        let msg1 = hs.write_msg1_with_payload(|e_i_pub, ek_bytes| {
            let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
            let init_mac = compute_pake_msg1_mac(&init_key, &pre, e_i_pub, &ek_hash, &salt);
            let mut out = Vec::with_capacity(V2_PAKE_MSG1_PAYLOAD_LEN);
            out.extend_from_slice(&salt);
            out.extend_from_slice(&init_mac);
            Ok(out)
        })?;
        let frame = encode_frame(&msg1)?;
        let mut wire = Vec::with_capacity(pre.len() + frame.len());
        wire.extend_from_slice(&pre);
        wire.extend_from_slice(&frame);
        self.phase = PakeInitPhase::AwaitMsg2 {
            hs: Box::new(hs),
            keys,
        };
        Ok(vec![V2PairAction::WriteBytes(wire)])
    }

    /// Feeds inbound transport bytes into the v2 PAKE initiator state machine.
    pub fn feed_bytes(&mut self, chunk: &[u8]) -> Result<Vec<V2PairAction>, CoreError> {
        if matches!(self.phase, PakeInitPhase::Closed) {
            return Err(CoreError::SessionClosed {
                code: SessionCloseCode::NORMAL,
                reason: "v2 PAKE pairing session closed".to_string(),
            });
        }
        if let Err(err) = self.reader.push(chunk) {
            self.phase = PakeInitPhase::Closed;
            return Err(err);
        }
        let mut actions = Vec::new();
        loop {
            let body = match self.reader.next_frame() {
                Ok(Some(body)) => body,
                Ok(None) => return Ok(actions),
                Err(err) => {
                    self.phase = PakeInitPhase::Closed;
                    return Err(err);
                }
            };
            if let Err(err) = self.handle_frame(&body, &mut actions) {
                self.phase = PakeInitPhase::Closed;
                return Err(err);
            }
            if matches!(self.phase, PakeInitPhase::Closed) {
                return Ok(actions);
            }
        }
    }

    fn handle_frame(
        &mut self,
        body: &[u8],
        actions: &mut Vec<V2PairAction>,
    ) -> Result<(), CoreError> {
        let phase = std::mem::replace(&mut self.phase, PakeInitPhase::Closed);
        match phase {
            PakeInitPhase::AwaitMsg2 { mut hs, keys } => {
                let (payload, h_pre) = hs
                    .read_msg2_with_pre_payload_hash(body)
                    .map_err(|_| CoreError::PairingAuthFailed)?;
                if payload.len() < 2 + AEAD_TAG_LEN + 32 {
                    return Err(CoreError::PairingAuthFailed);
                }
                let sealed_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
                if payload.len() < 2 + sealed_len + 32 {
                    return Err(CoreError::PairingAuthFailed);
                }
                let sealed_hello = &payload[2..2 + sealed_len];
                let resp_mac: [u8; 32] = payload[2 + sealed_len..2 + sealed_len + 32]
                    .try_into()
                    .map_err(|_| CoreError::PairingAuthFailed)?;
                let mut nonzero = 0u8;
                for &b in &payload[2 + sealed_len + 32..] {
                    nonzero |= b;
                }
                if !bool::from(nonzero.ct_eq(&0u8)) {
                    return Err(CoreError::PairingAuthFailed);
                }
                let expected_mac =
                    compute_pake_resp_mac(&keys.pake_confirm_key, &h_pre, sealed_hello);
                if !bool::from(expected_mac.ct_eq(&resp_mac)) {
                    return Err(CoreError::PairingAuthFailed);
                }

                let hello_json =
                    unseal_pake_host_hello(&keys.pake_hello_key, &h_pre, sealed_hello)?;
                let host_hello: HostHello = serde_json::from_slice(&hello_json)
                    .map_err(|err| CoreError::Json(err.to_string()))?;
                if host_hello.proto_version != WIRE_VERSION_V2 {
                    return Err(CoreError::UnsupportedVersion(host_hello.proto_version));
                }
                if !is_valid_host_id(&host_hello.host_id) {
                    return Err(CoreError::ProtocolViolation("invalid host_id in HostHello"));
                }
                check_host_id_is_not_local(
                    &host_hello.host_id,
                    &device_id(&self.local_static_pub),
                )?;
                if !host_hello.upgrade.is_empty() {
                    return Err(CoreError::ProtocolViolation(
                        "upgrade capabilities not allowed in pairing",
                    ));
                }
                let host_signing_pub = HybridSigningPublicKey::from_b64url(&host_hello.signing_pub)
                    .map_err(|_| {
                        CoreError::ProtocolViolation("invalid signing_pub in HostHello")
                    })?;
                let remote_static: [u8; 32] = *hs.get_remote_static().ok_or(
                    CoreError::ProtocolViolation("missing responder static key in msg2"),
                )?;
                if !is_valid_x25519_public_key(&remote_static) {
                    return Err(CoreError::HostKeyUnverified);
                }

                let key_proof = b64url_decode(&host_hello.key_proof)
                    .map_err(|_| CoreError::ProtocolViolation("invalid key_proof in HostHello"))?;
                verify_host_key_proof(&host_signing_pub, &h_pre, &remote_static, &key_proof)?;

                let mut verified_seq = None;
                let pin = self
                    .route_binding
                    .host_pin(self.pinned_host.as_ref().map(|p| &p.pinned))?;
                if let Some(ref pin) = pin {
                    if let Some(ref exp_id) = pin.host_id
                        && exp_id != &host_hello.host_id
                    {
                        return Err(CoreError::HostKeyUnverified);
                    }
                    let verify_res = if pin.rotation_seq == 0
                        && !host_hello.rotation.is_empty()
                        && host_hello.rotation[0].seq == 1
                        && remote_static == pin.static_pub
                        && pin.signing_pin.matches(&host_signing_pub)
                    {
                        let last_seq = host_hello.rotation.last().map_or(0, |r| r.seq);
                        verify_rotation_chain_pin(
                            &pin.signing_pin,
                            &pin.static_pub,
                            last_seq,
                            &host_hello.rotation,
                            &remote_static,
                            &host_signing_pub,
                        )
                    } else {
                        verify_rotation_chain_pin(
                            &pin.signing_pin,
                            &pin.static_pub,
                            pin.rotation_seq,
                            &host_hello.rotation,
                            &remote_static,
                            &host_signing_pub,
                        )
                    };
                    match verify_res {
                        Ok(seq) => verified_seq = Some(seq),
                        Err(err @ CoreError::RotationForkDetected { .. }) => return Err(err),
                        Err(_) => return Err(CoreError::HostKeyUnverified),
                    }
                }

                let h_post = *hs.get_handshake_hash();
                let sas = pairing_sas(&h_post);
                actions.push(V2PairAction::SasReady {
                    pairing_sas: sas.clone(),
                    host_id: host_hello.host_id.clone(),
                    host_static_pub: remote_static,
                });
                let host = PakeVerifiedHost {
                    host_id: host_hello.host_id,
                    host_static_pub: remote_static,
                    verified_host_signing_pub: host_signing_pub,
                    verified_seq,
                    presented_rotation: host_hello.rotation,
                    pairing_sas: sas,
                };
                let verdict = self.route_binding.verdict(&host.verified_host_signing_pub);
                let refusal = verdict.committable().err();
                self.route_verdict = Some(verdict);
                if self.deferred_claim {
                    self.phase = PakeInitPhase::AwaitCommit { hs, keys, host };
                    return Ok(());
                }
                if let Some(err) = refusal {
                    return Err(err);
                }
                self.write_claim(hs, &keys, host, actions)
            }
            PakeInitPhase::AwaitResponse {
                mut transport,
                host_id,
                host_static_pub,
                verified_host_signing_pub,
                verified_seq,
                presented_rotation,
                pairing_sas,
                host_pin_verified,
            } => {
                let pt = transport.read_message_vec(body)?;
                let resp: PairResponse = serde_json::from_slice(unpad_v2_pair_response(&pt)?)
                    .map_err(|err| CoreError::Json(err.to_string()))?;
                match resp {
                    PairResponse::Success {
                        device_id: resp_dev_id,
                        status,
                        host_signing_pub,
                        route_set,
                    } => {
                        if resp_dev_id != device_id(&self.local_static_pub)
                            || status != "pending"
                            || route_set.is_some()
                        {
                            return Err(CoreError::ProtocolViolation(
                                "unexpected v2 pair response fields",
                            ));
                        }
                        let host_signing =
                            HybridSigningPublicKey::from_b64url(&host_signing_pub)
                                .map_err(|_| CoreError::IncompletePin(host_id.clone()))?;
                        if host_signing != verified_host_signing_pub {
                            return Err(CoreError::HostKeyUnverified);
                        }
                        let host_rotation_seq = match verified_seq {
                            Some(seq) => seq,
                            None => presented_chain_seq(
                                &presented_rotation,
                                &host_static_pub,
                                &host_signing,
                            )?,
                        };
                        let (reconnect_secret, mailbox_secret) =
                            transport.export_v2_secrets(&host_static_pub);
                        actions.push(V2PairAction::Completed(V2PairOutcome::InitiatorPending {
                            device_id: resp_dev_id,
                            host_id,
                            host_static_pub,
                            host_signing_pub: host_signing,
                            host_rotation_seq,
                            pairing_sas,
                            host_pin_verified,
                            v2_secrets: V2PeerSecrets::new(*reconnect_secret, *mailbox_secret),
                        }));
                        actions.push(V2PairAction::CloseTransport(
                            "v2 pairing complete".to_string(),
                        ));
                        self.phase = PakeInitPhase::Closed;
                        Ok(())
                    }
                    PairResponse::Error { error } => {
                        actions.push(V2PairAction::Completed(V2PairOutcome::Rejected {
                            error: error.clone(),
                        }));
                        actions.push(V2PairAction::CloseTransport(error));
                        self.phase = PakeInitPhase::Closed;
                        Ok(())
                    }
                }
            }
            PakeInitPhase::AwaitCommit { .. } => Err(CoreError::ProtocolViolation(
                "unexpected frame while awaiting the v2 PAKE claim commit",
            )),
            PakeInitPhase::Init => Err(CoreError::NotReady("v2 PAKE initiator not started")),
            PakeInitPhase::Closed => Err(CoreError::SessionClosed {
                code: SessionCloseCode::NORMAL,
                reason: "v2 PAKE pairing session closed".to_string(),
            }),
        }
    }
}

struct PakeAuthenticatedMsg1 {
    keys: PakeKeys,
    post_msg2_hash: [u8; 32],
    code: Zeroizing<String>,
}

/// Parsed v2 PAKE `msg1` ready for lock-free Argon2id evaluation.
///
/// Produced by [`V2PakePairResponder::parse_pake_msg1_header`] and consumed by
/// [`V2PakePairResponder::evaluate_pake_msg1`] and [`V2PakePairResponder::finish_pake_msg1`] so a
/// runtime never holds its `PairingManager` lock across the expensive Argon2id passes.
pub struct V2PakeMsg1Work {
    body: Vec<u8>,
    e_i_pub: [u8; 32],
    ek_hash: [u8; 32],
    salt: [u8; V2_PAKE_SALT_LEN],
    candidate_mac: [u8; 32],
    params: PakeArgon2Params,
    path: PairingPathKind,
}

impl fmt::Debug for V2PakeMsg1Work {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2PakeMsg1Work")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl V2PakeMsg1Work {
    fn from_body(
        body: &[u8],
        params: PakeArgon2Params,
        path: PairingPathKind,
    ) -> Result<Self, CoreError> {
        if body.len() != MSG1_LEN + V2_PAKE_MSG1_PAYLOAD_LEN {
            return Err(CoreError::ProtocolViolation(
                "v2 PAKE msg1 must carry 16-byte salt and 32-byte MAC",
            ));
        }
        let mut e_i_pub = [0u8; 32];
        e_i_pub.copy_from_slice(&body[..32]);
        let ek_hash: [u8; 32] = Sha256::digest(&body[32..MSG1_LEN]).into();
        let salt: [u8; V2_PAKE_SALT_LEN] =
            body[MSG1_LEN..MSG1_LEN + V2_PAKE_SALT_LEN]
                .try_into()
                .map_err(|_| CoreError::ProtocolViolation("invalid PAKE salt length"))?;
        let candidate_mac: [u8; 32] = body
            [MSG1_LEN + V2_PAKE_SALT_LEN..MSG1_LEN + V2_PAKE_MSG1_PAYLOAD_LEN]
            .try_into()
            .map_err(|_| CoreError::ProtocolViolation("invalid PAKE msg1 MAC length"))?;
        Ok(Self {
            body: body.to_vec(),
            e_i_pub,
            ek_hash,
            salt,
            candidate_mac,
            params,
            path,
        })
    }

    /// Returns the `msg1` Argon2id salt used as the replay-cache key.
    #[must_use]
    pub const fn salt(&self) -> &[u8; V2_PAKE_SALT_LEN] {
        &self.salt
    }

    /// Returns the initiator `msg1` MAC used as the replay-cache key.
    #[must_use]
    pub const fn candidate_mac(&self) -> &[u8; 32] {
        &self.candidate_mac
    }

    /// Returns the transport path classification this responder was created for.
    #[must_use]
    pub const fn path(&self) -> PairingPathKind {
        self.path
    }
}

/// Stage returned by [`V2PakePairResponder::prepare_pake_msg3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2PakeMsg3Stage {
    NeedMoreBytes,
    ReadyToBurn,
    Actions(Vec<V2PairAction>),
}

struct PakeMsg3Ready {
    transport: Box<NoiseTransport>,
    post_msg2_hash: [u8; 32],
    code: Zeroizing<String>,
    peer_static: [u8; 32],
    claim: PairClaim,
}

struct PakeMsg3Burned {
    ready: Box<PakeMsg3Ready>,
    burn_err_code: Option<&'static str>,
}

struct PakeMsg3Verified {
    transport: Box<NoiseTransport>,
    peer_static: [u8; 32],
    claimed_key: Option<HybridSigningPublicKey>,
    claim: PairClaim,
    sas: String,
    v2_secrets: V2PeerSecrets,
}

enum PakeRespPhase {
    AwaitPreamble,
    AwaitMsg1,
    Msg1Pending,
    AwaitMsg3 {
        hs: Box<NoiseHfsHandshake>,
        authenticated: Option<Box<PakeAuthenticatedMsg1>>,
    },
    Msg3Ready(Box<PakeMsg3Ready>),
    Msg3Burned(Box<PakeMsg3Burned>),
    Msg3Verified(Box<PakeMsg3Verified>),
    Closed,
}

/// Wire v2 (`0x02`, `flags = 0x01`) hybrid PAKE + `ML-KEM-768` pairing responder.
///
/// Unauthenticated or no-live-code `msg1` probes execute a CSPRNG-seeded Argon2id pass, use a
/// fresh ephemeral static keypair, emit an indistinguishable CSPRNG decoy `msg2`, and never
/// charge or leak live pairing codes.
pub struct V2PakePairResponder {
    phase: PakeRespPhase,
    reader: ResumableFrameReader,
    local_static_priv: Zeroizing<[u8; 32]>,
    local_static_pub: [u8; 32],
    host_id: String,
    host_signing_key: SigningKeypair,
    host_rotation_chain: Vec<RotationRecord>,
    path: PairingPathKind,
    params: PakeArgon2Params,
    sas_required: bool,
    #[cfg(any(test, feature = "test-utils"))]
    fixed_ephemeral: Option<[u8; 32]>,
    #[cfg(test)]
    route_set_injection: Option<crate::wire::RouteSetField>,
}

impl fmt::Debug for V2PakePairResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2PakePairResponder")
            .field("host_id", &self.host_id)
            .field("path", &self.path)
            .finish()
    }
}

impl V2PakePairResponder {
    /// Creates a new v2 PAKE pairing responder bound to `identity` and `path`.
    ///
    /// Rejects sub-production Argon2id parameters unless built with `test-utils` or unit tests.
    pub fn new(
        identity: &EndpointIdentity,
        path: PairingPathKind,
        params: PakeArgon2Params,
    ) -> Result<Self, CoreError> {
        validate_pake_params(params)?;
        Ok(Self {
            phase: PakeRespPhase::AwaitPreamble,
            reader: ResumableFrameReader::with_preamble(),
            local_static_priv: Zeroizing::new(*identity.static_key().secret_bytes()),
            local_static_pub: *identity.static_key().public_bytes(),
            host_id: identity.host_id().to_string(),
            host_signing_key: identity.signing_key().clone(),
            host_rotation_chain: identity.rotation_chain().to_vec(),
            path,
            params,
            sas_required: false,
            #[cfg(any(test, feature = "test-utils"))]
            fixed_ephemeral: None,
            #[cfg(test)]
            route_set_injection: None,
        })
    }

    fn build_host_hello_json(&self, key_proof: String) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let hello = HostHello {
            host_id: self.host_id.clone(),
            proto_version: WIRE_VERSION_V2,
            signing_pub: self.host_signing_key.public_key().to_b64url(),
            key_proof,
            rotation: self.host_rotation_chain.clone(),
            upgrade: Vec::new(),
        };
        Ok(Zeroizing::new(
            serde_json::to_vec(&hello).map_err(|err| CoreError::Json(err.to_string()))?,
        ))
    }

    /// Records the initiator as a `Pending` entry that carries `sas_required` (a meeting
    /// pairing, `spec/pairing-v1.md` Section 8). An entry that stays `Active`, because the same
    /// keys paired before, is not flagged. Only [`crate::meeting::MeetingBook::responder`]
    /// calls this.
    #[must_use]
    pub(crate) fn with_sas_required(mut self) -> Self {
        self.sas_required = true;
        self
    }

    /// Overrides ephemeral Noise randomness strictly in tests.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_fixed_ephemeral_for_testing_only(mut self, eph_seed: [u8; 32]) -> Self {
        self.fixed_ephemeral = Some(eph_seed);
        self
    }

    /// Adds `route_set` to the success response, which a conforming host never sends on
    /// Wire v2, strictly in tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_route_set_for_testing_only(
        mut self,
        route_set: crate::wire::RouteSetField,
    ) -> Self {
        self.route_set_injection = Some(route_set);
        self
    }

    fn ingest_chunk(&mut self, chunk: &[u8]) -> Result<(), CoreError> {
        if matches!(self.phase, PakeRespPhase::Closed) {
            return Err(CoreError::SessionClosed {
                code: SessionCloseCode::NORMAL,
                reason: "v2 PAKE pairing session closed".to_string(),
            });
        }
        if let Err(err) = self.reader.push(chunk) {
            self.phase = PakeRespPhase::Closed;
            return Err(err);
        }
        if matches!(self.phase, PakeRespPhase::AwaitPreamble) {
            match self.reader.take_preamble() {
                Ok(Some(preamble)) => {
                    if preamble.version != WIRE_VERSION_V2 {
                        self.phase = PakeRespPhase::Closed;
                        return Err(CoreError::UnsupportedVersion(preamble.version));
                    }
                    if preamble.intent != Intent::Pair || preamble.flags != FLAG_PAKE_PAIR {
                        self.phase = PakeRespPhase::Closed;
                        return Err(CoreError::ProtocolViolation(
                            "expected v2 PAKE pair preamble",
                        ));
                    }
                    self.phase = PakeRespPhase::AwaitMsg1;
                }
                Ok(None) => {}
                Err(err) => {
                    self.phase = PakeRespPhase::Closed;
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// Returns `true` while the responder waits for a complete `msg1` frame.
    #[must_use]
    pub const fn is_awaiting_pake_msg1(&self) -> bool {
        matches!(
            self.phase,
            PakeRespPhase::AwaitPreamble | PakeRespPhase::AwaitMsg1
        )
    }

    /// Consumes inbound bytes through the preamble and, once a complete `msg1` frame is buffered,
    /// returns it as [`V2PakeMsg1Work`] without touching any `PairingManager`.
    ///
    /// The caller snapshots allowed codes, runs [`Self::evaluate_pake_msg1`] with no lock held, then
    /// commits and calls [`Self::finish_pake_msg1`]. Returns `Ok(None)` until `msg1` is complete.
    pub fn parse_pake_msg1_header(
        &mut self,
        bytes: &[u8],
    ) -> Result<Option<V2PakeMsg1Work>, CoreError> {
        if matches!(
            self.phase,
            PakeRespPhase::Msg1Pending
                | PakeRespPhase::AwaitMsg3 { .. }
                | PakeRespPhase::Msg3Ready(_)
                | PakeRespPhase::Msg3Burned(_)
                | PakeRespPhase::Msg3Verified(_)
        ) {
            return Err(CoreError::NotReady("v2 PAKE msg1 already parsed"));
        }
        self.ingest_chunk(bytes)?;
        if !matches!(self.phase, PakeRespPhase::AwaitMsg1) {
            return Ok(None);
        }
        match self.reader.next_frame() {
            Ok(Some(body)) => match V2PakeMsg1Work::from_body(&body, self.params, self.path) {
                Ok(work) => {
                    self.phase = PakeRespPhase::Msg1Pending;
                    Ok(Some(work))
                }
                Err(err) => {
                    self.phase = PakeRespPhase::Closed;
                    Err(err)
                }
            },
            Ok(None) => Ok(None),
            Err(err) => {
                self.phase = PakeRespPhase::Closed;
                Err(err)
            }
        }
    }

    /// Runs the Argon2id passes for `work` against `allowed_codes`, padding with CSPRNG dummy passes
    /// up to [`V2_PAKE_FIXED_ARGON2_PASSES`]. Holds no locks and touches no shared state.
    ///
    /// Returns the matching keys and code only when the `msg1` MAC verifies and `msg1_cache_ok`.
    pub fn evaluate_pake_msg1(
        work: &V2PakeMsg1Work,
        allowed_codes: &[Zeroizing<String>],
        msg1_cache_ok: bool,
    ) -> Result<Option<(PakeKeys, Zeroizing<String>)>, CoreError> {
        let pre = Preamble::v2_pake_pair().encode();
        let mut matched: Option<(PakeKeys, Zeroizing<String>)> = None;
        let mut passes_run: usize = 0;
        for code in allowed_codes {
            let candidate_keys = derive_pake_keys(code, &work.salt, work.params)?;
            passes_run += 1;
            let expected_mac = compute_pake_msg1_mac(
                &candidate_keys.pake_init_key,
                &pre,
                &work.e_i_pub,
                &work.ek_hash,
                &work.salt,
            );
            if bool::from(expected_mac.ct_eq(&work.candidate_mac))
                && msg1_cache_ok
                && matched.is_none()
            {
                matched = Some((candidate_keys, code.clone()));
            }
        }
        while passes_run < V2_PAKE_FIXED_ARGON2_PASSES {
            let dummy_secret = Zeroizing::new(random_bytes::<32>()?);
            let _ = derive_pake_keys_from_bytes(&*dummy_secret, &work.salt, work.params)?;
            passes_run += 1;
        }
        Ok(matched)
    }

    /// Emits the genuine `msg2` when `matched` is `Some` and the `msg1` was recorded in the replay
    /// cache, otherwise an indistinguishable decoy `msg2`, then awaits `msg3`.
    pub fn finish_pake_msg1(
        &mut self,
        work: V2PakeMsg1Work,
        matched: Option<(PakeKeys, Zeroizing<String>)>,
        msg1_recorded: bool,
    ) -> Result<Vec<V2PairAction>, CoreError> {
        if !matches!(self.phase, PakeRespPhase::Msg1Pending) {
            return Err(CoreError::NotReady("v2 PAKE msg1 not pending"));
        }
        self.phase = PakeRespPhase::Closed;
        let mut actions = Vec::new();
        self.build_msg2(&work, matched, msg1_recorded, &mut actions)?;
        Ok(actions)
    }

    /// Consumes inbound transport bytes, verifying PAKE proof against `manager` and recording into `roster`.
    pub fn feed_bytes(
        &mut self,
        chunk: &[u8],
        now_unix: u64,
        manager: &mut PairingManager,
        roster: &mut Roster,
    ) -> Result<Vec<V2PairAction>, CoreError> {
        self.ingest_chunk(chunk)?;
        let mut actions = Vec::new();
        if matches!(self.phase, PakeRespPhase::AwaitPreamble) {
            return Ok(actions);
        }

        loop {
            let body = match self.reader.next_frame() {
                Ok(Some(body)) => body,
                Ok(None) => return Ok(actions),
                Err(err) => {
                    self.phase = PakeRespPhase::Closed;
                    return Err(err);
                }
            };
            if let Err(err) = self.handle_frame(&body, now_unix, manager, roster, &mut actions) {
                self.phase = PakeRespPhase::Closed;
                return Err(err);
            }
            if matches!(self.phase, PakeRespPhase::Closed) {
                return Ok(actions);
            }
        }
    }

    fn build_msg2(
        &mut self,
        work: &V2PakeMsg1Work,
        matched: Option<(PakeKeys, Zeroizing<String>)>,
        msg1_recorded: bool,
        actions: &mut Vec<V2PairAction>,
    ) -> Result<(), CoreError> {
        let body = work.body.as_slice();
        let authenticated_match = matched.filter(|_| msg1_recorded);
        let placeholder_json = self.build_host_hello_json(b64url_encode(&[0u8; HYBRID_SIG_LEN]))?;
        let msg2_bucket = pake_msg2_bucket_for_hello_len(placeholder_json.len())?;

        if let Some((keys, code)) = authenticated_match {
            let prologue = pake_noise_prologue(&keys.pake_context_tag);
            let builder = NoiseHfsHandshakeBuilder::new()
                .local_private_key(&self.local_static_priv)
                .prologue(&prologue);
            #[cfg(any(test, feature = "test-utils"))]
            let builder = match self.fixed_ephemeral {
                Some(eph) => builder.fixed_ephemeral_for_testing_only(eph),
                None => builder,
            };
            let mut hs = builder.build_responder()?;
            hs.read_message_vec(body)?;

            let pake_hello_key = Zeroizing::new(keys.pake_hello_key);
            let pake_confirm_key = Zeroizing::new(keys.pake_confirm_key);
            let msg2 = hs.write_msg2_with_hash(|h_pre| {
                let proof =
                    sign_host_key_proof(&self.host_signing_key, h_pre, &self.local_static_pub)?;
                let hello_json = self.build_host_hello_json(b64url_encode(&proof))?;
                let sealed_hello = seal_pake_host_hello(&pake_hello_key, h_pre, &hello_json)?;
                let sealed_len =
                    u16::try_from(sealed_hello.len()).map_err(|_| CoreError::FrameTooLarge {
                        len: sealed_hello.len(),
                        max: MAX_FRAME_LEN,
                    })?;
                if 2 + sealed_hello.len() + 32 > msg2_bucket {
                    return Err(CoreError::FrameTooLarge {
                        len: 2 + sealed_hello.len() + 32,
                        max: msg2_bucket,
                    });
                }
                let resp_mac = compute_pake_resp_mac(&pake_confirm_key, h_pre, &sealed_hello);
                let mut out = vec![0u8; msg2_bucket];
                out[..2].copy_from_slice(&sealed_len.to_be_bytes());
                out[2..2 + sealed_hello.len()].copy_from_slice(&sealed_hello);
                out[2 + sealed_hello.len()..2 + sealed_hello.len() + 32].copy_from_slice(&resp_mac);
                Ok(out)
            })?;
            let post_msg2_hash = *hs.get_handshake_hash();
            actions.push(V2PairAction::WriteBytes(encode_frame(&msg2)?));
            self.phase = PakeRespPhase::AwaitMsg3 {
                hs: Box::new(hs),
                authenticated: Some(Box::new(PakeAuthenticatedMsg1 {
                    keys,
                    post_msg2_hash,
                    code,
                })),
            };
        } else {
            let decoy_static = StaticKeypair::generate()?;
            let decoy_tag = Zeroizing::new(random_bytes::<32>()?);
            let prologue = pake_noise_prologue(&decoy_tag);
            let builder = NoiseHfsHandshakeBuilder::new()
                .local_private_key(decoy_static.secret_bytes())
                .prologue(&prologue);
            #[cfg(any(test, feature = "test-utils"))]
            let builder = match self.fixed_ephemeral {
                Some(eph) => builder.fixed_ephemeral_for_testing_only(eph),
                None => builder,
            };
            let mut hs = builder.build_responder()?;
            hs.read_message_vec(body)?;
            let mut decoy_payload = vec![0u8; msg2_bucket];
            getrandom::fill(&mut decoy_payload).map_err(|err| CoreError::Rng(err.to_string()))?;
            let msg2 = hs.write_message_vec(&decoy_payload)?;
            actions.push(V2PairAction::WriteBytes(encode_frame(&msg2)?));
            self.phase = PakeRespPhase::AwaitMsg3 {
                hs: Box::new(hs),
                authenticated: None,
            };
        }
        Ok(())
    }

    fn prepare_msg3_from_state(
        &mut self,
        mut hs: Box<NoiseHfsHandshake>,
        authenticated: Option<Box<PakeAuthenticatedMsg1>>,
        body: &[u8],
    ) -> Result<V2PakeMsg3Stage, CoreError> {
        let Some(auth_box) = authenticated else {
            // Unauthenticated probe: do NOT charge live pairing codes.
            let _ = hs.read_message_vec(body);
            return Err(CoreError::PairingAuthFailed);
        };
        let PakeAuthenticatedMsg1 {
            keys,
            post_msg2_hash,
            code: code_str,
        } = *auth_box;
        // Do not burn/charge live pairing codes on msg3 failures: an attacker
        // cannot reach msg3 without a fresh valid msg1 (`is_pake_msg1_allowed`),
        // and legitimate retries require a fresh msg1 salt.
        let pt = hs
            .read_message_vec(body)
            .map_err(|_| CoreError::PairingAuthFailed)?;
        let (init_mac, claim_json) = unpad_pake_msg3_payload(&pt)?;
        let expected_mac =
            compute_pake_init_mac(&keys.pake_confirm_key, &post_msg2_hash, claim_json);
        if !bool::from(expected_mac.ct_eq(&init_mac)) {
            return Err(CoreError::PairingAuthFailed);
        }

        let peer_static: [u8; 32] = *hs.get_remote_static().ok_or(CoreError::ProtocolViolation(
            "missing initiator static key in msg3",
        ))?;
        if !is_valid_x25519_public_key(&peer_static) {
            return Err(CoreError::ProtocolViolation(
                "invalid or low-order initiator static key",
            ));
        }
        let mut transport = hs.into_transport_mode()?;

        let claim: PairClaim = match serde_json::from_slice(claim_json) {
            Ok(c) => c,
            Err(_) => {
                let mut actions = Vec::new();
                write_v2_pair_error(&mut transport, "protocol_error", &mut actions)?;
                return Ok(V2PakeMsg3Stage::Actions(actions));
            }
        };
        if claim.name.is_empty()
            || claim.kind.is_empty()
            || claim.name.len() > 256
            || claim.kind.len() > 64
            || has_control_chars(&claim.name)
            || has_control_chars(&claim.kind)
        {
            let mut actions = Vec::new();
            write_v2_pair_error(&mut transport, "protocol_error", &mut actions)?;
            return Ok(V2PakeMsg3Stage::Actions(actions));
        }
        if claim.signing_pub.is_some() != claim.enroll_proof.is_some() || claim.route_seq.is_some()
        {
            let mut actions = Vec::new();
            write_v2_pair_error(&mut transport, "protocol_error", &mut actions)?;
            return Ok(V2PakeMsg3Stage::Actions(actions));
        }

        self.phase = PakeRespPhase::Msg3Ready(Box::new(PakeMsg3Ready {
            transport: Box::new(transport),
            post_msg2_hash,
            code: code_str,
            peer_static,
            claim,
        }));
        Ok(V2PakeMsg3Stage::ReadyToBurn)
    }

    /// Consumes inbound `msg3` bytes, decrypts and validates the claim syntax without holding
    /// `PairingManager` or `Roster` locks, and advances to the burn stage when ready.
    pub fn prepare_pake_msg3(&mut self, chunk: &[u8]) -> Result<V2PakeMsg3Stage, CoreError> {
        if matches!(self.phase, PakeRespPhase::Closed) {
            return Err(CoreError::SessionClosed {
                code: SessionCloseCode::NORMAL,
                reason: "v2 PAKE pairing session closed".to_string(),
            });
        }
        if !matches!(self.phase, PakeRespPhase::AwaitMsg3 { .. }) {
            return Err(CoreError::NotReady("v2 PAKE msg3 not expected"));
        }
        self.ingest_chunk(chunk)?;
        let body = match self.reader.next_frame() {
            Ok(Some(body)) => body,
            Ok(None) => return Ok(V2PakeMsg3Stage::NeedMoreBytes),
            Err(err) => {
                self.phase = PakeRespPhase::Closed;
                return Err(err);
            }
        };
        let PakeRespPhase::AwaitMsg3 { hs, authenticated } =
            std::mem::replace(&mut self.phase, PakeRespPhase::Closed)
        else {
            return Err(CoreError::NotReady("v2 PAKE msg3 not expected"));
        };
        self.prepare_msg3_from_state(hs, authenticated, &body)
    }

    /// Burns the authenticated pairing code in `manager` so it cannot be reused.
    pub fn burn_pake_msg3_code(
        &mut self,
        manager: &mut PairingManager,
        now_unix: u64,
    ) -> Result<(), CoreError> {
        let PakeRespPhase::Msg3Ready(ready) =
            std::mem::replace(&mut self.phase, PakeRespPhase::Closed)
        else {
            return Err(CoreError::NotReady("v2 PAKE msg3 not ready to burn"));
        };
        let burn_err_code = manager
            .burn_pake_code(&ready.code, self.path, now_unix)
            .err()
            .map(|e| e.pair_error_code());
        self.phase = PakeRespPhase::Msg3Burned(Box::new(PakeMsg3Burned {
            ready,
            burn_err_code,
        }));
        Ok(())
    }

    /// Verifies the optional human signing-key claim and derives post-handshake secrets without
    /// holding `PairingManager` or `Roster` locks.
    pub fn verify_pake_msg3_claim(&mut self) -> Result<Option<Vec<V2PairAction>>, CoreError> {
        let PakeRespPhase::Msg3Burned(mut burned) =
            std::mem::replace(&mut self.phase, PakeRespPhase::Closed)
        else {
            return Err(CoreError::NotReady("v2 PAKE msg3 code not burned"));
        };
        if let Some(code) = burned.burn_err_code {
            let mut actions = Vec::new();
            write_v2_pair_error(&mut burned.ready.transport, code, &mut actions)?;
            return Ok(Some(actions));
        }
        let claimed_key = match (
            &burned.ready.claim.signing_pub,
            &burned.ready.claim.enroll_proof,
        ) {
            (Some(key_b64), Some(proof_b64)) => match verify_human_key_claim(
                key_b64,
                proof_b64,
                &burned.ready.post_msg2_hash,
                &burned.ready.peer_static,
            ) {
                Ok(key) => Some(key),
                Err(code) => {
                    let mut actions = Vec::new();
                    write_v2_pair_error(&mut burned.ready.transport, code, &mut actions)?;
                    return Ok(Some(actions));
                }
            },
            _ => None,
        };
        let sas = pairing_sas(&burned.ready.post_msg2_hash);
        let (reconnect_secret, mailbox_secret) = burned
            .ready
            .transport
            .export_v2_secrets(&self.local_static_pub);
        let v2_secrets = V2PeerSecrets::new(*reconnect_secret, *mailbox_secret);
        let PakeMsg3Ready {
            transport,
            peer_static,
            claim,
            ..
        } = *burned.ready;
        self.phase = PakeRespPhase::Msg3Verified(Box::new(PakeMsg3Verified {
            transport,
            peer_static,
            claimed_key,
            claim,
            sas,
            v2_secrets,
        }));
        Ok(None)
    }

    /// Records the verified peer in `roster` and emits the encrypted pairing response actions.
    pub fn commit_pake_msg3(
        &mut self,
        roster: &mut Roster,
        now_unix: u64,
    ) -> Result<Vec<V2PairAction>, CoreError> {
        let PakeRespPhase::Msg3Verified(mut verified) =
            std::mem::replace(&mut self.phase, PakeRespPhase::Closed)
        else {
            return Err(CoreError::NotReady("v2 PAKE msg3 claim not verified"));
        };
        let mut actions = Vec::new();
        let peer_id = match apply_responder_v2_record(
            roster,
            verified.peer_static,
            verified.claimed_key,
            &verified.claim.name,
            &verified.claim.kind,
            &verified.sas,
            &verified.v2_secrets,
            self.sas_required,
            Some(now_unix),
        ) {
            Ok(id) => id,
            Err(err) => {
                write_v2_pair_error(&mut verified.transport, err.pair_error_code(), &mut actions)?;
                return Ok(actions);
            }
        };

        let resp = PairResponse::Success {
            device_id: peer_id.clone(),
            status: "pending".to_string(),
            host_signing_pub: self.host_signing_key.public_key().to_b64url(),
            #[cfg(not(test))]
            route_set: None,
            #[cfg(test)]
            route_set: self.route_set_injection.clone(),
        };
        let json = Zeroizing::new(pad_v2_pair_response(
            &serde_json::to_vec(&resp).map_err(|err| CoreError::Json(err.to_string()))?,
        )?);
        let ct = verified.transport.write_message_vec(&json)?;
        actions.push(V2PairAction::WriteBytes(encode_frame(&ct)?));
        actions.push(V2PairAction::Completed(V2PairOutcome::ResponderPending {
            device_id: peer_id,
            device_static_pub: verified.peer_static,
            device_fingerprint: fingerprint_device(&verified.peer_static),
            pairing_sas: verified.sas,
            name: verified.claim.name,
            kind: verified.claim.kind,
            v2_secrets: verified.v2_secrets,
        }));
        actions.push(V2PairAction::CloseTransport(
            "v2 pairing response sent".to_string(),
        ));
        Ok(actions)
    }

    fn handle_frame(
        &mut self,
        body: &[u8],
        now_unix: u64,
        manager: &mut PairingManager,
        roster: &mut Roster,
        actions: &mut Vec<V2PairAction>,
    ) -> Result<(), CoreError> {
        let phase = std::mem::replace(&mut self.phase, PakeRespPhase::Closed);
        match phase {
            PakeRespPhase::AwaitMsg1 => {
                let work = V2PakeMsg1Work::from_body(body, self.params, self.path)?;
                let msg1_cache_ok =
                    manager.is_pake_msg1_allowed(&work.salt, &work.candidate_mac, now_unix);
                let allowed = manager.allowed_live_codes(self.path, now_unix);
                let matched = Self::evaluate_pake_msg1(&work, &allowed, msg1_cache_ok)?;
                let recorded = matched.is_some()
                    && manager.commit_pake_msg1(work.salt, work.candidate_mac, now_unix);
                self.build_msg2(&work, matched, recorded, actions)
            }
            PakeRespPhase::Msg1Pending => {
                Err(CoreError::NotReady("v2 PAKE msg1 evaluation pending"))
            }
            PakeRespPhase::AwaitMsg3 { hs, authenticated } => {
                match self.prepare_msg3_from_state(hs, authenticated, body)? {
                    V2PakeMsg3Stage::ReadyToBurn => {
                        self.burn_pake_msg3_code(manager, now_unix)?;
                        if let Some(err_actions) = self.verify_pake_msg3_claim()? {
                            actions.extend(err_actions);
                            return Ok(());
                        }
                        actions.extend(self.commit_pake_msg3(roster, now_unix)?);
                        Ok(())
                    }
                    V2PakeMsg3Stage::Actions(err_actions) => {
                        actions.extend(err_actions);
                        Ok(())
                    }
                    V2PakeMsg3Stage::NeedMoreBytes => {
                        Err(CoreError::NotReady("v2 PAKE msg3 not expected"))
                    }
                }
            }
            PakeRespPhase::Msg3Ready(_)
            | PakeRespPhase::Msg3Burned(_)
            | PakeRespPhase::Msg3Verified(_) => {
                Err(CoreError::NotReady("v2 PAKE msg3 stage in progress"))
            }
            PakeRespPhase::AwaitPreamble => {
                Err(CoreError::NotReady("v2 PAKE pairing preamble missing"))
            }
            PakeRespPhase::Closed => Err(CoreError::SessionClosed {
                code: SessionCloseCode::NORMAL,
                reason: "v2 PAKE pairing session closed".to_string(),
            }),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_responder_v2_record(
    roster: &mut Roster,
    peer_static: [u8; 32],
    signing_pub: Option<HybridSigningPublicKey>,
    name: &str,
    kind: &str,
    sas: &str,
    v2_secrets: &V2PeerSecrets,
    requiring_sas: bool,
    paired_at: Option<u64>,
) -> Result<String, CoreError> {
    let mut staged = roster.clone();
    let peer_id = staged
        .record_pending_pair_with_at(
            peer_static,
            signing_pub,
            name.to_string(),
            kind.to_string(),
            sas.to_string(),
            requiring_sas,
            paired_at,
        )?
        .device_id
        .clone();
    staged.upgrade_peer_to_v2(&peer_id, v2_secrets.clone())?;
    *roster = staged;
    Ok(peer_id)
}

fn write_v2_pair_error(
    transport: &mut NoiseTransport,
    code: &str,
    actions: &mut Vec<V2PairAction>,
) -> Result<(), CoreError> {
    let resp = PairResponse::Error {
        error: code.to_string(),
    };
    let json = Zeroizing::new(pad_v2_pair_response(
        &serde_json::to_vec(&resp).map_err(|err| CoreError::Json(err.to_string()))?,
    )?);
    let ct = transport.write_message_vec(&json)?;
    actions.push(V2PairAction::WriteBytes(encode_frame(&ct)?));
    actions.push(V2PairAction::Completed(V2PairOutcome::Rejected {
        error: code.to_string(),
    }));
    actions.push(V2PairAction::CloseTransport(code.to_string()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKeypair;
    use crate::grants::{RevocationListUnsigned, sign_crl};
    use crate::wire::MAX_APP_DATA_LEN;

    const TEST_NOW_UNIX: u64 = 1_795_564_800;

    fn collect_wire(actions: Vec<V2SessionAction>) -> Vec<u8> {
        let mut out = Vec::new();
        for action in actions {
            if let V2SessionAction::WriteBytes(bytes) = action {
                out.extend_from_slice(&bytes);
            }
        }
        out
    }

    fn established_v2_pair() -> (
        EndpointIdentity,
        EndpointIdentity,
        Roster,
        Roster,
        V2SessionInitiator,
        V2SessionResponder,
    ) {
        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x41; 32]),
            SigningKeypair::from_seed([0x42; 32]),
        )
        .with_host_id("host-v2-unit");
        let cli = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x51; 32]),
            SigningKeypair::from_seed([0x52; 32]),
        );
        let secrets = V2PeerSecrets::new([0x66; 32], [0x77; 32]);

        let mut host_roster = Roster::new();
        host_roster
            .record_pending_pair(
                *cli.static_key().public_bytes(),
                None,
                "Cli".to_string(),
                "cli".to_string(),
                "abcd".to_string(),
            )
            .unwrap();
        host_roster
            .confirm_peer(&cli.device_id(), Some("abcd"))
            .unwrap();
        host_roster
            .set_peer_v2_secrets(&cli.device_id(), secrets.clone())
            .unwrap();
        host_roster
            .set_peer_min_wire_version(&cli.device_id(), WIRE_VERSION_V2)
            .unwrap();

        let mut cli_roster = Roster::new();
        cli_roster
            .insert_pinned_host(
                host.host_id().to_string(),
                "Host".to_string(),
                *host.static_key().public_bytes(),
                Some(host.signing_key().public_key().clone()),
                host.rotation_seq(),
                vec![],
            )
            .unwrap();
        cli_roster
            .set_peer_v2_secrets(host.host_id(), secrets.clone())
            .unwrap();
        cli_roster
            .set_peer_min_wire_version(host.host_id(), WIRE_VERSION_V2)
            .unwrap();

        let mut init = V2SessionInitiator::new(
            &cli,
            host.host_id(),
            *secrets.reconnect_secret(),
            None,
            None,
        )
        .unwrap();
        let mut resp = V2SessionResponder::new(&host).unwrap();

        let m1 = collect_wire(init.start(TEST_NOW_UNIX).unwrap());
        let m2 = collect_wire(
            resp.feed_bytes(&m1, TEST_NOW_UNIX, 1, &mut host_roster)
                .unwrap(),
        );
        let m3 = collect_wire(
            init.feed_bytes(&m2, TEST_NOW_UNIX, 2, &mut cli_roster)
                .unwrap(),
        );
        resp.feed_bytes(&m3, TEST_NOW_UNIX, 3, &mut host_roster)
            .unwrap();
        assert!(init.is_established());
        assert!(resp.is_established());

        (host, cli, host_roster, cli_roster, init, resp)
    }

    #[test]
    fn a_grant_that_is_not_json_still_ends_the_initiator_session() {
        let (_, _, _, mut cli_roster, mut init, mut resp) = established_v2_pair();
        let V2RespPhase::Transport(ref mut sealed) = resp.phase else {
            panic!("not established");
        };
        let outcome = sealed.seal(InnerFrameType::Grant, b"{", 10).unwrap();
        let frame = encode_frame(&outcome.ciphertext).unwrap();
        assert!(matches!(
            init.feed_bytes(&frame, TEST_NOW_UNIX, 11, &mut cli_roster),
            Err(CoreError::Json(_))
        ));
    }

    fn assert_init_not_ready(init: &mut V2SessionInitiator, now_ms: u64) {
        assert!(matches!(
            init.seal_rekey(now_ms),
            Err(CoreError::NotReady(_))
        ));
        assert!(matches!(
            init.seal_ping(7, now_ms),
            Err(CoreError::NotReady(_))
        ));
        assert!(matches!(
            init.seal_close(SessionCloseCode::NORMAL, "not-ready", now_ms),
            Err(CoreError::NotReady(_))
        ));
    }

    fn assert_resp_not_ready(resp: &mut V2SessionResponder, now_ms: u64) {
        assert!(matches!(
            resp.seal_rekey(now_ms),
            Err(CoreError::NotReady(_))
        ));
        assert!(matches!(
            resp.seal_ping(7, now_ms),
            Err(CoreError::NotReady(_))
        ));
        assert!(matches!(
            resp.seal_close(SessionCloseCode::NORMAL, "not-ready", now_ms),
            Err(CoreError::NotReady(_))
        ));
    }

    #[test]
    fn v2_session_control_send_ping_rekey_and_close_roundtrip() {
        let (_host, _cli, mut host_roster, mut cli_roster, mut init, mut resp) =
            established_v2_pair();

        let (min_ping, max_ping) = ScheduleJitterPolicy::default().ping_bounds_ms();
        let init_delay = init.next_ping_delay_ms().unwrap();
        let resp_delay = resp.next_ping_delay_ms().unwrap();
        assert!((min_ping..=max_ping).contains(&init_delay));
        assert!((min_ping..=max_ping).contains(&resp_delay));
        assert_eq!(
            ScheduleJitterPolicy::low_power().ping_bounds_ms(),
            (60_000, 90_000)
        );

        let ping_wire = collect_wire(init.seal_ping(0x1122_3344_5566_7788, 100).unwrap());
        let pong_wire = collect_wire(
            resp.feed_bytes(&ping_wire, TEST_NOW_UNIX, 101, &mut host_roster)
                .unwrap(),
        );
        let init_pong = init
            .feed_bytes(&pong_wire, TEST_NOW_UNIX, 102, &mut cli_roster)
            .unwrap();
        assert_eq!(
            init_pong,
            vec![V2SessionAction::PongReceived(0x1122_3344_5566_7788)]
        );

        let resp_ping_wire = collect_wire(resp.seal_ping(0xDEAD_BEEF_CAFE_BABE, 103).unwrap());
        let resp_pong_wire = collect_wire(
            init.feed_bytes(&resp_ping_wire, TEST_NOW_UNIX, 104, &mut cli_roster)
                .unwrap(),
        );
        let resp_pong = resp
            .feed_bytes(&resp_pong_wire, TEST_NOW_UNIX, 105, &mut host_roster)
            .unwrap();
        assert_eq!(
            resp_pong,
            vec![V2SessionAction::PongReceived(0xDEAD_BEEF_CAFE_BABE)]
        );

        let init_rekey_actions = init.seal_rekey(110).unwrap();
        assert!(init_rekey_actions.contains(&V2SessionAction::Rekeyed {
            direction: RekeyDirection::Outgoing,
        }));
        let init_rekey_wire = collect_wire(init_rekey_actions);
        let resp_rekeyed = resp
            .feed_bytes(&init_rekey_wire, TEST_NOW_UNIX, 111, &mut host_roster)
            .unwrap();
        assert_eq!(
            resp_rekeyed,
            vec![V2SessionAction::Rekeyed {
                direction: RekeyDirection::Incoming,
            }]
        );

        let resp_rekey_actions = resp.seal_rekey(112).unwrap();
        assert!(resp_rekey_actions.contains(&V2SessionAction::Rekeyed {
            direction: RekeyDirection::Outgoing,
        }));
        let resp_rekey_wire = collect_wire(resp_rekey_actions);
        let init_rekeyed = init
            .feed_bytes(&resp_rekey_wire, TEST_NOW_UNIX, 113, &mut cli_roster)
            .unwrap();
        assert_eq!(
            init_rekeyed,
            vec![V2SessionAction::Rekeyed {
                direction: RekeyDirection::Incoming,
            }]
        );

        let msg_wire = collect_wire(init.seal_data(b"post-rekey", 114).unwrap());
        assert_eq!(
            resp.feed_bytes(&msg_wire, TEST_NOW_UNIX, 115, &mut host_roster)
                .unwrap(),
            vec![V2SessionAction::AppData(b"post-rekey".to_vec())]
        );

        let close_actions = init
            .seal_close(SessionCloseCode::NORMAL, "graceful-bye", 120)
            .unwrap();
        assert!(init.is_closed());
        assert!(!init.is_established());
        assert!(close_actions.contains(&V2SessionAction::CloseTransport {
            code: SessionCloseCode::NORMAL,
            reason: "graceful-bye".to_string(),
        }));
        let close_wire = collect_wire(close_actions);
        let peer_close = resp
            .feed_bytes(&close_wire, TEST_NOW_UNIX, 121, &mut host_roster)
            .unwrap();
        assert!(resp.is_closed());
        assert!(!resp.is_established());
        assert_eq!(
            peer_close,
            vec![V2SessionAction::CloseTransport {
                code: SessionCloseCode::NORMAL,
                reason: "graceful-bye".to_string(),
            }]
        );

        let (_h2, _c2, _hr2, mut cr2, mut init2, mut resp2) = established_v2_pair();
        let resp_close_actions = resp2
            .seal_close(SessionCloseCode::PROTOCOL_ERROR, "peer-bye", 200)
            .unwrap();
        assert!(resp2.is_closed());
        assert!(
            resp_close_actions.contains(&V2SessionAction::CloseTransport {
                code: SessionCloseCode::PROTOCOL_ERROR,
                reason: "peer-bye".to_string(),
            })
        );
        let resp_close_wire = collect_wire(resp_close_actions);
        let init_close = init2
            .feed_bytes(&resp_close_wire, TEST_NOW_UNIX, 201, &mut cr2)
            .unwrap();
        assert!(init2.is_closed());
        assert_eq!(
            init_close,
            vec![V2SessionAction::CloseTransport {
                code: SessionCloseCode::PROTOCOL_ERROR,
                reason: "peer-bye".to_string(),
            }]
        );
    }

    #[test]
    fn v2_session_oversized_seal_close_preserves_open_session() {
        let (_host, _cli, mut host_roster, mut cli_roster, mut init, mut resp) =
            established_v2_pair();
        let oversized = "x".repeat(MAX_APP_DATA_LEN);
        let over_padded = "y".repeat(MAX_PADDED_PAYLOAD_LEN - 1);

        assert!(matches!(
            init.seal_close(SessionCloseCode::NORMAL, &oversized, 100),
            Err(CoreError::FrameTooLarge { .. })
        ));
        assert!(matches!(
            init.seal_close(SessionCloseCode::NORMAL, &over_padded, 100),
            Err(CoreError::FrameTooLarge { .. })
        ));
        assert!(!init.is_closed());
        assert!(init.is_established());

        let init_data = collect_wire(init.seal_data(b"init-still-open", 101).unwrap());
        assert_eq!(
            resp.feed_bytes(&init_data, TEST_NOW_UNIX, 102, &mut host_roster)
                .unwrap(),
            vec![V2SessionAction::AppData(b"init-still-open".to_vec())]
        );

        assert!(matches!(
            resp.seal_close(SessionCloseCode::NORMAL, &oversized, 103),
            Err(CoreError::FrameTooLarge { .. })
        ));
        assert!(matches!(
            resp.seal_close(SessionCloseCode::NORMAL, &over_padded, 103),
            Err(CoreError::FrameTooLarge { .. })
        ));
        assert!(!resp.is_closed());
        assert!(resp.is_established());

        let resp_data = collect_wire(resp.seal_data(b"resp-still-open", 104).unwrap());
        assert_eq!(
            init.feed_bytes(&resp_data, TEST_NOW_UNIX, 105, &mut cli_roster)
                .unwrap(),
            vec![V2SessionAction::AppData(b"resp-still-open".to_vec())]
        );
    }

    #[test]
    fn v2_session_send_helpers_require_established_transport() {
        let (host, cli, mut host_roster, _cli_roster, mut init, mut resp) = established_v2_pair();

        let mut fresh_init =
            V2SessionInitiator::new(&cli, host.host_id(), [0x66; 32], None, None).unwrap();
        assert_init_not_ready(&mut fresh_init, 1);

        let m1 = collect_wire(fresh_init.start(TEST_NOW_UNIX).unwrap());
        assert_init_not_ready(&mut fresh_init, 2);

        let mut fresh_resp = V2SessionResponder::new(&host).unwrap();
        assert_resp_not_ready(&mut fresh_resp, 1);

        fresh_resp
            .feed_bytes(&m1, TEST_NOW_UNIX, 2, &mut host_roster)
            .unwrap();
        assert_resp_not_ready(&mut fresh_resp, 3);

        let close_wire = collect_wire(
            init.seal_close(SessionCloseCode::NORMAL, "done", 50)
                .unwrap(),
        );
        resp.feed_bytes(&close_wire, TEST_NOW_UNIX, 51, &mut host_roster)
            .unwrap();

        assert_init_not_ready(&mut init, 52);
        assert_resp_not_ready(&mut resp, 52);
    }

    #[test]
    fn v2_session_initiator_revocation_crl_for_local_device_closes_session() {
        let (host, cli, _host_roster, mut cli_roster, mut init, mut resp) = established_v2_pair();
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: host.host_id().to_string(),
                seq: 1,
                revoked_devices: vec![cli.device_id()],
                revoked_nonces: vec![],
                ts: "2026-11-21T12:00:00Z".to_string(),
            },
            host.signing_key(),
        )
        .unwrap();
        let crl_wire = collect_wire(resp.seal_revocation(&crl, 50).unwrap());

        assert!(matches!(
            init.feed_bytes(&crl_wire, TEST_NOW_UNIX, 51, &mut cli_roster),
            Err(CoreError::PeerRevoked(_))
        ));
        assert!(init.is_closed());
        assert!(!init.is_established());
        assert!(matches!(init.seal_ping(1, 52), Err(CoreError::NotReady(_))));
        assert!(matches!(
            init.feed_bytes(&[], TEST_NOW_UNIX, 52, &mut cli_roster),
            Err(CoreError::SessionClosed { .. })
        ));
    }

    fn pake_wire(actions: &[V2PairAction]) -> Vec<u8> {
        let mut out = Vec::new();
        for action in actions {
            if let V2PairAction::WriteBytes(bytes) = action {
                out.extend_from_slice(bytes);
            }
        }
        out
    }

    fn split_msg2_with_recorded(
        recorded: bool,
    ) -> (
        V2PakePairInitiator,
        Vec<u8>,
        V2PakePairResponder,
        PairingManager,
    ) {
        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x41; 32]),
            SigningKeypair::from_seed([0x42; 32]),
        )
        .with_host_id("host-split");
        let cli = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x51; 32]),
            SigningKeypair::from_seed([0x52; 32]),
        );
        let params = PakeArgon2Params::for_testing_only();
        let mut mgr = PairingManager::new(crate::pairing::PairingConfig::default());
        let code = mgr
            .issue_code(crate::pairing::PairingCodeKind::Remote3Group, TEST_NOW_UNIX)
            .unwrap();
        let mut init = V2PakePairInitiator::new(&cli, "Cli", "cli", &code, None, params).unwrap();
        let mut resp = V2PakePairResponder::new(&host, PairingPathKind::Remote, params).unwrap();
        let m1 = pake_wire(&init.start().unwrap());

        assert!(resp.is_awaiting_pake_msg1());
        assert!(resp.parse_pake_msg1_header(&m1[..10]).unwrap().is_none());
        let work = resp
            .parse_pake_msg1_header(&m1[10..])
            .unwrap()
            .expect("complete msg1");
        assert!(!resp.is_awaiting_pake_msg1());
        assert_eq!(work.path(), PairingPathKind::Remote);

        let allowed = mgr.allowed_live_codes(work.path(), TEST_NOW_UNIX);
        let cache_ok = mgr.is_pake_msg1_allowed(work.salt(), work.candidate_mac(), TEST_NOW_UNIX);
        let matched = V2PakePairResponder::evaluate_pake_msg1(&work, &allowed, cache_ok).unwrap();
        assert!(matched.is_some());
        let committed =
            recorded && mgr.commit_pake_msg1(*work.salt(), *work.candidate_mac(), TEST_NOW_UNIX);
        let m2 = pake_wire(&resp.finish_pake_msg1(work, matched, committed).unwrap());
        (init, m2, resp, mgr)
    }

    #[test]
    fn sec05_split_msg1_api_completes_pairing_without_manager_during_argon2() {
        let (mut init, m2, mut resp, mut mgr) = split_msg2_with_recorded(true);
        let m3 = pake_wire(&init.feed_bytes(&m2).unwrap());
        let mut roster = Roster::new();
        let m4 = resp
            .feed_bytes(&m3, TEST_NOW_UNIX, &mut mgr, &mut roster)
            .unwrap();
        assert!(m4.iter().any(|a| matches!(
            a,
            V2PairAction::Completed(V2PairOutcome::ResponderPending { .. })
        )));
        let done = init.feed_bytes(&pake_wire(&m4)).unwrap();
        assert!(done.iter().any(|a| matches!(
            a,
            V2PairAction::Completed(V2PairOutcome::InitiatorPending { .. })
        )));
        assert_eq!(mgr.live_code_count(TEST_NOW_UNIX), 0);
    }

    #[test]
    fn sec05_split_msg1_api_unrecorded_match_emits_decoy_and_rejects_reuse() {
        let (mut init, m2, mut resp, _mgr) = split_msg2_with_recorded(false);
        assert_eq!(init.feed_bytes(&m2), Err(CoreError::PairingAuthFailed));
        let work_less = resp.finish_pake_msg1(
            V2PakeMsg1Work::from_body(
                &[0u8; MSG1_LEN + V2_PAKE_MSG1_PAYLOAD_LEN],
                PakeArgon2Params::for_testing_only(),
                PairingPathKind::Remote,
            )
            .unwrap(),
            None,
            false,
        );
        assert_eq!(
            work_less.err(),
            Some(CoreError::NotReady("v2 PAKE msg1 not pending"))
        );
    }

    #[test]
    fn priv03_pake_msg3_padding_roundtrip_buckets_and_rejects_tampering() {
        let mac = [7u8; 32];
        let small = pad_pake_msg3_payload(&mac, b"{}").unwrap();
        let medium = pad_pake_msg3_payload(&mac, &[b'x'; 5000]).unwrap();
        let large = pad_pake_msg3_payload(&mac, &[b'x'; 9000]).unwrap();
        assert_eq!(small.len(), 4096);
        assert_eq!(medium.len(), 8192);
        assert_eq!(large.len(), 16_384);
        let (got_mac, claim) = unpad_pake_msg3_payload(&small).unwrap();
        assert_eq!(got_mac, mac);
        assert_eq!(claim, b"{}");

        let mut bad_pad = small.clone();
        *bad_pad.last_mut().unwrap() = 1;
        assert_eq!(
            unpad_pake_msg3_payload(&bad_pad),
            Err(CoreError::PairingAuthFailed)
        );
        assert_eq!(
            unpad_pake_msg3_payload(&small[..100]),
            Err(CoreError::PairingAuthFailed)
        );
        let mut over_len = small;
        over_len[32..34].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(
            unpad_pake_msg3_payload(&over_len),
            Err(CoreError::PairingAuthFailed)
        );
    }

    #[test]
    fn priv03_pair_response_padding_uses_handshake_buckets_and_checks_membership() {
        let success = pad_v2_pair_response(&[b's'; 2800]).unwrap();
        let error = pad_v2_pair_response(br#"{"error":"revoked"}"#).unwrap();
        assert_eq!(success.len(), 4096);
        assert_eq!(error.len(), 4096);
        assert_eq!(
            unpad_v2_pair_response(&error).unwrap(),
            br#"{"error":"revoked"}"#
        );

        let off_bucket = pad_msg3_payload(b"{}").unwrap();
        assert_eq!(off_bucket.len(), 512);
        assert!(unpad_v2_pair_response(&off_bucket).is_err());
        assert!(unpad_msg3_payload(&[0u8; 700]).is_err());
        let mut dirty = error;
        *dirty.last_mut().unwrap() = 1;
        assert!(unpad_v2_pair_response(&dirty).is_err());
    }

    #[test]
    fn sec05_parse_msg1_rejects_calls_after_msg1_was_taken() {
        let (_init, _m2, mut resp, _mgr) = split_msg2_with_recorded(true);
        assert_eq!(
            resp.parse_pake_msg1_header(&[1, 2, 3]).err(),
            Some(CoreError::NotReady("v2 PAKE msg1 already parsed"))
        );
    }

    fn v2_claim(
        init: V2PakePairInitiator,
        host: &EndpointIdentity,
        mgr: &mut PairingManager,
        roster: &mut Roster,
    ) -> V2PairOutcome {
        v2_claim_burning(init, host, mgr, roster, None)
    }

    /// Runs a v2 PAKE exchange; `burn_before_msg3` burns that code after `msg1` authenticated it.
    fn v2_claim_burning(
        mut init: V2PakePairInitiator,
        host: &EndpointIdentity,
        mgr: &mut PairingManager,
        roster: &mut Roster,
        burn_before_msg3: Option<&str>,
    ) -> V2PairOutcome {
        let params = PakeArgon2Params::for_testing_only();
        let mut resp = V2PakePairResponder::new(host, PairingPathKind::Remote, params).unwrap();
        let mut to_resp = pake_wire(&init.start().unwrap());
        for _ in 0..4 {
            let acts = resp
                .feed_bytes(&to_resp, TEST_NOW_UNIX, mgr, roster)
                .unwrap();
            if let Some(outcome) = acts.iter().find_map(|a| match a {
                V2PairAction::Completed(o) => Some(o.clone()),
                _ => None,
            }) {
                return outcome;
            }
            to_resp = pake_wire(&init.feed_bytes(&pake_wire(&acts)).unwrap());
            if let Some(code) = burn_before_msg3.filter(|_| !to_resp.is_empty()) {
                mgr.burn_pake_code(code, PairingPathKind::Remote, TEST_NOW_UNIX)
                    .unwrap();
            }
        }
        panic!("responder never completed");
    }

    #[test]
    fn v2_pake_initiator_rejects_a_host_id_with_hash_or_over_the_length_bound() {
        use crate::pairing::{PairingCodeKind, PairingConfig};

        let dev = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0xA5; 32]),
            SigningKeypair::from_seed([0xA6; 32]),
        );
        let params = PakeArgon2Params::for_testing_only();
        for bad in ["studio#nas".to_string(), "h".repeat(257)] {
            let host = EndpointIdentity::from_keys(
                StaticKeypair::from_scalar([0x95; 32]),
                SigningKeypair::from_seed([0x96; 32]),
            )
            .with_host_id(bad.clone());
            let mut mgr = PairingManager::new(PairingConfig::default());
            let code = mgr
                .issue_code(PairingCodeKind::Remote3Group, TEST_NOW_UNIX)
                .unwrap();
            let mut roster = Roster::new();
            let mut init =
                V2PakePairInitiator::new(&dev, "Dev", "cli", &code, None, params).unwrap();
            let mut resp =
                V2PakePairResponder::new(&host, PairingPathKind::Remote, params).unwrap();
            let mut to_resp = pake_wire(&init.start().unwrap());
            let mut err = None;
            for _ in 0..4 {
                let Ok(acts) = resp.feed_bytes(&to_resp, TEST_NOW_UNIX, &mut mgr, &mut roster)
                else {
                    break;
                };
                match init.feed_bytes(&pake_wire(&acts)) {
                    Ok(next) => to_resp = pake_wire(&next),
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            assert_eq!(
                err,
                Some(CoreError::ProtocolViolation("invalid host_id in HostHello")),
                "{bad}"
            );
        }
    }

    #[test]
    fn v2_initiator_rejects_a_route_set_in_the_pair_response() {
        use crate::pairing::{PairingCodeKind, PairingConfig};
        use crate::wire::RouteSetField;

        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x93; 32]),
            SigningKeypair::from_seed([0x94; 32]),
        );
        let dev = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0xA3; 32]),
            SigningKeypair::from_seed([0xA4; 32]),
        );
        let params = PakeArgon2Params::for_testing_only();
        for injected in [
            RouteSetField::Encoded("AAAA".into()),
            RouteSetField::Malformed,
        ] {
            let mut roster = Roster::new();
            let mut mgr = PairingManager::new(PairingConfig::default());
            let code = mgr
                .issue_code(PairingCodeKind::Remote3Group, TEST_NOW_UNIX)
                .unwrap();
            let mut init =
                V2PakePairInitiator::new(&dev, "Dev", "cli", &code, None, params).unwrap();
            let mut resp = V2PakePairResponder::new(&host, PairingPathKind::Remote, params)
                .unwrap()
                .with_route_set_for_testing_only(injected.clone());
            let mut to_resp = pake_wire(&init.start().unwrap());
            let mut result = None;
            for _ in 0..4 {
                let acts = resp
                    .feed_bytes(&to_resp, TEST_NOW_UNIX, &mut mgr, &mut roster)
                    .unwrap();
                let done = acts.iter().any(|a| matches!(a, V2PairAction::Completed(_)));
                let fed = init.feed_bytes(&pake_wire(&acts));
                if done {
                    result = Some(fed.map(|_| ()));
                    break;
                }
                to_resp = pake_wire(&fed.unwrap());
            }
            assert_eq!(
                result.expect("exchange completed"),
                Err(CoreError::ProtocolViolation(
                    "unexpected v2 pair response fields"
                )),
                "{injected:?}"
            );
        }
    }

    #[test]
    fn v2_key_claim_binding_fails_closed() {
        use crate::pairing::{KeyClaimTamper, PairingCodeKind, PairingConfig};

        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x91; 32]),
            SigningKeypair::from_seed([0x92; 32]),
        )
        .with_host_id("host-key-claim");
        let dev = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0xA1; 32]),
            SigningKeypair::from_seed([0xA2; 32]),
        );
        let params = PakeArgon2Params::for_testing_only();
        let cases = [
            (KeyClaimTamper::WrongTranscript, "unauthorized", true),
            (KeyClaimTamper::WrongStatic, "unauthorized", true),
            (KeyClaimTamper::CorruptEd25519, "unauthorized", true),
            (KeyClaimTamper::CorruptMlDsa, "unauthorized", true),
            (KeyClaimTamper::OtherKey, "unauthorized", true),
            (KeyClaimTamper::MalformedKey, "protocol_error", true),
            (KeyClaimTamper::MalformedProof, "protocol_error", true),
            (KeyClaimTamper::KeyOnly, "protocol_error", false),
            (KeyClaimTamper::RouteSeq, "protocol_error", false),
        ];
        for (tamper, code_str, burns) in cases {
            let mut roster = Roster::new();
            roster
                .record_pending_pair(
                    *dev.static_key().public_bytes(),
                    None,
                    "Dev".into(),
                    "cli".into(),
                    "old".into(),
                )
                .unwrap();
            roster.confirm_peer(&dev.device_id(), Some("old")).unwrap();
            let before = serde_json::to_value(&roster).unwrap();

            let mut mgr = PairingManager::new(PairingConfig::default());
            let code = mgr
                .issue_code(PairingCodeKind::Remote3Group, TEST_NOW_UNIX)
                .unwrap();
            let init = V2PakePairInitiator::new(&dev, "Dev", "cli", &code, None, params)
                .unwrap()
                .with_key_claim_tamper_for_testing_only(tamper);
            assert_eq!(
                v2_claim(init, &host, &mut mgr, &mut roster),
                V2PairOutcome::Rejected {
                    error: code_str.to_string()
                },
                "{tamper:?}"
            );
            assert_eq!(serde_json::to_value(&roster).unwrap(), before, "{tamper:?}");
            let burned = mgr
                .burn_pake_code(&code, PairingPathKind::Remote, TEST_NOW_UNIX)
                .is_err();
            assert_eq!(burned, burns, "{tamper:?}");
        }
    }

    #[test]
    fn v2_key_claim_code_is_burned_before_proof_is_checked() {
        use crate::pairing::{KeyClaimTamper, PairingCodeKind, PairingConfig};

        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x91; 32]),
            SigningKeypair::from_seed([0x92; 32]),
        )
        .with_host_id("host-key-claim");
        let dev = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0xA1; 32]),
            SigningKeypair::from_seed([0xA2; 32]),
        );
        let params = PakeArgon2Params::for_testing_only();
        for tamper in [
            KeyClaimTamper::MalformedProof,
            KeyClaimTamper::MalformedKey,
            KeyClaimTamper::CorruptEd25519,
        ] {
            let mut roster = Roster::new();
            let mut mgr = PairingManager::new(PairingConfig::default());
            let code = mgr
                .issue_code(PairingCodeKind::Remote3Group, TEST_NOW_UNIX)
                .unwrap();
            let init = V2PakePairInitiator::new(&dev, "Dev", "cli", &code, None, params)
                .unwrap()
                .with_key_claim_tamper_for_testing_only(tamper);
            // PAKE authentication succeeded: a failed msg1 match would surface as an error from
            // `feed_bytes`, not as a pair response.
            assert_eq!(
                v2_claim_burning(init, &host, &mut mgr, &mut roster, Some(&code)),
                V2PairOutcome::Rejected {
                    error: "unauthorized".to_string()
                },
                "{tamper:?}"
            );
            assert!(roster.get(&dev.device_id()).is_none(), "{tamper:?}");
        }
    }

    #[test]
    fn old_initiator_new_responder_v2() {
        use crate::pairing::{KeyClaimTamper, PairingCodeKind, PairingConfig};

        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x91; 32]),
            SigningKeypair::from_seed([0x92; 32]),
        )
        .with_host_id("host-legacy-claim");
        let dev = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0xB1; 32]),
            SigningKeypair::from_seed([0xB2; 32]),
        );
        let mut mgr = PairingManager::new(PairingConfig::default());
        let code = mgr
            .issue_code(PairingCodeKind::Remote3Group, TEST_NOW_UNIX)
            .unwrap();
        let init = V2PakePairInitiator::new(
            &dev,
            "Dev",
            "cli",
            &code,
            None,
            PakeArgon2Params::for_testing_only(),
        )
        .unwrap()
        .with_key_claim_tamper_for_testing_only(KeyClaimTamper::Omit);
        let mut roster = Roster::new();
        assert!(matches!(
            v2_claim(init, &host, &mut mgr, &mut roster),
            V2PairOutcome::ResponderPending { .. }
        ));
        let entry = roster.get(&dev.device_id()).unwrap();
        assert_eq!(entry.state, PeerState::Pending);
        assert_eq!(entry.signing_pub, None);
    }

    fn split_msg2_with_tamper(
        tamper: Option<crate::pairing::KeyClaimTamper>,
        recorded: bool,
    ) -> (
        V2PakePairInitiator,
        Vec<u8>,
        V2PakePairResponder,
        PairingManager,
        String,
        String,
    ) {
        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x41; 32]),
            SigningKeypair::from_seed([0x42; 32]),
        )
        .with_host_id("host-split-msg3");
        let cli = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x51; 32]),
            SigningKeypair::from_seed([0x52; 32]),
        );
        let cli_id = cli.device_id();
        let params = PakeArgon2Params::for_testing_only();
        let mut mgr = PairingManager::new(crate::pairing::PairingConfig::default());
        let code = mgr
            .issue_code(crate::pairing::PairingCodeKind::Remote3Group, TEST_NOW_UNIX)
            .unwrap();
        let mut init = V2PakePairInitiator::new(&cli, "Cli", "cli", &code, None, params).unwrap();
        if let Some(t) = tamper {
            init = init.with_key_claim_tamper_for_testing_only(t);
        }
        let mut resp = V2PakePairResponder::new(&host, PairingPathKind::Remote, params).unwrap();
        let m1 = pake_wire(&init.start().unwrap());
        let work = resp
            .parse_pake_msg1_header(&m1)
            .unwrap()
            .expect("complete msg1");
        let allowed = mgr.allowed_live_codes(work.path(), TEST_NOW_UNIX);
        let cache_ok = mgr.is_pake_msg1_allowed(work.salt(), work.candidate_mac(), TEST_NOW_UNIX);
        let matched = V2PakePairResponder::evaluate_pake_msg1(&work, &allowed, cache_ok).unwrap();
        let committed =
            recorded && mgr.commit_pake_msg1(*work.salt(), *work.candidate_mac(), TEST_NOW_UNIX);
        let m2 = pake_wire(&resp.finish_pake_msg1(work, matched, committed).unwrap());
        (init, m2, resp, mgr, code, cli_id)
    }

    #[test]
    fn staged_pake_msg3_completes_happy_path() {
        let (mut init, m2, mut resp, mut mgr, _code, cli_id) = split_msg2_with_tamper(None, true);
        let m3 = pake_wire(&init.feed_bytes(&m2).unwrap());

        assert_eq!(
            resp.prepare_pake_msg3(&m3[..10]).unwrap(),
            V2PakeMsg3Stage::NeedMoreBytes
        );
        assert_eq!(
            resp.prepare_pake_msg3(&m3[10..]).unwrap(),
            V2PakeMsg3Stage::ReadyToBurn
        );
        resp.burn_pake_msg3_code(&mut mgr, TEST_NOW_UNIX).unwrap();
        assert_eq!(mgr.live_code_count(TEST_NOW_UNIX), 0);
        assert!(resp.verify_pake_msg3_claim().unwrap().is_none());

        let mut roster = Roster::new();
        let m4 = resp.commit_pake_msg3(&mut roster, TEST_NOW_UNIX).unwrap();
        assert!(m4.iter().any(|a| matches!(
            a,
            V2PairAction::Completed(V2PairOutcome::ResponderPending { .. })
        )));
        assert!(roster.get(&cli_id).is_some());
        let done = init.feed_bytes(&pake_wire(&m4)).unwrap();
        assert!(done.iter().any(|a| matches!(
            a,
            V2PairAction::Completed(V2PairOutcome::InitiatorPending { .. })
        )));
    }

    #[test]
    fn staged_pake_msg3_invalid_enroll_proof_burns_code_without_modifying_roster() {
        use crate::pairing::KeyClaimTamper;

        let (mut init, m2, mut resp, mut mgr, _code, cli_id) =
            split_msg2_with_tamper(Some(KeyClaimTamper::CorruptEd25519), true);
        let m3 = pake_wire(&init.feed_bytes(&m2).unwrap());

        assert_eq!(
            resp.prepare_pake_msg3(&m3).unwrap(),
            V2PakeMsg3Stage::ReadyToBurn
        );
        resp.burn_pake_msg3_code(&mut mgr, TEST_NOW_UNIX).unwrap();
        assert_eq!(mgr.live_code_count(TEST_NOW_UNIX), 0);

        let err_actions = resp
            .verify_pake_msg3_claim()
            .unwrap()
            .expect("invalid proof must produce error actions");
        assert!(err_actions.iter().any(|a| matches!(
            a,
            V2PairAction::Completed(V2PairOutcome::Rejected { error }) if error == "unauthorized"
        )));
        let mut roster = Roster::new();
        assert_eq!(
            resp.commit_pake_msg3(&mut roster, TEST_NOW_UNIX),
            Err(CoreError::NotReady("v2 PAKE msg3 claim not verified"))
        );
        assert!(roster.get(&cli_id).is_none());
    }

    #[test]
    fn staged_pake_msg3_already_burned_code_rejects_without_modifying_roster() {
        let (mut init, m2, mut resp, mut mgr, code, cli_id) = split_msg2_with_tamper(None, true);
        let m3 = pake_wire(&init.feed_bytes(&m2).unwrap());
        mgr.burn_pake_code(&code, PairingPathKind::Remote, TEST_NOW_UNIX)
            .unwrap();

        assert_eq!(
            resp.prepare_pake_msg3(&m3).unwrap(),
            V2PakeMsg3Stage::ReadyToBurn
        );
        resp.burn_pake_msg3_code(&mut mgr, TEST_NOW_UNIX).unwrap();
        let err_actions = resp
            .verify_pake_msg3_claim()
            .unwrap()
            .expect("burned code must produce error actions");
        assert!(err_actions.iter().any(|a| matches!(
            a,
            V2PairAction::Completed(V2PairOutcome::Rejected { error }) if error == "unauthorized"
        )));
        let roster = Roster::new();
        assert!(roster.get(&cli_id).is_none());
    }

    #[test]
    fn staged_pake_msg3_decoy_rejects_without_manager_or_roster() {
        let (_init, _m2, mut resp, _mgr) = split_msg2_with_recorded(false);
        let decoy_m3 = encode_frame(&[0u8; 64]).unwrap();
        assert_eq!(
            resp.prepare_pake_msg3(&decoy_m3),
            Err(CoreError::PairingAuthFailed)
        );
    }

    #[test]
    fn staged_pake_msg3_invalid_claim_syntax_skips_code_burn() {
        use crate::pairing::KeyClaimTamper;

        let (mut init, m2, mut resp, mgr, _code, _cli_id) =
            split_msg2_with_tamper(Some(KeyClaimTamper::KeyOnly), true);
        let m3 = pake_wire(&init.feed_bytes(&m2).unwrap());

        let V2PakeMsg3Stage::Actions(actions) = resp.prepare_pake_msg3(&m3).unwrap() else {
            panic!("expected protocol_error actions");
        };
        assert!(actions.iter().any(|a| matches!(
            a,
            V2PairAction::Completed(V2PairOutcome::Rejected { error }) if error == "protocol_error"
        )));
        assert_eq!(mgr.live_code_count(TEST_NOW_UNIX), 1);
    }

    #[test]
    fn staged_pake_msg3_out_of_order_calls_fail_closed() {
        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x41; 32]),
            SigningKeypair::from_seed([0x42; 32]),
        )
        .with_host_id("host-fresh-msg3");
        let mut fresh = V2PakePairResponder::new(
            &host,
            PairingPathKind::Remote,
            PakeArgon2Params::for_testing_only(),
        )
        .unwrap();
        assert!(matches!(
            fresh.prepare_pake_msg3(&[]),
            Err(CoreError::NotReady("v2 PAKE msg3 not expected"))
        ));

        let (_init, _m2, mut resp, mut mgr, _code, _cli_id) = split_msg2_with_tamper(None, true);
        assert_eq!(
            resp.burn_pake_msg3_code(&mut mgr, TEST_NOW_UNIX),
            Err(CoreError::NotReady("v2 PAKE msg3 not ready to burn"))
        );
        assert!(matches!(
            resp.prepare_pake_msg3(&[]),
            Err(CoreError::SessionClosed { .. })
        ));

        let (mut init, m2, mut resp, _mgr, _code, _cli_id) = split_msg2_with_tamper(None, true);
        let m3 = pake_wire(&init.feed_bytes(&m2).unwrap());
        assert_eq!(
            resp.prepare_pake_msg3(&m3).unwrap(),
            V2PakeMsg3Stage::ReadyToBurn
        );
        assert_eq!(
            resp.parse_pake_msg1_header(&[1, 2, 3]).err(),
            Some(CoreError::NotReady("v2 PAKE msg1 already parsed"))
        );
        assert_eq!(
            resp.prepare_pake_msg3(&[]),
            Err(CoreError::NotReady("v2 PAKE msg3 not expected"))
        );
        assert_eq!(
            resp.verify_pake_msg3_claim(),
            Err(CoreError::NotReady("v2 PAKE msg3 code not burned"))
        );

        let (mut init, m2, mut resp, mut mgr, _code, _cli_id) = split_msg2_with_tamper(None, true);
        let m3 = pake_wire(&init.feed_bytes(&m2).unwrap());
        assert_eq!(
            resp.prepare_pake_msg3(&m3).unwrap(),
            V2PakeMsg3Stage::ReadyToBurn
        );
        resp.burn_pake_msg3_code(&mut mgr, TEST_NOW_UNIX).unwrap();
        assert_eq!(
            resp.parse_pake_msg1_header(&[1, 2, 3]).err(),
            Some(CoreError::NotReady("v2 PAKE msg1 already parsed"))
        );
        assert_eq!(
            resp.prepare_pake_msg3(&[]),
            Err(CoreError::NotReady("v2 PAKE msg3 not expected"))
        );
        let mut roster = Roster::new();
        assert_eq!(
            resp.commit_pake_msg3(&mut roster, TEST_NOW_UNIX),
            Err(CoreError::NotReady("v2 PAKE msg3 claim not verified"))
        );

        let (mut init, m2, mut resp, mut mgr, _code, _cli_id) = split_msg2_with_tamper(None, true);
        let m3 = pake_wire(&init.feed_bytes(&m2).unwrap());
        assert_eq!(
            resp.prepare_pake_msg3(&m3).unwrap(),
            V2PakeMsg3Stage::ReadyToBurn
        );
        resp.burn_pake_msg3_code(&mut mgr, TEST_NOW_UNIX).unwrap();
        assert!(resp.verify_pake_msg3_claim().unwrap().is_none());
        assert_eq!(
            resp.parse_pake_msg1_header(&[1, 2, 3]).err(),
            Some(CoreError::NotReady("v2 PAKE msg1 already parsed"))
        );
        assert_eq!(
            resp.burn_pake_msg3_code(&mut mgr, TEST_NOW_UNIX),
            Err(CoreError::NotReady("v2 PAKE msg3 not ready to burn"))
        );
    }
}

#[cfg(test)]
mod refusal_classification_tests {
    use super::*;
    use crate::crypto::StaticKeypair;
    use std::cell::Cell;

    #[test]
    fn the_rendezvous_hmac_runs_even_for_a_malformed_payload() {
        let calls = Cell::new(0);
        let check = |valid, ok| {
            gated_rendezvous_check(valid, || {
                calls.set(calls.get() + 1);
                ok
            })
        };
        assert!(!check(false, true));
        assert!(!check(false, false));
        assert!(check(true, true));
        assert_eq!(calls.get(), 3, "the length gate never skips the HMAC");
    }

    fn client(roster: &mut Roster, seed: u8, secrets: bool) -> String {
        let static_pub = *StaticKeypair::from_scalar([seed; 32]).public_bytes();
        let id = device_id(&static_pub);
        roster
            .record_pending_pair(static_pub, None, "c".into(), "cli".into(), "s".into())
            .unwrap();
        if secrets {
            roster
                .set_peer_v2_secrets(&id, V2PeerSecrets::new([seed; 32], [seed; 32]))
                .unwrap();
        }
        id
    }

    #[test]
    fn classification_checks_every_slot_and_one_dummy_per_slotless_entry() {
        let mut roster = Roster::new();
        let active = client(&mut roster, 0x11, true);
        roster.confirm_peer(&active, Some("s")).unwrap();
        roster
            .add_rendezvous_alternate(&active, V2PeerSecrets::new([0x12; 32], [0x12; 32]))
            .unwrap();
        client(&mut roster, 0x13, false);
        let revoked = client(&mut roster, 0x14, true);
        roster.confirm_peer(&revoked, Some("s")).unwrap();
        roster.revoke_peer_at(&revoked, true, 1_000).unwrap();
        for refusals_on in [true, false] {
            let mut calls = 0;
            let verified = classify_msg1(&roster, refusals_on, 1_000, |_| {
                calls += 1;
                false
            });
            assert!(verified.is_empty());
            assert_eq!(calls, 4, "own + alternate, one dummy, one tombstone");
        }
    }
}

#[cfg(test)]
mod rendezvous_midstate_tests {
    use super::*;

    #[test]
    fn midstate_matches_compute_and_verify_rendezvous_mac() {
        let secrets = [
            [0x00u8; 32],
            [0xFFu8; 32],
            core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11)),
        ];
        let timestamps = [0u64, 1_795_564_800, u64::MAX];
        let preamble = [0x54, 0x44, 0x02, 0x01, 0x00, 0x00];
        let e_i_pub = [0x21u8; 32];
        let ekem_i_hash = [0x32u8; 32];
        let nonce = [0x43u8; 16];

        for secret in secrets {
            let midstate = RendezvousMacMidstate::new(&secret);
            for ts in timestamps {
                let expected =
                    compute_rendezvous_mac(&secret, &preamble, &e_i_pub, &ekem_i_hash, &nonce, ts);
                let input = RendezvousMacInput::new(&preamble, &e_i_pub, &ekem_i_hash, &nonce, ts);
                assert_eq!(midstate.compute_input(&input), expected);
                assert_eq!(
                    midstate.compute(&preamble, &e_i_pub, &ekem_i_hash, &nonce, ts),
                    expected
                );
                assert!(verify_rendezvous_mac(
                    &secret,
                    &preamble,
                    &e_i_pub,
                    &ekem_i_hash,
                    &nonce,
                    ts,
                    &expected
                ));
                assert!(midstate.verify_input(&input, &expected));
                assert!(midstate.verify(&preamble, &e_i_pub, &ekem_i_hash, &nonce, ts, &expected));

                let mut tampered = expected;
                tampered[0] ^= 0x01;
                assert!(!midstate.verify_input(&input, &tampered));
                assert!(!midstate.verify(&preamble, &e_i_pub, &ekem_i_hash, &nonce, ts, &tampered));
            }
        }
    }

    #[test]
    fn midstate_debug_is_redacted() {
        let secret = core::array::from_fn(|i| 0xA0u8.wrapping_add(i as u8));
        let midstate = RendezvousMacMidstate::new(&secret);
        let dbg = format!("{midstate:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&hex::encode(secret)));
    }
}

#[cfg(test)]
mod group_v2_candidate_tests {
    use super::*;
    use crate::crypto::{SigningKeypair, StaticKeypair};
    use crate::identity::EndpointIdentity;
    use crate::session::SessionMachine;

    fn make_identity(seed: u8) -> EndpointIdentity {
        let mut scalar = [seed; 32];
        scalar[31] = (scalar[31] & 0x7F) | 0x40;
        EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(scalar),
            SigningKeypair::from_seed([seed.wrapping_add(0x30); 32]),
        )
    }

    fn group_seq(tag: u8) -> GroupSeqV2 {
        GroupSeqV2 {
            group_id: format!("grp_{}", format!("{tag:02x}").repeat(8)),
            seq: 1,
            root_epoch: 1,
            crl_epoch: None,
            crl_seq: None,
        }
    }

    fn write_bytes_of(actions: Vec<V2SessionAction>) -> Vec<u8> {
        let mut out = Vec::new();
        for action in actions {
            if let V2SessionAction::WriteBytes(bytes) = action {
                out.extend_from_slice(&bytes);
            }
        }
        out
    }

    fn make_roster_for_host(host: &EndpointIdentity, secret: [u8; 32]) -> Roster {
        let mut roster = Roster::new();
        roster
            .insert_pinned_host(
                host.host_id().to_owned(),
                "hub".to_owned(),
                *host.static_key().public_bytes(),
                Some(host.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        roster
            .upgrade_peer_to_v2(host.host_id(), V2PeerSecrets::new(secret, [0x55; 32]))
            .unwrap();
        roster
    }

    #[test]
    fn edge_bootstrap_candidate_accepts_unrostered_peer() {
        let host = make_identity(1);
        let edge = make_identity(2);
        let secret = [0x42u8; 32];
        let now = 1_795_564_800;

        let mut init_roster = make_roster_for_host(&host, secret);
        let mut resp_roster = Roster::new();
        let mut init = V2SessionInitiator::new(&edge, host.host_id(), secret, None, None)
            .unwrap()
            .with_groups_v2(group_seq(0x11), None)
            .unwrap();
        let cand = V2GroupMsg1Candidate::from_secret(secret, None);
        assert!(format!("{cand:?}").contains("<redacted>"));
        let mut resp = V2SessionResponder::new(&host)
            .unwrap()
            .with_group_v2_candidates(vec![cand]);

        let m1 = write_bytes_of(init.start(now).unwrap());
        let m2 = write_bytes_of(resp.feed_bytes(&m1, now, 0, &mut resp_roster).unwrap());
        let m3 = write_bytes_of(init.feed_bytes(&m2, now, 0, &mut init_roster).unwrap());
        let actions = resp.feed_bytes(&m3, now, 0, &mut resp_roster).unwrap();

        assert!(matches!(
            actions.as_slice(),
            [V2SessionAction::Established { .. }]
        ));
        assert!(resp.is_established());
        assert!(resp.matched_via_group_v2());
        assert_eq!(resp.matched_group_v2_index(), Some(0));
        assert_eq!(resp.peer_device_id(), Some(edge.device_id().as_str()));
        assert!(resp.supports_group_v2());
        assert_eq!(resp.peer_group_v2(), Some(true));
        assert_eq!(resp.peer_groups_v2().map(<[GroupSeqV2]>::len), Some(1));
        assert!(resp.exported_v2_secrets().is_some());
        let state = resp.take_group_v2_state();
        assert!(state.supports_group_v2());
        assert_eq!(
            state.bound_group_id(),
            Some(group_seq(0x11).group_id.as_str())
        );
    }

    #[test]
    fn edge_cache_candidate_checks_expected_static_pub() {
        let host = make_identity(3);
        let edge = make_identity(4);
        let other = make_identity(5);
        let secret = [0x61u8; 32];
        let now = 1_795_564_800;

        let mut init_roster = make_roster_for_host(&host, secret);
        let mut resp_roster = Roster::new();
        let mut init = V2SessionInitiator::new(&edge, host.host_id(), secret, None, None)
            .unwrap()
            .with_groups_v2(group_seq(0x22), None)
            .unwrap();
        let mut resp = V2SessionResponder::new(&host)
            .unwrap()
            .with_group_v2_candidates(vec![V2GroupMsg1Candidate::from_secret(
                secret,
                Some(*edge.static_key().public_bytes()),
            )]);
        let m1 = write_bytes_of(init.start(now).unwrap());
        let m2 = write_bytes_of(resp.feed_bytes(&m1, now, 0, &mut resp_roster).unwrap());
        let m3 = write_bytes_of(init.feed_bytes(&m2, now, 0, &mut init_roster).unwrap());
        resp.feed_bytes(&m3, now, 0, &mut resp_roster).unwrap();
        assert!(resp.is_established());
        assert!(resp.matched_via_group_v2());
        assert_eq!(resp.matched_group_v2_index(), Some(0));

        let mut init_roster2 = make_roster_for_host(&host, secret);
        let mut resp_roster2 = Roster::new();
        let mut init2 = V2SessionInitiator::new(&other, host.host_id(), secret, None, None)
            .unwrap()
            .with_groups_v2(group_seq(0x22), None)
            .unwrap();
        let mut resp2 = V2SessionResponder::new(&host)
            .unwrap()
            .with_group_v2_candidates(vec![V2GroupMsg1Candidate::from_secret(
                secret,
                Some(*edge.static_key().public_bytes()),
            )]);
        let m1 = write_bytes_of(init2.start(now).unwrap());
        let m2 = write_bytes_of(resp2.feed_bytes(&m1, now, 0, &mut resp_roster2).unwrap());
        let m3 = write_bytes_of(init2.feed_bytes(&m2, now, 0, &mut init_roster2).unwrap());
        let err = resp2
            .feed_bytes(&m3, now, 0, &mut resp_roster2)
            .unwrap_err();
        assert!(matches!(err, CoreError::HostKeyUnverified));
    }

    #[test]
    fn group_v2_candidate_rejects_missing_groups_v2_hello() {
        let host = make_identity(6);
        let peer = make_identity(7);
        let secret = [0x77u8; 32];
        let now = 1_795_564_800;

        let mut init_roster = make_roster_for_host(&host, secret);
        let mut resp_roster = Roster::new();
        let mut init = V2SessionInitiator::new(&peer, host.host_id(), secret, None, None).unwrap();
        let mut resp = V2SessionResponder::new(&host)
            .unwrap()
            .with_group_v2_candidates(vec![V2GroupMsg1Candidate::from_secret(
                secret,
                Some(*peer.static_key().public_bytes()),
            )]);

        let m1 = write_bytes_of(init.start(now).unwrap());
        let m2 = write_bytes_of(resp.feed_bytes(&m1, now, 0, &mut resp_roster).unwrap());
        let m3 = write_bytes_of(init.feed_bytes(&m2, now, 0, &mut init_roster).unwrap());
        let err = resp.feed_bytes(&m3, now, 0, &mut resp_roster).unwrap_err();
        assert!(matches!(err, CoreError::GroupUnauthorized(_)));
    }

    #[test]
    fn groups_v2_msg3_suppresses_authenticated_refusal_on_v1_and_v2() {
        let host = make_identity(8);
        let peer = make_identity(9);
        let secret = [0x88u8; 32];
        let now = 1_795_564_800;

        // Wire v2: peer active at msg1, revoked before msg3, groups_v2 set -> silent refusal.
        let mut init_roster = make_roster_for_host(&host, secret);
        let mut resp_roster = Roster::new();
        resp_roster
            .insert_pinned_host(
                peer.device_id(),
                "peer".to_owned(),
                *peer.static_key().public_bytes(),
                Some(peer.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        resp_roster
            .upgrade_peer_to_v2(&peer.device_id(), V2PeerSecrets::new(secret, [0x99; 32]))
            .unwrap();
        let mut init = V2SessionInitiator::new(&peer, host.host_id(), secret, None, None)
            .unwrap()
            .with_groups_v2(group_seq(0x33), None)
            .unwrap();
        let mut resp = V2SessionResponder::new_with_refusal(&host, RefusalMode::Enabled).unwrap();
        let mut replay = RendezvousReplayCache::new();
        let mut ref_replay = crate::v2::RefusalReplayCache::new();
        let mut ref_lim = crate::RefusalLimiter::new();
        let m1 = write_bytes_of(init.start(now).unwrap());
        let m2 = write_bytes_of(
            resp.feed_bytes_with_caches(
                &m1,
                now,
                0,
                &mut resp_roster,
                &mut replay,
                V2RefusalCaches {
                    replay: &mut ref_replay,
                    limiter: &mut ref_lim,
                },
            )
            .unwrap(),
        );
        resp_roster
            .revoke_peer_at(&peer.device_id(), true, now)
            .unwrap();
        let m3 = write_bytes_of(init.feed_bytes(&m2, now, 0, &mut init_roster).unwrap());
        let err = resp
            .feed_bytes_with_caches(
                &m3,
                now,
                0,
                &mut resp_roster,
                &mut replay,
                V2RefusalCaches {
                    replay: &mut ref_replay,
                    limiter: &mut ref_lim,
                },
            )
            .unwrap_err();
        assert!(matches!(err, CoreError::PeerRevoked(_)));

        // Wire v1: revoked peer with groups_v2 set -> silent refusal (no 0x07 CLOSE emitted).
        let mut v1_init_roster = Roster::new();
        v1_init_roster
            .insert_pinned_host(
                host.host_id().to_owned(),
                "hub".to_owned(),
                *host.static_key().public_bytes(),
                Some(host.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        let mut v1_resp_roster = Roster::new();
        v1_resp_roster
            .insert_pinned_host(
                peer.device_id(),
                "peer".to_owned(),
                *peer.static_key().public_bytes(),
                Some(peer.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )
            .unwrap();
        v1_resp_roster
            .revoke_peer_at(&peer.device_id(), true, now)
            .unwrap();
        let mut v1_init = SessionMachine::new_initiator(&peer, host.host_id(), None, None, None)
            .unwrap()
            .with_groups_v2(group_seq(0x33), None)
            .unwrap();
        let mut v1_resp =
            SessionMachine::new_responder_with_refusal(&host, None, RefusalMode::Enabled).unwrap();
        let mut v1_lim = crate::RefusalLimiter::new();
        let collect_v1 = |actions: Vec<crate::session::SessionAction>| -> Vec<u8> {
            let mut out = Vec::new();
            for a in actions {
                if let crate::session::SessionAction::WriteBytes(b) = a {
                    out.extend_from_slice(&b);
                }
            }
            out
        };
        let m1 = collect_v1(v1_init.start().unwrap());
        let m2 = collect_v1(
            v1_resp
                .feed_bytes_with_limiter(&m1, now, 0, &mut v1_resp_roster, &mut v1_lim)
                .unwrap(),
        );
        let m3 = collect_v1(
            v1_init
                .feed_bytes(&m2, now, 0, &mut v1_init_roster)
                .unwrap(),
        );
        let err = v1_resp
            .feed_bytes_with_limiter(&m3, now, 0, &mut v1_resp_roster, &mut v1_lim)
            .unwrap_err();
        assert!(matches!(err, CoreError::PeerRevoked(_)));
    }

    #[test]
    fn v2_pair_responder_records_paired_at() {
        use crate::pairing::{PairingCodeKind, PairingConfig, PairingManager, PairingPathKind};

        let host = EndpointIdentity::generate().unwrap();
        let dev = EndpointIdentity::generate().unwrap();
        let mut mgr = PairingManager::new(PairingConfig::default());
        let now = 1_700_000_456;
        let code = mgr.issue_code(PairingCodeKind::Lan2Group, now).unwrap();
        let mut roster = Roster::new();
        let params = PakeArgon2Params::for_testing_only();
        let mut init = V2PakePairInitiator::new(&dev, "Dev", "cli", &code, None, params).unwrap();
        let mut resp = V2PakePairResponder::new(&host, PairingPathKind::Lan, params).unwrap();
        let m1 = init
            .start()
            .unwrap()
            .into_iter()
            .find_map(|a| match a {
                V2PairAction::WriteBytes(b) => Some(b),
                _ => None,
            })
            .unwrap();
        let m2 = resp
            .feed_bytes(&m1, now, &mut mgr, &mut roster)
            .unwrap()
            .into_iter()
            .find_map(|a| match a {
                V2PairAction::WriteBytes(b) => Some(b),
                _ => None,
            })
            .unwrap();
        let m3 = init
            .feed_bytes(&m2)
            .unwrap()
            .into_iter()
            .find_map(|a| match a {
                V2PairAction::WriteBytes(b) => Some(b),
                _ => None,
            })
            .unwrap();
        resp.feed_bytes(&m3, now, &mut mgr, &mut roster).unwrap();
        assert_eq!(roster.get(&dev.device_id()).unwrap().paired_at, Some(now));
    }
}
