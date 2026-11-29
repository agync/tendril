//! Meeting mailboxes: a shared pairing code and a relay host derive the same
//! per-epoch relay mailbox on both sides (`spec/pairing-v1.md` Section 8).
//!
//! This module holds the derivation, the epoch arithmetic and [`MeetingBook`], the host state
//! machine. It does no I/O and reads no clock: every time is a Unix-seconds argument. Only
//! [`MeetingBook::open`] draws randomness, for the code and the meeting id.

use core::fmt;
use core::net::Ipv6Addr;
use core::ops::RangeInclusive;

use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::crypto::random_bytes;
use crate::crypto::{
    ARGON2_KEY_LEN, CODE_ALPHABET, b64url_encode, hkdf_sha256_32, is_valid_ed25519_public_key,
    normalize_code,
};
use crate::error::CoreError;
use crate::identity::EndpointIdentity;
use crate::pairing::{PairingCodeKind, PairingConfig, PairingManager, PairingPathKind};
use crate::relay_auth::{RelayAuthRole, RelayTicket, mint_relay_ticket};
use crate::roster::Roster;
use crate::v2::{
    PAKE_ARGON2_MEMORY_KIB, PAKE_ARGON2_PARALLELISM, PAKE_ARGON2_TIME, PakeArgon2Params, PakeKeys,
    V2PairAction, V2PairOutcome, V2PakeMsg1Work, V2PakePairResponder, canonical_relay_host,
};

/// Length of one meeting epoch in seconds.
pub const MEETING_EPOCH_SECS: u64 = 900;

/// Clock disagreement, in seconds, that a meeting registration span covers.
pub const MEETING_SKEW_COVER_SECS: u64 = 120;

/// Longest lifetime of a meeting code in seconds.
pub const MAX_MEETING_CODE_TTL_SECS: u64 = 900;

/// Most epochs a single meeting code registers.
pub const MAX_MEETING_EPOCHS: usize = 3;

/// Most meetings a host keeps registered at once.
pub const MAX_LIVE_MEETING_CODES: usize = 4;

/// Domain prefix of the meeting salt hash (24 bytes, NUL-terminated).
pub const MEETING_SALT_DOMAIN: &[u8] = b"tendril-meeting-salt-v1\0";

/// HKDF `info` for the meeting mailbox Ed25519 seed (26 bytes, no NUL).
pub const MEETING_ED25519_INFO: &[u8] = b"tendril-meeting-v1-ed25519";

/// The only preamble a meeting listener accepts: `TND`, version 2, `pair`, `FLAG_PAKE_PAIR`.
pub const MEETING_PREAMBLE: [u8; 6] = [0x54, 0x4E, 0x44, 0x02, 0x02, 0x01];

/// Hostile streams a meeting tolerates before it fails: an unmatched `msg1`, a bad preamble, a
/// stream that closes early and one that fails after a match. A pairing and an Argon2id permit
/// timeout cost nothing.
pub const MEETING_DECOY_CAP: u32 = 8;

/// Default per-issuer live registration quota a host mirrors.
pub const DEFAULT_MEETING_ISSUER_LIVE_QUOTA: usize = 12;

/// Default per-issuer admissions per [`MEETING_ISSUER_WINDOW_SECS`] a host mirrors.
pub const DEFAULT_MEETING_ISSUER_WINDOW_ADMITS: usize = 16;

/// Rolling window of the per-issuer admission limit in seconds.
pub const MEETING_ISSUER_WINDOW_SECS: u64 = 900;

/// Longest a relay bridges one meeting stream, in seconds.
pub const MEETING_STREAM_MAX_SECS: u64 = 60;

/// Most payload bytes a relay forwards on one meeting stream.
pub const MEETING_STREAM_MAX_BYTES: u64 = 262_144;

/// Default relay cap on the lifetime of a delegated meeting ticket, in seconds.
pub const DEFAULT_MAX_MEETING_TTL_SECS: u64 = 1_200;

const MAX_MEETING_TICKET_SECS: u64 = MAX_MEETING_CODE_TTL_SECS + 2 * MEETING_SKEW_COVER_SECS;
const MEETING_SALT_LEN: usize = 16;

/// Relay host in the canonical form that enters the meeting salt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeetingRelayHost(String);

impl MeetingRelayHost {
    /// Canonicalizes a bare relay host with [`canonical_relay_host`].
    ///
    /// An IPv6 literal MUST be given in bracket form and is returned compressed and lowercase:
    /// an unbracketed literal is refused, so one host never has two spellings. An
    /// internationalized name is accepted only as its A-labels (`xn--...`): a U-label
    /// (non-ASCII) is refused. A port, scheme, path or userinfo is refused.
    pub fn new(host: &str) -> Result<Self, CoreError> {
        let invalid = || CoreError::InvalidPairingUri("invalid relay host".to_string());
        let canonical = canonical_relay_host(host).map_err(|_| invalid())?;
        if canonical.parse::<Ipv6Addr>().is_ok() {
            return Err(invalid());
        }
        Ok(Self(canonical))
    }

    /// Takes the host the relay provider verifies `challenge.host` against.
    ///
    /// A non-empty `expected_host` wins and follows the bare-host rules of [`Self::new`]. An
    /// empty `expected_host` counts as `None`. Otherwise the host component of a `ws://` or
    /// `wss://` `url` without userinfo is used, in its A-label form (WHATWG host parsing, UTS #46
    /// non-transitional). The port, path and query never enter the salt.
    pub fn from_relay_url(url: &str, expected_host: Option<&str>) -> Result<Self, CoreError> {
        if let Some(host) = expected_host.filter(|host| !host.is_empty()) {
            return Self::new(host);
        }
        let invalid = || CoreError::InvalidPairingUri("invalid relay url".to_string());
        let authority_start = ["ws://", "wss://"]
            .iter()
            .find(|prefix| {
                url.get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            })
            .map(|prefix| prefix.len())
            .ok_or_else(invalid)?;
        if url[authority_start..].starts_with(['/', '\\']) {
            return Err(invalid());
        }
        let parsed = Url::parse(url).map_err(|_| invalid())?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(invalid());
        }
        Self::new(parsed.host_str().ok_or_else(invalid)?)
    }

    /// Returns the canonical host.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A typed `Remote3Group` code whose characters are all in the issuance alphabet.
///
/// It is not `Clone`, its `Debug` output is redacted and its text is zeroized on drop. Meeting
/// entry points take it by value, so a caller cannot reuse a code it has already spent.
///
/// ```compile_fail,E0599
/// use tendril_core::meeting::MeetingCode;
/// let code = MeetingCode::parse_typed("TND-4F9K-22XQ-8N3P").unwrap();
/// let _again = code.clone();
/// ```
pub struct MeetingCode(Zeroizing<String>);

impl MeetingCode {
    /// Validates a typed code.
    ///
    /// The code must classify as `Remote3Group` (`spec/pairing-v1.md` Section 6.3) and all twelve
    /// group characters must come from the 31-character issuance alphabet. Anything else is
    /// [`CoreError::PairingCodeInvalid`] before any key derivation.
    pub fn parse_typed(code: &str) -> Result<Self, CoreError> {
        if PairingCodeKind::from_code(code)? != PairingCodeKind::Remote3Group {
            return Err(CoreError::PairingCodeInvalid);
        }
        let in_alphabet = code
            .split('-')
            .skip(1)
            .flat_map(str::bytes)
            .all(|b| CODE_ALPHABET.contains(&b));
        if !in_alphabet {
            return Err(CoreError::PairingCodeInvalid);
        }
        Ok(Self(Zeroizing::new(code.to_owned())))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for MeetingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MeetingCode(<redacted>)")
    }
}

/// The relay mailbox identity of one meeting epoch.
///
/// The seed stays private and is zeroized on drop. Only the host side ever builds a
/// [`SigningKey`] from it, and bindings never receive it.
pub struct MeetingMailbox {
    pub epoch: u64,
    pub mailbox_pub: [u8; 32],
    seed: Zeroizing<[u8; 32]>,
}

impl MeetingMailbox {
    /// Builds the Ed25519 key that signs `register` and `accept` for this mailbox.
    #[must_use]
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed)
    }

    fn duplicate(&self) -> Self {
        Self {
            epoch: self.epoch,
            mailbox_pub: self.mailbox_pub,
            seed: self.seed.clone(),
        }
    }
}

impl fmt::Debug for MeetingMailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeetingMailbox")
            .field("epoch", &self.epoch)
            .field("mailbox_pub", &hex::encode(self.mailbox_pub))
            .field("seed", &"<redacted>")
            .finish()
    }
}

/// Returns the epoch that contains `unix_secs`.
#[must_use]
pub const fn meeting_epoch(unix_secs: u64) -> u64 {
    unix_secs / MEETING_EPOCH_SECS
}

/// Computes `SHA-256("tendril-meeting-salt-v1\0" || host || uint64_be(epoch))[..16]`.
#[must_use]
pub fn meeting_salt(host: &MeetingRelayHost, epoch: u64) -> [u8; MEETING_SALT_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(MEETING_SALT_DOMAIN);
    hasher.update(host.as_str().as_bytes());
    hasher.update(epoch.to_be_bytes());
    let digest = hasher.finalize();
    let mut salt = [0u8; MEETING_SALT_LEN];
    salt.copy_from_slice(&digest[..MEETING_SALT_LEN]);
    salt
}

fn argon2id_meeting_key(
    code: &MeetingCode,
    salt: &[u8; MEETING_SALT_LEN],
) -> Result<Zeroizing<[u8; ARGON2_KEY_LEN]>, CoreError> {
    let params = Params::new(
        PAKE_ARGON2_MEMORY_KIB,
        PAKE_ARGON2_TIME,
        PAKE_ARGON2_PARALLELISM,
        Some(ARGON2_KEY_LEN),
    )
    .map_err(|err| CoreError::Argon2(err.to_string()))?;
    let normalized = Zeroizing::new(normalize_code(&code.0));
    let mut key = Zeroizing::new([0u8; ARGON2_KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(normalized.as_bytes(), salt, &mut *key)
        .map_err(|err| CoreError::Argon2(err.to_string()))?;
    Ok(key)
}

/// Derives `meeting_key(E)`, the Argon2id intermediate of [`derive_meeting_mailbox`].
///
/// This exists only so conformance vectors can pin and replay the intermediate, so it is built
/// only for tests and with the `test-utils` feature. It returns a secret derived from the code.
/// Production code uses [`derive_meeting_mailbox`], and no FFI or language binding may expose
/// this function.
#[doc(hidden)]
#[cfg(any(test, feature = "test-utils"))]
pub fn meeting_key_for_vectors(
    code: &MeetingCode,
    host: &MeetingRelayHost,
    epoch: u64,
) -> Result<Zeroizing<[u8; ARGON2_KEY_LEN]>, CoreError> {
    argon2id_meeting_key(code, &meeting_salt(host, epoch))
}

/// Derives the relay mailbox of `epoch` from `code` and `host`.
///
/// Fails with [`CoreError::ProtocolViolation`] when the derived public key is not a valid Ed25519
/// verifying key.
pub fn derive_meeting_mailbox(
    code: &MeetingCode,
    host: &MeetingRelayHost,
    epoch: u64,
) -> Result<MeetingMailbox, CoreError> {
    let salt = meeting_salt(host, epoch);
    let key = argon2id_meeting_key(code, &salt)?;
    let seed = hkdf_sha256_32(&*key, &salt, MEETING_ED25519_INFO);
    let mailbox_pub = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    if !is_valid_ed25519_public_key(&mailbox_pub) {
        return Err(CoreError::ProtocolViolation(
            "derived meeting mailbox key is invalid",
        ));
    }
    Ok(MeetingMailbox {
        epoch,
        mailbox_pub,
        seed,
    })
}

/// Returns the mailbox public key of `epoch` for a typed `code` and a bare relay host.
///
/// It validates `code` like [`MeetingCode::parse_typed`] and the host like
/// [`MeetingRelayHost::new`]. No secret leaves this function.
pub fn meeting_mailbox_pub_for_host(
    code: &str,
    relay_host: &str,
    epoch: u64,
) -> Result<[u8; 32], CoreError> {
    let code = MeetingCode::parse_typed(code)?;
    let host = MeetingRelayHost::new(relay_host)?;
    Ok(derive_meeting_mailbox(&code, &host, epoch)?.mailbox_pub)
}

/// Returns the mailbox public key of `epoch` for a typed `code` and a `ws://` or `wss://` relay
/// URL, using the host of the URL as [`MeetingRelayHost::from_relay_url`] reads it.
pub fn meeting_mailbox_pub_for_url(
    code: &str,
    relay_url: &str,
    epoch: u64,
) -> Result<[u8; 32], CoreError> {
    let code = MeetingCode::parse_typed(code)?;
    let host = MeetingRelayHost::from_relay_url(relay_url, None)?;
    Ok(derive_meeting_mailbox(&code, &host, epoch)?.mailbox_pub)
}

/// Epochs a host registers for a code issued at `issued_at` and expiring at `expires_at`.
///
/// The span runs from the epoch of `issued_at - 120 s` (saturating at zero) to the epoch of
/// `expires_at + 120 s`. A lifetime of zero or above 900 s is refused.
pub fn meeting_registration_epochs(
    issued_at: u64,
    expires_at: u64,
) -> Result<RangeInclusive<u64>, CoreError> {
    let ttl = expires_at
        .checked_sub(issued_at)
        .filter(|ttl| *ttl > 0)
        .ok_or(CoreError::ProtocolViolation(
            "meeting code ttl must be within 1..=900 s",
        ))?;
    if ttl > MAX_MEETING_CODE_TTL_SECS {
        return Err(CoreError::ProtocolViolation("meeting code ttl above 900 s"));
    }
    let last_instant =
        expires_at
            .checked_add(MEETING_SKEW_COVER_SECS)
            .ok_or(CoreError::ProtocolViolation(
                "meeting code expiry overflows the epoch range",
            ))?;
    Ok(
        meeting_epoch(issued_at.saturating_sub(MEETING_SKEW_COVER_SECS))
            ..=meeting_epoch(last_instant),
    )
}

/// Returns `(not_before, not_after)` of the ticket for `epoch`.
///
/// `not_before` is `issued_at - 120` (saturating at zero) and `not_after` is
/// `max(min(expires_at, (epoch + 1) * 900), issued_at) + 120`. The `max` keeps the first epoch of
/// a span, which can end before `issued_at`, valid for at least 120 s after `issued_at`. With
/// the relay's 30 s ticket skew, the ticket is admitted for any relay clock within 120 s of the
/// host's, at host times in `issued_at ..= max(issued_at, min(expires_at, epoch_end))`. That
/// does not extend to the `close_at` grace after `epoch_end`. The early `not_before` is safe
/// because the mailbox key derives from the code, which did not exist before `issued_at`.
#[must_use]
pub fn meeting_ticket_window(issued_at: u64, expires_at: u64, epoch: u64) -> (u64, u64) {
    let epoch_end = epoch.saturating_add(1).saturating_mul(MEETING_EPOCH_SECS);
    (
        issued_at.saturating_sub(MEETING_SKEW_COVER_SECS),
        expires_at
            .min(epoch_end)
            .max(issued_at)
            .saturating_add(MEETING_SKEW_COVER_SECS),
    )
}

/// Returns when the host closes the registration of `epoch`:
/// `min(expires_at, (epoch + 1) * 900 + 120)`.
#[must_use]
pub fn meeting_close_at(expires_at: u64, epoch: u64) -> u64 {
    let epoch_end = epoch.saturating_add(1).saturating_mul(MEETING_EPOCH_SECS);
    expires_at.min(epoch_end.saturating_add(MEETING_SKEW_COVER_SECS))
}

/// The epochs a client dials, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeetingDialPlan {
    pub first: u64,
    /// Dialed only after relay error `offline` on `first`. `None` at epoch zero.
    pub second: Option<u64>,
}

/// Orders the client dials at `now_unix`.
///
/// The first dial is the current epoch. The second is the previous epoch in the first half of the
/// current one and the next epoch in the second half.
#[must_use]
pub const fn meeting_dial_plan(now_unix: u64) -> MeetingDialPlan {
    let first = meeting_epoch(now_unix);
    let second = if now_unix % MEETING_EPOCH_SECS < MEETING_EPOCH_SECS / 2 {
        first.checked_sub(1)
    } else {
        first.checked_add(1)
    };
    MeetingDialPlan { first, second }
}

/// Mints the `register` ticket of one meeting epoch, targeting `mailbox_pub`.
///
/// The window must be non-empty and at most `900 + 2 * 120` seconds long.
pub fn mint_meeting_ticket(
    issuer: &SigningKey,
    host: &MeetingRelayHost,
    mailbox_pub: &[u8; 32],
    not_before: u64,
    not_after: u64,
) -> Result<RelayTicket, CoreError> {
    if !is_valid_ed25519_public_key(mailbox_pub) {
        return Err(CoreError::ProtocolViolation("invalid meeting mailbox key"));
    }
    let ttl = not_after
        .checked_sub(not_before)
        .filter(|ttl| (1..=MAX_MEETING_TICKET_SECS).contains(ttl))
        .ok_or(CoreError::ProtocolViolation(
            "meeting ticket window must be within 1..=1140 s",
        ))?;
    mint_relay_ticket(
        issuer,
        host.as_str(),
        RelayAuthRole::Register,
        &b64url_encode(mailbox_pub),
        not_before,
        ttl,
    )
}

/// Identifies one meeting held by a [`MeetingBook`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MeetingId(pub [u8; 16]);

impl fmt::Display for MeetingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Policy of a [`MeetingBook`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeetingHostConfig {
    /// Lifetime of each meeting code, `1..=900` s.
    pub code_ttl_secs: u64,
    /// Registrations a host holds open at once, mirroring the relay's per-issuer live quota.
    pub live_quota: usize,
    /// Admissions the host expects per [`MEETING_ISSUER_WINDOW_SECS`], mirroring the relay.
    pub window_admits: usize,
    /// Decoy streams a meeting tolerates before it fails.
    pub decoy_cap: u32,
}

impl MeetingHostConfig {
    /// Refuses a configuration no meeting can run under: a decoy cap of zero would fail every
    /// meeting before its first stream. [`MeetingBook::open`] checks it, and `code_ttl_secs` is
    /// checked against `1..=900` there too.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.decoy_cap == 0 {
            return Err(CoreError::ProtocolViolation(
                "meeting decoy cap must be at least 1",
            ));
        }
        Ok(())
    }
}

impl Default for MeetingHostConfig {
    fn default() -> Self {
        Self {
            code_ttl_secs: MAX_MEETING_CODE_TTL_SECS,
            live_quota: DEFAULT_MEETING_ISSUER_LIVE_QUOTA,
            window_admits: DEFAULT_MEETING_ISSUER_WINDOW_ADMITS,
            decoy_cap: MEETING_DECOY_CAP,
        }
    }
}

/// Why a meeting ended or never started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeetingFailure {
    /// The relay refused the delegated ticket: it lacks the feature or does not allowlist the issuer.
    RelayUnsupported,
    /// The relay's per-issuer quota, or the host's mirror of it, has no room.
    QuotaExhausted,
    /// The relay has no room for another mailbox.
    RelayFull,
    /// The relay or its transport failed: an unexpected relay error, a dropped first
    /// registration, or a registration that never completed.
    RelayError,
    /// The relay needs no admission for `register` and the caller required one.
    AdmissionRequired,
    /// Another registration displaced a live one while the code was still open.
    Displaced,
    /// Too many hostile streams reached the meeting.
    DecoyCap,
    /// A match burned the code but recorded no peer, so the meeting can never pair.
    CodeSpent,
}

macro_rules! meeting_failure_names {
    ($($variant:ident => $reason:literal),+ $(,)?) => {
        impl MeetingFailure {
            /// Stable machine code (`CoreError::code`): the reason with a `meeting_` prefix.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$variant => concat!("meeting_", $reason),)+
                }
            }

            /// Short reason name that event reports carry (the code without the `meeting_`
            /// prefix).
            #[must_use]
            pub const fn reason(self) -> &'static str {
                match self {
                    $(Self::$variant => $reason,)+
                }
            }
        }
    };
}

meeting_failure_names! {
    RelayUnsupported => "relay_unsupported",
    QuotaExhausted => "quota_exhausted",
    RelayFull => "relay_full",
    RelayError => "relay_error",
    AdmissionRequired => "admission_required",
    Displaced => "displaced",
    DecoyCap => "decoy_cap",
    CodeSpent => "code_spent",
}

impl fmt::Display for MeetingFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RelayUnsupported => {
                "the relay does not accept delegated meeting tickets, or does not allowlist this issuer"
            }
            Self::QuotaExhausted => {
                "the relay's per-issuer meeting quota, or the host's mirror of it, has no room"
            }
            Self::RelayFull => "the relay has no room for another mailbox",
            Self::RelayError => "the relay or its transport failed under the meeting",
            Self::AdmissionRequired => {
                "the relay admits register without a ticket, and the caller refused that open admission"
            }
            Self::Displaced => "another registration displaced the meeting mailbox",
            Self::DecoyCap => "too many hostile streams reached the meeting",
            Self::CodeSpent => "a match burned the meeting code without recording a peer",
        })
    }
}

/// An instruction a [`MeetingBook`] gives its runtime.
#[derive(Debug)]
pub enum MeetingAction {
    /// Registers the mailbox of `epoch` on the relay, presenting `ticket` when the relay asks for
    /// admission. Also asks for a reconnect after a stream or a transport drop.
    Register {
        id: MeetingId,
        epoch: u64,
        /// Identifies this registration attempt of `epoch`. The runtime passes it back on
        /// `on_registered`, `on_register_refused`, `on_admission_required`, `on_replaced`,
        /// `on_transport_drop` and `on_stream_end`, and the book ignores a report from an
        /// earlier attempt (a stale stream end still counts its outcome).
        attempt: u32,
        mailbox: MeetingMailbox,
        ticket: RelayTicket,
    },
    /// Closes the control socket of the registration of `epoch` made as `attempt`. Idempotent.
    /// A runtime that tracks sockets by attempt closes only that one.
    CloseRegistration {
        id: MeetingId,
        epoch: u64,
        attempt: u32,
    },
    /// Every epoch is registered: the code may be shown ([`MeetingBook::reveal_code`]).
    Reveal { id: MeetingId },
    /// A client paired and the code is burned.
    Paired { id: MeetingId },
    /// The meeting ended early. Every registration has been released.
    Failed {
        id: MeetingId,
        reason: MeetingFailure,
    },
    /// The code reached its lifetime. Every registration has been released.
    Expired { id: MeetingId },
}

/// How a stream the runtime accepted on a meeting registration ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeetingStreamOutcome {
    /// The first bytes were not the meeting preamble.
    BadPreamble,
    /// A `msg1` that matched no code.
    Decoy,
    /// The responder burned the code and recorded the peer, whatever happens on the transport
    /// afterwards. Report it whenever the pairing outcome exists. Like `PermitTimedOut`, it does
    /// not count toward the decoy cap.
    Paired,
    /// `msg1` matched and the exchange failed later without a recorded peer. When the responder
    /// had already burned the code, the meeting can never pair and ends with
    /// [`MeetingFailure::CodeSpent`].
    FailedAfterMatch,
    /// The stream closed without a `msg1`.
    ClosedEarly,
    /// The Argon2id permit was not available in time, so the host did no Argon2id work for the
    /// stream. Costs nothing: it is the one stream a permit-starved host cannot attribute to a
    /// hostile peer. The registration still closes and registers again.
    PermitTimedOut,
}

/// How the relay admitted a meeting registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeetingAdmission {
    /// Every registration presented a ticket.
    Ticket,
    /// At least one registration was admitted without a ticket.
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegState {
    /// The runtime is registering, or reconnecting, this epoch.
    Registering,
    /// The relay admitted the registration and its control socket is the current one.
    Registered,
    Closed,
}

struct EpochReg {
    epoch: u64,
    mailbox: MeetingMailbox,
    ticket: RelayTicket,
    close_at: u64,
    state: RegState,
    /// The current registration attempt, counted from 1.
    attempt: u32,
    first_admission: Option<MeetingAdmission>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Registering,
    Live,
    Held,
}

struct Meeting {
    id: MeetingId,
    phase: Phase,
    expires_at: u64,
    code: Zeroizing<String>,
    manager: PairingManager,
    regs: Vec<EpochReg>,
    decoys: u32,
    revealed: bool,
    admission: Option<MeetingAdmission>,
    /// The responder burned the code and recorded the peer.
    recorded: bool,
    paired_reported: bool,
}

impl Meeting {
    /// Registrations that still count at `now`: not closed and not yet at their close time.
    fn open_regs_at(&self, now: u64) -> usize {
        self.regs
            .iter()
            .filter(|r| r.state != RegState::Closed && now < r.close_at)
            .count()
    }

    /// Registrations in flight at `now`, whose admission the window mirror has not charged yet.
    fn registering_regs_at(&self, now: u64) -> usize {
        self.regs
            .iter()
            .filter(|r| r.state == RegState::Registering && now < r.close_at)
            .count()
    }

    /// Holds the meeting once the responder recorded a peer. Idempotent.
    fn mark_recorded(&mut self, now: u64) {
        self.burn_code(now);
        self.phase = Phase::Held;
        self.recorded = true;
    }

    /// Reports the pairing once, as soon as any call sees it recorded.
    fn report_pairing(&mut self, actions: &mut Vec<MeetingAction>) {
        if self.recorded && !self.paired_reported {
            self.paired_reported = true;
            actions.push(MeetingAction::Paired { id: self.id });
        }
    }

    fn code_is_live(&self, now: u64) -> bool {
        self.manager.live_code_count(now) > 0
    }

    fn burn_code(&mut self, now: u64) {
        let _ = self
            .manager
            .burn_pake_code(&self.code, PairingPathKind::Remote, now);
    }

    fn register_action(&self, reg_index: usize) -> MeetingAction {
        let reg = &self.regs[reg_index];
        MeetingAction::Register {
            id: self.id,
            epoch: reg.epoch,
            attempt: reg.attempt,
            mailbox: reg.mailbox.duplicate(),
            ticket: reg.ticket.clone(),
        }
    }

    /// Reveals the code once every registration that is still open is admitted and at least one
    /// is. A registration closed by time before then does not hold the meeting back.
    fn reveal_if_ready(&mut self, actions: &mut Vec<MeetingAction>) {
        if self.phase != Phase::Registering {
            return;
        }
        let mut open = self.regs.iter().filter(|r| r.state != RegState::Closed);
        if open.clone().next().is_none() || open.any(|r| r.state != RegState::Registered) {
            return;
        }
        self.phase = Phase::Live;
        self.revealed = true;
        let all_tickets = self
            .regs
            .iter()
            .filter_map(|r| r.first_admission)
            .all(|a| a == MeetingAdmission::Ticket);
        self.admission = Some(if all_tickets {
            MeetingAdmission::Ticket
        } else {
            MeetingAdmission::Open
        });
        actions.push(MeetingAction::Reveal { id: self.id });
    }

    /// Closes every registration that is not closed yet.
    fn close_all_regs(&mut self, actions: &mut Vec<MeetingAction>) {
        let id = self.id;
        for reg in &mut self.regs {
            if reg.state != RegState::Closed {
                reg.state = RegState::Closed;
                actions.push(MeetingAction::CloseRegistration {
                    id,
                    epoch: reg.epoch,
                    attempt: reg.attempt,
                });
            }
        }
    }

    /// Starts the next registration attempt of the epoch at `reg_index`.
    fn next_attempt(&mut self, reg_index: usize) -> MeetingAction {
        let reg = &mut self.regs[reg_index];
        reg.attempt = reg.attempt.saturating_add(1);
        reg.state = RegState::Registering;
        self.register_action(reg_index)
    }

    /// The registration of `epoch` when `attempt` is its current attempt. A report from an
    /// earlier attempt concerns a socket the book already superseded and finds nothing.
    fn current_reg(&self, epoch: u64, attempt: u32) -> Option<usize> {
        self.regs
            .iter()
            .position(|r| r.epoch == epoch && r.attempt == attempt)
    }
}

enum Ending {
    Failed(MeetingFailure),
    Expired,
    Released,
}

const MAX_ENDED_TOMBSTONES: usize = 64;

/// Sans-IO host state machine of the meetings a host has open (`spec/pairing-v1.md` Section 8).
///
/// It holds one dedicated [`PairingManager`] per meeting, so a meeting code is never charged by,
/// or matched on, any other pairing path. It reads no clock and owns no timer: every call takes
/// `now` in Unix seconds, and the runtime that owns the sockets and the sub-second timers calls
/// [`Self::tick`] when a deadline passes. Every method first applies the deadlines that are due,
/// so an overdue meeting never accepts new work.
///
/// Every `Register` action carries an `attempt`. The runtime passes it back on the reports that
/// concern that registration, and the book ignores a report whose attempt is not the current
/// one, so a late frame from a socket it already superseded cannot fail the meeting. A report
/// for the current attempt is acted on whatever the state of the epoch.
///
/// A meeting that is held (a client paired) stays in the book until its expiry even when every
/// registration was released, so `tick` reports `Expired` and `reveal_code` answers
/// [`CoreError::MeetingExpired`]. The decoy cap on a held meeting releases every registration
/// without any report: the pairing was already reported, and a later `Failed` would contradict
/// it. The meeting then keeps its slot until it expires, as on every other held path.
pub struct MeetingBook {
    config: MeetingHostConfig,
    meetings: Vec<Meeting>,
    admissions: Vec<u64>,
    ended: std::collections::VecDeque<(MeetingId, bool)>,
}

impl fmt::Debug for MeetingBook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeetingBook")
            .field("config", &self.config)
            .field("meetings", &self.meetings.len())
            .finish_non_exhaustive()
    }
}

impl MeetingBook {
    /// Creates an empty book. [`Self::open`] refuses a configuration that
    /// [`MeetingHostConfig::validate`] refuses.
    #[must_use]
    pub fn new(config: MeetingHostConfig) -> Self {
        Self {
            config,
            meetings: Vec::new(),
            admissions: Vec::new(),
            ended: std::collections::VecDeque::new(),
        }
    }

    /// Issues a meeting code and returns the registrations to make.
    ///
    /// The code stays hidden until every epoch is registered ([`MeetingAction::Reveal`]). Held
    /// meetings, oldest first, are released to make room, and only when that suffices: when it
    /// cannot, nothing changes and the result is `CoreError::Meeting(QuotaExhausted)`. A meeting
    /// never registers part of its span. This runs up to three Argon2id derivations, so run it
    /// off the executor. A meeting past its deadline no longer holds a slot. A refused `open`
    /// reports nothing about such a meeting (the next [`Self::tick`] does), and a successful one
    /// ends it in the returned actions.
    pub fn open(
        &mut self,
        host: MeetingRelayHost,
        issuer: &SigningKey,
        now: u64,
    ) -> Result<(MeetingId, Vec<MeetingAction>), CoreError> {
        self.config.validate()?;
        let expires_at =
            now.checked_add(self.config.code_ttl_secs)
                .ok_or(CoreError::ProtocolViolation(
                    "meeting code expiry overflows the epoch range",
                ))?;
        let span = meeting_registration_epochs(now, expires_at)?;
        let span_len = usize::try_from(span.end() - span.start() + 1)
            .map_err(|_| CoreError::ProtocolViolation("meeting span too long"))?;
        let evict = self.plan_evictions(span_len, now)?;

        let mut manager = PairingManager::new(PairingConfig {
            ttl_secs: self.config.code_ttl_secs,
            ..PairingConfig::default()
        });
        let code = Zeroizing::new(manager.issue_code(PairingCodeKind::Remote3Group, now)?);
        let typed = MeetingCode::parse_typed(&code)?;
        let mut regs = Vec::with_capacity(span_len);
        for epoch in span {
            let mailbox = derive_meeting_mailbox(&typed, &host, epoch)?;
            let (not_before, not_after) = meeting_ticket_window(now, expires_at, epoch);
            let ticket =
                mint_meeting_ticket(issuer, &host, &mailbox.mailbox_pub, not_before, not_after)?;
            regs.push(EpochReg {
                epoch,
                mailbox,
                ticket,
                close_at: meeting_close_at(expires_at, epoch),
                state: RegState::Registering,
                attempt: 1,
                first_admission: None,
            });
        }
        let id = MeetingId(random_bytes::<16>()?);

        let mut actions = Vec::new();
        for slot in evict.into_iter().rev() {
            let evicted = self.meetings.remove(slot);
            self.finish(evicted, Ending::Released, now, &mut actions);
        }
        self.sweep(now, &mut actions);
        let meeting = Meeting {
            id,
            phase: Phase::Registering,
            expires_at,
            code,
            manager,
            regs,
            decoys: 0,
            revealed: false,
            admission: None,
            recorded: false,
            paired_reported: false,
        };
        for index in 0..meeting.regs.len() {
            actions.push(meeting.register_action(index));
        }
        self.meetings.push(meeting);
        Ok((id, actions))
    }

    /// Reports that the relay admitted the registration of `epoch` made as `attempt`.
    ///
    /// This is the only call that charges the window mirror. It charges in every case, a gone
    /// meeting or epoch and a stale attempt included, because the relay admitted the
    /// registration either way and over-counting is the safe direction. Only a repeated report
    /// for a registration already admitted charges nothing. A report for a meeting or an epoch
    /// that is gone, or for a closed registration, is answered with a close.
    ///
    /// The result holds [`MeetingAction::Reveal`] once every registration that is still open is
    /// admitted and at least one is. A registration that reached its close time before then is
    /// closed without failing the meeting. The meeting's admission is `Ticket` only when every
    /// admitted first registration presented a ticket.
    pub fn on_registered(
        &mut self,
        id: &MeetingId,
        epoch: u64,
        attempt: u32,
        admission: MeetingAdmission,
        now: u64,
    ) -> Vec<MeetingAction> {
        let mut actions = Vec::new();
        self.sweep(now, &mut actions);
        let known = self.find(id).and_then(|index| {
            self.meetings[index]
                .regs
                .iter()
                .find(|r| r.epoch == epoch)
                .map(|r| (index, r.attempt, r.state))
        });
        let close = MeetingAction::CloseRegistration {
            id: *id,
            epoch,
            attempt,
        };
        let Some((index, current, state)) = known else {
            self.charge(now);
            actions.push(close);
            return actions;
        };
        if attempt != current {
            self.charge(now);
            return actions;
        }
        match state {
            RegState::Closed => {
                self.charge(now);
                actions.push(close);
                return actions;
            }
            RegState::Registered => return actions,
            RegState::Registering => self.charge(now),
        }
        let meeting = &mut self.meetings[index];
        if let Some(reg) = meeting.regs.iter_mut().find(|r| r.epoch == epoch) {
            reg.state = RegState::Registered;
            reg.first_admission.get_or_insert(admission);
        }
        meeting.reveal_if_ready(&mut actions);
        actions
    }

    /// How the relay admitted the meeting, once its code is revealed.
    ///
    /// `Ticket` only when every epoch presented a ticket at its first registration.
    #[must_use]
    pub fn admission(&self, id: &MeetingId) -> Option<MeetingAdmission> {
        let meeting = self.meetings.iter().find(|m| m.id == *id)?;
        meeting.revealed.then_some(meeting.admission).flatten()
    }

    /// Reports that the relay refused the registration of `epoch` made as `attempt`, with the
    /// relay error `relay_code`.
    ///
    /// `unauthorized` maps to [`MeetingFailure::RelayUnsupported`], `rate_limited` to
    /// [`MeetingFailure::QuotaExhausted`], `capacity_exceeded` to [`MeetingFailure::RelayFull`]
    /// and anything else, a transport failure included, to [`MeetingFailure::RelayError`]. A
    /// meeting that is not yet held fails and releases every registration. A held meeting
    /// releases that epoch quietly. Report only a final refusal: the runtime retries a
    /// `rate_limited` re-registration first (ADR 0006, host lifecycle).
    pub fn on_register_refused(
        &mut self,
        id: &MeetingId,
        epoch: u64,
        attempt: u32,
        relay_code: &str,
        now: u64,
    ) -> Vec<MeetingAction> {
        let reason = match relay_code {
            "unauthorized" => MeetingFailure::RelayUnsupported,
            "rate_limited" => MeetingFailure::QuotaExhausted,
            "capacity_exceeded" => MeetingFailure::RelayFull,
            _ => MeetingFailure::RelayError,
        };
        self.register_failed(id, epoch, attempt, reason, now)
    }

    /// Reports that a listener refused to send `register` for `epoch` as `attempt`, because the
    /// relay needs no admission for `register` and the caller required one.
    ///
    /// A meeting that is not yet held fails with [`MeetingFailure::AdmissionRequired`]. A held
    /// meeting releases that epoch quietly, as for a final refusal.
    pub fn on_admission_required(
        &mut self,
        id: &MeetingId,
        epoch: u64,
        attempt: u32,
        now: u64,
    ) -> Vec<MeetingAction> {
        self.register_failed(id, epoch, attempt, MeetingFailure::AdmissionRequired, now)
    }

    fn register_failed(
        &mut self,
        id: &MeetingId,
        epoch: u64,
        attempt: u32,
        reason: MeetingFailure,
        now: u64,
    ) -> Vec<MeetingAction> {
        let mut actions = Vec::new();
        self.sweep(now, &mut actions);
        let Some(index) = self.find(id) else {
            return actions;
        };
        let meeting = &mut self.meetings[index];
        let Some(reg_index) = meeting.current_reg(epoch, attempt) else {
            return actions;
        };
        if meeting.regs[reg_index].state != RegState::Registering {
            return actions;
        }
        self.end_registration(index, reg_index, reason, now, &mut actions);
        actions
    }

    /// A registration that cannot go on: a held meeting releases the epoch quietly, any other
    /// meeting fails with `reason`.
    fn end_registration(
        &mut self,
        index: usize,
        reg_index: usize,
        reason: MeetingFailure,
        now: u64,
        actions: &mut Vec<MeetingAction>,
    ) {
        let meeting = &mut self.meetings[index];
        if meeting.phase == Phase::Held {
            let reg = &mut meeting.regs[reg_index];
            reg.state = RegState::Closed;
            actions.push(MeetingAction::CloseRegistration {
                id: meeting.id,
                epoch: reg.epoch,
                attempt: reg.attempt,
            });
        } else {
            let meeting = self.meetings.remove(index);
            self.finish(meeting, Ending::Failed(reason), now, actions);
        }
    }

    /// Reports that a stream the runtime accepted on the registration of `epoch` made as
    /// `attempt` ended.
    ///
    /// The registration's control socket closes first. Then, before its close time and while the
    /// meeting is open, the epoch is registered again with the same mailbox and ticket under a
    /// new attempt. A stream from an earlier attempt changes no registration: it neither closes
    /// the current attempt nor registers again, though its outcome still counts once. A `Paired`
    /// outcome burns the code and holds the meeting, and is reported even when the stream
    /// outlives the code or its attempt. Every outcome but `Paired` and `PermitTimedOut` costs
    /// one decoy, because each hostile stream costs the host one. At the cap a meeting that is
    /// not yet held fails with [`MeetingFailure::DecoyCap`]. A held meeting releases every
    /// registration without a report and keeps its slot until it expires.
    ///
    /// A meeting that is not held and whose code is already burned can never pair: a match
    /// burned it and recorded no peer. It ends with [`MeetingFailure::CodeSpent`] rather than
    /// staying revealed with a dead code. A recorded peer is not that case:
    /// [`MeetingResponder::feed_bytes`] holds the meeting the moment the responder records the
    /// peer, so a stream that ends on another epoch first cannot fail it, and the `Paired` action
    /// comes out of the next call of any kind.
    ///
    /// The report is applied before the deadlines that are due, unlike every other call: a
    /// `Paired` that ends after the code expired is still reported, and an outcome at or after
    /// the expiry registers nothing again. The same call then ends the meeting with `Expired`
    /// (or with `Failed` when that outcome reaches the decoy cap).
    pub fn on_stream_end(
        &mut self,
        id: &MeetingId,
        epoch: u64,
        attempt: u32,
        outcome: MeetingStreamOutcome,
        now: u64,
    ) -> Vec<MeetingAction> {
        let mut actions = Vec::new();
        if let Some(index) = self.find(id) {
            self.apply_stream_end(index, epoch, attempt, outcome, now, &mut actions);
        }
        self.sweep(now, &mut actions);
        actions
    }

    fn apply_stream_end(
        &mut self,
        index: usize,
        epoch: u64,
        attempt: u32,
        outcome: MeetingStreamOutcome,
        now: u64,
        actions: &mut Vec<MeetingAction>,
    ) {
        let decoy_cap = self.config.decoy_cap;
        let meeting = &mut self.meetings[index];
        let Some(reg_index) = meeting.regs.iter().position(|r| r.epoch == epoch) else {
            return;
        };
        let id = meeting.id;
        let was_open = meeting.regs[reg_index].attempt == attempt
            && meeting.regs[reg_index].state != RegState::Closed;
        match outcome {
            MeetingStreamOutcome::Paired => meeting.mark_recorded(now),
            MeetingStreamOutcome::PermitTimedOut => {}
            _ => meeting.decoys = meeting.decoys.saturating_add(1),
        }
        if was_open {
            meeting.regs[reg_index].state = RegState::Closed;
            actions.push(MeetingAction::CloseRegistration { id, epoch, attempt });
        }
        if meeting.phase != Phase::Held && now < meeting.expires_at && !meeting.code_is_live(now) {
            let meeting = self.meetings.remove(index);
            self.finish(
                meeting,
                Ending::Failed(MeetingFailure::CodeSpent),
                now,
                actions,
            );
            return;
        }
        if meeting.decoys >= decoy_cap {
            if meeting.phase == Phase::Held {
                meeting.close_all_regs(actions);
            } else {
                let meeting = self.meetings.remove(index);
                self.finish(
                    meeting,
                    Ending::Failed(MeetingFailure::DecoyCap),
                    now,
                    actions,
                );
                return;
            }
        } else if was_open && now < meeting.regs[reg_index].close_at && now < meeting.expires_at {
            actions.push(meeting.next_attempt(reg_index));
        }
        meeting.report_pairing(actions);
    }

    /// Reports that the relay sent `replaced` on the socket of `epoch` registered as `attempt`.
    ///
    /// A meeting that is not yet held fails with [`MeetingFailure::Displaced`], whether the
    /// attempt was admitted yet or not. A held meeting releases that epoch only. A report for an
    /// earlier attempt is ignored: that socket is already superseded.
    pub fn on_replaced(
        &mut self,
        id: &MeetingId,
        epoch: u64,
        attempt: u32,
        now: u64,
    ) -> Vec<MeetingAction> {
        let mut actions = Vec::new();
        self.sweep(now, &mut actions);
        let Some(index) = self.find(id) else {
            return actions;
        };
        let meeting = &self.meetings[index];
        let Some(reg_index) = meeting.current_reg(epoch, attempt) else {
            return actions;
        };
        if meeting.regs[reg_index].state == RegState::Closed {
            return actions;
        }
        self.end_registration(
            index,
            reg_index,
            MeetingFailure::Displaced,
            now,
            &mut actions,
        );
        actions
    }

    /// Reports that the control socket of `epoch` registered as `attempt` dropped without a
    /// `replaced`.
    ///
    /// A first registration that drops fails the meeting with [`MeetingFailure::RelayError`], as
    /// any other transport failure at `register` does (a held meeting releases the epoch
    /// quietly). A registration that was admitted before, or is a re-registration after a
    /// stream, is asked for again under a new attempt when it is still before its close time.
    /// The runtime owns the backoff between attempts.
    pub fn on_transport_drop(
        &mut self,
        id: &MeetingId,
        epoch: u64,
        attempt: u32,
        now: u64,
    ) -> Vec<MeetingAction> {
        let mut actions = Vec::new();
        self.sweep(now, &mut actions);
        let Some(index) = self.find(id) else {
            return actions;
        };
        let meeting = &mut self.meetings[index];
        let Some(reg_index) = meeting.current_reg(epoch, attempt) else {
            return actions;
        };
        let reg = &meeting.regs[reg_index];
        if reg.state == RegState::Closed {
            return actions;
        }
        if reg.state == RegState::Registering && reg.first_admission.is_none() {
            self.end_registration(
                index,
                reg_index,
                MeetingFailure::RelayError,
                now,
                &mut actions,
            );
            return actions;
        }
        actions.push(MeetingAction::CloseRegistration {
            id: *id,
            epoch,
            attempt,
        });
        actions.push(meeting.next_attempt(reg_index));
        actions
    }

    /// Applies every deadline that is due: closes each registration at its close time and ends
    /// each meeting at its expiry, reporting [`MeetingAction::Expired`].
    pub fn tick(&mut self, now: u64) -> Vec<MeetingAction> {
        let mut actions = Vec::new();
        self.sweep(now, &mut actions);
        actions
    }

    /// Releases a meeting at once: closes its registrations and burns an unburned code, with no
    /// report.
    pub fn close(&mut self, id: &MeetingId, now: u64) -> Vec<MeetingAction> {
        let mut actions = Vec::new();
        self.sweep(now, &mut actions);
        if let Some(index) = self.find(id) {
            let meeting = self.meetings.remove(index);
            self.finish(meeting, Ending::Released, now, &mut actions);
        }
        actions
    }

    /// Returns the code of a meeting once [`MeetingAction::Reveal`] was reported.
    ///
    /// An expired meeting is [`CoreError::MeetingExpired`] and an unknown or failed one is
    /// [`CoreError::MeetingNotFound`].
    pub fn reveal_code(&self, id: &MeetingId) -> Result<&str, CoreError> {
        match self.meetings.iter().find(|m| m.id == *id) {
            Some(meeting) if meeting.revealed => Ok(&meeting.code),
            Some(_) => Err(CoreError::NotReady("meeting code not revealed")),
            None => Err(self.gone(id)),
        }
    }

    /// Whether the book holds the meeting.
    #[must_use]
    pub fn holds(&self, id: &MeetingId) -> bool {
        self.find(id).is_some()
    }

    /// Whether the meeting's code can still pair at `now`: it is unburned and unexpired. A held
    /// meeting, whose code a pairing burned, is not.
    #[must_use]
    pub fn code_is_live(&self, id: &MeetingId, now: u64) -> bool {
        self.meetings
            .iter()
            .find(|m| m.id == *id)
            .is_some_and(|m| m.code_is_live(now))
    }

    /// Builds the PAKE responder of a meeting on the `Remote` path.
    ///
    /// Every client entry it records is `Pending` with `sas_required` (or stays `Active` when
    /// the same keys paired before). The responder reaches the meeting's pairing manager only
    /// through the book it is given, so the meeting APIs never hand out the manager. Deliberate
    /// in-process circumvention, through [`Self::reveal_code`] and the raw pairing APIs, is out
    /// of scope. A meeting the book no longer holds is [`CoreError::MeetingExpired`] or
    /// [`CoreError::MeetingNotFound`].
    pub fn responder(
        &self,
        id: &MeetingId,
        identity: &EndpointIdentity,
        params: PakeArgon2Params,
    ) -> Result<MeetingResponder, CoreError> {
        if self.find(id).is_none() {
            return Err(self.gone(id));
        }
        Ok(MeetingResponder {
            inner: V2PakePairResponder::new(identity, PairingPathKind::Remote, params)?
                .with_sas_required(),
            id: *id,
        })
    }

    /// Admissions the window mirror still has room for at `now`.
    ///
    /// A runtime retries a `rate_limited` re-registration only while this is above zero.
    #[must_use]
    pub fn window_room(&self, now: u64) -> usize {
        self.config
            .window_admits
            .saturating_sub(self.charged_in_window(now))
    }

    fn note_recorded(&mut self, id: &MeetingId, now: u64) {
        if let Some(meeting) = self.meetings.iter_mut().find(|m| m.id == *id) {
            meeting.mark_recorded(now);
        }
    }

    fn manager_for(&mut self, id: &MeetingId) -> Result<&mut PairingManager, CoreError> {
        match self.meetings.iter().position(|m| m.id == *id) {
            Some(index) => Ok(&mut self.meetings[index].manager),
            None => Err(self.gone(id)),
        }
    }

    fn gone(&self, id: &MeetingId) -> CoreError {
        match self.ended.iter().find(|(ended, _)| ended == id) {
            Some((_, true)) => CoreError::MeetingExpired,
            _ => CoreError::MeetingNotFound,
        }
    }

    fn find(&self, id: &MeetingId) -> Option<usize> {
        self.meetings.iter().position(|m| m.id == *id)
    }

    fn charged_in_window(&self, now: u64) -> usize {
        self.admissions
            .iter()
            .filter(|t| now.saturating_sub(**t) < MEETING_ISSUER_WINDOW_SECS)
            .count()
    }

    fn charge(&mut self, now: u64) {
        self.admissions
            .retain(|t| now.saturating_sub(*t) < MEETING_ISSUER_WINDOW_SECS);
        self.admissions.push(now);
        let keep = self.config.window_admits.saturating_mul(2).max(64);
        if self.admissions.len() > keep {
            self.admissions.drain(..self.admissions.len() - keep);
        }
    }

    /// Picks the held meetings, oldest first, whose release lets a span of `span_len`
    /// registrations in, or fails without picking any.
    fn plan_evictions(&self, span_len: usize, now: u64) -> Result<Vec<usize>, CoreError> {
        let current: Vec<(usize, &Meeting)> = self
            .meetings
            .iter()
            .enumerate()
            .filter(|(_, m)| now < m.expires_at)
            .collect();
        let mut meetings = current.len();
        let mut live: usize = current.iter().map(|(_, m)| m.open_regs_at(now)).sum();
        let mut reserved: usize = current
            .iter()
            .map(|(_, m)| m.registering_regs_at(now))
            .sum();
        let charged = self.charged_in_window(now);
        let fits = |meetings: usize, live: usize, reserved: usize| {
            meetings < MAX_LIVE_MEETING_CODES
                && live + span_len <= self.config.live_quota
                && charged + reserved + span_len <= self.config.window_admits
        };
        let mut evict = Vec::new();
        for (index, meeting) in &current {
            if fits(meetings, live, reserved) {
                break;
            }
            if meeting.phase == Phase::Held {
                evict.push(*index);
                meetings -= 1;
                live -= meeting.open_regs_at(now);
                reserved -= meeting.registering_regs_at(now);
            }
        }
        if fits(meetings, live, reserved) {
            Ok(evict)
        } else {
            Err(CoreError::Meeting(MeetingFailure::QuotaExhausted))
        }
    }

    /// Ends meetings past their expiry and closes registrations past their close time.
    fn sweep(&mut self, now: u64, actions: &mut Vec<MeetingAction>) {
        let mut index = 0;
        while index < self.meetings.len() {
            self.meetings[index].report_pairing(actions);
            if now >= self.meetings[index].expires_at {
                let meeting = self.meetings.remove(index);
                self.finish(meeting, Ending::Expired, now, actions);
                continue;
            }
            let meeting = &mut self.meetings[index];
            let id = meeting.id;
            for reg in &mut meeting.regs {
                if reg.state != RegState::Closed && now >= reg.close_at {
                    reg.state = RegState::Closed;
                    actions.push(MeetingAction::CloseRegistration {
                        id,
                        epoch: reg.epoch,
                        attempt: reg.attempt,
                    });
                }
            }
            if meeting.phase == Phase::Registering {
                if meeting.regs.iter().all(|r| r.state == RegState::Closed) {
                    let meeting = self.meetings.remove(index);
                    self.finish(
                        meeting,
                        Ending::Failed(MeetingFailure::RelayError),
                        now,
                        actions,
                    );
                    continue;
                }
                meeting.reveal_if_ready(actions);
            }
            index += 1;
        }
    }

    fn finish(
        &mut self,
        mut meeting: Meeting,
        ending: Ending,
        now: u64,
        actions: &mut Vec<MeetingAction>,
    ) {
        let id = meeting.id;
        meeting.report_pairing(actions);
        meeting.close_all_regs(actions);
        meeting.burn_code(now);
        let expired = matches!(ending, Ending::Expired);
        match ending {
            Ending::Failed(reason) => actions.push(MeetingAction::Failed { id, reason }),
            Ending::Expired => actions.push(MeetingAction::Expired { id }),
            Ending::Released => {}
        }
        if self.ended.len() >= MAX_ENDED_TOMBSTONES {
            self.ended.pop_front();
        }
        self.ended.push_back((id, expired));
    }
}

/// What [`MeetingResponder::evaluate_pake_msg1`] needs, taken from the book without holding it.
///
/// It carries the meeting's live code, so it is neither `Debug` nor `Clone`.
pub struct MeetingMsg1Inputs {
    allowed_codes: Vec<Zeroizing<String>>,
    cache_ok: bool,
}

/// The host PAKE responder of one meeting, built by [`MeetingBook::responder`].
///
/// It matches only its own meeting's code, reads and burns the code through the book it is given
/// on each call, and flags every client entry it records with `sas_required`. A call fails with
/// [`CoreError::MeetingExpired`] or [`CoreError::MeetingNotFound`] once the book no longer holds
/// the meeting.
pub struct MeetingResponder {
    inner: V2PakePairResponder,
    id: MeetingId,
}

impl fmt::Debug for MeetingResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeetingResponder")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl MeetingResponder {
    /// The meeting this responder serves.
    #[must_use]
    pub const fn id(&self) -> &MeetingId {
        &self.id
    }

    /// Returns `true` while the responder waits for a complete `msg1` frame.
    #[must_use]
    pub const fn is_awaiting_pake_msg1(&self) -> bool {
        self.inner.is_awaiting_pake_msg1()
    }

    /// As [`V2PakePairResponder::parse_pake_msg1_header`]: touches no manager.
    pub fn parse_pake_msg1_header(
        &mut self,
        bytes: &[u8],
    ) -> Result<Option<V2PakeMsg1Work>, CoreError> {
        self.inner.parse_pake_msg1_header(bytes)
    }

    /// Takes the live code of the meeting and the replay-cache verdict for `work`. The code is
    /// empty once the meeting is held, burned or expired, so a stream then runs only padding
    /// passes.
    pub fn msg1_inputs(
        &self,
        book: &mut MeetingBook,
        work: &V2PakeMsg1Work,
        now: u64,
    ) -> Result<MeetingMsg1Inputs, CoreError> {
        let manager = book.manager_for(&self.id)?;
        Ok(MeetingMsg1Inputs {
            allowed_codes: manager.allowed_live_codes(work.path(), now),
            cache_ok: manager.is_pake_msg1_allowed(work.salt(), work.candidate_mac(), now),
        })
    }

    /// As [`V2PakePairResponder::evaluate_pake_msg1`]: runs the Argon2id passes with no book
    /// borrowed.
    pub fn evaluate_pake_msg1(
        work: &V2PakeMsg1Work,
        inputs: &MeetingMsg1Inputs,
    ) -> Result<Option<(PakeKeys, Zeroizing<String>)>, CoreError> {
        V2PakePairResponder::evaluate_pake_msg1(work, &inputs.allowed_codes, inputs.cache_ok)
    }

    /// Records a matched `msg1` in the meeting's replay cache and emits `msg2`, as
    /// [`V2PakePairResponder::finish_pake_msg1`].
    pub fn finish_pake_msg1(
        &mut self,
        book: &mut MeetingBook,
        work: V2PakeMsg1Work,
        matched: Option<(PakeKeys, Zeroizing<String>)>,
        now: u64,
    ) -> Result<Vec<V2PairAction>, CoreError> {
        let manager = book.manager_for(&self.id)?;
        let recorded =
            matched.is_some() && manager.commit_pake_msg1(*work.salt(), *work.candidate_mac(), now);
        self.inner.finish_pake_msg1(work, matched, recorded)
    }

    /// Consumes inbound bytes against the meeting's manager and `roster`, as
    /// [`V2PakePairResponder::feed_bytes`]. A matched code is burned inside this call, before the
    /// peer is recorded. When the peer is recorded, the book holds the meeting at once and the
    /// next call of any kind reports [`MeetingAction::Paired`], whichever stream ends first. After
    /// a call that yields `Completed(ResponderPending)`, the runtime should call
    /// [`MeetingBook::tick`] with the same `now` at once to surface it.
    pub fn feed_bytes(
        &mut self,
        book: &mut MeetingBook,
        chunk: &[u8],
        now: u64,
        roster: &mut Roster,
    ) -> Result<Vec<V2PairAction>, CoreError> {
        let manager = book.manager_for(&self.id)?;
        let actions = self.inner.feed_bytes(chunk, now, manager, roster)?;
        if actions.iter().any(|a| {
            matches!(
                a,
                V2PairAction::Completed(V2PairOutcome::ResponderPending { .. })
            )
        }) {
            book.note_recorded(&self.id, now);
        }
        Ok(actions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::b64url_encode;
    use crate::relay_auth::{RelayAuthRole, verify_relay_ticket};
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};

    const CODE: &str = "TND-4F9K-22XQ-8N3P";
    const HOST: &str = "relay.example.com";
    const K: u64 = 2_000_000;
    const K900: u64 = 900 * K;

    fn host() -> MeetingRelayHost {
        MeetingRelayHost::new(HOST).expect("host")
    }

    fn code() -> MeetingCode {
        MeetingCode::parse_typed(CODE).expect("code")
    }

    #[test]
    fn epoch_boundaries() {
        assert_eq!(meeting_epoch(0), 0);
        assert_eq!(meeting_epoch(899), 0);
        assert_eq!(meeting_epoch(900), 1);
        assert_eq!(meeting_epoch(K900 + 899), K);
        assert_eq!(meeting_epoch(u64::MAX), u64::MAX / 900);
    }

    #[test]
    fn salt_matches_manual_construction() {
        let mut h = Sha256::new();
        h.update(b"tendril-meeting-salt-v1\0");
        h.update(HOST.as_bytes());
        h.update(K.to_be_bytes());
        let digest = h.finalize();
        assert_eq!(meeting_salt(&host(), K), digest[..16]);
        assert_eq!(MEETING_SALT_DOMAIN.len(), 24);
    }

    #[test]
    fn salt_separates_host_and_epoch() {
        let other = MeetingRelayHost::new("relay2.example.com").unwrap();
        assert_ne!(meeting_salt(&host(), K), meeting_salt(&host(), K + 1));
        assert_ne!(meeting_salt(&host(), K), meeting_salt(&other, K));
    }

    #[test]
    fn relay_host_canonicalizes() {
        assert_eq!(
            MeetingRelayHost::new("Relay.Example.COM.")
                .unwrap()
                .as_str(),
            HOST
        );
        assert_eq!(
            MeetingRelayHost::new("[2001:DB8::1]").unwrap().as_str(),
            "[2001:db8::1]"
        );
        assert_eq!(
            MeetingRelayHost::new("192.0.2.10").unwrap().as_str(),
            "192.0.2.10"
        );
    }

    #[test]
    fn relay_host_rejects_non_host_input() {
        for bad in [
            "",
            "relay.example.com:8443",
            "relay.example.com/v1/relay",
            "user@relay.example.com",
            "wss://relay.example.com",
            "re lay.example.com",
        ] {
            assert!(
                matches!(
                    MeetingRelayHost::new(bad),
                    Err(CoreError::InvalidPairingUri(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn relay_host_from_url_takes_host_only() {
        for url in [
            "wss://Relay.Example.COM.:8443/v1/relay",
            "wss://relay.example.com/v1/relay",
            "ws://relay.example.com:80/v1/relay?x=1#frag",
        ] {
            let h = MeetingRelayHost::from_relay_url(url, None).expect(url);
            assert_eq!(h.as_str(), HOST, "{url}");
        }
        let v6 = MeetingRelayHost::from_relay_url("wss://[2001:db8::1]:8443/v1/relay", None);
        assert_eq!(v6.unwrap().as_str(), "[2001:db8::1]");
    }

    #[test]
    fn relay_host_from_url_prefers_expected_host() {
        let h = MeetingRelayHost::from_relay_url(
            "wss://front.example.net/v1/relay",
            Some("Relay.Example.COM"),
        )
        .unwrap();
        assert_eq!(h.as_str(), HOST);
        assert!(MeetingRelayHost::from_relay_url("wss://h/v1/relay", Some("a:1")).is_err());
    }

    #[test]
    fn empty_expected_host_falls_back_to_the_url() {
        let h =
            MeetingRelayHost::from_relay_url("wss://Relay.Example.COM/v1/relay", Some("")).unwrap();
        assert_eq!(h.as_str(), HOST);
        assert!(MeetingRelayHost::from_relay_url("", Some("")).is_err());
    }

    #[test]
    fn ipv6_has_one_spelling() {
        let want = "[2001:db8::1]";
        for ok in [
            "[2001:DB8:0:0::1]",
            "[2001:db8::1]",
            "[2001:0db8:0:0:0:0:0:1]",
        ] {
            assert_eq!(MeetingRelayHost::new(ok).unwrap().as_str(), want, "{ok}");
        }
        assert_eq!(
            MeetingRelayHost::from_relay_url("wss://[2001:DB8:0:0::1]:8443/v1/relay", None)
                .unwrap()
                .as_str(),
            want
        );
        for bad in ["2001:db8::1", "2001:DB8:0:0::1", "2001:db8::1.", "::1"] {
            assert!(
                matches!(
                    MeetingRelayHost::new(bad),
                    Err(CoreError::InvalidPairingUri(_))
                ),
                "{bad}"
            );
        }
        assert!(MeetingRelayHost::from_relay_url("wss://h/v1/relay", Some("::1")).is_err());
    }

    #[test]
    fn relay_host_from_url_rejects_bad_urls() {
        for bad in [
            "",
            "relay.example.com",
            "https://relay.example.com/v1/relay",
            "wss://user:pw@relay.example.com/v1/relay",
            "wss://user@relay.example.com/v1/relay",
            "wss:///v1/relay",
            "wss:relay.example.com/v1/relay",
            "wss:\\\\relay.example.com/v1/relay",
            "wss://\\relay.example.com/v1/relay",
            "relay:wss://relay.example.com/v1/relay",
        ] {
            assert!(
                matches!(
                    MeetingRelayHost::from_relay_url(bad, None),
                    Err(CoreError::InvalidPairingUri(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn parse_typed_accepts_issuance_alphabet_remote_codes() {
        assert!(MeetingCode::parse_typed(CODE).is_ok());
        assert!(MeetingCode::parse_typed("TND-2222-ZZZZ-9999").is_ok());
    }

    #[test]
    fn parse_typed_rejections() {
        for bad in [
            "TND-4F9K-22XQ",
            "tnd-4f9k-22xq-8n3p",
            "TND-4f9K-22XQ-8N3P",
            "TND-4F9K-22XQ-0N3P",
            "TND-4F9K-22XQ-1N3P",
            "TND-4F9K-22XQ-IN3P",
            "TND-4F9K-22XQ-LN3P",
            "TND-4F9K-22XQ-ON3P",
            "correct horse battery staple",
            "TND-4F9K-22XQ-8N3P-7777",
            "TND4F9K22XQ8N3P",
            " TND-4F9K-22XQ-8N3P",
            "TND-4F9K-22XQ-8N3P ",
            "TND-4F9K-22XQ-8N3",
            "",
        ] {
            assert!(
                matches!(
                    MeetingCode::parse_typed(bad),
                    Err(CoreError::PairingCodeInvalid)
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn meeting_code_debug_is_redacted() {
        let shown = format!("{:?}", code());
        assert!(!shown.contains("4F9K"), "{shown}");
        assert!(!shown.contains("TND"), "{shown}");
    }

    #[test]
    fn mailbox_debug_is_redacted() {
        let mb = derive_meeting_mailbox(&code(), &host(), K).unwrap();
        let seed_hex = hex::encode(mb.signing_key().to_bytes());
        let shown = format!("{mb:?}");
        assert!(!shown.contains(&seed_hex), "{shown}");
    }

    #[test]
    fn derivation_is_deterministic_and_separated() {
        let a = derive_meeting_mailbox(&code(), &host(), K).unwrap();
        let b = derive_meeting_mailbox(&code(), &host(), K).unwrap();
        assert_eq!(a.mailbox_pub, b.mailbox_pub);
        assert_eq!(a.epoch, K);
        let next = derive_meeting_mailbox(&code(), &host(), K + 1).unwrap();
        assert_ne!(a.mailbox_pub, next.mailbox_pub);
        let other_host = MeetingRelayHost::new("relay2.example.com").unwrap();
        let moved = derive_meeting_mailbox(&code(), &other_host, K).unwrap();
        assert_ne!(a.mailbox_pub, moved.mailbox_pub);
        let other_code = MeetingCode::parse_typed("TND-4F9K-22XQ-8N3Q").unwrap();
        let other = derive_meeting_mailbox(&other_code, &host(), K).unwrap();
        assert_ne!(a.mailbox_pub, other.mailbox_pub);
    }

    #[test]
    fn derivation_works_at_epoch_zero_and_max() {
        let zero = derive_meeting_mailbox(&code(), &host(), 0).unwrap();
        assert_eq!(zero.epoch, 0);
        assert!(derive_meeting_mailbox(&code(), &host(), u64::MAX).is_ok());
    }

    #[test]
    fn signing_key_matches_published_pub() {
        let mb = derive_meeting_mailbox(&code(), &host(), K).unwrap();
        assert_eq!(mb.signing_key().verifying_key().to_bytes(), mb.mailbox_pub);
    }

    #[test]
    fn mailbox_pub_helpers_validate_their_input_kind() {
        let direct = meeting_mailbox_pub_for_host(CODE, HOST, K).unwrap();
        let from_url =
            meeting_mailbox_pub_for_url(CODE, "wss://Relay.Example.COM.:8443/v1/relay", K).unwrap();
        assert_eq!(direct, from_url);
        assert_eq!(
            direct,
            derive_meeting_mailbox(&code(), &host(), K)
                .unwrap()
                .mailbox_pub
        );
        assert!(matches!(
            meeting_mailbox_pub_for_host("TND-4F9K-22XQ", HOST, K),
            Err(CoreError::PairingCodeInvalid)
        ));
        assert!(matches!(
            meeting_mailbox_pub_for_url("TND-4F9K-22XQ", "wss://relay.example.com", K),
            Err(CoreError::PairingCodeInvalid)
        ));
        assert!(matches!(
            meeting_mailbox_pub_for_host(CODE, "relay.example.com:1", K),
            Err(CoreError::InvalidPairingUri(_))
        ));
        assert!(matches!(
            meeting_mailbox_pub_for_host(CODE, "wss://relay.example.com/v1/relay", K),
            Err(CoreError::InvalidPairingUri(_))
        ));
        assert!(matches!(
            meeting_mailbox_pub_for_url(CODE, HOST, K),
            Err(CoreError::InvalidPairingUri(_))
        ));
    }

    #[test]
    fn internationalized_hosts_use_a_labels_only() {
        let a_label = MeetingRelayHost::new("xn--bcher-kva.example").unwrap();
        assert_eq!(a_label.as_str(), "xn--bcher-kva.example");
        for u_label in ["b\u{fc}cher.example", "B\u{dc}CHER.example"] {
            assert!(
                matches!(
                    MeetingRelayHost::new(u_label),
                    Err(CoreError::InvalidPairingUri(_))
                ),
                "{u_label:?}"
            );
        }
        let from_url =
            MeetingRelayHost::from_relay_url("wss://B\u{fc}cher.example:8443/v1/relay", None)
                .unwrap();
        assert_eq!(from_url, a_label);
    }

    #[test]
    fn meeting_key_differs_from_seed() {
        let key = meeting_key_for_vectors(&code(), &host(), K).unwrap();
        let mb = derive_meeting_mailbox(&code(), &host(), K).unwrap();
        assert_ne!(*key, mb.signing_key().to_bytes());
    }

    fn span(issued: u64, ttl: u64) -> Vec<u64> {
        meeting_registration_epochs(issued, issued + ttl)
            .map(|r| r.collect())
            .unwrap()
    }

    #[test]
    fn registration_span_table() {
        assert_eq!(span(K900, 900), [K - 1, K, K + 1]);
        assert_eq!(span(K900 + 119, 900), [K - 1, K, K + 1]);
        assert_eq!(span(K900 + 120, 900), [K, K + 1]);
        assert_eq!(span(K900 + 779, 900), [K, K + 1]);
        assert_eq!(span(K900 + 780, 900), [K, K + 1, K + 2]);
        assert_eq!(span(K900 + 200, 300), [K]);
        assert_eq!(span(60, 900), [0, 1]);
        assert_eq!(span(0, 900), [0, 1]);
        assert_eq!(span(119, 1), [0]);
    }

    #[test]
    fn registration_span_refuses_bad_ttl() {
        assert!(matches!(
            meeting_registration_epochs(K900, K900 + 901),
            Err(CoreError::ProtocolViolation("meeting code ttl above 900 s"))
        ));
        assert!(matches!(
            meeting_registration_epochs(K900, K900),
            Err(CoreError::ProtocolViolation(_))
        ));
        assert!(matches!(
            meeting_registration_epochs(K900 + 1, K900),
            Err(CoreError::ProtocolViolation(_))
        ));
        assert!(matches!(
            meeting_registration_epochs(u64::MAX - 10, u64::MAX),
            Err(CoreError::ProtocolViolation(_))
        ));
    }

    #[test]
    fn ticket_windows_and_close_times() {
        let (i, x) = (K900, K900 + 900);
        let windows: Vec<_> = (K - 1..=K + 1)
            .map(|e| (meeting_ticket_window(i, x, e), meeting_close_at(x, e)))
            .collect();
        assert_eq!(
            windows,
            [
                ((i - 120, K900 + 120), K900 + 120),
                ((i - 120, K900 + 1020), K900 + 900),
                ((i - 120, K900 + 1020), K900 + 900),
            ]
        );
    }

    #[test]
    fn ticket_window_is_never_empty() {
        for issued in (0..3_000).chain([K900, K900 + 899, K900 + 900]) {
            for ttl in [1, 2, 119, 120, 121, 449, 450, 780, 899, 900] {
                let x = issued + ttl;
                for e in meeting_registration_epochs(issued, x).unwrap() {
                    let (nb, na) = meeting_ticket_window(issued, x, e);
                    assert_eq!(nb, issued.saturating_sub(120));
                    assert!(na > nb, "I={issued} ttl={ttl} E={e}");
                    assert!(na - nb <= ttl + 240);
                    assert!(na - nb <= 1140);
                }
            }
        }
    }

    #[test]
    fn every_span_ticket_survives_relay_clock_skew() {
        const RELAY_TICKET_SKEW: u64 = 30;
        for issued in (0..2_800).chain(K900 - 5..K900 + 1_900) {
            for ttl in [1, 2, 119, 120, 121, 450, 780, 899, 900] {
                let x = issued + ttl;
                for e in meeting_registration_epochs(issued, x).unwrap() {
                    let (nb, na) = meeting_ticket_window(issued, x, e);
                    let epoch_end = (e + 1) * 900;
                    let last_host_time = x.min(epoch_end).max(issued);
                    for h in [
                        issued,
                        issued + (last_host_time - issued) / 2,
                        last_host_time,
                    ] {
                        for relay in [h.saturating_sub(120), h, h + 120] {
                            assert!(
                                relay + RELAY_TICKET_SKEW >= nb,
                                "I={issued} ttl={ttl} E={e} h={h} r={relay}"
                            );
                            assert!(
                                relay <= na + RELAY_TICKET_SKEW,
                                "I={issued} ttl={ttl} E={e} h={h} r={relay}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn first_epoch_ticket_outlives_issue_time() {
        let (nb, na) = meeting_ticket_window(K900 + 119, K900 + 1_019, K - 1);
        assert_eq!((nb, na), (K900 - 1, K900 + 239));
    }

    #[test]
    fn dial_plan_table() {
        let plan = |c| meeting_dial_plan(c);
        for (c, first, second) in [
            (K900, K, Some(K - 1)),
            (K900 + 449, K, Some(K - 1)),
            (K900 + 450, K, Some(K + 1)),
            (K900 + 899, K, Some(K + 1)),
            (0, 0, None),
            (449, 0, None),
            (450, 0, Some(1)),
        ] {
            let p = plan(c);
            assert_eq!((p.first, p.second), (first, second), "c={c}");
        }
    }

    #[test]
    fn dial_plan_handles_the_top_of_the_range() {
        let top_epoch = u64::MAX / 900;
        let p = meeting_dial_plan(u64::MAX);
        assert_eq!((p.first, p.second), (top_epoch, Some(top_epoch - 1)));
    }

    #[test]
    fn first_dial_is_in_span_and_host_epoch_is_dialed() {
        for issued in (0..1_900).chain(K900 - 5..K900 + 1_900) {
            for ttl in [1, 60, 119, 120, 121, 450, 780, 899, 900] {
                let x = issued + ttl;
                let span: Vec<u64> = meeting_registration_epochs(issued, x).unwrap().collect();
                assert!((1..=MAX_MEETING_EPOCHS).contains(&span.len()));
                for h in [issued, issued + ttl / 2, x] {
                    let host_epoch = meeting_epoch(h);
                    assert!(span.contains(&host_epoch));
                    assert!(h <= meeting_close_at(x, host_epoch));
                    for skew in (-120i64..=120).step_by(7).chain([-120, 120]) {
                        let Some(c) = h.checked_add_signed(skew) else {
                            continue;
                        };
                        assert!(
                            span.contains(&meeting_dial_plan(c).first),
                            "I={issued} ttl={ttl} h={h} c={c}"
                        );
                    }
                    for skew in (-449i64..=449).step_by(5).chain([-449, 449]) {
                        let Some(c) = h.checked_add_signed(skew) else {
                            continue;
                        };
                        let p = meeting_dial_plan(c);
                        assert!(
                            p.first == host_epoch || p.second == Some(host_epoch),
                            "I={issued} ttl={ttl} h={h} c={c}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn minted_ticket_is_a_register_ticket_for_the_mailbox() {
        let issuer = SigningKey::from_bytes(&[0x71; 32]);
        let mb = derive_meeting_mailbox(&code(), &host(), K).unwrap();
        let ticket =
            mint_meeting_ticket(&issuer, &host(), &mb.mailbox_pub, K900 + 200, K900 + 620).unwrap();
        assert_eq!(ticket.role, RelayAuthRole::Register);
        assert_eq!(ticket.relay_host, HOST);
        assert_eq!(ticket.target_pub, b64url_encode(&mb.mailbox_pub));
        assert_eq!(
            (ticket.not_before, ticket.not_after),
            (K900 + 200, K900 + 620)
        );
        let trusted = [issuer.verifying_key().to_bytes()];
        verify_relay_ticket(
            &ticket,
            &trusted,
            HOST,
            RelayAuthRole::Register,
            &mb.mailbox_pub,
            K900 + 300,
        )
        .unwrap();
        assert!(
            verify_relay_ticket(
                &ticket,
                &trusted,
                HOST,
                RelayAuthRole::Register,
                &mb.mailbox_pub,
                K900 + 621 + 30,
            )
            .is_err()
        );
    }

    #[test]
    fn minted_ticket_refuses_bad_windows_and_keys() {
        let issuer = SigningKey::from_bytes(&[0x71; 32]);
        let mb = derive_meeting_mailbox(&code(), &host(), K).unwrap();
        assert!(mint_meeting_ticket(&issuer, &host(), &mb.mailbox_pub, 100, 100).is_err());
        assert!(mint_meeting_ticket(&issuer, &host(), &mb.mailbox_pub, 101, 100).is_err());
        assert!(mint_meeting_ticket(&issuer, &host(), &[0u8; 32], 100, 200).is_err());
        assert!(mint_meeting_ticket(&issuer, &host(), &mb.mailbox_pub, 100, 1_241).is_err());
        assert!(mint_meeting_ticket(&issuer, &host(), &mb.mailbox_pub, 100, 1_240).is_ok());
    }

    #[test]
    fn constants_match_the_spec() {
        assert_eq!(MEETING_EPOCH_SECS, 900);
        assert_eq!(MEETING_SKEW_COVER_SECS, 120);
        assert_eq!(MAX_MEETING_CODE_TTL_SECS, 900);
        assert_eq!(MEETING_ED25519_INFO, b"tendril-meeting-v1-ed25519");
        assert_eq!(MEETING_ED25519_INFO.len(), 26);
        assert_eq!(MEETING_PREAMBLE, [0x54, 0x4E, 0x44, 0x02, 0x02, 0x01]);
    }
}
