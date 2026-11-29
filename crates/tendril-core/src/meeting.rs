//! Meeting mailboxes: a shared pairing code and a relay host derive the same
//! per-epoch relay mailbox on both sides (`spec/pairing-v1.md` Section 8).
//!
//! This module holds the derivation and the epoch arithmetic. It does no I/O
//! and reads no clock: every time is a Unix-seconds argument.

use core::fmt;
use core::net::Ipv6Addr;
use core::ops::RangeInclusive;

use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::crypto::{
    ARGON2_KEY_LEN, CODE_ALPHABET, b64url_encode, hkdf_sha256_32, is_valid_ed25519_public_key,
    normalize_code,
};
use crate::error::CoreError;
use crate::pairing::PairingCodeKind;
use crate::relay_auth::{RelayAuthRole, RelayTicket, mint_relay_ticket};
use crate::v2::{
    PAKE_ARGON2_MEMORY_KIB, PAKE_ARGON2_PARALLELISM, PAKE_ARGON2_TIME, canonical_relay_host,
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

/// Unmatched `msg1` and bad preambles a meeting tolerates before it fails.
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
