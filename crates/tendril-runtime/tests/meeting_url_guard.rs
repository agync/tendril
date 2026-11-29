//! The relay URL guard of a meeting pairing runs before any Argon2id derivation or dial
//! (`spec/pairing-v1.md` Section 8.3). This binary holds only guard tests, so the process-wide
//! initiator derivation counter proves that no refusal derived anything.

use std::time::Duration;

use tendril_core::error::CoreError;
use tendril_core::identity::EndpointIdentity;
use tendril_core::meeting::MeetingCode;
use tendril_core::roster::Roster;
use tendril_runtime::{
    MeetingHost, MeetingHostOptions, MeetingPairOptions, RosterAccess, RuntimeError,
    initiator_argon2_peak, pair_meeting, validate_meeting_relay_url,
};

const REFUSED: [&str; 9] = [
    "wss://h.example/v2/relay",
    "relay:wss://h.example/v1/relay",
    "broker+wss://h.example",
    "direct:1.2.3.4:5",
    "iroh://x",
    "wss://h.example/v1/relay#key",
    "wss://h.example/other",
    "ws://h.example/v1/relay",
    "wss://user:pw@h.example/v1/relay",
];

fn code() -> MeetingCode {
    MeetingCode::parse_typed("TND-4F9K-22XQ-8N3P").expect("code")
}

#[test]
fn the_guard_refuses_every_non_v1_relay_form() {
    for url in REFUSED {
        assert!(
            matches!(
                validate_meeting_relay_url(url, false),
                Err(CoreError::InvalidPairingUri(_))
            ),
            "{url}"
        );
    }
}

#[test]
fn cleartext_off_loopback_passes_only_with_the_opt_in() {
    let url = "ws://h.example/v1/relay";
    assert!(validate_meeting_relay_url(url, false).is_err());
    assert!(validate_meeting_relay_url(url, true).is_ok());
    assert!(validate_meeting_relay_url("ws://127.0.0.1:9/v1/relay", false).is_ok());
    assert!(validate_meeting_relay_url("wss://h.example/v1/relay", false).is_ok());
}

#[tokio::test]
async fn pair_meeting_refuses_a_bad_url_with_zero_derivations() {
    let identity = EndpointIdentity::generate().expect("identity");
    for url in REFUSED {
        let err = pair_meeting(
            &identity,
            RosterAccess::memory(Roster::new()),
            code(),
            MeetingPairOptions::new(url),
        )
        .await
        .expect_err(url);
        assert!(
            matches!(
                err.error,
                RuntimeError::Core(CoreError::InvalidPairingUri(_))
            ),
            "{url}: {:?}",
            err.error
        );
        assert!(!err.committed);
    }
    assert_eq!(initiator_argon2_peak(), 0, "no refusal ran Argon2id");
}

#[tokio::test]
async fn a_host_refuses_a_bad_url_before_it_issues_a_code() {
    let identity = std::sync::Arc::new(EndpointIdentity::generate().expect("identity"));
    for url in REFUSED {
        let host = MeetingHost::new(
            std::sync::Arc::clone(&identity),
            RosterAccess::memory(Roster::new()),
            MeetingHostOptions::new(url),
        );
        let err = host.open().await.expect_err(url);
        assert!(
            matches!(err, RuntimeError::Core(CoreError::InvalidPairingUri(_))),
            "{url}: {err:?}"
        );
        assert!(matches!(
            host.next_event(
                &tendril_core::meeting::MeetingId([0; 16]),
                Duration::from_millis(1)
            )
            .await,
            Err(RuntimeError::Core(CoreError::MeetingNotFound))
        ));
    }
}
