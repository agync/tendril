//! End to end: a real in-process `tendril-relay` with delegated meeting tickets, a
//! [`MeetingHost`] and `pair_meeting` (`spec/pairing-v1.md` Section 8, ADR 0006).

mod meeting_common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use meeting_common::{
    RELAY_HOST, RecordingProxy, RegisterReply, ScriptedRelay, current_epoch, dial_meeting_mailbox,
    host_options, identity, issuer_pub, meeting_relay, memory_roster, new_host,
    new_host_with_budget, old_relay, open_relay,
};
use tendril_core::error::CoreError;
use tendril_core::meeting::{
    MeetingAdmission, MeetingCode, MeetingFailure, MeetingRelayHost, derive_meeting_mailbox,
};
use tendril_core::v2::V2PairOutcome;
use tendril_relay::RelayClientMsg;
use tendril_runtime::{
    MeetingBudget, MeetingEvent, MeetingPairOptions, RelayClientAuth, RelayListener,
    RelayListenerConfig, RuntimeError, pair_meeting,
};

const WAIT: Duration = Duration::from_secs(20);

fn pair_options(relay_url: &str) -> MeetingPairOptions {
    MeetingPairOptions {
        expected_host: Some(RELAY_HOST.to_owned()),
        ..MeetingPairOptions::new(relay_url)
    }
}

fn typed(code: &str) -> MeetingCode {
    MeetingCode::parse_typed(code).expect("typed code")
}

fn assert_stream_yields_nothing(result: Result<usize, RuntimeError>) {
    assert!(
        !matches!(result, Ok(n) if n > 0),
        "a refused meeting stream carries no byte"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_host_and_client_pair_over_a_meeting_mailbox_with_sas() {
    let host_identity = identity();
    let client_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let host_roster = memory_roster();
    let client_roster = memory_roster();
    let host = new_host(&host_identity, &host_roster, host_options(&relay.ws_url()));

    let opened = host.open().await.expect("open meeting");
    assert_eq!(opened.admission, MeetingAdmission::Ticket);
    assert!((2..=3).contains(&opened.epochs.len()));
    assert_eq!(opened.expires_at - opened.issued_at, 900);

    let paired = pair_meeting(
        &client_identity,
        client_roster.clone(),
        typed(&opened.code),
        pair_options(&relay.ws_url()),
    )
    .await
    .expect("pair over the meeting mailbox");

    let event = host.next_event(&opened.id, WAIT).await.expect("event");
    let MeetingEvent::Paired(outcome) = event else {
        panic!("expected a paired event, got {event:?}");
    };
    let V2PairOutcome::ResponderPending {
        device_id,
        pairing_sas,
        ..
    } = *outcome
    else {
        panic!("expected a responder outcome");
    };
    assert_eq!(pairing_sas, paired.sas);
    assert!(
        tendril_runtime::initiator_argon2_peak() >= 1,
        "the client derived its mailbox and PAKE keys"
    );
    assert!(
        matches!(
            host.next_event(&opened.id, Duration::from_millis(300))
                .await,
            Err(RuntimeError::Timeout(_))
        ),
        "one pairing is reported once, and nothing else follows it"
    );
    assert_eq!(device_id, client_identity.device_id());
    assert_eq!(paired.host_id, host_identity.host_id());

    let client_pending = client_roster
        .load()
        .expect("client roster")
        .pending_hosts_json();
    assert_eq!(client_pending[0]["sas_required"], true);
    let client_json = serde_json::to_string(&client_roster.load().expect("client roster"))
        .expect("serialize roster");
    assert!(
        !client_json.contains(&relay.local_addr().port().to_string()),
        "a meeting pairing persists no route"
    );

    for (roster, peer) in [
        (&host_roster, device_id.as_str()),
        (&client_roster, paired.host_id.as_str()),
    ] {
        let confirm = |sas: Option<&str>, bypass: bool| {
            roster.update(|r| {
                if bypass {
                    r.confirm_peer_without_sas(peer).map(|_| ())
                } else {
                    r.confirm_peer(peer, sas).map(|_| ())
                }
                .map_err(Into::into)
            })
        };
        assert!(
            confirm(None, true).is_err(),
            "fingerprint-only confirmation must fail"
        );
        assert!(confirm(None, false).is_err(), "a missing SAS must fail");
        assert!(
            confirm(Some("000000"), false).is_err(),
            "a wrong SAS must fail"
        );
        confirm(Some(&paired.sas), false).expect("the matching SAS confirms");
    }

    host.close(&opened.id).await.expect("close");
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n2_wrong_code_ends_with_meeting_not_found_after_two_dials() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let proxy = RecordingProxy::start(relay.ws_url()).await;
    let host_roster = memory_roster();
    let host = new_host(&host_identity, &host_roster, host_options(&relay.ws_url()));
    let opened = host.open().await.expect("open meeting");

    let err = pair_meeting(
        &identity(),
        memory_roster(),
        typed("TND-4F9K-22XQ-8N3P"),
        pair_options(&proxy.url),
    )
    .await
    .expect_err("a wrong code finds no meeting");
    assert_eq!(err.error.code(), "meeting_not_found");
    assert!(!err.committed);

    let dials: Vec<_> = proxy
        .frames()
        .into_iter()
        .filter_map(|f| match f {
            RelayClientMsg::Dial { init_frame, .. } => Some(init_frame),
            _ => None,
        })
        .collect();
    assert_eq!(dials.len(), 2, "one dial per candidate epoch, no more");
    assert!(
        dials.iter().all(Option::is_none),
        "no dial carries init_frame"
    );
    assert!(
        matches!(
            host.next_event(&opened.id, Duration::from_millis(200))
                .await,
            Err(RuntimeError::Timeout(_))
        ),
        "the host saw no stream and did no work"
    );

    let paired = pair_meeting(
        &identity(),
        memory_roster(),
        typed(&opened.code),
        pair_options(&relay.ws_url()),
    )
    .await;
    assert!(paired.is_ok(), "the meeting still pairs the right code");
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n3_foreign_preambles_close_without_a_byte_and_count_as_decoys() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let mut options = host_options(&relay.ws_url());
    options.config.decoy_cap = 3;
    let host = new_host(&host_identity, &memory_roster(), options);
    let opened = host.open().await.expect("open meeting");
    let epoch = current_epoch();
    assert!(opened.epochs.contains(&epoch));

    let wire_v1_pair = [0x54, 0x4E, 0x44, 0x01, 0x01, 0x00];
    let v2_session = [0x54, 0x4E, 0x44, 0x02, 0x01, 0x00];
    let v2_pake_other_flags = [0x54, 0x4E, 0x44, 0x02, 0x02, 0x00];
    for preamble in [wire_v1_pair, v2_session, v2_pake_other_flags] {
        let mut stream = dial_meeting_mailbox(&relay.ws_url(), &opened.code, epoch, WAIT).await;
        stream.send_chunk(&preamble).await.expect("send preamble");
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(WAIT, stream.recv_chunk(&mut buf))
            .await
            .expect("host closes the stream");
        assert_stream_yields_nothing(read);
    }

    let event = host.next_event(&opened.id, WAIT).await.expect("event");
    assert_eq!(event, MeetingEvent::Failed(MeetingFailure::DecoyCap));
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n4_n8_no_standby_no_fast_open_one_dial_without_init_frame() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let proxy = RecordingProxy::start(relay.ws_url()).await;
    let host_roster = memory_roster();
    let host = new_host(&host_identity, &host_roster, host_options(&proxy.url));
    let opened = host.open().await.expect("open meeting");

    pair_meeting(
        &identity(),
        memory_roster(),
        typed(&opened.code),
        pair_options(&proxy.url),
    )
    .await
    .expect("pair");
    host.next_event(&opened.id, WAIT)
        .await
        .expect("paired event");

    // The host registers again after the stream, so wait for that frame before reading.
    let registers_before = opened.epochs.len();
    let deadline = std::time::Instant::now() + WAIT;
    while std::time::Instant::now() < deadline {
        let registers = proxy
            .frames()
            .iter()
            .filter(|f| matches!(f, RelayClientMsg::Register { .. }))
            .count();
        if registers > registers_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let frames = proxy.frames();
    assert!(
        !frames
            .iter()
            .any(|f| matches!(f, RelayClientMsg::Standby { .. })),
        "a meeting registration never opens a standby socket"
    );
    for frame in &frames {
        if let RelayClientMsg::Register { fast_open, .. } = frame {
            assert_eq!(*fast_open, None, "register never asks for fast_open");
        }
    }
    let dials: Vec<_> = frames
        .iter()
        .filter_map(|f| match f {
            RelayClientMsg::Dial { init_frame, .. } => Some(init_frame.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(dials, vec![None], "one dial, no init_frame, no second dial");
    let accepts = frames
        .iter()
        .filter(|f| matches!(f, RelayClientMsg::Accept { .. }))
        .count();
    assert_eq!(accepts, 1);
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n6_open_relay_reports_open_admission_and_displacement_fails_the_meeting() {
    clear_of_epoch_edges().await;
    let relay = open_relay().await;
    let host_identity = identity();
    let host = new_host(
        &host_identity,
        &memory_roster(),
        host_options(&relay.ws_url()),
    );
    let opened = host.open().await.expect("open meeting");
    assert_eq!(opened.admission, MeetingAdmission::Open);

    let code = typed(&opened.code);
    let relay_host = MeetingRelayHost::new(RELAY_HOST).expect("host");
    let mailbox = derive_meeting_mailbox(&code, &relay_host, opened.epochs[0]).expect("mailbox");
    let _displacer = RelayListener::bind_with_config(
        relay.ws_url(),
        Some(RELAY_HOST.to_owned()),
        mailbox.signing_key(),
        RelayClientAuth::None,
        RelayListenerConfig::new().without_standby(),
    )
    .await
    .expect("a code holder registers the same mailbox");

    let event = host.next_event(&opened.id, WAIT).await.expect("event");
    assert_eq!(event, MeetingEvent::Failed(MeetingFailure::Displaced));
    assert!(
        matches!(
            host.next_event(&opened.id, Duration::from_millis(50)).await,
            Err(RuntimeError::Core(CoreError::MeetingNotFound))
        ),
        "a failed meeting leaves the table once its event is read"
    );
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n7_a_relay_without_meeting_tickets_gives_relay_unsupported_and_no_code() {
    let host_identity = identity();
    let relay = old_relay(issuer_pub(&host_identity)).await;
    let host = new_host(
        &host_identity,
        &memory_roster(),
        host_options(&relay.ws_url()),
    );
    let err = host
        .open()
        .await
        .expect_err("an old relay cannot host a meeting");
    assert_eq!(err.code(), "meeting_relay_unsupported");
    assert!(matches!(
        err,
        RuntimeError::Core(CoreError::Meeting(MeetingFailure::RelayUnsupported))
    ));
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n10_require_relay_admission_refuses_an_open_relay_before_any_register() {
    let relay = open_relay().await;
    let proxy = RecordingProxy::start(relay.ws_url()).await;
    let mut options = host_options(&proxy.url);
    options.require_relay_admission = true;
    let host = new_host(&identity(), &memory_roster(), options);
    let err = host.open().await.expect_err("an open relay is refused");
    assert_eq!(err.code(), "meeting_admission_required");
    assert!(
        !proxy
            .frames()
            .iter()
            .any(|f| matches!(f, RelayClientMsg::Register { .. })),
        "no register frame reached the relay"
    );
    relay.stop().await.expect("stop relay");
}

/// Call this before the `open` of a test that counts keys, or that needs the re-registration of
/// one. 120 s into an epoch the host gives up the key of the epoch before: a retry then neither
/// succeeds nor fails the meeting. 120 s before the end of an epoch a new meeting gets one key
/// more. This waits past such a moment when it is less than 15 s away.
async fn clear_of_epoch_edges() {
    use tendril_core::meeting::{MEETING_EPOCH_SECS, MEETING_SKEW_COVER_SECS};

    let into = meeting_common::now() % MEETING_EPOCH_SECS;
    for edge in [
        MEETING_SKEW_COVER_SECS,
        MEETING_EPOCH_SECS - MEETING_SKEW_COVER_SECS,
    ] {
        if let Some(left) = edge.checked_sub(into).filter(|left| *left < 15) {
            tokio::time::sleep(Duration::from_secs(left + 1)).await;
        }
    }
}

fn span_now() -> usize {
    let issued = meeting_common::now();
    tendril_core::meeting::meeting_registration_epochs(issued, issued + 900)
        .expect("span")
        .count()
}

fn first_key_times(registers: &Mutex<Vec<(usize, std::time::Instant)>>) -> Vec<std::time::Instant> {
    registers
        .lock()
        .expect("registers")
        .iter()
        .filter(|(key, _)| *key == 0)
        .map(|(_, at)| *at)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n9_rate_limited_reregistration_is_retried_and_the_meeting_stays_live() {
    clear_of_epoch_edges().await;
    let registers = Arc::new(Mutex::new(Vec::new()));
    let span = span_now();
    let relay = ScriptedRelay::start(
        Some(vec!["register".to_owned()]),
        |key, nth| match (key, nth) {
            (0, 2 | 3) => RegisterReply::Error("rate_limited"),
            _ => RegisterReply::Registered,
        },
        Arc::clone(&registers),
    )
    .await;
    let host = new_host(&identity(), &memory_roster(), host_options(&relay.url));
    let opened = host.open().await.expect("open meeting");
    assert_eq!(opened.epochs.len(), span);
    relay.drop_first_registration();

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while first_key_times(&registers).len() < 4 {
        assert!(
            std::time::Instant::now() < deadline,
            "the host kept retrying: {} registers",
            first_key_times(&registers).len()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let times = first_key_times(&registers);
    let first_retry = times[2].duration_since(times[1]);
    let second_retry = times[3].duration_since(times[2]);
    assert!(first_retry >= Duration::from_millis(450), "{first_retry:?}");
    assert!(
        second_retry >= Duration::from_millis(950),
        "{second_retry:?}"
    );
    assert!(
        matches!(
            host.next_event(&opened.id, Duration::from_millis(200))
                .await,
            Err(RuntimeError::Timeout(_))
        ),
        "the meeting stays live"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n9_a_reregistration_refused_after_every_retry_fails_the_meeting() {
    clear_of_epoch_edges().await;
    let registers = Arc::new(Mutex::new(Vec::new()));
    let relay = ScriptedRelay::start(
        Some(vec!["register".to_owned()]),
        |key, nth| match (key, nth) {
            (0, 2..) => RegisterReply::Error("rate_limited"),
            _ => RegisterReply::Registered,
        },
        Arc::clone(&registers),
    )
    .await;
    let host = new_host(&identity(), &memory_roster(), host_options(&relay.url));
    let opened = host.open().await.expect("open meeting");
    relay.drop_first_registration();
    let event = host
        .next_event(&opened.id, Duration::from_secs(30))
        .await
        .expect("event");
    assert_eq!(event, MeetingEvent::Failed(MeetingFailure::QuotaExhausted));
    assert_eq!(
        first_key_times(&registers).len(),
        1 + 1 + 4,
        "the first registration, the re-registration and four retries"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n12_an_expired_meeting_reports_once_and_leaves_the_table() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let mut options = host_options(&relay.ws_url());
    options.config.code_ttl_secs = 3;
    let host = new_host(&host_identity, &memory_roster(), options);
    let opened = host.open().await.expect("open meeting");
    let event = host.next_event(&opened.id, WAIT).await.expect("event");
    assert_eq!(event, MeetingEvent::Expired);
    assert!(matches!(
        host.next_event(&opened.id, Duration::from_millis(50)).await,
        Err(RuntimeError::Core(CoreError::MeetingNotFound))
    ));
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n5_a_busy_host_budget_defers_pairing_without_costing_a_decoy() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let mut options = host_options(&relay.ws_url());
    options.config.decoy_cap = 1;
    let budget = MeetingBudget::new();
    let host = new_host_with_budget(&host_identity, &memory_roster(), options, budget.clone());
    let opened = host.open().await.expect("open meeting");

    let held = budget
        .argon2_semaphore()
        .acquire_owned()
        .await
        .expect("take the meeting permit");
    let starved = pair_meeting(
        &identity(),
        memory_roster(),
        typed(&opened.code),
        MeetingPairOptions {
            handshake_timeout: Duration::from_secs(5),
            ..pair_options(&relay.ws_url())
        },
    )
    .await
    .expect_err("the host answers nothing while its budget is busy");
    assert!(!starved.committed);
    drop(held);
    assert_eq!(budget.available_permits(), 1);

    assert!(
        matches!(
            host.next_event(&opened.id, Duration::from_millis(300))
                .await,
            Err(RuntimeError::Timeout(_))
        ),
        "a starved permit costs no decoy, so a cap of one is not reached"
    );
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        let paired = pair_meeting(
            &identity(),
            memory_roster(),
            typed(&opened.code),
            pair_options(&relay.ws_url()),
        )
        .await;
        match paired {
            Ok(_) => break,
            Err(err) if err.error.code() == "meeting_not_found" => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "host never re-registered"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(err) => panic!("pair after the budget freed: {err:?}"),
        }
    }
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n13_no_second_dial_follows_a_pake_failure() {
    let relay = open_relay().await;
    let proxy = RecordingProxy::start(relay.ws_url()).await;
    let code = "TND-4F9K-22XQ-8N3P";
    let relay_host = MeetingRelayHost::new(RELAY_HOST).expect("host");
    let plan = tendril_core::meeting::meeting_dial_plan(meeting_common::now());
    assert!(plan.second.is_some() || plan.first == 0);
    let mailbox = derive_meeting_mailbox(&typed(code), &relay_host, plan.first).expect("mailbox");
    let mut hostile = RelayListener::bind_with_config(
        relay.ws_url(),
        Some(RELAY_HOST.to_owned()),
        mailbox.signing_key(),
        RelayClientAuth::None,
        RelayListenerConfig::new().without_standby(),
    )
    .await
    .expect("register the mailbox");
    tokio::spawn(async move {
        use tendril_runtime::PathListener;
        if let Ok(mut stream) = hostile.accept().await {
            let mut buf = vec![0u8; 65_536];
            let _ = stream.recv_chunk(&mut buf).await;
            let _ = stream.close().await;
        }
    });

    let err = pair_meeting(
        &identity(),
        memory_roster(),
        typed(code),
        pair_options(&proxy.url),
    )
    .await
    .expect_err("the host never answers the PAKE");
    assert_ne!(err.error.code(), "meeting_not_found");
    let dials = proxy
        .frames()
        .iter()
        .filter(|f| matches!(f, RelayClientMsg::Dial { .. }))
        .count();
    assert_eq!(dials, 1, "the attempt is bound to the first stream");
    relay.stop().await.expect("stop relay");
}

struct FixedResolver(std::net::IpAddr);

#[async_trait::async_trait]
impl tendril_runtime::providers::HostResolver for FixedResolver {
    async fn resolve(
        &self,
        _host: &str,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, RuntimeError> {
        Ok(vec![std::net::SocketAddr::new(self.0, port)])
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n14_cleartext_off_loopback_runs_under_the_address_policy() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let host = new_host(
        &host_identity,
        &memory_roster(),
        host_options(&relay.ws_url()),
    );
    let opened = host.open().await.expect("open meeting");
    let url = format!("ws://relay.test:{}/v1/relay", relay.local_addr().port());

    let allowed = pair_meeting(
        &identity(),
        memory_roster(),
        typed(&opened.code),
        MeetingPairOptions {
            allow_insecure_ws: true,
            resolver: Some(Arc::new(FixedResolver("127.0.0.1".parse().expect("ip")))),
            ..pair_options(&url)
        },
    )
    .await;
    assert!(allowed.is_ok(), "{:?}", allowed.err());

    let blocked = pair_meeting(
        &identity(),
        memory_roster(),
        typed(&opened.code),
        MeetingPairOptions {
            allow_insecure_ws: true,
            resolver: Some(Arc::new(FixedResolver(
                "169.254.169.254".parse().expect("ip"),
            ))),
            ..pair_options(&url)
        },
    )
    .await
    .expect_err("a name that resolves to a blocked address is refused");
    assert!(
        matches!(blocked.error, RuntimeError::Egress { .. }),
        "{:?}",
        blocked.error
    );
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n15_unread_events_survive_the_end_of_the_meeting_in_order() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let mut options = host_options(&relay.ws_url());
    options.config.code_ttl_secs = 5;
    let host = new_host(&host_identity, &memory_roster(), options);
    let opened = host.open().await.expect("open meeting");
    pair_meeting(
        &identity(),
        memory_roster(),
        typed(&opened.code),
        pair_options(&relay.ws_url()),
    )
    .await
    .expect("pair");

    tokio::time::sleep(Duration::from_secs(7)).await;
    let first = host
        .next_event(&opened.id, Duration::from_millis(100))
        .await
        .expect("the pairing is still readable after the meeting expired");
    assert!(matches!(first, MeetingEvent::Paired(_)), "{first:?}");
    let second = host
        .next_event(&opened.id, Duration::from_millis(100))
        .await
        .expect("then the terminal event");
    assert_eq!(second, MeetingEvent::Expired);
    assert!(matches!(
        host.next_event(&opened.id, Duration::from_millis(50)).await,
        Err(RuntimeError::Core(CoreError::MeetingNotFound))
    ));
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n16_a_waiter_across_the_terminal_event_loses_nothing() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let mut options = host_options(&relay.ws_url());
    options.config.code_ttl_secs = 5;
    let host = Arc::new(new_host(&host_identity, &memory_roster(), options));
    let opened = host.open().await.expect("open meeting");

    let waiter = {
        let host = Arc::clone(&host);
        let id = opened.id;
        tokio::spawn(async move { host.next_event(&id, WAIT).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    pair_meeting(
        &identity(),
        memory_roster(),
        typed(&opened.code),
        pair_options(&relay.ws_url()),
    )
    .await
    .expect("pair");
    let first = waiter.await.expect("waiter task").expect("waiter event");
    assert!(matches!(first, MeetingEvent::Paired(_)), "{first:?}");

    let second_waiter = {
        let host = Arc::clone(&host);
        let id = opened.id;
        tokio::spawn(async move { host.next_event(&id, WAIT).await })
    };
    assert_eq!(
        second_waiter
            .await
            .expect("waiter task")
            .expect("the terminal event reaches a waiter that held the queue across it"),
        MeetingEvent::Expired
    );
    assert!(matches!(
        host.next_event(&opened.id, Duration::from_millis(50)).await,
        Err(RuntimeError::Core(CoreError::MeetingNotFound))
    ));
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n17_a_dropped_open_releases_the_meeting_it_started() {
    let host_identity = identity();
    let relay = meeting_relay(issuer_pub(&host_identity)).await;
    let mut options = host_options(&relay.ws_url());
    options.config.live_quota = 3;
    let host = new_host(&host_identity, &memory_roster(), options);

    {
        let mut open = std::pin::pin!(host.open());
        let first = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(open.as_mut(), cx))
        })
        .await;
        assert!(first.is_pending(), "the derivation outlasts the first poll");
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let again = host
        .open()
        .await
        .expect("the slot of the dropped open was released");
    host.close(&again.id).await.expect("close");
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n17_an_open_dropped_while_registering_closes_its_registrations() {
    let silent = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let registers = Arc::new(Mutex::new(Vec::new()));
    let script_silent = Arc::clone(&silent);
    let relay = ScriptedRelay::start(
        Some(vec!["register".to_owned()]),
        move |_, _| {
            if script_silent.load(std::sync::atomic::Ordering::SeqCst) {
                RegisterReply::Silent
            } else {
                RegisterReply::Registered
            }
        },
        Arc::clone(&registers),
    )
    .await;
    let mut options = host_options(&relay.url);
    options.config.live_quota = 3;
    let host = new_host(&identity(), &memory_roster(), options);

    let dropped = tokio::time::timeout(Duration::from_secs(2), host.open()).await;
    assert!(dropped.is_err(), "the relay never admits the registrations");
    tokio::time::sleep(Duration::from_millis(500)).await;
    silent.store(false, std::sync::atomic::Ordering::SeqCst);
    let again = host
        .open()
        .await
        .expect("the registrations and the slot of the dropped open were released");
    host.close(&again.id).await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n18_a_protocol_error_on_reregistration_fails_the_meeting_at_once() {
    clear_of_epoch_edges().await;
    let registers = Arc::new(Mutex::new(Vec::new()));
    let relay = ScriptedRelay::start(
        Some(vec!["register".to_owned()]),
        |_, _| RegisterReply::Registered,
        Arc::clone(&registers),
    )
    .await;
    let host = new_host(&identity(), &memory_roster(), host_options(&relay.url));
    let opened = host.open().await.expect("open meeting");
    relay.announce_wrong_host();
    relay.drop_first_registration();
    let event = host
        .next_event(&opened.id, Duration::from_secs(10))
        .await
        .expect("a host mismatch is final, not retried until the registration closes");
    assert_eq!(event, MeetingEvent::Failed(MeetingFailure::RelayError));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n19_a_stream_then_a_tight_relay_quota_leaves_the_meeting_live() {
    clear_of_epoch_edges().await;
    let host_identity = identity();
    let issued = meeting_common::now();
    let span = tendril_core::meeting::meeting_registration_epochs(issued, issued + 900)
        .expect("span")
        .count();
    let relay = meeting_common::meeting_relay_with(
        issuer_pub(&host_identity),
        tendril_relay::MeetingTicketConfig {
            issuer_live_quota: span,
            ..tendril_relay::MeetingTicketConfig::default()
        },
    )
    .await;
    let host = new_host(
        &host_identity,
        &memory_roster(),
        host_options(&relay.ws_url()),
    );
    let opened = host.open().await.expect("open meeting");

    let mut decoy =
        dial_meeting_mailbox(&relay.ws_url(), &opened.code, opened.epochs[0], WAIT).await;
    decoy
        .send_chunk(&[0x54, 0x4E, 0x44, 0x01, 0x01, 0x00])
        .await
        .expect("send");
    let mut buf = [0u8; 8];
    let _ = tokio::time::timeout(WAIT, decoy.recv_chunk(&mut buf)).await;

    assert!(
        matches!(
            host.next_event(&opened.id, Duration::from_secs(9)).await,
            Err(RuntimeError::Timeout(_))
        ),
        "the re-registration retries a rate_limited answer and the meeting stays live"
    );
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        match pair_meeting(
            &identity(),
            memory_roster(),
            typed(&opened.code),
            pair_options(&relay.ws_url()),
        )
        .await
        {
            Ok(_) => break,
            Err(err) if err.error.code() == "meeting_not_found" => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "no registration came back"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(err) => panic!("pair: {err:?}"),
        }
    }
    relay.stop().await.expect("stop relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n20_a_relay_outage_during_reregistration_does_not_fail_the_meeting() {
    use meeting_common::UpgradeMode;

    for outage in [UpgradeMode::ServiceUnavailable, UpgradeMode::Reset] {
        clear_of_epoch_edges().await;
        let registers = Arc::new(Mutex::new(Vec::new()));
        let relay = ScriptedRelay::start(
            Some(vec!["register".to_owned()]),
            |_, _| RegisterReply::Registered,
            Arc::clone(&registers),
        )
        .await;
        let host = new_host(&identity(), &memory_roster(), host_options(&relay.url));
        let opened = host.open().await.expect("open meeting");
        let before = registers.lock().expect("registers").len();

        relay.set_upgrade_mode(outage);
        relay.drop_first_registration();
        assert!(
            matches!(
                host.next_event(&opened.id, Duration::from_secs(3)).await,
                Err(RuntimeError::Timeout(_))
            ),
            "the meeting stays live through the outage"
        );
        assert_eq!(registers.lock().expect("registers").len(), before);

        relay.set_upgrade_mode(UpgradeMode::Normal);
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while registers.lock().expect("registers").len() <= before {
            assert!(
                std::time::Instant::now() < deadline,
                "the host registered again once the relay was back"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(matches!(
            host.next_event(&opened.id, Duration::from_millis(200))
                .await,
            Err(RuntimeError::Timeout(_))
        ));
    }
}
