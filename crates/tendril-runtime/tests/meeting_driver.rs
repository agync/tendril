//! The meeting responder driver against in-process streams: Argon2id permit handling and the
//! separation from the endpoint's other PAKE budgets (ADR 0006 Section 6).

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use tempfile::tempdir;
use tendril_core::identity::EndpointIdentity;
use tendril_core::meeting::{
    MeetingAction, MeetingAdmission, MeetingBook, MeetingCode, MeetingHostConfig, MeetingId,
    MeetingRelayHost, MeetingStreamOutcome,
};
use tendril_core::pairing::{PairingCodeKind, PairingConfig, PairingManager, PairingPathKind};
use tendril_core::roster::Roster;
use tendril_runtime::{
    LocalDialer, LocalListener, MeetingBudget, MeetingInitiatorOutcome, MeetingResponderEnv,
    PathDialer, PathListener, RosterAccess, V2ResponderConfig, V2ResponderState,
    drive_v2_meeting_initiator, drive_v2_meeting_responder, drive_v2_pake_pair_initiator,
    drive_v2_pake_pair_responder,
};
use tokio::sync::Mutex as AsyncMutex;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn revealed_meeting() -> (Arc<AsyncMutex<MeetingBook>>, MeetingId, String) {
    let mut book = MeetingBook::new(MeetingHostConfig::default());
    let issuer = SigningKey::from_bytes(&[0x42; 32]);
    let host = MeetingRelayHost::new("localhost").expect("host");
    let at = now();
    let (id, actions) = book.open(host, &issuer, at).expect("open");
    for action in actions {
        if let MeetingAction::Register { epoch, attempt, .. } = action {
            book.on_registered(&id, epoch, attempt, MeetingAdmission::Ticket, at);
        }
    }
    let code = book.reveal_code(&id).expect("revealed").to_owned();
    (Arc::new(AsyncMutex::new(book)), id, code)
}

fn env(
    book: &Arc<AsyncMutex<MeetingBook>>,
    id: MeetingId,
    identity: &Arc<EndpointIdentity>,
    state: V2ResponderState,
) -> MeetingResponderEnv {
    MeetingResponderEnv {
        id,
        identity: Arc::clone(identity),
        book: Arc::clone(book),
        roster: RosterAccess::memory(Roster::new()),
        state,
        paired: Arc::new(Mutex::new(None)),
        on_actions: Arc::new(|_| {}),
    }
}

fn meeting_state(wait: Duration) -> V2ResponderState {
    V2ResponderState::with_config(V2ResponderConfig {
        max_concurrent_argon2: 1,
        argon2_acquire_timeout: wait,
        ..V2ResponderConfig::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starved_argon2_permit_closes_the_stream_without_a_reply() {
    let (book, id, _code) = revealed_meeting();
    let host_identity = Arc::new(EndpointIdentity::generate().expect("identity"));
    let state = meeting_state(Duration::from_millis(1));
    let held = state
        .argon2_semaphore()
        .acquire_owned()
        .await
        .expect("take the only permit");
    let env = env(&book, id, &host_identity, state);

    let dir = tempdir().expect("dir");
    let mut listener = LocalListener::bind(common::ipc_path(&dir, "starved.sock")).expect("bind");
    let endpoint = listener.local_endpoint();
    let host = tokio::spawn(async move {
        let mut stream = listener.accept().await.expect("accept");
        drive_v2_meeting_responder(stream.as_mut(), &env).await
    });

    let mut client = LocalDialer::new().dial(&endpoint).await.expect("dial");
    let wrong = MeetingCode::parse_typed("TND-4F9K-22XQ-8N3P").expect("code");
    let client_identity = EndpointIdentity::generate().expect("identity");
    let driven = drive_v2_meeting_initiator(
        client.as_mut(),
        &client_identity,
        "device".to_owned(),
        "cli".to_owned(),
        wrong,
        Duration::from_secs(10),
    )
    .await;
    assert!(driven.is_err(), "the host sent no msg2");
    assert_eq!(
        host.await.expect("host task"),
        MeetingStreamOutcome::PermitTimedOut
    );
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_mailbox_pairing_does_not_wait_for_a_busy_meeting_permit() {
    let host_identity = Arc::new(EndpointIdentity::generate().expect("identity"));
    let client_identity = EndpointIdentity::generate().expect("identity");
    let budget = MeetingBudget::shared_for(&host_identity);
    let identity_state = V2ResponderState::new();
    assert!(
        !Arc::ptr_eq(
            &budget.argon2_semaphore(),
            &identity_state.argon2_semaphore()
        ),
        "the meeting budget is its own"
    );
    let _busy = budget
        .argon2_semaphore()
        .acquire_owned()
        .await
        .expect("saturate the meeting budget");
    assert_eq!(budget.available_permits(), 0);

    let at = now();
    let mut manager = PairingManager::new(PairingConfig::default());
    let code = manager
        .issue_code(PairingCodeKind::Remote3Group, at)
        .expect("code");
    let manager = Arc::new(Mutex::new(manager));
    let roster = Mutex::new(Roster::new());

    let dir = tempdir().expect("dir");
    let mut listener = LocalListener::bind(common::ipc_path(&dir, "identity.sock")).expect("bind");
    let endpoint = listener.local_endpoint();
    let host_for_task = Arc::clone(&host_identity);
    let server = tokio::spawn(async move {
        let mut stream = listener.accept().await.expect("accept");
        drive_v2_pake_pair_responder(
            stream.as_mut(),
            &host_for_task,
            &manager,
            &roster,
            PairingPathKind::Remote,
            at,
            &identity_state,
            None,
        )
        .await
    });
    let mut client = LocalDialer::new().dial(&endpoint).await.expect("dial");
    let paired = tokio::time::timeout(
        Duration::from_secs(20),
        drive_v2_pake_pair_initiator(
            client.as_mut(),
            &client_identity,
            "device".to_owned(),
            "cli".to_owned(),
            code,
            None,
        ),
    )
    .await
    .expect("the identity pairing finished while the meeting budget stayed saturated")
    .expect("pairing");
    assert!(paired.sas.is_some());
    server.await.expect("server task").expect("responder");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_that_never_returns_does_not_lose_a_meeting_pairing() {
    let (book, id, code) = revealed_meeting();
    let host_identity = Arc::new(EndpointIdentity::generate().expect("identity"));
    let env = env(&book, id, &host_identity, V2ResponderState::new());

    let dir = tempdir().expect("dir");
    let mut listener = LocalListener::bind(common::ipc_path(&dir, "close.sock")).expect("bind");
    let endpoint = listener.local_endpoint();
    let host = tokio::spawn(async move {
        let mut stream = common::NeverCloses(listener.accept().await.expect("accept"));
        drive_v2_meeting_responder(&mut stream, &env).await
    });

    let dialed = LocalDialer::new().dial(&endpoint).await.expect("dial");
    let mut client = common::NeverCloses(dialed);
    let client_identity = EndpointIdentity::generate().expect("identity");
    let driven = tokio::time::timeout(
        Duration::from_secs(20),
        drive_v2_meeting_initiator(
            &mut client,
            &client_identity,
            "device".to_owned(),
            "cli".to_owned(),
            MeetingCode::parse_typed(&code).expect("code"),
            Duration::from_secs(10),
        ),
    )
    .await
    .expect("the initiator returns");
    assert!(
        matches!(driven, Ok(MeetingInitiatorOutcome::Paired { .. })),
        "{:?}",
        driven.err().map(|f| f.error)
    );
    let recorded = tokio::time::timeout(Duration::from_secs(20), host)
        .await
        .expect("the responder returns")
        .expect("host task");
    assert_eq!(recorded, MeetingStreamOutcome::Paired);
}
