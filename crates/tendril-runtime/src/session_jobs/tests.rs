//! Cases that need the session's own state, on links from the integration tests.

use std::sync::atomic::Ordering;

use tendril_core::crypto::StaticKeypair;
use tendril_core::session::StreamClose;
use tendril_core::wire::InnerFrameType;
use tokio::time::sleep;

use super::*;
use crate::test_log::Warnings;
use crate::v2_driver::V2Input;
use links::{
    Gate, Peer, Session, Wire, Writes, connect, connect_gated_host, connect_sequential, grant,
    identities, now,
};

#[allow(dead_code)]
#[path = "../../tests/common/links.rs"]
mod links;

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
const WAIT: Duration = Duration::from_secs(10);

/// Runs `$body` with the shared state of a session of either wire.
macro_rules! with_shared {
    ($peer:expr, |$shared:ident| $body:expr) => {
        match &*$peer.session {
            Session::V1(session) => {
                let $shared = &session.shared;
                $body
            }
            Session::V2(session) => {
                let $shared = &session.shared;
                $body
            }
        }
    };
}

/// Waits until `$ready` holds for the shared state.
macro_rules! until {
    ($peer:expr, |$shared:ident| $ready:expr) => {
        timeout(WAIT, async {
            while !with_shared!($peer, |$shared| $ready) {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the session gets there")
    };
}

/// Lets every task that is ready run up to its next wait. The tests have one thread.
async fn let_tasks_run() {
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
}

type Task<T> = JoinHandle<Result<T, RuntimeError>>;

fn send(peer: &Peer, payload: &'static [u8]) -> Task<()> {
    let session = Arc::clone(&peer.session);
    tokio::spawn(async move { session.send(payload).await })
}

fn close(peer: &Peer, code: u16, reason: &'static str) -> Task<()> {
    let session = Arc::clone(&peer.session);
    tokio::spawn(async move { session.send_close(code, reason).await })
}

fn poll(peer: &Arc<Peer>) -> Task<Option<SessionEvent>> {
    let peer = Arc::clone(peer);
    tokio::spawn(async move { peer.session.next(&peer.roster).await })
}

/// A client whose first write is held at the gate, and that write.
async fn blocked_client(wire: Wire) -> (Gate, Peer, Arc<Peer>, Task<()>) {
    let gate = Gate::default();
    let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
    gate.set(Writes::Hold);
    let held = send(&client, b"held");
    gate.held().await;
    (gate, host, Arc::new(client), held)
}

fn show(polled: &Result<Option<SessionEvent>, RuntimeError>) -> String {
    match polled {
        Ok(Some(SessionEvent::AppData(data))) => String::from_utf8_lossy(data).into_owned(),
        Ok(Some(SessionEvent::PongReceived(cookie))) => format!("pong {cookie}"),
        Ok(Some(SessionEvent::Closed { code, reason })) => format!("closed {code} {reason}"),
        Ok(Some(event)) => format!("{event:?}"),
        Ok(None) => "end".to_owned(),
        Err(err) => format!("error {err}"),
    }
}

async fn show_to_end(peer: &Peer) -> Vec<String> {
    read_to_end(peer).await.iter().map(show).collect()
}

/// Past the largest rekey age of either wire.
fn make_rekey_due(peer: &Peer) {
    with_shared!(peer, |shared| shared
        .clock_ahead_ms
        .store(8 * 24 * 3_600 * 1_000, Ordering::Release));
}

async fn tick(peer: &Peer) -> Result<(), RuntimeError> {
    timeout(
        Duration::from_millis(500),
        peer.session.tick(now(), &peer.roster),
    )
    .await
    .expect("the tick waits for a write")
}

async fn read_to_end(peer: &Peer) -> Vec<Result<Option<SessionEvent>, RuntimeError>> {
    let mut got = Vec::new();
    timeout(WAIT, async {
        loop {
            let polled = peer.session.next(&peer.roster).await;
            let ended = !matches!(polled, Ok(Some(_)));
            got.push(polled);
            if ended {
                return;
            }
        }
    })
    .await
    .expect("the session ends");
    got
}

fn revoke_client(host: &Peer) {
    let client = identities().1.device_id();
    lock(&host.roster).revoke_peer(&client).unwrap();
}

#[tokio::test]
async fn a_tick_hands_a_due_rekey_to_a_task() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect_gated_host(wire, &gate, Some(&grant())).await;
        make_rekey_due(&host);
        gate.set(Writes::Hold);
        tick(&host).await.unwrap();
        gate.held().await;
        // The REKEY keeps the session limit, not the 1 s one, and holds up no later tick.
        for _ in 0..15 {
            sleep(Duration::from_millis(100)).await;
            tick(&host).await.unwrap();
        }
        let send = tokio::spawn({
            let session = Arc::clone(&host.session);
            async move { session.send(b"after").await }
        });
        gate.set(Writes::Pass);
        send.await.unwrap().unwrap();

        let mut rekeyed = false;
        loop {
            let event = timeout(WAIT, client.session.next(&client.roster)).await;
            match event.unwrap().unwrap().unwrap() {
                SessionEvent::Rekeyed { .. } => rekeyed = true,
                SessionEvent::AppData(data) => {
                    assert_eq!(data, b"after", "{wire:?}");
                    break;
                }
                event => panic!("{wire:?}: {event:?}"),
            }
        }
        assert!(rekeyed, "{wire:?}: the REKEY goes out before the data");
    }
}

/// `sender_first` blocks the writer with a send, else with the REKEY itself.
async fn revoke_beside_a_due_rekey(wire: Wire, sender_first: bool) {
    let gate = Gate::default();
    let (host, client) = connect_gated_host(wire, &gate, Some(&grant())).await;
    gate.set(Writes::Hold);
    if sender_first {
        let session = Arc::clone(&host.session);
        tokio::spawn(async move { session.send(b"blocked").await });
        gate.held().await;
    }
    make_rekey_due(&host);
    tick(&host).await.unwrap();
    gate.held().await;
    revoke_client(&host);

    let ticked = timeout(WAIT, host.session.tick(now(), &host.roster)).await;
    assert!(
        matches!(
            ticked,
            Ok(Err(RuntimeError::Core(CoreError::PeerRevoked(_))))
        ),
        "{wire:?} {sender_first}: {ticked:?}"
    );
    gate.set(Writes::Pass);
    let got = read_to_end(&client).await;
    assert_eq!(got.len(), 1, "{wire:?} {sender_first}: {got:?}");
}

#[tokio::test]
async fn a_revoke_ends_a_session_whose_rekey_is_blocked() {
    for wire in WIRES {
        for sender_first in [true, false] {
            revoke_beside_a_due_rekey(wire, sender_first).await;
        }
    }
}

#[tokio::test]
async fn a_panic_in_a_pong_write_clears_the_flag() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::Panic);
        host.session.ping(7).await.unwrap();
        let got = read_to_end(&client).await;
        assert!(
            matches!(
                got[..],
                [Ok(Some(SessionEvent::Closed { code: 1011, .. })), Ok(None)]
            ),
            "{wire:?}: {got:?}"
        );
        assert!(
            !with_shared!(client, |shared| *lock(&shared.pong_busy)),
            "{wire:?}"
        );
    }
}

fn app_data(text: &str) -> SessionEvent {
    SessionEvent::AppData(text.as_bytes().to_vec())
}

/// Runs `$body` with the shared state and the locked read half of a session of either wire.
macro_rules! with_reader {
    ($peer:expr, |$shared:ident, $read:ident| $body:expr) => {
        match &*$peer.session {
            Session::V1(session) => {
                let $shared = &session.shared;
                let $read = &mut *session.reader.lock().await;
                $body
            }
            Session::V2(session) => {
                let $shared = &session.shared;
                let $read = &mut *session.reader.lock().await;
                $body
            }
        }
    };
}

/// One feed gives an event and records a close while a send holds the writer. The close is the
/// last frame, and the event comes out before the end.
#[tokio::test]
async fn a_pending_close_is_the_last_frame() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::Hold);
        let held = tokio::spawn({
            let session = Arc::clone(&client.session);
            async move { session.send(b"held").await }
        });
        gate.held().await;
        let queued = tokio::spawn({
            let session = Arc::clone(&client.session);
            async move { session.send(b"queued").await }
        });
        let close = StreamClose {
            code: 1002,
            reason: "bad frame",
        };
        match &*client.session {
            Session::V1(session) => lock(&session.shared.core).request_close(close),
            Session::V2(session) => lock(&session.shared.core).request_close(close),
        }
        with_reader!(client, |shared, read| {
            let fed = Fed {
                events: vec![app_data("last")],
                ..Fed::default()
            };
            shared.keep(read, &IngestSlot::default(), None, fed);
        });
        gate.set(Writes::Pass);

        let got = read_to_end(&client).await;
        assert!(
            matches!(&got[..], [Ok(Some(event)), Ok(None)] if *event == app_data("last")),
            "{wire:?}: {got:?}"
        );
        held.await.unwrap().unwrap();
        assert!(queued.await.unwrap().is_err(), "{wire:?}");
        let got = read_to_end(&host).await;
        assert!(
            matches!(
                &got[..],
                [Ok(Some(event)), Ok(Some(SessionEvent::Closed { code: 1002, .. })), Ok(None)]
                    if *event == app_data("held")
            ),
            "{wire:?}: {got:?}"
        );
    }
}

/// A panic is a failed store only when the job carried a list this session must store.
#[tokio::test]
async fn a_panic_in_the_disk_job() {
    for wire in WIRES {
        for must_store in [true, false] {
            let (_host, client) = connect(wire, None, |listen| listen).await;
            with_reader!(client, |_shared, read| {
                read.after = After::Storing {
                    job: tokio::spawn(async { panic!("the disk job panics as the test asks") }),
                    must_store,
                    events: vec![app_data("stored")],
                    close: None,
                    end: None,
                };
            });
            let polled = timeout(WAIT, client.session.next(&client.roster)).await;
            let polled = polled.unwrap();
            if must_store {
                assert!(
                    matches!(polled, Err(RuntimeError::Storage(_))),
                    "{wire:?}: {polled:?}"
                );
                let got = read_to_end(&client).await;
                assert!(matches!(got[..], [Ok(None)]), "{wire:?}: {got:?}");
            } else {
                assert_eq!(polled.unwrap(), Some(app_data("stored")), "{wire:?}");
                client.session.send(b"open").await.unwrap();
            }
        }
    }
}

/// Two senders wait for the writer while a PING asks for a PONG.
#[tokio::test]
async fn a_pong_between_two_senders_keeps_the_frame_order() {
    for wire in WIRES {
        let (gate, host, client, held) = blocked_client(wire).await;
        let queued = send(&client, b"queued");
        let_tasks_run().await;
        host.session.ping(7).await.unwrap();
        let poll = poll(&client);
        until!(client, |shared| *lock(&shared.pong_busy));
        host.session.send(b"mark").await.unwrap();
        gate.set(Writes::Pass);

        let mut got = Vec::new();
        for _ in 0..3 {
            let polled = timeout(WAIT, host.session.next(&host.roster)).await;
            got.push(show(&polled.unwrap()));
        }
        got.sort();
        assert_eq!(got, ["held", "pong 7", "queued"], "{wire:?}");
        held.await.unwrap().unwrap();
        queued.await.unwrap().unwrap();
        assert_eq!(show(&poll.await.unwrap()), "mark", "{wire:?}");
    }
}

/// A client with an idle limit whose write is held at the gate when the limit is over.
async fn idle_client(wire: Wire) -> (Gate, Peer, Arc<Peer>, Task<()>) {
    let gate = Gate::default();
    let (host, client, roster) = connect_sequential(wire, &gate).await;
    let client = client.with_idle_timeout(Duration::from_millis(100));
    let client = Peer::new(client.into_session(), roster);
    gate.set(Writes::Hold);
    let held = send(&client, b"held");
    gate.held().await;
    (gate, host, Arc::new(client), held)
}

/// Polls with a 1 ms limit and drops each poll that is not ready.
async fn drop_polls_until(client: &Peer, mut done: impl FnMut(&[String]) -> bool) -> Vec<String> {
    let mut got = Vec::new();
    let polls = async {
        while !done(&got) {
            let limit = Duration::from_millis(1);
            if let Ok(polled) = timeout(limit, client.session.next(&client.roster)).await {
                got.push(show(&polled));
            }
        }
    };
    timeout(WAIT, polls).await.expect("the polls get there");
    got
}

#[tokio::test]
async fn an_idle_close_survives_dropped_polls() {
    for wire in WIRES {
        let (gate, host, client, held) = idle_client(wire).await;
        let closing =
            |_: &[String]| with_shared!(client, |shared| shared.running_close(false).is_some());
        assert!(
            drop_polls_until(&client, closing).await.is_empty(),
            "{wire:?}"
        );
        for _ in 0..20 {
            let limit = Duration::from_millis(1);
            let polled = timeout(limit, client.session.next(&client.roster)).await;
            assert!(polled.is_err(), "{wire:?}: {polled:?}");
        }
        gate.set(Writes::Pass);

        let got = drop_polls_until(&client, |got| !got.is_empty()).await;
        assert_eq!(got, ["end"], "{wire:?}");
        held.await.unwrap().unwrap();
        assert_eq!(
            show_to_end(&host).await,
            ["held", "closed 1000 idle_timeout", "end"],
            "{wire:?}"
        );
    }
}

/// The lost write is reported as without the idle close.
#[tokio::test]
async fn an_idle_close_cuts_a_write_that_stays_blocked() {
    for wire in WIRES {
        let (_gate, host, client, held) = idle_client(wire).await;
        let got = drop_polls_until(&client, |got| got.last().is_some_and(|last| last == "end"));
        assert_eq!(got.await, ["closed 1011 write failed", "end"], "{wire:?}");
        assert!(held.await.unwrap().is_err(), "{wire:?}");
        assert_eq!(read_to_end(&host).await.len(), 1, "{wire:?}");
    }
}

#[tokio::test]
async fn a_close_during_an_idle_close_waits_for_the_same_frame() {
    for wire in WIRES {
        let (gate, host, client, held) = idle_client(wire).await;
        let poll = poll(&client);
        until!(client, |shared| shared.running_close(false).is_some());
        let close = close(&client, 4000, "own");
        let_tasks_run().await;
        assert!(!poll.is_finished() && !close.is_finished(), "{wire:?}");
        gate.set(Writes::Pass);

        assert!(close.await.unwrap().is_ok(), "{wire:?}");
        assert_eq!(show(&poll.await.unwrap()), "end", "{wire:?}");
        held.await.unwrap().unwrap();
        assert_eq!(
            show_to_end(&host).await,
            ["held", "closed 1000 idle_timeout", "end"],
            "{wire:?}"
        );
    }
}

/// The session records a close of its own while the application's CLOSE waits for the writer.
#[tokio::test]
async fn a_recorded_close_goes_out_in_place_of_a_waiting_one() {
    for wire in WIRES {
        let (gate, host, client, held) = blocked_client(wire).await;
        let own = close(&client, 4000, "own");
        until!(client, |shared| shared.running_close(false).is_some());
        let recorded = StreamClose {
            code: 1002,
            reason: "bad frame",
        };
        match &*client.session {
            Session::V1(session) => lock(&session.shared.core).request_close(recorded),
            Session::V2(session) => lock(&session.shared.core).request_close(recorded),
        }
        with_reader!(client, |shared, read| {
            let fed = Fed {
                events: vec![app_data("last")],
                ..Fed::default()
            };
            shared.keep(read, &IngestSlot::default(), None, fed);
        });
        gate.set(Writes::Pass);

        assert_eq!(show_to_end(&client).await, ["last", "end"], "{wire:?}");
        held.await.unwrap().unwrap();
        let own = own.await.unwrap();
        assert!(
            matches!(own, Err(RuntimeError::Closed)),
            "{wire:?}: {own:?}"
        );
        assert_eq!(
            show_to_end(&host).await,
            ["held", "closed 1002 bad frame", "end"],
            "{wire:?}"
        );
    }
}

/// A write is lost while the application's CLOSE waits for it.
#[tokio::test]
async fn a_lost_write_is_reported_beside_a_waiting_close() {
    for wire in WIRES {
        for peer_closes in [true, false] {
            let (gate, host, client, held) = blocked_client(wire).await;
            let own = close(&client, 4000, "own");
            until!(client, |shared| shared.running_close(false).is_some());
            host.session.send(b"last").await.unwrap();
            if peer_closes {
                host.session.send_close(4001, "bye").await.unwrap();
            }
            gate.set(Writes::Fail);
            assert!(held.await.unwrap().is_err(), "{wire:?}");
            let own = own.await.unwrap();
            assert!(
                matches!(own, Err(RuntimeError::Closed)),
                "{wire:?}: {own:?}"
            );
            let end = if peer_closes {
                "closed 4001 bye"
            } else {
                "closed 1011 write failed"
            };
            assert_eq!(show_to_end(&client).await, ["last", end, "end"], "{wire:?}");
            let got = show_to_end(&host).await;
            let ours = |seen: &String| seen == "held" || seen.contains("own");
            assert!(!got.iter().any(ours), "{wire:?}: {got:?}");
        }
    }
}

/// No CLOSE holds this reason.
fn oversized() -> &'static str {
    "x".repeat(70_000).leak()
}

#[tokio::test]
async fn a_close_that_cannot_be_sealed_leaves_a_healthy_session_open() {
    for wire in WIRES {
        let (gate, host, client, held) = blocked_client(wire).await;
        let poll = poll(&client);
        let own = close(&client, 4000, oversized());
        until!(client, |shared| shared.running_close(false).is_some());
        gate.set(Writes::Pass);
        assert!(own.await.unwrap().is_err(), "{wire:?}");
        held.await.unwrap().unwrap();

        host.session.send(b"in").await.unwrap();
        assert_eq!(show(&poll.await.unwrap()), "in", "{wire:?}");
        client.session.send(b"out").await.unwrap();
        client.session.send_close(4000, "own").await.unwrap();
        assert_eq!(
            show_to_end(&host).await,
            ["held", "out", "closed 4000 own", "end"],
            "{wire:?}"
        );
    }
}

/// The session fails while a CLOSE that cannot be sealed waits for the writer.
#[tokio::test]
async fn a_failed_session_does_not_open_again() {
    for wire in WIRES {
        for in_store in [true, false] {
            let (gate, host, client, held) = blocked_client(wire).await;
            let own = close(&client, 4000, oversized());
            until!(client, |shared| shared.running_close(false).is_some());
            with_reader!(client, |shared, read| {
                let err = RuntimeError::Storage("as the test asks".to_owned());
                if in_store {
                    read.after = After::Storing {
                        job: tokio::spawn(async { Err(err) }),
                        must_store: true,
                        events: Vec::new(),
                        close: None,
                        end: None,
                    };
                } else {
                    let fed = Fed {
                        error: Some(err),
                        ..Fed::default()
                    };
                    shared.keep(read, &IngestSlot::default(), None, fed);
                }
            });
            let got = show_to_end(&client).await;
            assert!(got[0].starts_with("error"), "{wire:?} {in_store}: {got:?}");
            gate.set(Writes::Pass);
            held.await.unwrap().unwrap();
            assert!(own.await.unwrap().is_err(), "{wire:?} {in_store}");
            let got = show_to_end(&host).await;
            assert_eq!(got.len(), 2, "{wire:?} {in_store}: {got:?}");
            assert_eq!(show_to_end(&client).await, ["end"], "{wire:?} {in_store}");
        }
    }
}

/// The poll already waits when the drain time runs out, and finds bytes and the end together.
#[tokio::test]
async fn bytes_past_the_drain_time_count_towards_the_last_look() {
    for wire in WIRES {
        let (host, client) = connect(wire, None, |listen| listen).await;
        let until = TokioInstant::now() + Duration::from_secs(1);
        with_shared!(client, |shared| shared.drain_until.set(until).unwrap());
        let mut poll = Box::pin(client.session.next(&client.roster));
        assert!(
            timeout(Duration::from_millis(20), &mut poll).await.is_err(),
            "{wire:?}"
        );
        host.session.send(b"late").await.unwrap();
        // Blocks the only thread, so the poll cannot run before the time is over.
        let left = until.saturating_duration_since(TokioInstant::now());
        std::thread::sleep(left + Duration::from_millis(20));
        tokio::task::yield_now().await;
        let polled = timeout(WAIT, poll).await.unwrap();
        assert_eq!(show(&polled), "late", "{wire:?}");
        with_reader!(client, |_shared, read| {
            assert!(read.late_bytes > 0, "{wire:?}");
        });
    }
}

/// Bytes arrive, and another task closes the session before the poll takes them in.
#[tokio::test]
async fn bytes_beside_a_close_end_the_poll_without_an_error() {
    for wire in WIRES {
        let (host, client) = connect(wire, None, |listen| listen).await;
        host.session.send(b"late").await.unwrap();
        macro_rules! feed_after_the_end {
            ($session:expr) => {{
                let shared = &$session.shared;
                let read = &mut *$session.reader.lock().await;
                let received = timeout(WAIT, read.reader.recv_chunk(&mut read.recv_buf)).await;
                let received = received.unwrap().unwrap();
                let input = shared.next_input(read, Some(received)).unwrap().unwrap();
                lock(&shared.core).mark_closed();
                let ctx = PollContext {
                    activity: &IdleActivity::new(None),
                    ingest: &IngestSlot::default(),
                    store: None,
                    #[cfg(feature = "webrtc")]
                    webrtc: &Mutex::new(None),
                };
                shared.feed(read, &ctx, input, now(), &client.roster);
            }};
        }
        match &*client.session {
            Session::V1(session) => feed_after_the_end!(session),
            Session::V2(session) => feed_after_the_end!(session),
        }
        assert_eq!(show_to_end(&client).await, ["end"], "{wire:?}");
    }
}

/// Part of a batch was sealed when the rest of it failed, so the core has closed itself.
#[tokio::test]
async fn a_batch_that_fails_half_way_ends_the_transport() {
    for wire in WIRES {
        let (host, client) = connect(wire, None, |listen| listen).await;
        let sent = with_shared!(client, |shared| {
            let seal = |core: &mut _, _| {
                SessionCore::mark_closed(core);
                Err(CoreError::NotReady("as the test asks"))
            };
            shared.write(|| Ok(()), seal).await
        });
        assert!(sent.is_err(), "{wire:?}");
        let got = show_to_end(&host).await;
        assert_eq!(got.len(), 1, "{wire:?}: {got:?}");
        assert_eq!(show_to_end(&client).await, ["end"], "{wire:?}");
    }
}

/// A close that has to cut a blocked write leaves the events that wait for the application.
#[tokio::test]
async fn an_aborted_write_keeps_queued_events() {
    for wire in WIRES {
        let gate = Gate::default();
        let (_host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::Hold);
        let held = tokio::spawn({
            let session = Arc::clone(&client.session);
            async move { session.send(b"held").await }
        });
        gate.held().await;
        with_shared!(client, |shared| shared
            .push_events(vec![app_data("queued")]));
        assert!(client.session.send_close(4000, "own").await.is_err());
        assert!(held.await.unwrap().is_err(), "{wire:?}");
        assert_eq!(
            show_to_end(&client).await,
            ["queued", "closed 1011 write failed", "end"],
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn closing_a_closed_session_wakes_a_parked_poll() {
    for wire in WIRES {
        let (_host, client) = connect(wire, None, |listen| listen).await;
        let client = Arc::new(client);
        let poll = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.session.next(&client.roster).await }
        });
        sleep(Duration::from_millis(100)).await;
        with_shared!(client, |shared| lock(&shared.core).mark_closed());
        assert!(client.session.send_close(1000, "late").await.is_err());
        let polled = timeout(WAIT, poll).await.unwrap().unwrap();
        assert!(matches!(polled, Ok(None)), "{wire:?}: {polled:?}");
    }
}

/// A group stream reports a clean end only when its own CLOSE ended the link.
#[tokio::test]
async fn a_farewell_fails_beside_another_close() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, _client) = connect_gated_host(wire, &gate, None).await;
        gate.set(Writes::Hold);
        let close = |farewell: bool| {
            let session = Arc::clone(&host.session);
            tokio::spawn(async move {
                match &*session {
                    Session::V1(s) if farewell => s.send_farewell(1000, "mine").await,
                    Session::V2(s) if farewell => s.send_farewell(1000, "mine").await,
                    session => session.send_close(1000, "first").await,
                }
            })
        };
        let first = close(false);
        gate.held().await;
        let (second, farewell) = (close(false), close(true));
        let_tasks_run().await;
        gate.set(Writes::Pass);

        assert!(first.await.unwrap().is_ok(), "{wire:?}");
        assert!(second.await.unwrap().is_ok(), "{wire:?}");
        let farewell = farewell.await.unwrap();
        assert!(
            matches!(farewell, Err(RuntimeError::Closed)),
            "{wire:?}: {farewell:?}"
        );
        // The close is done by now, and the answer is the same.
        let late = match &*host.session {
            Session::V1(s) => s.send_farewell(1000, "mine").await,
            Session::V2(s) => s.send_farewell(1000, "mine").await,
        };
        assert!(
            matches!(late, Err(RuntimeError::Closed)),
            "{wire:?}: {late:?}"
        );
    }
}

/// A close is recorded while a grant waits for the writer.
#[tokio::test]
async fn a_grant_beside_a_pending_close_reports_a_closed_session() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, _client) = connect_gated_host(wire, &gate, None).await;
        gate.set(Writes::Hold);
        let held = send(&host, b"held");
        gate.held().await;
        let access = RosterAccess::memory(lock(&host.roster).clone());
        let granted = tokio::spawn({
            let (session, access) = (Arc::clone(&host.session), access.clone());
            let identity = identities().0;
            async move { session.grant(&access, &identity, &["late.cap"], 3600).await }
        });
        let client = identities().1.device_id();
        timeout(WAIT, async {
            while lock(access.roster())
                .get(&client)
                .is_none_or(|entry| entry.grants.is_empty())
            {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the grant is minted");
        let_tasks_run().await;
        let recorded = StreamClose {
            code: 1002,
            reason: "bad frame",
        };
        match &*host.session {
            Session::V1(session) => lock(&session.shared.core).request_close(recorded),
            Session::V2(session) => lock(&session.shared.core).request_close(recorded),
        }
        gate.set(Writes::Pass);
        held.await.unwrap().unwrap();
        let granted = granted.await.unwrap();
        assert!(
            matches!(granted, Err(RuntimeError::Closed)),
            "{wire:?}: {granted:?}"
        );
    }
}

/// A host can send as many bad grants as it likes, with any text in them.
#[tokio::test]
async fn an_ignored_grant_is_logged_once_without_the_text_of_the_host() {
    for wire in WIRES {
        let (host, client) = connect(wire, None, |listen| listen).await;
        let mut bad = grant();
        bad.issuer = "evil\nforged line".to_owned();
        bad.subject.clone_from(&bad.issuer);
        let warnings = Warnings::default();
        let _guard = tracing::subscriber::set_default(warnings.clone());
        for _ in 0..3 {
            host.session.send_grant(&bad).await.unwrap();
        }
        host.session.send(b"last").await.unwrap();
        let event = client.session.next(&client.roster).await.unwrap();
        assert_eq!(event, Some(app_data("last")), "{wire:?}");
        let logged: Vec<String> = warnings
            .lines()
            .into_iter()
            .filter(|text| text.contains("ignored a delivered grant"))
            .collect();
        assert_eq!(logged.len(), 1, "{wire:?}: {logged:?}");
        assert!(logged[0].contains("grant_denied"), "{logged:?}");
        assert!(!logged[0].contains("forged"), "{logged:?}");
    }
}

/// `roster` as it is stored, with an entry of other static keys that shares the signing identity
/// of `peer` and is revoked. No public call leaves the entry of `peer` active beside it.
fn with_revoked_sibling(roster: &Roster, peer: &str) -> Roster {
    let mut json = serde_json::to_value(roster).unwrap();
    let mut sibling = json["entries"][peer].clone();
    let other = StaticKeypair::from_scalar([0x33; 32])
        .public_bytes()
        .to_owned();
    sibling["static_pub"] = serde_json::to_value(other).unwrap();
    sibling["device_id"] = "sibling".into();
    sibling["state"] = "revoked".into();
    json["entries"]["sibling"] = sibling;
    serde_json::from_value(json).unwrap()
}

#[tokio::test]
async fn a_host_that_shares_a_revoked_signing_identity_is_cut_off() {
    for wire in WIRES {
        let (_host, client) = connect(wire, None, |listen| listen).await;
        let host_id = identities().0.host_id().to_owned();
        let edited = with_revoked_sibling(&lock(&client.roster), &host_id);
        *lock(&client.roster) = edited;
        let err = client.session.tick(now(), &client.roster).await;
        assert_eq!(err.unwrap_err().code(), "peer_revoked", "{wire:?}");
    }
}

mod streams;

#[tokio::test]
async fn a_session_that_is_over_opens_the_frames_that_it_holds_up_to_their_end() {
    enum Held {
        Data(&'static str),
        Ping,
        Pong,
        Rekey,
        Padding,
        Close,
        Kind(InnerFrameType),
        Broken,
        Part,
    }
    use Held::{Broken, Close, Data, Kind, Padding, Part, Ping, Pong, Rekey};
    let cases = [
        (
            &[Data("a"), Ping, Pong, Padding, Rekey, Data("b"), Part][..],
            &["a", "b"][..],
            "2",
        ),
        (&[Data("a"), Close, Data("b")], &["a"], "1"),
        (&[Data("a"), Broken, Data("b")], &["a"], "at least 1"),
        (&[Broken, Data("a")], &[], "an unknown number of"),
        (
            &[Data("a"), Kind(InnerFrameType::Grant), Data("b")],
            &["a"],
            "at least 1",
        ),
        (&[Data("a"), Kind(InnerFrameType::Grant)], &["a"], "1"),
        (
            &[Data("a"), Kind(InnerFrameType::Revocation), Data("b")],
            &["a"],
            "at least 1",
        ),
        (
            &[Data("a"), Kind(InnerFrameType::GroupManifest), Data("b")],
            &["a"],
            "at least 1",
        ),
        (
            &[Data("a"), Kind(InnerFrameType::GroupRendezvous), Data("b")],
            &["a"],
            "at least 1",
        ),
        (
            &[Data("a"), Kind(InnerFrameType::GroupBundle), Data("b")],
            &["a"],
            "at least 1",
        ),
        (
            &[
                Data("a"),
                Kind(InnerFrameType::GroupEdgeBootstrap),
                Data("b"),
            ],
            &["a"],
            "at least 1",
        ),
        (
            &[Kind(InnerFrameType::GroupBundle), Data("b")],
            &[],
            "an unknown number of",
        ),
        (&[], &[], "0"),
    ];
    for (held, messages, lost) in cases {
        let (host, client) = connect(Wire::V2, None, |listen| listen).await;
        let (Session::V2(host), Session::V2(client)) = (&*host.session, &*client.session) else {
            unreachable!("both speak wire v2");
        };
        let mut sealer = lock(&client.shared.core);
        let mut seal = |kind, payload: &[u8]| {
            let mut batch = match kind {
                InnerFrameType::Rekey => SessionCore::seal_rekey(&mut *sealer, 0),
                InnerFrameType::Padding => sealer.seal_dummy_cover_for_test(0),
                _ => sealer.seal_any_for_test(kind, payload, 0),
            };
            batch.as_mut().unwrap().records.remove(0)
        };
        host.shutdown();
        // The first was taken out to be fed, and the session ended before that.
        let mut framing = lock(&host.shared.framing);
        for (n, frame) in held.iter().enumerate() {
            let record = match frame {
                Data(text) => seal(InnerFrameType::Data, text.as_bytes()),
                Ping => seal(InnerFrameType::Ping, &[0; 8]),
                Pong => seal(InnerFrameType::Pong, &[0; 8]),
                Rekey => seal(InnerFrameType::Rekey, &[]),
                Padding => seal(InnerFrameType::Padding, &[0; 8]),
                Close => seal(InnerFrameType::Close, &1000_u16.to_be_bytes()),
                Kind(k) => seal(*k, &[0; 60]),
                Broken => vec![
                    0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0,
                ],
                Part => vec![0, 20, 1],
            };
            if n == 0 {
                *lock(&host.shared.unfed) = Some(V2Input::Sealed(record[2..].to_vec()));
            } else {
                framing.push(&record).unwrap();
            }
        }
        drop(framing);
        host.shared.open_rest();
        let rest = host.shared.take_waiting_data();
        assert_eq!(rest.lost().to_string(), lost);
        let messages: Vec<_> = messages.iter().map(|text| text.as_bytes()).collect();
        assert_eq!(rest.messages, messages);
        assert!(
            host.shared.take_waiting_data().lost().is_none(),
            "only once"
        );
    }
}

#[cfg(debug_assertions)]
#[tokio::test]
#[should_panic(expected = "feed sets aside at most one input")]
async fn a_second_unfed_input_triggers_the_invariant() {
    let (_host, client) = connect(Wire::V2, None, |listen| listen).await;
    let Session::V2(session) = &*client.session else {
        unreachable!("both speak wire v2");
    };
    let shared = &session.shared;
    let read = &mut *session.reader.lock().await;
    lock(&shared.core).mark_closed();
    let ctx = PollContext {
        activity: &IdleActivity::new(None),
        ingest: &IngestSlot::default(),
        store: None,
        #[cfg(feature = "webrtc")]
        webrtc: &Mutex::new(None),
    };
    shared.feed(read, &ctx, V2Input::Sealed(vec![1]), now(), &client.roster);
    shared.feed(read, &ctx, V2Input::Sealed(vec![2]), now(), &client.roster);
}

#[tokio::test]
async fn a_pending_close_sets_aside_at_most_one_input_across_polls() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        let client = Arc::new(client);
        host.session.send(b"setup").await.unwrap();
        let setup = timeout(WAIT, client.session.next(&client.roster)).await;
        assert_eq!(show(&setup.unwrap()), "setup", "{wire:?}");
        gate.set(Writes::Hold);
        let held = send(&client, b"held");
        gate.held().await;
        let close = StreamClose {
            code: 1002,
            reason: "pending",
        };
        with_shared!(client, |shared| lock(&shared.core).request_close(close));
        for msg in [b"one".as_slice(), b"two", b"three"] {
            host.session.send(msg).await.unwrap();
        }
        let poll_end = tokio::spawn({
            let client = Arc::clone(&client);
            async move { show_to_end(&client).await }
        });
        until!(client, |shared| lock(&shared.unfed).is_some());
        gate.set(Writes::Pass);
        assert_eq!(poll_end.await.unwrap(), ["end"], "{wire:?}");
        assert!(held.await.unwrap().is_ok(), "{wire:?}");
        assert_eq!(show_to_end(&client).await, ["end"], "{wire:?}");
        assert_eq!(
            show_to_end(&host).await,
            ["held", "closed 1002 pending", "end"],
            "{wire:?}"
        );
        let lost = with_shared!(client, |shared| {
            shared.open_rest();
            shared.take_waiting_data()
        })
        .lost()
        .to_string();
        assert_eq!(lost, "an unknown number of", "{wire:?}");

        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        host.session.send(b"setup").await.unwrap();
        let setup = timeout(WAIT, client.session.next(&client.roster)).await;
        assert_eq!(show(&setup.unwrap()), "setup", "{wire:?}");
        gate.set(Writes::Fail);
        assert!(send(&client, b"held").await.unwrap().is_err(), "{wire:?}");
        until!(client, |shared| shared.is_lost());
        with_shared!(client, |shared| lock(&shared.core).request_close(close));
        host.session.send(b"one").await.unwrap();
        host.session.send(b"two").await.unwrap();
        assert_eq!(
            show_to_end(&client).await,
            ["closed 1011 write failed", "end"],
            "{wire:?}"
        );
        assert_eq!(show_to_end(&client).await, ["end"], "{wire:?}");
    }
}

#[tokio::test]
async fn inputs_arriving_with_a_pending_close_have_no_effect() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        let client = Arc::new(client);
        host.session.send(b"setup").await.unwrap();
        let setup = timeout(WAIT, client.session.next(&client.roster)).await;
        assert_eq!(show(&setup.unwrap()), "setup", "{wire:?}");
        client.session.ping(42).await.unwrap();
        client.session.send(b"ping-done").await.unwrap();
        let done = timeout(WAIT, host.session.next(&host.roster)).await;
        assert_eq!(show(&done.unwrap()), "ping-done", "{wire:?}");
        until!(host, |shared| !lock(&shared.core).owes_pong()
            && !*lock(&shared.pong_busy));
        gate.set(Writes::Hold);
        let held = send(&client, b"held");
        gate.held().await;
        let close = StreamClose {
            code: 1002,
            reason: "pending",
        };
        with_shared!(client, |shared| lock(&shared.core).request_close(close));
        host.session.send(b"late").await.unwrap();
        host.session.rekey().await.unwrap();
        host.session.send_grant(&grant()).await.unwrap();
        host.session
            .revoke(&links::revocation(1, &["other"]))
            .await
            .unwrap();
        host.session.send_close(4001, "bye").await.unwrap();
        let poll_end = tokio::spawn({
            let client = Arc::clone(&client);
            async move { show_to_end(&client).await }
        });
        until!(client, |shared| lock(&shared.unfed).is_some());
        gate.set(Writes::Pass);
        assert_eq!(poll_end.await.unwrap(), ["end"], "{wire:?}");
        assert!(held.await.unwrap().is_ok(), "{wire:?}");
        assert!(
            lock(&client.roster).crl(identities().0.host_id()).is_none(),
            "{wire:?}"
        );
        assert!(
            !client.session.authorizes("files.read", &client.roster),
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn take_waiting_data_stops_at_a_frame_that_can_change_a_right() {
    use tendril_core::crypto::SigningKeypair;
    use tendril_core::group::{
        GroupBuildParams, GroupMember, create_group, decode_group_rendezvous_frame,
        group_id_from_root,
    };
    use tendril_core::group_v2::{GroupBundleArtifact, GroupEdgeBootstrapFrame, GroupSyncSummary};
    use tendril_core::session::RekeyDirection;

    let signing = SigningKeypair::from_seed([0x41; 32]);
    let root_pub = signing.public_key();
    let gid = group_id_from_root(root_pub);
    let member = GroupMember::new(
        &[0x42; 32],
        "m",
        root_pub,
        vec!["direct:127.0.0.1:1".to_owned()],
        vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
    );
    let (manifest, _) =
        create_group(&signing, "test", 1, member, GroupBuildParams::new(now())).unwrap();
    let mut rv_bytes = [0u8; 60];
    rv_bytes[..20].copy_from_slice(manifest.group_id.as_bytes());
    rv_bytes[20..28].copy_from_slice(&1u64.to_be_bytes());
    rv_bytes[28..].copy_from_slice(&[0x55; 32]);
    let rv_frame = decode_group_rendezvous_frame(&rv_bytes).unwrap();
    let bundle = GroupBundleArtifact::GroupSyncSummary(GroupSyncSummary {
        v: 2,
        group_id: manifest.group_id.clone(),
        root_epoch: 1,
        seq: 1,
        crl_epoch: None,
        crl_seq: None,
    });
    let edge = GroupEdgeBootstrapFrame::new(&manifest.group_id, 1, [0x66; 32]).unwrap();

    let blocking = [
        ("grant", SessionEvent::GrantUpdated(grant())),
        (
            "grant_rejected",
            SessionEvent::GrantRejected { reason: "expired" },
        ),
        (
            "revocation",
            SessionEvent::RevocationUpdated {
                issuer: identities().0.host_id().to_owned(),
                seq: 1,
            },
        ),
        (
            "manifest",
            SessionEvent::GroupManifestReceived(Box::new(manifest)),
        ),
        (
            "rendezvous",
            SessionEvent::GroupRendezvousReceived(rv_frame),
        ),
        (
            "bundle",
            SessionEvent::GroupBundleReceived(Box::new(bundle)),
        ),
        (
            "edge_bootstrap",
            SessionEvent::GroupEdgeBootstrapReceived(edge),
        ),
    ];

    let mut failures = Vec::new();
    for (name, blocker) in blocking {
        let (_host, client) = connect(Wire::V1, None, |listen| listen).await;
        let rest = with_shared!(client, |shared| {
            shared.add_waiting_data(std::iter::once(b"before".to_vec()));
            shared.add_waiting_event(blocker);
            shared.add_waiting_data([b"after1".to_vec(), b"after2".to_vec()].into_iter());
            shared.take_waiting_data()
        });
        let got: Vec<&[u8]> = rest.messages.iter().map(Vec::as_slice).collect();
        if got != [b"before".as_slice()] || rest.lost().to_string() != "3" {
            failures.push(format!("{name}: messages={got:?} lost={}", rest.lost()));
        }
    }

    let (_host, client) = connect(Wire::V1, None, |listen| listen).await;
    let neutral = with_shared!(client, |shared| {
        shared.add_waiting_data(std::iter::once(b"a".to_vec()));
        shared.add_waiting_event(SessionEvent::Rekeyed {
            direction: RekeyDirection::Incoming,
        });
        shared.add_waiting_event(SessionEvent::PongReceived(7));
        shared.add_waiting_data(std::iter::once(b"b".to_vec()));
        shared.add_waiting_event(SessionEvent::Closed {
            code: 1000,
            reason: "bye".to_owned(),
        });
        shared.add_waiting_data(std::iter::once(b"after_close".to_vec()));
        shared.take_waiting_data()
    });
    let got: Vec<&[u8]> = neutral.messages.iter().map(Vec::as_slice).collect();
    if got != [b"a".as_slice(), b"b".as_slice()] || neutral.lost().to_string() != "2" {
        failures.push(format!(
            "neutral_and_close: messages={got:?} lost={}",
            neutral.lost()
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_rest_while_input_is_in_hand_skips_opening_without_decrypt_error() {
    let mut failures = Vec::new();
    for wire in WIRES {
        // 1. Reader held between next_input and feed with two frames in the socket buffer.
        let (host, client) = connect(wire, None, |listen| listen).await;
        host.session.send(b"setup").await.unwrap();
        let setup = timeout(WAIT, client.session.next(&client.roster)).await;
        if show(&setup.unwrap()) != "setup" {
            failures.push(format!("{wire:?} subcase1: setup failed"));
        }
        host.session.send(b"one").await.unwrap();
        host.session.send(b"two").await.unwrap();
        sleep(Duration::from_millis(20)).await;

        let client = Arc::new(client);
        let rt = tokio::runtime::Handle::current();
        let (taken_tx, taken_rx) = std::sync::mpsc::channel();
        let (feed_tx, feed_rx) = std::sync::mpsc::channel();
        let reader_client = Arc::clone(&client);
        let reader_thread = std::thread::spawn(move || {
            let mut paused = false;
            macro_rules! run_next {
                ($session:expr) => {{
                    let shared = &$session.shared;
                    let shared_for_clock = Arc::clone(shared);
                    rt.block_on(async {
                        let ctx = PollContext {
                            activity: &IdleActivity::new(None),
                            ingest: &IngestSlot::default(),
                            store: None,
                            #[cfg(feature = "webrtc")]
                            webrtc: &Mutex::new(None),
                        };
                        let mut read = $session.reader.lock().await;
                        shared
                            .next_event(&mut read, &ctx, &reader_client.roster, move || {
                                if !paused && shared_for_clock.input_in_hand.load(Ordering::Acquire)
                                {
                                    paused = true;
                                    let _ = taken_tx.send(());
                                    let _ = feed_rx.recv();
                                }
                                now()
                            })
                            .await
                    })
                }};
            }
            match &*reader_client.session {
                Session::V1(session) => run_next!(session),
                Session::V2(session) => run_next!(session),
            }
        });
        taken_rx
            .recv_timeout(WAIT)
            .expect("reader paused between next_input and feed");
        let (in_hand_before, failed_after_open, lost_msgs, lost_text, failed_after_take) =
            with_shared!(client, |shared| {
                let in_hand = shared.input_in_hand.load(Ordering::Acquire);
                shared.open_rest();
                let failed_open = shared.input_failed.load(Ordering::Acquire);
                let lost = shared.take_waiting_data();
                let failed_take = shared.input_failed.load(Ordering::Acquire);
                let lost_text = lost.lost().to_string();
                (in_hand, failed_open, lost.messages, lost_text, failed_take)
            });
        if !in_hand_before
            || failed_after_open
            || !lost_msgs.is_empty()
            || lost_text != "an unknown number of"
            || failed_after_take
        {
            failures.push(format!(
                "{wire:?} subcase1 held: in_hand={in_hand_before} failed_open={failed_after_open} msgs={lost_msgs:?} lost={lost_text} failed_take={failed_after_take}"
            ));
        }
        let _ = feed_tx.send(());
        let first = reader_thread.join().unwrap();
        let in_hand_after_first = with_shared!(client, |shared| shared
            .input_in_hand
            .load(Ordering::Acquire));
        if show(&first) != "one" || in_hand_after_first {
            failures.push(format!(
                "{wire:?} subcase1 first: got={} in_hand={in_hand_after_first}",
                show(&first)
            ));
        }
        let second = timeout(WAIT, client.session.next(&client.roster))
            .await
            .unwrap();
        let in_hand_after_second = with_shared!(client, |shared| shared
            .input_in_hand
            .load(Ordering::Acquire));
        if show(&second) != "two" || in_hand_after_second {
            failures.push(format!(
                "{wire:?} subcase1 second: got={} in_hand={in_hand_after_second}",
                show(&second)
            ));
        }

        // 2. Reader held in After::Storing with dropped future, then resumed.
        let (host, client) = connect(wire, None, |listen| listen).await;
        host.session.send(b"setup").await.unwrap();
        let setup = timeout(WAIT, client.session.next(&client.roster)).await;
        if show(&setup.unwrap()) != "setup" {
            failures.push(format!("{wire:?} subcase2: setup failed"));
        }
        host.session.send(b"after-store").await.unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        with_reader!(client, |shared, read| {
            read.after = After::Storing {
                job: tokio::spawn(async move { done_rx.await.unwrap() }),
                must_store: true,
                events: vec![app_data("stored")],
                close: None,
                end: None,
            };
            shared.input_in_hand.store(true, Ordering::Release);
        });
        let dropped = timeout(
            Duration::from_millis(30),
            client.session.next(&client.roster),
        )
        .await;
        if dropped.is_ok() {
            failures.push(format!("{wire:?} subcase2: poll did not wait for store"));
        }
        let (in_hand_s2, failed_open_s2, msgs_s2, lost_s2) = with_shared!(client, |shared| {
            let in_hand = shared.input_in_hand.load(Ordering::Acquire);
            shared.open_rest();
            let failed_open = shared.input_failed.load(Ordering::Acquire);
            let lost = shared.take_waiting_data();
            let lost_text = lost.lost().to_string();
            (in_hand, failed_open, lost.messages, lost_text)
        });
        if !in_hand_s2 || failed_open_s2 || !msgs_s2.is_empty() || lost_s2 != "an unknown number of"
        {
            failures.push(format!(
                "{wire:?} subcase2 held: in_hand={in_hand_s2} failed_open={failed_open_s2} msgs={msgs_s2:?} lost={lost_s2}"
            ));
        }
        done_tx.send(Ok(())).unwrap();
        let stored = timeout(WAIT, client.session.next(&client.roster))
            .await
            .unwrap();
        let in_hand_after_s2 = with_shared!(client, |shared| shared
            .input_in_hand
            .load(Ordering::Acquire));
        let after = timeout(WAIT, client.session.next(&client.roster))
            .await
            .unwrap();
        if show(&stored) != "stored" || in_hand_after_s2 || show(&after) != "after-store" {
            failures.push(format!(
                "{wire:?} subcase2 resumed: stored={} in_hand={in_hand_after_s2} after={}",
                show(&stored),
                show(&after)
            ));
        }

        // 3. Error in After::Storing clears input_in_hand and sets input_failed.
        let (_host, client) = connect(wire, None, |listen| listen).await;
        with_reader!(client, |shared, read| {
            read.after = After::Storing {
                job: tokio::spawn(async { Err(RuntimeError::Storage("store failed".to_owned())) }),
                must_store: true,
                events: vec![app_data("lost")],
                close: None,
                end: None,
            };
            shared.input_in_hand.store(true, Ordering::Release);
        });
        let err = timeout(WAIT, client.session.next(&client.roster))
            .await
            .unwrap();
        let (in_hand_s3, lost_s3) = with_shared!(client, |shared| {
            let in_hand = shared.input_in_hand.load(Ordering::Acquire);
            let lost = shared.take_waiting_data().lost().to_string();
            (in_hand, lost)
        });
        if !matches!(err, Err(RuntimeError::Storage(_)))
            || in_hand_s3
            || lost_s3 != "an unknown number of"
        {
            failures.push(format!(
                "{wire:?} subcase3: err={err:?} in_hand={in_hand_s3} lost={lost_s3}"
            ));
        }

        // 4. Session closed between next_input and feed clears input_in_hand via keep_unfed.
        let (host, client) = connect(wire, None, |listen| listen).await;
        host.session.send(b"setup").await.unwrap();
        let setup = timeout(WAIT, client.session.next(&client.roster)).await;
        if show(&setup.unwrap()) != "setup" {
            failures.push(format!("{wire:?} subcase4: setup failed"));
        }
        host.session.send(b"closed-msg").await.unwrap();
        let (in_hand_before_s4, in_hand_after_s4, msgs_s4, lost_s4) =
            with_reader!(client, |shared, read| {
                let received = timeout(WAIT, read.reader.recv_chunk(&mut read.recv_buf))
                    .await
                    .unwrap()
                    .unwrap();
                let input = shared.next_input(read, Some(received)).unwrap().unwrap();
                let before = shared.input_in_hand.load(Ordering::Acquire);
                lock(&shared.core).mark_closed();
                let ctx = PollContext {
                    activity: &IdleActivity::new(None),
                    ingest: &IngestSlot::default(),
                    store: None,
                    #[cfg(feature = "webrtc")]
                    webrtc: &Mutex::new(None),
                };
                shared.feed(read, &ctx, input, now(), &client.roster);
                let after = shared.input_in_hand.load(Ordering::Acquire);
                shared.open_rest();
                let lost = shared.take_waiting_data();
                let lost_text = lost.lost().to_string();
                (before, after, lost.messages, lost_text)
            });
        let expected_ok = match wire {
            Wire::V2 => msgs_s4 == [b"closed-msg".to_vec()] && lost_s4 == "1",
            Wire::V1 => msgs_s4.is_empty() && lost_s4 == "an unknown number of",
        };
        if !in_hand_before_s4 || in_hand_after_s4 || !expected_ok {
            failures.push(format!(
                "{wire:?} subcase4: before={in_hand_before_s4} after={in_hand_after_s4} msgs={msgs_s4:?} lost={lost_s4}"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
