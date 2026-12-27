//! Cases that need the session's own state, on links from the integration tests.

use std::sync::atomic::Ordering;

use tendril_core::session::StreamClose;
use tokio::time::sleep;

use super::*;
use links::{
    Gate, Peer, Session, Wire, Writes, connect, connect_gated_host, grant, identities, now,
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
        let got = read_to_end(&client).await;
        assert!(
            matches!(&got[..], [Ok(Some(event)), Ok(None)] if *event == app_data("queued")),
            "{wire:?}: {got:?}"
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
        sleep(Duration::from_millis(100)).await;
        gate.set(Writes::Pass);

        assert!(first.await.unwrap().is_ok(), "{wire:?}");
        assert!(second.await.unwrap().is_ok(), "{wire:?}");
        let farewell = farewell.await.unwrap();
        assert!(
            matches!(farewell, Err(RuntimeError::Closed)),
            "{wire:?}: {farewell:?}"
        );
    }
}
