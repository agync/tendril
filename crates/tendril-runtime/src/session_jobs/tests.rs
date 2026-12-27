//! Cases that need the session's own state, on links from the integration tests.

use std::sync::atomic::Ordering;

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
