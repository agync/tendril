//! The read and write contract of split message sessions on both wires: frames leave in the
//! order in which they were sealed, and reading never waits for a write.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::links::{Gate, Peer, Wire, Writes, connect, connect_gated_host, identities};
use tendril_core::error::CoreError;
use tendril_core::roster::Roster;
use tendril_runtime::{RuntimeError, SessionEvent};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
/// Far above what a loaded host needs, far below the 30 s write limit.
const WAIT: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_millis(1);

type Polled = Result<Option<SessionEvent>, RuntimeError>;

fn show(polled: &Polled) -> String {
    match polled {
        Ok(Some(SessionEvent::AppData(data))) => String::from_utf8_lossy(data).into_owned(),
        Ok(Some(SessionEvent::PongReceived(cookie))) => format!("pong {cookie}"),
        Ok(Some(SessionEvent::Closed { code, reason })) => format!("closed {code} {reason}"),
        Ok(Some(SessionEvent::RevocationUpdated { seq, .. })) => format!("list {seq}"),
        Ok(Some(event)) => format!("{event:?}"),
        Ok(None) => "end".to_owned(),
        Err(err) => format!("error {err}"),
    }
}

/// Polls `peer` with a 1 ms limit, dropping every poll that is not ready, until `done` holds.
async fn drop_polls_until(peer: &Peer, mut done: impl FnMut(&[String]) -> bool) -> Vec<String> {
    let mut got = Vec::new();
    let polls = async {
        while !done(&got) {
            if let Ok(polled) = timeout(TICK, peer.session.next(&peer.roster)).await {
                got.push(show(&polled));
            }
        }
    };
    if timeout(WAIT, polls).await.is_err() {
        panic!("still waiting after {got:?}");
    }
    got
}

/// Drops 20 polls that must all stay without a result.
async fn drop_20_polls(peer: &Peer) {
    for _ in 0..20 {
        if let Ok(polled) = timeout(TICK, peer.session.next(&peer.roster)).await {
            panic!("the poll returned {}", show(&polled));
        }
    }
}

/// Reads `peer` until `last` has arrived.
async fn read_until(peer: &Peer, last: &str) -> Vec<String> {
    let mut got = Vec::new();
    let reads = async {
        while got.last().is_none_or(|seen| seen != last) {
            let polled = peer.session.next(&peer.roster).await;
            let ended = !matches!(polled, Ok(Some(_)));
            got.push(show(&polled));
            assert!(!ended || last == "end", "the session ended after {got:?}");
        }
    };
    if timeout(WAIT, reads).await.is_err() {
        panic!("no {last:?} after {got:?}");
    }
    got
}

/// Reads `peer` to its end and returns everything, the end or error included.
async fn read_to_end(peer: &Peer) -> Vec<String> {
    let mut got = Vec::new();
    let reads = async {
        loop {
            let polled = peer.session.next(&peer.roster).await;
            let ended = !matches!(polled, Ok(Some(_)));
            got.push(show(&polled));
            if ended {
                return;
            }
        }
    };
    if timeout(WAIT, reads).await.is_err() {
        panic!("the session stays up after {got:?}");
    }
    got
}

fn send(peer: &Peer, payload: &'static [u8]) -> JoinHandle<Result<(), RuntimeError>> {
    let session = Arc::clone(&peer.session);
    tokio::spawn(async move { session.send(payload).await })
}

/// A client whose first write is held at the gate, and that write.
async fn blocked_client(wire: Wire) -> (Gate, Peer, Peer, JoinHandle<Result<(), RuntimeError>>) {
    let gate = Gate::default();
    let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
    gate.set(Writes::Hold);
    let held = send(&client, b"held");
    gate.held().await;
    (gate, host, client, held)
}

async fn done<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task)
        .await
        .expect("the task ends")
        .expect("the task does not panic")
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// Two senders wait for the writer while a PING asks for a PONG.
#[tokio::test]
async fn a_pong_between_two_senders_keeps_the_frame_order() {
    for wire in WIRES {
        let (gate, host, client, held) = blocked_client(wire).await;
        let host = Arc::new(host);
        let queued = send(&client, b"queued");
        let reads = tokio::spawn({
            let host = Arc::clone(&host);
            async move {
                let mut got = Vec::new();
                while got.len() < 3 {
                    let polled = host.session.next(&host.roster).await;
                    let ended = !matches!(polled, Ok(Some(_)));
                    got.push(show(&polled));
                    if ended {
                        break;
                    }
                }
                got
            }
        });
        host.session.ping(7).await.unwrap();
        host.session.send(b"mark").await.unwrap();
        // The poll takes in the PING while both senders still wait.
        let marked = timeout(
            Duration::from_millis(500),
            client.session.next(&client.roster),
        )
        .await;
        gate.set(Writes::Pass);

        let mut got = done(reads).await;
        got.sort();
        assert_eq!(got, ["held", "pong 7", "queued"], "{wire:?}");
        assert!(done(held).await.is_ok(), "{wire:?}");
        assert!(done(queued).await.is_ok(), "{wire:?}");
        let marked = marked.unwrap_or_else(|_| panic!("{wire:?}: the poll waits for a write"));
        assert_eq!(show(&marked), "mark", "{wire:?}");
    }
}

#[tokio::test]
async fn dropped_polls_read_past_a_blocked_write() {
    for wire in WIRES {
        let (gate, host, client, held) = blocked_client(wire).await;
        host.session.ping(7).await.unwrap();
        host.session.send(b"one").await.unwrap();

        let got = drop_polls_until(&client, |got| !got.is_empty()).await;
        assert_eq!(got, ["one"], "{wire:?}");
        drop_20_polls(&client).await;
        assert!(!held.is_finished(), "{wire:?}: the gate is still closed");

        gate.set(Writes::Pass);
        done(held).await.unwrap();
        assert_eq!(
            read_until(&host, "pong 7").await,
            ["held", "pong 7"],
            "{wire:?}"
        );
        client.session.send(b"two").await.unwrap();
        host.session.send(b"three").await.unwrap();
        assert_eq!(read_until(&host, "two").await, ["two"], "{wire:?}");
        assert_eq!(read_until(&client, "three").await, ["three"], "{wire:?}");
    }
}

#[tokio::test]
async fn a_blocked_write_keeps_the_newest_eight_pongs() {
    for wire in WIRES {
        let (gate, host, client, held) = blocked_client(wire).await;
        for cookie in 0..12 {
            host.session.ping(cookie).await.unwrap();
        }
        host.session.send(b"mark").await.unwrap();
        assert_eq!(read_until(&client, "mark").await, ["mark"], "{wire:?}");
        gate.set(Writes::Pass);
        done(held).await.unwrap();

        let got = read_until(&host, "pong 11").await;
        let mut want = strings(&["held"]);
        want.extend((4..12).map(|cookie| format!("pong {cookie}")));
        assert_eq!(got, want, "{wire:?}");

        host.session.ping(99).await.unwrap();
        host.session.send(b"end").await.unwrap();
        assert_eq!(read_until(&client, "end").await, ["end"], "{wire:?}");
        assert_eq!(read_until(&host, "pong 99").await, ["pong 99"], "{wire:?}");
    }
}

/// The peer sends without a pause, so there is always something to read.
#[tokio::test]
async fn a_busy_peer_does_not_delay_the_end_after_a_lost_write() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        let session = Arc::clone(&host.session);
        let flood = tokio::spawn(async move {
            let mut cookie = 0;
            while session.send(b"more").await.is_ok() && session.ping(cookie).await.is_ok() {
                cookie += 1;
            }
        });
        assert_eq!(read_until(&client, "more").await.len(), 1, "{wire:?}");
        gate.set(Writes::Fail);
        assert!(client.session.send(b"lost").await.is_err(), "{wire:?}");
        gate.set(Writes::Pass);

        let lost = Instant::now();
        let got = read_to_end(&client).await;
        assert_eq!(
            got[got.len() - 2..],
            ["closed 1011 write failed", "end"],
            "{wire:?}"
        );
        assert!(
            lost.elapsed() < Duration::from_secs(3),
            "{wire:?}: {:?}",
            lost.elapsed()
        );
        drop(client);
        done(flood).await;
        let sealed = drop_polls_until(&host, |got| {
            got.last()
                .is_some_and(|last| last == "end" || last.starts_with("error"))
        })
        .await;
        assert!(
            !sealed.iter().any(|seen| seen == "lost"),
            "{wire:?}: {sealed:?}"
        );
    }
}

#[tokio::test]
async fn no_pong_is_sent_after_shutdown() {
    for wire in WIRES {
        let (gate, host, client, held) = blocked_client(wire).await;
        host.session.ping(7).await.unwrap();
        host.session.send(b"mark").await.unwrap();
        assert_eq!(read_until(&client, "mark").await, ["mark"], "{wire:?}");
        client.session.shutdown();
        assert!(done(held).await.is_err(), "{wire:?}");
        gate.set(Writes::Pass);
        let got = read_to_end(&host).await;
        assert_eq!(got.len(), 1, "{wire:?}: {got:?}");
    }
}

/// The gate on the host's side: a revoked peer is cut while a PONG to it is blocked.
#[tokio::test]
async fn a_revoked_peer_is_cut_while_its_pong_is_blocked() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect_gated_host(wire, &gate, None).await;
        gate.set(Writes::Hold);
        client.session.ping(7).await.unwrap();
        client.session.send(b"mark").await.unwrap();
        assert_eq!(read_until(&host, "mark").await, ["mark"], "{wire:?}");
        gate.held().await;
        revoke_in(&host.roster);
        let tick = host.session.tick(common::links::now(), &host.roster);
        let ticked = timeout(Duration::from_secs(4), tick).await.unwrap();
        assert!(
            matches!(ticked, Err(RuntimeError::Core(CoreError::PeerRevoked(_)))),
            "{wire:?}: {ticked:?}"
        );
        let got = read_to_end(&client).await;
        assert_eq!(got.len(), 1, "{wire:?}: {got:?}");
    }
}

fn revoke_in(roster: &Mutex<Roster>) {
    let client = identities().1.device_id();
    roster.lock().unwrap().revoke_peer(&client).unwrap();
}
