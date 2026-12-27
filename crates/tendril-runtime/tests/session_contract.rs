//! The read and write contract of split message sessions on both wires: frames leave in the
//! order in which they were sealed, reading never waits for a write, and a dropped poll loses
//! nothing.

mod common;

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use common::links::{
    Driver, Gate, Peer, Wire, Writes, connect, connect_gated_host, connect_sequential,
    connect_storing, identities, revocation,
};
use tendril_core::error::CoreError;
use tendril_core::roster::Roster;
use tendril_runtime::{RuntimeError, SessionEvent, StateStore};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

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
        // The poll takes in the PING while both senders still wait. Whether it returns before
        // they do is another test's question.
        let client = Arc::new(client);
        let poll = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.session.next(&client.roster).await }
        });
        sleep(Duration::from_millis(200)).await;
        gate.set(Writes::Pass);

        let mut got = done(reads).await;
        got.sort();
        assert_eq!(got, ["held", "pong 7", "queued"], "{wire:?}");
        assert!(done(held).await.is_ok(), "{wire:?}");
        assert!(done(queued).await.is_ok(), "{wire:?}");
        assert_eq!(show(&done(poll).await), "mark", "{wire:?}");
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

/// The peer's last frames come out at once, with its own close code.
#[tokio::test]
async fn a_blocked_write_does_not_delay_the_peers_last_frames() {
    for wire in WIRES {
        let (_gate, host, client, held) = blocked_client(wire).await;
        host.session.send(b"last").await.unwrap();
        host.session.send_close(4001, "bye").await.unwrap();

        let started = Instant::now();
        assert_eq!(
            read_to_end(&client).await,
            ["last", "closed 4001 bye", "end"],
            "{wire:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "{wire:?}: {:?}",
            started.elapsed()
        );
        assert!(done(held).await.is_err(), "{wire:?}");
    }
}

#[tokio::test]
async fn a_lost_pong_write_ends_the_session_once() {
    for wire in WIRES {
        for writes in [Writes::HangHalf, Writes::Panic] {
            let gate = Gate::default();
            let (host, mut client, roster) = connect_sequential(wire, &gate).await;
            client.set_write_timeout(Duration::from_secs(1));
            let client = Peer::new(client.into_session(), roster);
            gate.set(writes);
            host.session.ping(7).await.unwrap();

            assert_eq!(
                read_to_end(&client).await,
                ["closed 1011 write failed", "end"],
                "{wire:?} {writes:?}"
            );
            gate.set(Writes::Pass);
            assert!(
                matches!(
                    client.session.send(b"late").await,
                    Err(RuntimeError::Closed)
                ),
                "{wire:?} {writes:?}"
            );
            let got = read_to_end(&host).await;
            assert!(
                !got.iter()
                    .any(|seen| seen.contains("pong") || seen == "late"),
                "{wire:?} {writes:?}: {got:?}"
            );
        }
    }
}

/// Nobody polls the client or drops it after its send was dropped in the middle of a frame.
#[tokio::test]
async fn a_send_dropped_mid_frame_ends_an_unpolled_session() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::HangHalf);
        let _ = timeout(Duration::from_millis(100), client.session.send(b"cut")).await;
        gate.set(Writes::Pass);

        let started = Instant::now();
        let got = read_to_end(&host).await;
        assert_eq!(got.len(), 1, "{wire:?}: {got:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{wire:?}: {:?}",
            started.elapsed()
        );
        // The drain counts from the loss, so no poll is needed to end it.
        sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            read_to_end(&client).await,
            ["closed 1011 write failed", "end"],
            "{wire:?}"
        );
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
        assert!(
            got.ends_with(&strings(&["closed 1011 write failed", "end"])),
            "{wire:?}: {got:?}"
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

/// Holds the roster file lock of a store until it is dropped.
struct LockedStore {
    release: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LockedStore {
    fn new(store: &Arc<StateStore>) -> Self {
        let (locked, is_locked) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let store = Arc::clone(store);
        let thread = std::thread::spawn(move || {
            store
                .update_roster(|_| {
                    locked.send(()).unwrap();
                    let _ = released.recv();
                    Ok(())
                })
                .unwrap();
        });
        is_locked.recv().unwrap();
        Self {
            release: Some(release),
            thread: Some(thread),
        }
    }
}

impl Drop for LockedStore {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn stored_list(store: &StateStore) -> Option<u64> {
    let host = identities().0;
    let roster = store.load_roster().unwrap();
    roster.crl(host.host_id()).map(|list| list.seq)
}

fn store_in(dir: &tempfile::TempDir) -> Arc<StateStore> {
    Arc::new(StateStore::open_or_create(dir.path()).unwrap())
}

#[tokio::test]
async fn a_list_is_reported_once_and_only_after_it_is_stored() {
    for wire in WIRES {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(&dir);
        let (host, client) = connect_storing(wire, &store).await;
        let locked = LockedStore::new(&store);
        host.session
            .revoke(&revocation(1, &["other"]))
            .await
            .unwrap();
        host.session.send(b"after").await.unwrap();
        for _ in 0..10 {
            drop_20_polls(&client).await;
        }

        drop(locked);
        let got = drop_polls_until(&client, |got| {
            if got.len() == 1 {
                assert_eq!(stored_list(&store), Some(1), "{wire:?}");
            }
            got.len() == 2
        })
        .await;
        assert_eq!(got, ["list 1", "after"], "{wire:?}");
    }
}

/// Wire v1 warns and goes on, as its route ingest keeps the list for the next run.
#[tokio::test]
async fn a_failed_store_is_reported_once() {
    for wire in WIRES {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(&dir);
        let (host, client) = connect_storing(wire, &store).await;
        std::fs::write(store.roster_path(), b"not a roster").unwrap();
        host.session
            .revoke(&revocation(1, &["other"]))
            .await
            .unwrap();
        host.session.send(b"after").await.unwrap();

        let got = drop_polls_until(&client, |got| got.len() == 2).await;
        if wire == Wire::V1 {
            assert_eq!(got, ["list 1", "after"]);
            client.session.send(b"open").await.unwrap();
            assert_eq!(read_until(&host, "open").await, ["open"]);
        } else {
            assert!(got[0].starts_with("error"), "{got:?}");
            assert_eq!(got[1], "end");
        }
    }
}

#[tokio::test]
async fn a_list_that_revokes_the_reader_is_stored_and_then_ends_the_session() {
    for wire in WIRES {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(&dir);
        let (host, client) = connect_storing(wire, &store).await;
        let locked = LockedStore::new(&store);
        let own_id = identities().1.device_id();
        host.session
            .revoke(&revocation(1, &[&own_id]))
            .await
            .unwrap();
        for _ in 0..10 {
            drop_20_polls(&client).await;
        }

        drop(locked);
        let got = drop_polls_until(&client, |got| got.len() == 2).await;
        assert!(got[0].starts_with("error"), "{wire:?}: {got:?}");
        assert_eq!(got[1], "end", "{wire:?}");
        assert_eq!(stored_list(&store), Some(1), "{wire:?}");
    }
}

/// A client with an idle limit whose write is held at the gate when the limit is over.
async fn idle_client(wire: Wire) -> (Gate, Peer, Peer, JoinHandle<Result<(), RuntimeError>>) {
    let gate = Gate::default();
    let (host, client, roster) = connect_sequential(wire, &gate).await;
    let client = client.with_idle_timeout(Duration::from_millis(100));
    let client = Peer::new(client.into_session(), roster);
    gate.set(Writes::Hold);
    let held = send(&client, b"held");
    gate.held().await;
    (gate, host, client, held)
}

#[tokio::test]
async fn an_idle_close_survives_dropped_polls() {
    for wire in WIRES {
        let (gate, host, client, held) = idle_client(wire).await;
        let idle = Instant::now() + Duration::from_millis(400);
        while Instant::now() < idle {
            drop_20_polls(&client).await;
        }
        gate.set(Writes::Pass);

        let got = drop_polls_until(&client, |got| !got.is_empty()).await;
        assert_eq!(got, ["end"], "{wire:?}");
        done(held).await.unwrap();
        assert_eq!(
            read_to_end(&host).await,
            ["held", "closed 1000 idle_timeout", "end"],
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn an_idle_close_cuts_a_write_that_stays_blocked() {
    for wire in WIRES {
        let (_gate, host, client, held) = idle_client(wire).await;
        let started = Instant::now();
        let got = drop_polls_until(&client, |got| !got.is_empty()).await;
        assert_eq!(got, ["end"], "{wire:?}");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{wire:?}: {:?}",
            started.elapsed()
        );
        assert!(done(held).await.is_err(), "{wire:?}");
        assert_eq!(read_to_end(&host).await.len(), 1, "{wire:?}");
    }
}

#[tokio::test]
async fn a_close_during_an_idle_close_waits_for_the_same_frame() {
    for wire in WIRES {
        let (gate, host, client, held) = idle_client(wire).await;
        let client = Arc::new(client);
        let poll = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.session.next(&client.roster).await }
        });
        sleep(Duration::from_millis(400)).await;
        let close = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.session.send_close(4000, "own").await }
        });
        sleep(Duration::from_millis(100)).await;
        assert!(!poll.is_finished() && !close.is_finished(), "{wire:?}");
        gate.set(Writes::Pass);

        assert!(done(close).await.is_ok(), "{wire:?}");
        assert_eq!(show(&done(poll).await), "end", "{wire:?}");
        done(held).await.unwrap();
        assert_eq!(
            read_to_end(&host).await,
            ["held", "closed 1000 idle_timeout", "end"],
            "{wire:?}"
        );
    }
}

/// The close goes on when its caller has given up.
#[tokio::test]
async fn a_dropped_close_is_still_sent() {
    for wire in WIRES {
        let (gate, host, client, held) = blocked_client(wire).await;
        let close = client.session.send_close(4000, "own");
        assert!(
            timeout(Duration::from_millis(100), close).await.is_err(),
            "{wire:?}"
        );
        gate.set(Writes::Pass);
        done(held).await.unwrap();
        assert_eq!(
            read_to_end(&host).await,
            ["held", "closed 4000 own", "end"],
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn a_close_wakes_a_parked_poll() {
    for wire in WIRES {
        let gate = Gate::default();
        let (_host, client) = connect(wire, Some(&gate), |listen| listen).await;
        let client = Arc::new(client);
        let poll = tokio::spawn({
            let client = Arc::clone(&client);
            async move { read_to_end(&client).await }
        });
        sleep(Duration::from_millis(100)).await;
        client.session.send_close(4000, "own").await.unwrap();
        let got = done(poll).await;
        assert_eq!(got.last().unwrap(), "end", "{wire:?}: {got:?}");
    }
}

#[cfg(feature = "webrtc")]
mod offers {
    use super::*;
    use common::links::connect_upgradable;
    use tendril_core::wire::PathUpgradeMsg;
    use tendril_runtime::WebRtcUpgradeEndpoint;

    /// A host with a WebRTC endpoint whose first write is held at the gate.
    async fn blocked_host(wire: Wire) -> (Gate, Peer, Peer, JoinHandle<Result<(), RuntimeError>>) {
        let gate = Gate::default();
        let (handle, _) = WebRtcUpgradeEndpoint::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (host, client) = connect_upgradable(wire, &gate, handle).await;
        gate.set(Writes::Hold);
        let held = send(&host, b"held");
        gate.held().await;
        (gate, host, client, held)
    }

    fn offer_ids(events: &[String]) -> usize {
        events.iter().filter(|seen| seen.contains("Offer")).count()
    }

    async fn replies(client: &Peer, count: usize) -> Vec<u64> {
        let mut ids = Vec::new();
        let reads = async {
            while ids.len() < count {
                match client.session.next(&client.roster).await {
                    Ok(Some(SessionEvent::PathUpgrade(
                        PathUpgradeMsg::Reject { upgrade_id, .. }
                        | PathUpgradeMsg::Answer { upgrade_id, .. },
                    ))) => ids.push(upgrade_id),
                    Ok(Some(_)) => {}
                    other => panic!("the session ended: {other:?}"),
                }
            }
        };
        timeout(WAIT, reads).await.expect("every offer is answered");
        ids.sort_unstable();
        ids
    }

    #[tokio::test]
    async fn every_offer_is_reported_and_answered_once() {
        for wire in WIRES {
            let (gate, host, client, held) = blocked_host(wire).await;
            client.session.offer(1, "not an sdp").await.unwrap();
            client.session.offer(2, "not an sdp").await.unwrap();
            let got = drop_polls_until(&host, |got| got.len() == 2).await;
            assert_eq!(offer_ids(&got), 2, "{wire:?}: {got:?}");
            drop_20_polls(&host).await;

            gate.set(Writes::Pass);
            done(held).await.unwrap();
            assert_eq!(replies(&client, 2).await, [1, 2], "{wire:?}");
            host.session.send(b"open").await.unwrap();
            assert_eq!(read_until(&client, "open").await, ["open"], "{wire:?}");
        }
    }

    #[tokio::test]
    async fn an_offer_is_not_answered_after_shutdown() {
        for wire in WIRES {
            let (gate, host, client, held) = blocked_host(wire).await;
            client.session.offer(1, "not an sdp").await.unwrap();
            let got = drop_polls_until(&host, |got| got.len() == 1).await;
            assert_eq!(offer_ids(&got), 1, "{wire:?}: {got:?}");
            host.session.shutdown();
            assert!(done(held).await.is_err(), "{wire:?}");
            gate.set(Writes::Pass);
            drop(host);
            let got = read_to_end(&client).await;
            assert_eq!(got.len(), 1, "{wire:?}: {got:?}");
        }
    }
}

#[tokio::test]
async fn shutdown_before_the_first_poll_is_kept() {
    for wire in WIRES {
        let (host, client) = connect(wire, None, |listen| listen).await;
        host.session.send(b"unread").await.unwrap();
        client.session.shutdown();
        let polled = timeout(WAIT, client.session.next(&client.roster)).await;
        assert_eq!(show(&polled.unwrap()), "end", "{wire:?}");
        assert!(
            matches!(
                client.session.send(b"late").await,
                Err(RuntimeError::Closed)
            ),
            "{wire:?}"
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

/// The application drops its handle on a thread without a runtime, as the C binding does.
#[test]
fn a_session_dropped_outside_the_runtime_releases_its_link() {
    for wire in WIRES {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (_gate, host, client) = rt.block_on(async {
            let gate = Gate::default();
            let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
            gate.set(Writes::Hold);
            host.session.ping(7).await.unwrap();
            host.session.send(b"mark").await.unwrap();
            assert_eq!(read_until(&client, "mark").await, ["mark"], "{wire:?}");
            gate.held().await;
            (gate, host, client)
        });
        drop(client);
        let started = Instant::now();
        let got = rt.block_on(read_to_end(&host));
        assert_eq!(got.len(), 1, "{wire:?}: {got:?}");
        assert!(started.elapsed() < Duration::from_secs(3), "{wire:?}");
    }
}

#[test]
fn a_session_dropped_while_it_stores_a_list_still_stores_it() {
    for wire in WIRES {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(&dir);
        let (host, client, locked) = rt.block_on(async {
            let (host, client) = connect_storing(wire, &store).await;
            let locked = LockedStore::new(&store);
            host.session
                .revoke(&revocation(1, &["other"]))
                .await
                .unwrap();
            for _ in 0..10 {
                drop_20_polls(&client).await;
            }
            (host, client, locked)
        });
        drop(client);
        let got = rt.block_on(read_to_end(&host));
        assert_eq!(got.len(), 1, "{wire:?}: {got:?}");
        drop(locked);
        rt.block_on(async {
            let stored = async {
                while stored_list(&store).is_none() {
                    sleep(Duration::from_millis(10)).await;
                }
            };
            timeout(WAIT, stored)
                .await
                .unwrap_or_else(|_| panic!("{wire:?}: the list is lost"));
        });
    }
}

/// An application that only polls, with a 1 ms limit, beside a PING each ms and slow writes.
#[tokio::test]
async fn short_polls_beside_pings_lose_nothing() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::Slow);
        let host = Arc::new(host);
        let pongs = tokio::spawn({
            let host = Arc::clone(&host);
            async move {
                let mut pongs = 0;
                while let Ok(Some(event)) = host.session.next(&host.roster).await {
                    pongs += usize::from(matches!(event, SessionEvent::PongReceived(_)));
                }
                pongs
            }
        });
        let sends = tokio::spawn({
            let host = Arc::clone(&host);
            async move {
                let end = Instant::now() + Duration::from_secs(2);
                let mut sent = 0;
                while Instant::now() < end {
                    host.session.ping(sent).await.unwrap();
                    host.session
                        .send(sent.to_string().as_bytes())
                        .await
                        .unwrap();
                    sent += 1;
                    sleep(TICK).await;
                }
                host.session.send(b"end of data").await.unwrap();
                sent
            }
        });
        let mut got = drop_polls_until(&client, |got| {
            got.last().is_some_and(|last| last == "end of data")
        })
        .await;
        got.pop();
        let sent = done(sends).await;
        let want: Vec<String> = (0..sent).map(|number| number.to_string()).collect();
        assert_eq!(got, want, "{wire:?}");
        client.session.send_close(1000, "done").await.unwrap();
        let pongs = done(pongs).await;
        assert!(pongs > 0, "{wire:?}: no PONG of {sent}");
    }
}

/// A session that has not been split reports what it has read even when its answer is lost.
#[tokio::test]
async fn an_unsplit_session_keeps_the_events_of_a_lost_answer() {
    let gate = Gate::default();
    let (host, client, mut roster) = connect_sequential(Wire::V1, &gate).await;
    let Driver::V1(mut client) = client else {
        unreachable!("a v1 link has a v1 driver");
    };
    host.session.ping(7).await.unwrap();
    host.session.send(b"one").await.unwrap();
    // Both frames are in one read.
    sleep(Duration::from_millis(200)).await;
    gate.set(Writes::Fail);
    let mut got = Vec::new();
    let reads = async {
        loop {
            let polled = client.next_event_now(&mut roster).await;
            let ended = matches!(polled, Ok(None));
            got.push(show(&polled));
            if ended {
                return;
            }
        }
    };
    timeout(WAIT, reads).await.expect("the session ends");
    assert!(got.contains(&"one".to_owned()), "{got:?}");
    assert!(
        got.ends_with(&strings(&["closed 1011 write failed", "end"])),
        "{got:?}"
    );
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
