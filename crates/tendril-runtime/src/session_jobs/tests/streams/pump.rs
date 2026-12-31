//! `open_stream` and its tasks, on links whose frames and writes the tests can hold.

use std::sync::mpsc;

use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::grants::{Grant, GrantUnsigned, sign_grant};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::RoutePolicy;
use tendril_core::stream::StreamError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::store::StateStore;
use crate::{SessionStream, SessionStreamConfig};

/// Longer than anything here takes on a busy machine.
const HANGS: Duration = Duration::from_secs(30);
const KIB: usize = 1024;
const SMALL_WINDOW: u32 = 64 * 1024;
/// More than a small window and the send buffer hold.
const MORE_THAN_FITS: usize = 1024 * KIB;

fn small() -> SessionStreamConfig {
    SessionStreamConfig::new().window(SMALL_WINDOW)
}

impl End {
    async fn open(&self, cfg: SessionStreamConfig) -> Result<SessionStream, RuntimeError> {
        let roster = self.access.clone();
        match &self.session {
            Session::V1(session) => session.open_stream(roster, cfg).await,
            Session::V2(session) => session.open_stream(roster, cfg).await,
        }
    }

    async fn refused(&self, cfg: SessionStreamConfig) -> &'static str {
        let opened = timeout(HANGS, self.open(cfg)).await.expect("an answer");
        opened.expect_err("the open fails").code()
    }

    /// Every event of a stream session up to its end.
    async fn events(&self) -> Vec<String> {
        let (got, end) = self.events_and_end().await;
        assert_eq!(end, "end", "after {got:?}");
        got
    }

    /// [`Self::events`], with the end that can be an error when the path was cut.
    async fn events_and_end(&self) -> (Vec<String>, String) {
        let mut got = Vec::new();
        loop {
            let next = self.next().await;
            if next == "end" || next.starts_with("error") {
                return (got, next);
            }
            got.push(next);
        }
    }

    /// Past the largest rekey age of either wire.
    fn make_rekey_due(&self) {
        with_end!(self, |shared| shared
            .clock_ahead_ms
            .store(8 * 24 * 3_600 * 1_000, Ordering::Release));
    }
}

async fn open_both(
    (host, client): (&End, &End),
    cfg: SessionStreamConfig,
) -> (SessionStream, SessionStream) {
    let opened = async { tokio::join!(host.open(cfg.clone()), client.open(cfg)) };
    let (host, client) = timeout(HANGS, opened).await.expect("both sides open");
    (host.unwrap(), client.unwrap())
}

/// The code that an I/O error of a stream carries.
fn code<T: std::fmt::Debug>(result: std::io::Result<T>) -> &'static str {
    let err = result.expect_err("the call fails");
    let cause = err.get_ref().and_then(|err| err.downcast_ref());
    let cause: &StreamError = cause.expect("the cause is a stream error");
    assert_eq!(err.kind(), cause.io_kind());
    cause.code()
}

/// Bytes that show a lost, repeated or moved part.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31) ^ (i >> 8)) as u8).collect()
}

/// Fills the peer's window and the send buffer, so the next write waits for credit.
async fn fill(stream: &mut SessionStream) {
    let chunk = [7; 4096];
    while timeout(Duration::from_millis(200), stream.write(&chunk))
        .await
        .is_ok_and(|written| written.unwrap() > 0)
    {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bytes_go_both_ways_to_a_clean_end() {
    let data = Arc::new(pattern(3 * KIB * KIB + 11));
    for wire in WIRES {
        for (window, piece) in [(SMALL_WINDOW, 1_000), (1 << 20, 200_000)] {
            let case = format!("{wire:?} window {window} writes of {piece}");
            let (host, client) = pair(wire).await;
            let cfg = SessionStreamConfig::new().window(window);
            let (at_host, at_client) = open_both((&host, &client), cfg).await;
            let run = |stream: SessionStream| {
                let data = Arc::clone(&data);
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(stream);
                    let mut got = Vec::new();
                    let send = async {
                        for piece in data.chunks(piece) {
                            write.write_all(piece).await.unwrap();
                        }
                        write.shutdown().await.unwrap();
                    };
                    let (_, received) = tokio::join!(send, read.read_to_end(&mut got));
                    received.unwrap();
                    assert!(got == *data, "the bytes arrive once and in order");
                    read.unsplit(write)
                })
            };
            let both = async { tokio::join!(run(at_host), run(at_client)) };
            let (at_host, at_client) = timeout(HANGS, both).await.expect("both transfers end");
            for stream in [at_host.unwrap(), at_client.unwrap()] {
                stream
                    .close(WAIT)
                    .await
                    .unwrap_or_else(|err| panic!("{case}: {err}"));
            }
            for end in [&host, &client] {
                assert_eq!(end.events().await, ["closed 1000 "], "{case}");
            }
        }
    }
}

/// Every size around the padding buckets of Wire v2, with a REKEY in between.
#[tokio::test]
async fn writes_of_every_bucket_size_survive_rekeys() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (mut at_host, mut at_client) =
            open_both((&host, &client), SessionStreamConfig::new()).await;
        let mut sizes: Vec<usize> = tendril_core::v2::V2_PADDING_BUCKETS
            .iter()
            .flat_map(|bucket| (bucket.saturating_sub(40)..=bucket + 3).step_by(1))
            .filter(|size| *size <= 40 * KIB)
            .collect();
        sizes.push(1);
        for (turn, size) in sizes.into_iter().enumerate() {
            if turn % 50 == 0 {
                host.session.rekey().await.unwrap();
                client.session.rekey().await.unwrap();
            }
            let sent = pattern(size);
            at_client.write_all(&sent).await.unwrap();
            let mut got = vec![0; size];
            let read = timeout(HANGS, at_host.read_exact(&mut got)).await;
            read.expect("the bytes arrive").unwrap();
            assert!(got == sent, "{wire:?} {size}");
        }
        for end in [&host, &client] {
            let refused = end.session.send(b"text").await.unwrap_err();
            assert_eq!(refused.code(), "stream_session", "{wire:?}");
        }
        at_host.write_all(b"still open").await.unwrap();
        at_client.read_exact(&mut [0; 10]).await.unwrap();
    }
}

#[tokio::test]
async fn the_end_waits_for_the_bytes_before_it() {
    let data = pattern(100 * KIB);
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        at_client.write_all(&data).await.unwrap();
        at_client.shutdown().await.unwrap();
        assert_eq!(code(at_client.write(b"x").await), "stream_closed");
        // The window is full, and the rest waits with the end behind it.
        sleep(Duration::from_millis(100)).await;
        let mut got = Vec::new();
        let read = timeout(HANGS, at_host.read_to_end(&mut got)).await;
        read.expect("the end arrives").unwrap();
        assert!(got == data, "{wire:?}: {} of {}", got.len(), data.len());
        assert_eq!(at_host.read(&mut [0; 8]).await.unwrap(), 0, "{wire:?}");
        // The other direction is still open.
        at_host.write_all(b"answer").await.unwrap();
        at_host.shutdown().await.unwrap();
        let mut answer = Vec::new();
        at_client.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"answer", "{wire:?}");
        let ends = tokio::join!(at_host.close(WAIT), at_client.close(WAIT));
        ends.0.unwrap();
        ends.1.unwrap();
    }
}

#[tokio::test]
async fn an_open_that_cannot_work_is_refused() {
    let base = SessionStreamConfig::new;
    let second = Duration::from_secs(1);
    let bad = [
        base().window(SMALL_WINDOW - 1),
        base().window((16 << 20) + 1),
        base().max_send_window(SMALL_WINDOW - 1),
        base().max_send_window((16 << 20) + 1),
        base().open_timeout(second / 2),
        base().open_timeout(61 * second),
        base().keepalive(second / 2),
        base().keepalive(3_601 * second),
        base().without_keepalive().keepalive(Duration::ZERO),
    ];
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        for cfg in &bad {
            let refused = host.refused(cfg.clone()).await;
            assert_eq!(refused, "stream_invalid_config", "{wire:?} {cfg:?}");
        }
        // None of them took the one open.
        let _streams = open_both((&host, &client), base()).await;
        assert_eq!(
            host.refused(base()).await,
            "stream_already_open",
            "{wire:?}"
        );

        let (messages, _peer) = connect(wire, None, |listen| listen).await;
        let access = RosterAccess::memory(lock(&messages.roster).clone());
        let refused = match &*messages.session {
            Session::V1(s) => s.open_stream(access, base()).await,
            Session::V2(s) => s.open_stream(access, base()).await,
        };
        assert_eq!(
            refused.unwrap_err().code(),
            "stream_not_negotiated",
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn an_open_without_the_peer_times_out() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let cfg = SessionStreamConfig::new().open_timeout(Duration::from_secs(1));
        assert_eq!(host.refused(cfg).await, "stream_open_timeout", "{wire:?}");
        assert_eq!(host.events().await, ["closed 1000 "], "{wire:?}");
        assert_eq!(client.events().await, ["closed 1000 "], "{wire:?}");
        assert_eq!(client.refused(small()).await, "stream_reset", "{wire:?}");
    }
}

/// What the peer sent before the open is kept for it, and its end is the result of the open.
#[tokio::test]
async fn an_open_finds_what_came_before_it() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        client.frame(OPEN).await.unwrap();
        settled(&client, &host).await;
        let mut stream = timeout(HANGS, host.open(small())).await.unwrap().unwrap();
        client.frame(StreamFrame::Bytes(b"raw")).await.unwrap();
        let mut got = [0; 3];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"raw", "{wire:?}");

        for (reset, polled) in [(true, true), (true, false), (false, true), (false, false)] {
            let case = format!("{wire:?} reset={reset} polled={polled}");
            let (host, client) = pair(wire).await;
            client.frame(OPEN).await.unwrap();
            let want = if reset {
                client
                    .frame(StreamFrame::Reset(ResetCode::Busy))
                    .await
                    .unwrap();
                "stream_busy"
            } else {
                client.session.send_close(1002, "").await.unwrap();
                "stream_protocol"
            };
            if polled && reset {
                settled(&client, &host).await;
            } else if polled {
                assert_eq!(host.events().await, ["closed 1002 "], "{case}");
            }
            assert_eq!(host.refused(small()).await, want, "{case}");
        }
    }
}

type Poll = tokio::task::JoinHandle<Vec<String>>;

/// A `next_event` loop that already waits when this returns.
async fn parked(end: &Arc<End>) -> Poll {
    let polled = Arc::clone(end);
    let poll = tokio::spawn(async move { polled.events().await });
    let_tasks_run().await;
    poll
}

#[tokio::test]
async fn a_parked_poll_goes_on_across_opens() {
    let (host_id, _) = identities();
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let client = Arc::new(client);
        let poll = parked(&client).await;
        assert_eq!(
            client.refused(small().window(1)).await,
            "stream_invalid_config"
        );
        host.session
            .grant(&host.access, &host_id, &["files.read"], 600)
            .await
            .unwrap();
        let (at_host, mut at_client) = open_both((&host, &client), small()).await;
        host.session
            .grant(&host.access, &host_id, &["files.write"], 600)
            .await
            .unwrap();
        let mut at_host = at_host;
        at_host.write_all(b"data").await.unwrap();
        at_client.read_exact(&mut [0; 4]).await.unwrap();
        assert!(!poll.is_finished(), "{wire:?}");
        host.session.send_close(1000, "bye").await.unwrap();
        let events = timeout(HANGS, poll).await.unwrap().unwrap();
        assert_eq!(events.len(), 3, "{wire:?}: {events:?}");
        assert!(events[0].contains("files.read"), "{wire:?}: {events:?}");
        assert!(events[1].contains("files.write"), "{wire:?}: {events:?}");
        assert_eq!(events[2], "closed 1000 bye", "{wire:?}");
        assert_eq!(client.next().await, "end", "{wire:?}");
        assert_eq!(
            code(at_client.read(&mut [0; 4]).await),
            "stream_reset",
            "{wire:?}"
        );
    }
}

/// Holds the lock of a store file, as a slow disk or another process does.
struct LockedStore(Option<(mpsc::Sender<()>, std::thread::JoinHandle<()>)>);

impl LockedStore {
    fn new(store: &Arc<StateStore>) -> Self {
        let (locked, is_locked) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let store = Arc::clone(store);
        let thread = std::thread::spawn(move || {
            let hold = |_: &StateStore| {
                locked.send(()).unwrap();
                let _ = released.recv();
                Ok(())
            };
            store.with_roster_lock(hold).unwrap();
        });
        is_locked.recv().unwrap();
        Self(Some((release, thread)))
    }
}

impl Drop for LockedStore {
    fn drop(&mut self) {
        if let Some((release, thread)) = self.0.take() {
            drop(release);
            let _ = thread.join();
        }
    }
}

fn stored(roster: &RosterAccess) -> (tempfile::TempDir, Arc<StateStore>, RosterAccess) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(StateStore::open_or_create(dir.path().join("state")).unwrap());
    let seed = lock(roster.roster()).clone();
    store
        .update_roster(|roster| {
            *roster = seed;
            Ok(())
        })
        .unwrap();
    let access = RosterAccess::from_store(Arc::clone(&store)).unwrap();
    (dir, store, access)
}

/// The open that waits for a list to be stored is given up. The parked poll reports the list,
/// PINGs are answered, and the next open works.
#[tokio::test]
async fn a_dropped_open_gives_the_reader_back() {
    let (host_id, _) = identities();
    for wire in WIRES {
        let (host, client) = StateHost::new(wire);
        let (_dir, store, client) = stored(&client);
        let (host, client) = meet(wire, &host, &client).await;
        match &client.session {
            Session::V1(s) => s.set_route_ingest(client.access.clone(), RoutePolicy::AllSigned),
            Session::V2(s) => s.set_route_ingest(client.access.clone(), RoutePolicy::AllSigned),
        }
        let client = Arc::new(client);
        let poll = parked(&client).await;
        let locked = LockedStore::new(&store);
        host.session
            .revoke(&revocation(1, &["other"]))
            .await
            .unwrap();
        // The poll has the list then, and waits for the locked store.
        let listed = || {
            lock(client.access.roster())
                .crl(host_id.host_id())
                .is_some()
        };
        timeout(HANGS, async {
            while !listed() {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the list arrives");
        let given_up = timeout(Duration::from_millis(100), client.open(small())).await;
        assert!(given_up.is_err(), "{wire:?}: the open waits for the disk");
        drop(locked);
        host.session.ping(5).await.unwrap();
        assert_eq!(host.next().await, "pong 5", "{wire:?}");
        let (_at_host, _at_client) = open_both((&host, &client), small()).await;
        host.session.send_close(1000, "").await.unwrap();
        let events = timeout(HANGS, poll).await.unwrap().unwrap();
        assert_eq!(events.len(), 2, "{wire:?}: {events:?}");
        assert!(
            events[0].starts_with("RevocationUpdated"),
            "{wire:?}: {events:?}"
        );
        assert_eq!(events[1], "closed 1000 ", "{wire:?}");
    }
}

#[tokio::test]
async fn half_a_record_survives_the_open() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let host = Arc::new(host);
        let poll = parked(&host).await;
        let record = with_end!(client, |shared| {
            let sealed = lock(&shared.core).seal_stream_frame(
                &encoded(OPEN),
                now(),
                shared.elapsed_ms(),
                &lock(client.access.roster()),
            );
            sealed.unwrap().records.concat()
        });
        let (head, tail) = record.split_at(record.len() / 2);
        let send = async |part: &[u8]| {
            with_end!(client, |shared| shared.writer.lock().await)
                .send_chunk(part)
                .await
                .unwrap();
        };
        send(head).await;
        sleep(Duration::from_millis(50)).await;
        let opening = Arc::clone(&host);
        let opening = tokio::spawn(async move { opening.open(small()).await });
        sleep(Duration::from_millis(50)).await;
        assert!(!opening.is_finished(), "{wire:?}");
        send(tail).await;
        let opened = timeout(HANGS, opening)
            .await
            .expect("the open ends")
            .unwrap();
        opened.unwrap_or_else(|err| panic!("{wire:?}: {err}"));
        poll.abort();
    }
}

/// The capability gate of the host, with the client's view of each end.
#[tokio::test]
async fn the_gate_follows_the_grant() {
    let (host_id, _) = identities();
    let gated = || small().required_cap("files.read");
    for wire in WIRES {
        // Never granted.
        let (host, client) = pair(wire).await;
        let (denied, told) = tokio::join!(host.refused(gated()), client.refused(small()));
        assert_eq!(
            (denied, told),
            ("stream_denied", "stream_denied"),
            "{wire:?}"
        );
        assert_eq!(host.events().await, ["closed 1000 "], "{wire:?}");

        // Never granted, and named after the open.
        let (host, client) = pair(wire).await;
        let (at_host, mut at_client) = open_both((&host, &client), small()).await;
        let err = at_host.set_required_cap("files.read").unwrap_err();
        assert_eq!(err.code(), "stream_denied", "{wire:?}");
        let told = timeout(HANGS, at_client.read(&mut [0; 1])).await.unwrap();
        assert_eq!(code(told), "stream_denied", "{wire:?}");

        let granted = async |caps: &[&str], ttl_secs, cfg: SessionStreamConfig| {
            let (host, client) = pair(wire).await;
            let grant = host.session.grant(&host.access, &host_id, caps, ttl_secs);
            grant.await.unwrap();
            let (at_host, at_client) = tokio::join!(host.open(cfg), client.open(small()));
            (host, client, at_host.unwrap(), at_client.unwrap())
        };
        let denied = async |mut at_host: SessionStream, mut at_client: SessionStream, why: &str| {
            let read = timeout(HANGS, at_host.read(&mut [0; 1])).await;
            assert_eq!(code(read.expect(why)), "stream_denied", "{wire:?} {why}");
            let read = timeout(HANGS, at_client.read(&mut [0; 1])).await;
            assert_eq!(code(read.expect(why)), "stream_denied", "{wire:?} {why}");
        };

        let (_host, _client, at_host, at_client) = granted(&["files.read"], 3, gated()).await;
        denied(at_host, at_client, "expired").await;

        let (host, _client, at_host, at_client) = granted(&["files.read"], 600, gated()).await;
        let smaller = host
            .session
            .grant(&host.access, &host_id, &["files.write"], 600);
        smaller.await.unwrap();
        denied(at_host, at_client, "smaller grant").await;

        let (host, _client, mut at_host, mut at_client) =
            granted(&["files.read"], 3, gated()).await;
        let renewed = host
            .session
            .grant(&host.access, &host_id, &["files.read"], 600);
        renewed.await.unwrap();
        sleep(Duration::from_millis(4_500)).await;
        at_host.write_all(b"on").await.unwrap();
        at_client.read_exact(&mut [0; 2]).await.unwrap();

        // The gate can come after the open.
        at_host.set_required_cap("files.read").unwrap();
        let err = at_host.set_required_cap("files.write").unwrap_err();
        assert_eq!(err.code(), "stream_denied", "{wire:?}");
        denied(at_host, at_client, "a later gate").await;
    }
}

/// How a peer is gone when the host names the capability it wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gone {
    /// After data, the end of its side and a CLOSE.
    Closed,
    /// After data and the end of its side.
    Cut,
    /// Both sides have finished.
    Done,
}

/// A host acts on the answer, so an `Ok` needs a grant and a live stream. What the peer sent
/// before it left stays unread.
#[tokio::test]
async fn a_late_gate_never_allows_a_peer_that_is_gone() {
    let (host_id, _) = identities();
    for wire in WIRES {
        for gone in [Gone::Closed, Gone::Cut, Gone::Done] {
            for granted in [false, true] {
                for noticed in [true, false] {
                    let case = format!("{wire:?} {gone:?} granted={granted} noticed={noticed}");
                    let (host, client) = pair(wire).await;
                    if granted {
                        let grant =
                            host.session
                                .grant(&host.access, &host_id, &["files.read"], 600);
                        grant.await.unwrap();
                    }
                    let mut stream = if gone == Gone::Done {
                        let (mut at_host, mut at_client) =
                            open_both((&host, &client), small()).await;
                        at_host.shutdown().await.unwrap();
                        at_client.shutdown().await.unwrap();
                        assert_eq!(at_host.read(&mut [0; 1]).await.unwrap(), 0, "{case}");
                        assert_eq!(at_client.read(&mut [0; 1]).await.unwrap(), 0, "{case}");
                        at_client.close(WAIT).await.unwrap();
                        at_host
                    } else {
                        client.frame(OPEN).await.unwrap();
                        let stream = timeout(HANGS, host.open(small())).await.unwrap().unwrap();
                        client.frame(StreamFrame::Bytes(b"request")).await.unwrap();
                        client.frame(StreamFrame::Fin).await.unwrap();
                        if gone == Gone::Closed {
                            client.session.send_close(1000, "").await.unwrap();
                        }
                        drop(client);
                        stream
                    };
                    if noticed || granted {
                        host.events_and_end().await;
                    }
                    let answer = stream.set_required_cap("files.read");
                    assert!(answer.is_err(), "{case}: allowed");
                    let read = timeout(HANGS, stream.read(&mut [0; 16])).await.unwrap();
                    assert!(read.is_err(), "{case}: read {read:?}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_gated_open_never_succeeds_on_a_closed_session() {
    let (host_id, _) = identities();
    for wire in WIRES {
        for granted in [false, true] {
            for (close, polled) in [(true, true), (true, false), (false, true), (false, false)] {
                let case = format!("{wire:?} granted={granted} close={close} polled={polled}");
                let (host, client) = pair(wire).await;
                if granted {
                    let grant = host
                        .session
                        .grant(&host.access, &host_id, &["files.read"], 600);
                    grant.await.unwrap();
                }
                client.frame(OPEN).await.unwrap();
                if close {
                    client.session.send_close(1002, "").await.unwrap();
                }
                drop(client);
                if polled {
                    host.events_and_end().await;
                }
                let refused = host.refused(small().required_cap("files.read")).await;
                let want: &[&str] = match (close, polled, granted) {
                    (true, true, _) | (true, false, true) => &["stream_protocol"],
                    (false, true, _) | (false, false, true) => &["stream_reset"],
                    // The gate decides before anything is read.
                    (_, false, false) => &["stream_denied"],
                };
                assert!(want.contains(&refused), "{case}: {refused}");
            }
        }
    }
}

/// The open can wait for the reader longer than the grant lasts.
#[tokio::test]
async fn a_grant_that_expires_during_the_open_opens_nothing() {
    let (host_id, _) = identities();
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let grant = host
            .session
            .grant(&host.access, &host_id, &["files.read"], 3);
        grant.await.unwrap();
        let gated = small().required_cap("files.read");
        let opens = async { tokio::join!(host.refused(gated), client.open(small())) };
        let wait = sleep(Duration::from_millis(3_500));
        let (refused, at_client) = match &host.session {
            Session::V1(session) => {
                let read = session.reader.lock().await;
                tokio::join!(opens, async {
                    wait.await;
                    drop(read);
                })
                .0
            }
            Session::V2(session) => {
                let read = session.reader.lock().await;
                tokio::join!(opens, async {
                    wait.await;
                    drop(read);
                })
                .0
            }
        };
        assert_eq!(refused, "stream_denied", "{wire:?}");
        let told = match at_client {
            Ok(mut stream) => code(stream.read(&mut [0; 1]).await),
            Err(err) => err.code(),
        };
        assert_eq!(told, "stream_denied", "{wire:?}");
    }
}

/// A session that is about to end allows nothing, though its core and its path still work.
#[tokio::test]
async fn a_late_gate_never_allows_a_session_that_is_ending() {
    let (host_id, _) = identities();
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let grant = host
            .session
            .grant(&host.access, &host_id, &["files.read"], 600);
        grant.await.unwrap();
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        at_host.set_required_cap("files.read").unwrap();
        // No task runs before the next await.
        with_end!(host, |shared| shared.stop(Stop::Shutdown));
        let refused = at_host.set_required_cap("files.read").unwrap_err();
        assert_eq!(refused.code(), "stream_closed", "{wire:?}");
        let read = at_host.read(&mut [0; 1]).await;
        assert_eq!(code(read), "stream_closed", "{wire:?}");
        // Not a refusal of the capability.
        let told = timeout(HANGS, at_client.read(&mut [0; 1])).await;
        assert_eq!(code(told.expect("no wait")), "stream_reset", "{wire:?}");
    }
}

/// Both OPENs are exchanged as far as this side can tell, but its own never leaves.
#[tokio::test]
async fn an_open_on_a_lost_session_fails() {
    let (host_id, _) = identities();
    for wire in WIRES {
        for gated in [false, true] {
            let case = format!("{wire:?} gated={gated}");
            let gate = Gate::default();
            let (mut host, client) = StateHost::new(wire);
            host.gate = Some(gate.clone());
            let (host, client) = meet(wire, &host, &client).await;
            let mut cfg = small();
            if gated {
                let grant = host
                    .session
                    .grant(&host.access, &host_id, &["files.read"], 600);
                grant.await.unwrap();
                assert!(client.next().await.contains("files.read"), "{case}");
                cfg = cfg.required_cap("files.read");
            }
            client.frame(OPEN).await.unwrap();
            settled(&client, &host).await;
            gate.set(Writes::Fail);
            host.session.ping(1).await.unwrap_err();
            let refused = host.refused(cfg).await;
            assert_eq!(refused, "stream_closed", "{case}");
        }
    }
}

/// The handshake refuses the grant, or the gate does.
#[tokio::test]
async fn a_grant_that_expired_before_the_connect_opens_nothing() {
    let (host_id, client_id) = identities();
    for wire in WIRES {
        let (host, client) = StateHost::new(wire);
        let expired = lock(host.access.roster())
            .mint_grant(
                &host_id,
                &client_id.device_id(),
                vec!["files.read".to_owned()],
                now() - 100,
                now() - 50,
                [7; 16],
            )
            .unwrap();
        let met = host.meet_with_grant(wire, &client, STREAM, Some(&expired));
        let (accepted, dialed) = met.await;
        let Ok(accepted) = accepted else {
            continue;
        };
        let host = End::new(Ok(accepted), &host.access);
        let denied = host.refused(small().required_cap("files.read")).await;
        assert_eq!(denied, "stream_denied", "{wire:?}");
        drop(dialed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Busy {
    Idle,
    Sending,
    Receiving,
    WaitingForCredit,
}

const EVERY_USE: [Busy; 4] = [
    Busy::Idle,
    Busy::Sending,
    Busy::Receiving,
    Busy::WaitingForCredit,
];

/// Two open streams, `local` in the given state with bytes it has not read, and the task that
/// keeps it there.
async fn in_use(
    busy: Busy,
    local: SessionStream,
    peer: SessionStream,
) -> (SessionStream, tokio::task::JoinHandle<SessionStream>) {
    let (mut local, mut peer) = (local, peer);
    peer.write_all(b"unread").await.unwrap();
    let mut first = [0; 1];
    local.read_exact(&mut first).await.unwrap();
    match busy {
        Busy::Idle | Busy::Sending => {}
        // More than one window is on its way.
        Busy::Receiving => fill(&mut peer).await,
        Busy::WaitingForCredit => fill(&mut local).await,
    }
    let task = tokio::spawn(async move {
        let mut sink = [0; 4096];
        while busy == Busy::Sending && peer.read(&mut sink).await.is_ok_and(|n| n > 0) {}
        peer
    });
    (local, task)
}

/// Uses `local` until it fails, then checks every call.
async fn fails_everywhere(local: &mut SessionStream, busy: Busy, want: &str, case: &str) {
    let ended = async {
        match busy {
            Busy::Sending | Busy::WaitingForCredit => loop {
                if let Err(err) = local.write_all(&[1; 4096]).await {
                    break code::<()>(Err(err));
                }
            },
            Busy::Idle | Busy::Receiving => {
                // Reading would make room; this only watches.
                loop {
                    if let Err(err) = local.flush().await {
                        break code::<()>(Err(err));
                    }
                    sleep(Duration::from_millis(5)).await;
                }
            }
        }
    };
    assert_eq!(timeout(HANGS, ended).await.expect(case), want, "{case}");
    // Unread bytes are gone.
    assert_eq!(code(local.read(&mut [0; 8]).await), want, "{case}");
    assert_eq!(code(local.write(b"x").await), want, "{case}");
    assert_eq!(code(local.shutdown().await), want, "{case}");
    assert_eq!(local.close(WAIT).await.unwrap_err().code(), want, "{case}");
}

#[tokio::test]
async fn a_revoke_ends_an_open_stream_in_every_use() {
    for wire in WIRES {
        for revoke in [Revoke::Notified, Revoke::Silent, Revoke::OfTheHost] {
            for busy in EVERY_USE {
                for signalled in [true, false] {
                    let case = format!("{wire:?} {revoke:?} {busy:?} signalled={signalled}");
                    let (host, client) = pair(wire).await;
                    let (at_host, at_client) = open_both((&host, &client), small()).await;
                    let ((local, at_local), (peer, at_peer)) = if revoke == Revoke::OfTheHost {
                        ((client, at_client), (host, at_host))
                    } else {
                        ((host, at_host), (client, at_client))
                    };
                    let (mut at_local, at_peer) = in_use(busy, at_local, at_peer).await;
                    if signalled {
                        let revoked = local.access.update(|roster| {
                            revoke.apply(roster);
                            Ok(())
                        });
                        revoked.unwrap();
                    } else {
                        revoke.apply(&mut lock(local.access.roster()));
                    }
                    fails_everywhere(&mut at_local, busy, "peer_revoked", &case).await;
                    let (told, cause) = revoke.told();
                    let closed = [format!("closed {told} ")];
                    assert_eq!(local.events().await, closed, "{case}");
                    assert_eq!(peer.events().await, closed, "{case}");
                    let mut at_peer = at_peer.await.unwrap();
                    assert_eq!(code(at_peer.read(&mut [0; 8]).await), cause, "{case}");
                }
            }
        }
    }
}

/// The store is looked at once a second, and the rest of this is time for a busy machine.
const STORE_SEEN: Duration = Duration::from_secs(5);

/// Another handle on the same directory stands for another process: it raises no signal here.
#[tokio::test]
async fn a_revoke_by_another_process_ends_an_open_stream() {
    let (_, client_id) = identities();
    for wire in WIRES {
        for busy in EVERY_USE {
            let case = format!("{wire:?} {busy:?}");
            let (mut host, client) = StateHost::new(wire);
            let (dir, _, access) = stored(&host.access);
            host.access = access;
            let (host, client) = meet(wire, &host, &client).await;
            let (at_host, at_client) = open_both((&host, &client), small()).await;
            let (mut at_host, at_client) = in_use(busy, at_host, at_client).await;
            let other = StateStore::open_or_create(dir.path().join("state")).unwrap();
            other
                .update_roster(|roster| {
                    roster.revoke_peer_at(&client_id.device_id(), true, now())?;
                    Ok(())
                })
                .unwrap();
            let revoked = std::time::Instant::now();
            fails_everywhere(&mut at_host, busy, "peer_revoked", &case).await;
            let took = revoked.elapsed();
            assert!(took < STORE_SEEN, "{case}: ended {took:?} after the revoke");
            assert_eq!(client.events().await, ["closed 4001 "], "{case}");
            drop(at_client.await.unwrap());
        }
    }
}

/// A store that cannot be read ends nothing, and does not hide a revoke in memory.
#[tokio::test]
async fn an_unreadable_store_ends_no_stream() {
    for wire in WIRES {
        let (mut host, client) = StateHost::new(wire);
        let (dir, store, access) = stored(&host.access);
        host.access = access;
        let (host, client) = meet(wire, &host, &client).await;
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        let path = store.roster_path();
        std::fs::write(&path, b"{ no roster").unwrap();
        sleep(Duration::from_millis(2_500)).await;
        at_host.write_all(b"on").await.unwrap();
        at_client.read_exact(&mut [0; 2]).await.unwrap();

        // The disk hangs, and the peer is revoked in memory only.
        let _locked = LockedStore::new(&store);
        sleep(Duration::from_millis(1_500)).await;
        Revoke::Notified.apply(&mut lock(host.access.roster()));
        fails_everywhere(&mut at_host, Busy::Idle, "peer_revoked", "a slow disk").await;
        drop(dir);
    }
}

#[test]
fn a_store_is_loaded_on_a_change_and_its_failure_logged_once() {
    let access = StateHost::new(Wire::V1).0.access;
    let (dir, store, access) = stored(&access);
    let clone = access.clone();
    let follow = || {
        access.follow_store();
        clone.follow_store();
        access.times_followed()
    };
    access.update(|_| Ok(())).unwrap();
    assert_eq!(follow(), 0, "what this process stored is known");

    let other = StateStore::open_or_create(dir.path().join("state")).unwrap();
    other
        .update_roster(|roster| {
            Revoke::Notified.apply(roster);
            Ok(())
        })
        .unwrap();
    // A load that publishes nothing must not hide the change.
    access.load().unwrap();
    assert_eq!(follow(), 1);
    let client = *identities().1.static_key().public_bytes();
    let seen = lock(access.roster())
        .lookup_active_by_static(&client)
        .is_ok();
    assert!(!seen, "the revoke is in memory");

    let good = std::fs::read(store.roster_path()).unwrap();
    std::fs::write(store.roster_path(), b"{ no roster").unwrap();
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());
    follow();
    assert_eq!(follow(), 5, "a failed load is tried again");
    assert_eq!(warnings.lines().len(), 1);
    std::fs::write(store.roster_path(), good).unwrap();
    assert_eq!(follow(), 6);
    assert_eq!(warnings.lines().len(), 1);
}

/// Every stream of an endpoint looks at the store, and one of them loads it.
#[tokio::test]
async fn one_change_of_the_store_is_loaded_once_for_all_streams() {
    for wire in WIRES {
        let (mut host, client) = StateHost::new(wire);
        let (dir, _, access) = stored(&host.access);
        host.access = access;
        let mut open = Vec::new();
        for _ in 0..4 {
            let (at_host, at_client) = meet(wire, &host, &client).await;
            let streams = open_both((&at_host, &at_client), small()).await;
            open.push((at_host, at_client, streams));
        }
        let other = StateStore::open_or_create(dir.path().join("state")).unwrap();
        for changes in 1..=2 {
            other
                .update_roster(|roster| {
                    roster.set_refusal_policy(RefusalPolicy {
                        revoked_notice_ttl_secs: 100 + changes,
                        ..RefusalPolicy::default()
                    });
                    Ok(())
                })
                .unwrap();
            timeout(HANGS, async {
                while host.access.times_followed() == changes as usize - 1 {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("a stream sees the change");
            // Two more looks of every stream.
            sleep(Duration::from_millis(2_200)).await;
            assert_eq!(host.access.times_followed(), changes as usize, "{wire:?}");
        }
        for (_, _, (at_host, at_client)) in &mut open {
            at_host.write_all(b"on").await.unwrap();
            at_client.read_exact(&mut [0; 2]).await.unwrap();
        }
    }
}

/// How the right to read is lost after the stream is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lost {
    /// `RosterAccess` of this process revokes the peer.
    Here,
    /// Another process revokes it in the store.
    ByTheStore,
    /// The time of the grant that a gate needs runs out.
    Expired,
    /// The grant was delegated, and the host revokes the one it comes from.
    ByTheParent,
}

/// A grant of `files.read` for the client by a third device, and the host's grant to that
/// device. Both rosters know the device.
fn delegated(host: &RosterAccess, client: &RosterAccess) -> (Grant, Grant) {
    let (host_id, client_id) = identities();
    let delegate = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x81; 32]),
        SigningKeypair::from_seed([0x82; 32]),
    );
    for access in [host, client] {
        let mut roster = lock(access.roster());
        roster
            .record_pending_pair(
                *delegate.static_key().public_bytes(),
                Some(delegate.signing_key().public_key().clone()),
                "Delegate".to_owned(),
                "cli".to_owned(),
                "1234".to_owned(),
            )
            .unwrap();
        roster
            .confirm_peer(&delegate.device_id(), Some("1234"))
            .unwrap();
    }
    let parent = lock(host.roster())
        .mint_grant(
            &host_id,
            &delegate.device_id(),
            vec!["pair.mint".to_owned(), "files.read".to_owned()],
            now(),
            now() + 600,
            [8; 16],
        )
        .unwrap();
    let child = GrantUnsigned {
        issuer: delegate.host_id().to_owned(),
        subject: client_id.device_id(),
        caps: vec!["files.read".to_owned()],
        nonce: b64url_encode(&[9; 16]),
        delegated_from: vec![parent.clone()],
        ..parent.unsigned()
    };
    (parent, sign_grant(child, delegate.signing_key()).unwrap())
}

/// Input that the peer finished stays readable after the CLOSE, but only for a peer that may
/// still send it.
#[tokio::test]
async fn input_left_after_the_end_goes_with_a_revoke() {
    let (host_id, _) = identities();
    for wire in WIRES {
        for gated in [false, true] {
            for lost in [
                Lost::Here,
                Lost::ByTheStore,
                Lost::Expired,
                Lost::ByTheParent,
            ] {
                if matches!(lost, Lost::Expired | Lost::ByTheParent) && !gated {
                    continue;
                }
                let case = format!("{wire:?} gated={gated} {lost:?}");
                let (mut host, client) = StateHost::new(wire);
                let chain = (lost == Lost::ByTheParent).then(|| delegated(&host.access, &client));
                let (dir, _, access) = stored(&host.access);
                host.access = access;
                let presented = chain.as_ref().map(|(_, child)| child);
                let met = host.meet_with_grant(wire, &client, STREAM, presented);
                let (accepted, dialed) = met.await;
                let host = End::new(accepted, &host.access);
                let client = End::new(dialed, &client);
                let mut cfg = small();
                if chain.is_some() {
                    cfg = cfg.required_cap("files.read");
                } else if gated {
                    let ttl = if lost == Lost::Expired { 5 } else { 600 };
                    let grant = host
                        .session
                        .grant(&host.access, &host_id, &["files.read"], ttl);
                    grant.await.unwrap();
                    cfg = cfg.required_cap("files.read");
                }
                client.frame(OPEN).await.unwrap();
                let mut stream = timeout(HANGS, host.open(cfg)).await.unwrap().unwrap();
                client.frame(StreamFrame::Bytes(b"request")).await.unwrap();
                client.frame(StreamFrame::Fin).await.unwrap();
                client.session.send_close(1000, "").await.unwrap();
                host.events_and_end().await;
                until_ended(&host).await;

                // Past two looks of the guard.
                sleep(Duration::from_millis(2_200)).await;
                let mut first = [0; 2];
                let read = stream.read_exact(&mut first).await;
                read.unwrap_or_else(|err| panic!("{case}: {err}"));
                assert_eq!(&first, b"re", "{case}");

                let revoke = |roster: &mut Roster| {
                    Revoke::Notified.apply(roster);
                    Ok(())
                };
                match lost {
                    Lost::Here => host.access.update(revoke).unwrap(),
                    Lost::ByTheStore => {
                        let other = StateStore::open_or_create(dir.path().join("state")).unwrap();
                        other.update_roster(revoke).unwrap();
                    }
                    Lost::Expired => {}
                    Lost::ByTheParent => {
                        let (parent, _) = chain.as_ref().unwrap();
                        let revoked = host.access.update(|roster| {
                            Ok(roster.revoke_nonce(&host_id, &parent.nonce, now())?)
                        });
                        revoked.unwrap();
                    }
                }
                let left = || {
                    with_end!(host, |shared| shared
                        .attached
                        .cell()
                        .unwrap()
                        .has_left_input())
                };
                timeout(HANGS, async {
                    while left() {
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("{case}: still readable"));
                let want = if matches!(lost, Lost::Expired | Lost::ByTheParent) {
                    "stream_denied"
                } else {
                    "peer_revoked"
                };
                assert_eq!(code(stream.read(&mut [0; 8]).await), want, "{case}");
            }
        }
    }
}

/// How a side finds out that the grant of its session no longer verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fails {
    /// The time is up, and only the guard of the stream looks.
    Expired,
    /// The application ticks the session.
    AtATick,
    /// The host revoked it, and a REKEY of the client comes in.
    AtARekey,
    /// The client gets the list of the host.
    InAList,
}

/// Only a stream that needs a capability ends with the grant. The grant is reported once.
#[tokio::test]
async fn a_failed_grant_is_reported_once_and_ends_only_a_gated_stream() {
    let (host_id, _) = identities();
    let cases = [
        (Fails::Expired, true),
        (Fails::AtATick, true),
        (Fails::AtATick, false),
        (Fails::AtARekey, true),
        (Fails::AtARekey, false),
        (Fails::InAList, true),
        (Fails::InAList, false),
    ];
    for wire in WIRES {
        for (fails, gated) in cases {
            let case = format!("{wire:?} {fails:?} gated={gated}");
            let (host, client) = pair(wire).await;
            let ttl = if fails == Fails::Expired { 6 } else { 600 };
            let grant = host
                .session
                .grant(&host.access, &host_id, &["files.read"], ttl)
                .await
                .unwrap();
            let told = client.next().await;
            assert!(told.starts_with("GrantUpdated"), "{case}: {told}");
            let (checks, other) = if fails == Fails::InAList {
                (&client, &host)
            } else {
                (&host, &client)
            };
            let cfg = if gated {
                small().required_cap("files.read")
            } else {
                small()
            };
            let opened = async { tokio::join!(checks.open(cfg), other.open(small())) };
            let (at_checks, at_other) = timeout(HANGS, opened).await.expect("both sides open");
            let (mut at_checks, mut at_other) = (at_checks.unwrap(), at_other.unwrap());

            let revoke = || {
                let revoked = host
                    .access
                    .update(|roster| Ok(roster.revoke_nonce(&host_id, &grant.nonce, now())?));
                revoked.unwrap()
            };
            match fails {
                Fails::Expired => {}
                Fails::AtATick => {
                    for _ in 0..2 {
                        let ticked = host.session.tick(now() + 7200, host.access.roster());
                        ticked.await.unwrap();
                    }
                }
                Fails::AtARekey => {
                    revoke();
                    // The guard of the host can be first and close the session.
                    let _ = client.session.rekey().await;
                }
                Fails::InAList => host.session.revoke(&revoke()).await.unwrap(),
            }
            if gated {
                for stream in [&mut at_checks, &mut at_other] {
                    let read = timeout(HANGS, stream.read(&mut [0; 1])).await;
                    assert_eq!(code(read.expect(&case)), "stream_denied", "{case}");
                }
            } else {
                // Past two looks of the guard.
                sleep(Duration::from_millis(2_200)).await;
                let mut got = [0; 2];
                at_checks.write_all(b"on").await.unwrap();
                at_other.read_exact(&mut got).await.unwrap();
                at_other.write_all(&got).await.unwrap();
                at_checks.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"on", "{case}");
                at_checks.abort();
            }
            let mut events = checks.events().await;
            events.retain(|event| !event.starts_with("RevocationUpdated"));
            let rejected = "GrantRejected { reason: \"grant_denied\" }";
            assert_eq!(events, [rejected, "closed 1000 "], "{case}");
        }
    }
}

/// A stored list of the host names the side that checks its stream, and no check of the peer
/// saw it. The check of the grant drops it and denies the stream, and the peer is told. Only a
/// tick ends the session for that list.
#[tokio::test]
async fn a_list_that_names_this_side_denies_its_gated_stream() {
    let (host_id, client_id) = identities();
    let host_key = host_id.signing_key().public_key();
    for wire in WIRES {
        for by_host in [false, true] {
            for gated in [true, false] {
                let case = format!("{wire:?} by_host={by_host} gated={gated}");
                let (host, client) = pair(wire).await;
                let grant = host
                    .session
                    .grant(&host.access, &host_id, &["files.read"], 600);
                grant.await.unwrap();
                let told = client.next().await;
                assert!(told.starts_with("GrantUpdated"), "{case}: {told}");
                let (checks, other, named) = if by_host {
                    (&host, &client, host_id.host_id().to_owned())
                } else {
                    (&client, &host, client_id.device_id())
                };
                let cfg = if gated {
                    small().required_cap("files.read")
                } else {
                    small()
                };
                let opened = async { tokio::join!(checks.open(cfg), other.open(small())) };
                let (at_checks, at_other) = timeout(HANGS, opened).await.expect("both sides open");
                let (mut at_checks, mut at_other) = (at_checks.unwrap(), at_other.unwrap());

                lock(checks.access.roster())
                    .ingest_crl(revocation(1, &[&named]), host_id.host_id(), host_key)
                    .unwrap();
                let rejected = "GrantRejected { reason: \"grant_denied\" }";
                if gated {
                    for stream in [&mut at_checks, &mut at_other] {
                        let read = timeout(HANGS, stream.read(&mut [0; 1])).await;
                        assert_eq!(code(read.expect(&case)), "stream_denied", "{case}");
                    }
                    assert_eq!(checks.events().await, [rejected, "closed 1000 "], "{case}");
                    assert_eq!(other.events().await, ["closed 1000 "], "{case}");
                    continue;
                }
                // The guard of this stream checks no grant, so the test does it.
                let check = |cap| {
                    with_end!(checks, |shared| shared.check_stream(
                        now(),
                        checks.access.roster(),
                        cap
                    ))
                };
                let denied = check(Some("files.read"));
                assert_eq!(denied, Err(StreamError::Denied), "{case}");
                assert_eq!(check(None), Ok(()), "{case}");
                at_checks.write_all(b"on").await.unwrap();
                let read = timeout(HANGS, at_other.read_exact(&mut [0; 2])).await;
                read.expect(&case).unwrap();

                let ticked = checks.session.tick(now(), checks.access.roster()).await;
                assert_eq!(ticked.unwrap_err().code(), "peer_revoked", "{case}");
                assert_eq!(checks.events().await, [rejected], "{case}");
                assert_eq!(other.events().await, [""; 0], "{case}");
            }
        }
    }
}

/// The grant is dropped while input of the peer is unread. By its own dates it would still allow
/// the capability, so only the drop can deny it.
#[tokio::test]
async fn input_left_by_a_peer_whose_grant_was_dropped_needs_no_capability() {
    let (host_id, _) = identities();
    for wire in WIRES {
        for gated in [true, false] {
            let case = format!("{wire:?} gated={gated}");
            let (host, client) = pair(wire).await;
            let grant = host
                .session
                .grant(&host.access, &host_id, &["files.read"], 600);
            grant.await.unwrap();
            let told = client.next().await;
            assert!(told.starts_with("GrantUpdated"), "{case}: {told}");
            let cfg = if gated {
                small().required_cap("files.read")
            } else {
                small()
            };
            client.frame(OPEN).await.unwrap();
            let mut stream = timeout(HANGS, host.open(cfg)).await.unwrap().unwrap();
            client.frame(StreamFrame::Bytes(b"request")).await.unwrap();
            client.frame(StreamFrame::Fin).await.unwrap();
            settled(&client, &host).await;

            let ticked = host.session.tick(now() + 7200, host.access.roster());
            ticked.await.unwrap();
            // The guard of the host can be first and close the session.
            let _ = client.session.send_close(1000, "").await;
            until_ended(&host).await;

            let left = |cap| {
                with_end!(host, |shared| shared.check_left_input(
                    now(),
                    host.access.roster(),
                    cap
                ))
            };
            assert_eq!(left(Some("files.read")), Err(StreamError::Denied), "{case}");
            assert_eq!(left(None), Ok(()), "{case}");

            // Past two looks of the guard.
            sleep(Duration::from_millis(2_200)).await;
            let mut got = Vec::new();
            let read = stream.read_to_end(&mut got).await;
            if gated {
                assert_eq!(code(read), "stream_denied", "{case}");
                assert_eq!(got, b"", "{case}");
            } else {
                read.unwrap_or_else(|err| panic!("{case}: {err}"));
                assert_eq!(got, b"request", "{case}");
            }
        }
    }
}

/// The application has read every byte but has not asked for the end. Nothing is left to guard.
#[tokio::test]
async fn an_end_without_bytes_before_it_outlives_a_revoke() {
    for wire in WIRES {
        for revoked_first in [true, false] {
            let case = format!("{wire:?} revoked_first={revoked_first}");
            let (host, client) = pair(wire).await;
            client.frame(OPEN).await.unwrap();
            let mut stream = timeout(HANGS, host.open(small())).await.unwrap().unwrap();
            client.frame(StreamFrame::Bytes(b"request")).await.unwrap();
            client.frame(StreamFrame::Fin).await.unwrap();
            client.session.send_close(1000, "").await.unwrap();
            until_ended(&host).await;
            stream.read_exact(&mut [0; 7]).await.unwrap();

            let revoke = || {
                let revoked = host.access.update(|roster| {
                    Revoke::Notified.apply(roster);
                    Ok(())
                });
                revoked.unwrap();
            };
            if revoked_first {
                revoke();
            }
            timeout(HANGS, async {
                while stream.tasks() > 0 {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{case}: the guard goes on"));
            if !revoked_first {
                revoke();
            }
            assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0, "{case}");
        }
    }
}

/// `abort` and `set_required_cap` end a read that waits on the same stream, and a write passes it.
#[tokio::test]
async fn a_shared_stream_can_be_ended_beside_a_blocked_read() {
    for wire in WIRES {
        for abort in [true, false] {
            let case = format!("{wire:?} abort={abort}");
            let (host, client) = pair(wire).await;
            let (at_host, mut at_client) = open_both((&host, &client), small()).await;
            let at_host = Arc::new(at_host);
            let reader = Arc::clone(&at_host);
            let read = tokio::spawn(async move { (&*reader).read(&mut [0; 8]).await });
            let_tasks_run().await;
            (&*at_host).write_all(b"beside").await.unwrap();
            at_client.read_exact(&mut [0; 6]).await.unwrap();
            assert!(!read.is_finished(), "{case}");
            let (local, remote) = if abort {
                at_host.abort();
                ("stream_closed", "stream_reset")
            } else {
                let refused = at_host.set_required_cap("files.read").unwrap_err();
                assert_eq!(refused.code(), "stream_denied", "{case}");
                ("stream_denied", "stream_denied")
            };
            let read = timeout(HANGS, read).await.expect("the read ends").unwrap();
            assert_eq!(code(read), local, "{case}");
            let read = timeout(HANGS, at_client.read(&mut [0; 8])).await.unwrap();
            assert_eq!(code(read), remote, "{case}");
        }
    }
}

/// The pump of a client, with a store that holds its delivered grants.
async fn keeping(
    wire: Wire,
) -> (
    End,
    SessionStream,
    End,
    SessionStream,
    Arc<StateStore>,
    tempfile::TempDir,
) {
    let (host, client) = StateHost::new(wire);
    let (dir, store, client) = stored(&client);
    let (host, client) = meet(wire, &host, &client).await;
    match &client.session {
        Session::V1(s) => s.set_route_ingest(client.access.clone(), RoutePolicy::AllSigned),
        Session::V2(s) => s.set_route_ingest(client.access.clone(), RoutePolicy::AllSigned),
    }
    let (at_host, at_client) = open_both((&host, &client), small()).await;
    (host, at_host, client, at_client, store, dir)
}

fn held_nonce(store: &StateStore) -> Option<String> {
    let roster = store.load_roster().unwrap();
    let (host, client) = identities();
    let held = roster.held_grant(host.host_id(), &client.device_id(), now());
    held.map(|grant| grant.nonce)
}

#[tokio::test]
async fn a_client_stores_the_grants_that_arrive_beside_its_stream() {
    let (host_id, _) = identities();
    for wire in WIRES {
        let (host, at_host, client, at_client, store, _dir) = keeping(wire).await;
        let first = host
            .session
            .grant(&host.access, &host_id, &["files.read"], 600);
        let first = first.await.unwrap();
        assert!(client.next().await.starts_with("GrantUpdated"), "{wire:?}");
        assert_eq!(held_nonce(&store), Some(first.nonce), "{wire:?}");
        // This one waits for the next write, and the end of the stream does not lose it.
        let last = host
            .session
            .grant(&host.access, &host_id, &["files.write"], 600);
        let last = last.await.unwrap();
        let locked = LockedStore::new(&store);
        let mut close = pin!(at_client.close(WAIT));
        let early = timeout(Duration::from_millis(300), async {
            tokio::join!(at_host.close(WAIT), &mut close)
        });
        assert!(
            early.await.is_err(),
            "{wire:?}: the grant is not stored yet"
        );
        drop(locked);
        close.await.unwrap();
        assert_eq!(held_nonce(&store), Some(last.nonce), "{wire:?}");
    }
}

/// What ends the stream of a client while a list from its host is being stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Meanwhile {
    /// The list revokes the grant that the stream needs.
    Denied,
    Aborted,
    ThePeerCloses,
}

const EVERY_MEANWHILE: [Meanwhile; 3] = [
    Meanwhile::Denied,
    Meanwhile::Aborted,
    Meanwhile::ThePeerCloses,
];

/// The list and what it did to the grant are reported before the end, also when the session has
/// ended before the list was stored.
async fn a_stored_list_comes_before_the_close(wire: Wire) {
    let (host_id, _) = identities();
    let mut got = Vec::new();
    for ends in EVERY_MEANWHILE {
        let case = format!("{wire:?} {ends:?}");
        let (host, _at_host, client, at_client, store, _dir) = keeping(wire).await;
        let grant = host
            .session
            .grant(&host.access, &host_id, &["files.read"], 600);
        let grant = grant.await.unwrap();
        let told = client.next().await;
        assert!(told.starts_with("GrantUpdated"), "{case}: {told}");
        if ends == Meanwhile::Denied {
            at_client.set_required_cap("files.read").unwrap();
        }
        let revoked = host
            .access
            .update(|roster| Ok(roster.revoke_nonce(&host_id, &grant.nonce, now())?));

        let locked = LockedStore::new(&store);
        host.session.revoke(&revoked.unwrap()).await.unwrap();
        let listed = || {
            lock(client.access.roster())
                .crl(host_id.host_id())
                .is_some()
        };
        timeout(HANGS, async {
            while !listed() {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the list arrives");
        if ends == Meanwhile::Aborted {
            at_client.abort();
        }
        if ends == Meanwhile::ThePeerCloses {
            host.session.send_close(1000, "").await.unwrap();
        } else {
            let closed = || {
                with_end!(client, |shared| lock(&shared.pending_events)
                    .iter()
                    .any(|event| matches!(event, SessionEvent::Closed { .. })))
            };
            timeout(HANGS, async {
                while !closed() {
                    sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("the session ends before the list is stored");
        }
        drop(locked);

        let mut events = client.events().await;
        // Without the fields.
        for event in &mut events {
            event.truncate(event.find(" {").unwrap_or(event.len()));
        }
        got.push((ends, events));
    }
    let want = ["RevocationUpdated", "GrantRejected", "closed 1000 "].map(str::to_owned);
    assert_eq!(got, EVERY_MEANWHILE.map(|ends| (ends, want.to_vec())));
}

#[tokio::test]
async fn a_stored_list_comes_before_the_close_on_wire_v1() {
    a_stored_list_comes_before_the_close(Wire::V1).await;
}

#[tokio::test]
async fn a_stored_list_comes_before_the_close_on_wire_v2() {
    a_stored_list_comes_before_the_close(Wire::V2).await;
}

/// The reader waits for the store before it reports a grant. The guard does not.
#[tokio::test]
async fn a_grant_that_is_being_stored_delays_no_revoke() {
    let (host_id, _) = identities();
    for wire in WIRES {
        let (host, _at_host, client, mut at_client, store, _dir) = keeping(wire).await;
        let locked = LockedStore::new(&store);
        let grant = host
            .session
            .grant(&host.access, &host_id, &["files.read"], 600);
        grant.await.unwrap();
        sleep(Duration::from_millis(100)).await;
        assert!(
            client.next().now_or_never().is_none(),
            "{wire:?}: not stored yet"
        );
        Revoke::OfTheHost.apply(&mut lock(client.access.roster()));
        // Any change of a roster in this process wakes the guard.
        RosterAccess::memory(Roster::new())
            .update(|_| Ok(()))
            .unwrap();
        let_tasks_run().await;
        let read = at_client.read(&mut [0; 1]).now_or_never();
        assert_eq!(code(read.expect("no wait")), "peer_revoked", "{wire:?}");
        assert!(
            client.next().now_or_never().is_none(),
            "{wire:?}: not stored yet"
        );
        drop(locked);
    }
}

/// A write that never ends: the local calls fail before it is given up, and the peer gets a cut
/// record with nothing behind it.
#[tokio::test]
async fn abort_and_revoke_cut_a_write_that_hangs() {
    for wire in WIRES {
        for revoke in [true, false] {
            for hangs in [Writes::HangHalf, Writes::Hold] {
                let case = format!("{wire:?} revoke={revoke} {hangs:?}");
                let gate = Gate::default();
                let (mut host, client) = StateHost::new(wire);
                host.gate = Some(gate.clone());
                let (host, client) = meet(wire, &host, &client).await;
                let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
                at_client.write_all(b"unread").await.unwrap();
                // All but the last byte.
                at_host.read_exact(&mut [0; 5]).await.unwrap();
                gate.set(hangs);
                at_host.write_all(&[9; 4096]).await.unwrap();
                let_tasks_run().await;
                let want = if revoke {
                    let revoked = host.access.update(|roster| {
                        Revoke::Notified.apply(roster);
                        Ok(())
                    });
                    revoked.unwrap();
                    "peer_revoked"
                } else {
                    at_host.abort();
                    "stream_closed"
                };
                // No timer can run in here: the calls do not wait for the write.
                let_tasks_run().await;
                let read = at_host.read(&mut [0; 8]).now_or_never();
                assert_eq!(code(read.expect("no wait")), want, "{case}");
                let write = at_host.write(b"x").now_or_never();
                assert_eq!(code(write.expect("no wait")), want, "{case}");
                let read = timeout(HANGS, at_client.read(&mut [0; 8])).await;
                assert_eq!(code(read.expect("the path ends")), "stream_reset", "{case}");
                assert_eq!(client.events().await, Vec::<String>::new(), "{case}");
                assert!(host.events().await.len() <= 1, "{case}");
                gate.set(Writes::Pass);
                let sealed = host.session.ping(1).await.unwrap_err();
                assert_eq!(sealed.code(), "closed", "{case}");
            }
        }
    }
}

/// An automatic REKEY and the BYTES behind it are one batch: both leave, or the path ends.
#[tokio::test]
async fn an_abort_never_leaves_a_rekey_half_done() {
    for wire in WIRES {
        for in_time in [true, false] {
            let case = format!("{wire:?} in_time={in_time}");
            let gate = Gate::default();
            let (mut host, client) = StateHost::new(wire);
            host.gate = Some(gate.clone());
            let (host, client) = meet(wire, &host, &client).await;
            let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
            host.make_rekey_due();
            gate.set(Writes::Hold);
            at_host.write_all(b"behind the rekey").await.unwrap();
            gate.held().await;
            if in_time {
                // The clock stands still, so the 100 ms cannot pass before the write is done.
                tokio::time::pause();
            }
            at_host.abort();
            if in_time {
                gate.set(Writes::Pass);
                for _ in 0..20 {
                    let_tasks_run().await;
                }
                tokio::time::resume();
            } else {
                let given_up = async {
                    while with_end!(host, |shared| *shared.stop.borrow() < Stop::AbortWrite) {
                        sleep(Duration::from_millis(2)).await;
                    }
                };
                timeout(HANGS, given_up).await.expect("the write is cut");
                let_tasks_run().await;
                // A frame that is written now would come after the lost one.
                gate.set(Writes::Pass);
            }
            let mut got = Vec::new();
            let read = timeout(HANGS, at_client.read_to_end(&mut got)).await;
            assert_eq!(
                code(read.expect("the stream ends")),
                "stream_reset",
                "{case}"
            );
            let mut events = client.events().await;
            events.push(client.next().await);
            let want: &[&str] = if in_time {
                &["closed 1000 ", "end"]
            } else {
                &["end"]
            };
            assert_eq!(events, want, "{case}");
        }
    }
}

/// Every way the peer can end an open stream, on both sides.
#[tokio::test]
async fn an_open_stream_reports_why_the_peer_ended_it() {
    let resets = [
        (ResetCode::Cancelled, "stream_reset"),
        (ResetCode::CapabilityDenied, "stream_denied"),
        (ResetCode::Internal, "stream_reset"),
        (ResetCode::Busy, "stream_busy"),
    ];
    let closes = [
        (1000, "stream_reset", "stream_reset"),
        (1002, "stream_protocol", "stream_protocol"),
        (1008, "stream_denied", "stream_denied"),
        (1011, "stream_reset", "stream_reset"),
        (3999, "stream_reset", "stream_reset"),
        (4001, "stream_reset", "refused_revoked"),
        (4004, "stream_reset", "refused_pending"),
        (4450, "stream_reset", "refused"),
    ];
    let violations = [
        encoded(OPEN),
        encoded(StreamFrame::Ack { seq: 1 }),
        b"{\"app\":1}".to_vec(),
    ];
    for wire in WIRES {
        for to_host in [true, false] {
            let case = format!("{wire:?} to_host={to_host}");
            let open = async || {
                let (host, client) = pair(wire).await;
                let (from, to) = if to_host {
                    (client, host)
                } else {
                    (host, client)
                };
                from.frame(OPEN).await.unwrap();
                let stream = timeout(HANGS, to.open(small())).await.unwrap().unwrap();
                from.frame(StreamFrame::Bytes(b"unread")).await.unwrap();
                (from, to, stream)
            };
            let read_to_the_error = async |stream: &mut SessionStream| {
                let mut got = Vec::new();
                let read = timeout(HANGS, stream.read_to_end(&mut got)).await;
                code(read.expect("the stream ends"))
            };
            for (reset, want) in resets {
                let (from, to, mut stream) = open().await;
                from.frame(StreamFrame::Reset(reset)).await.unwrap();
                assert_eq!(
                    read_to_the_error(&mut stream).await,
                    want,
                    "{case} {reset:?}"
                );
                // The answer is one CLOSE 1000.
                assert_eq!(from.events().await, ["closed 1000 "], "{case} {reset:?}");
                assert_eq!(to.events().await, ["closed 1000 "], "{case} {reset:?}");
            }
            for (close, accepting, dialing) in closes {
                let (from, to, mut stream) = open().await;
                from.session.send_close(close, "").await.unwrap();
                let want = if to_host { accepting } else { dialing };
                assert_eq!(read_to_the_error(&mut stream).await, want, "{case} {close}");
                assert_eq!(to.events().await, [format!("closed {close} ")], "{case}");
            }
            for payload in &violations {
                let (from, to, mut stream) = open().await;
                from.write(payload).await.unwrap();
                let got = read_to_the_error(&mut stream).await;
                assert_eq!(got, "stream_protocol", "{case} {payload:02x?}");
                let events = from.events().await;
                assert!(events[0].starts_with("closed 1002 "), "{case}: {events:?}");
                assert_eq!(to.events().await, events, "{case} {payload:02x?}");
            }
            let (from, to, mut stream) = open().await;
            drop(from);
            assert_eq!(
                read_to_the_error(&mut stream).await,
                "stream_reset",
                "{case} cut"
            );
            assert!(to.events_and_end().await.0.is_empty(), "{case} cut");
        }
    }
}

/// The bytes of a peer that ended its side are read to the end, also over a lost path.
#[tokio::test]
async fn a_finished_direction_outlives_the_path() {
    for wire in WIRES {
        for finished in [true, false] {
            for close in [true, false] {
                let case = format!("{wire:?} finished={finished} close={close}");
                let (host, client) = pair(wire).await;
                client.frame(OPEN).await.unwrap();
                let mut stream = timeout(HANGS, host.open(small())).await.unwrap().unwrap();
                client.frame(StreamFrame::Bytes(b"last")).await.unwrap();
                if finished {
                    client.frame(StreamFrame::Fin).await.unwrap();
                }
                // A socket closed with unread input resets the path, and Windows then drops what
                // the host has not received yet.
                settled(&client, &host).await;
                if close {
                    client.session.send_close(1000, "").await.unwrap();
                }
                drop(client);
                host.events_and_end().await;
                let mut got = Vec::new();
                let read = timeout(HANGS, stream.read_to_end(&mut got)).await;
                let read = read.expect("the read ends");
                if finished {
                    read.unwrap_or_else(|err| panic!("{case}: {err}"));
                    assert_eq!(got, b"last", "{case}");
                } else {
                    assert_eq!(code(read), "stream_reset", "{case}");
                }
                // The peer never confirmed our side.
                let closed = stream.close(WAIT).await.unwrap_err();
                assert_eq!(closed.code(), "stream_reset", "{case}");
            }
        }
    }
}

/// The guard records that a capability is missing and then tells the peer. The application wakes
/// between the two, and what it does then must not hide the reason.
#[tokio::test]
async fn a_denied_stream_tells_the_peer_so_whoever_closes_first() {
    for wire in WIRES {
        for by_host in [true, false] {
            for first in ["drop", "close", "shutdown"] {
                let case = format!("{wire:?} by_host={by_host} {first}");
                let (host, client) = pair(wire).await;
                let (at_host, at_client) = open_both((&host, &client), small()).await;
                let (local, at_local, at_peer) = if by_host {
                    (&host, at_host, at_client)
                } else {
                    (&client, at_client, at_host)
                };
                with_end!(local, |shared| {
                    let cell = shared.attached.cell().expect("an open stream");
                    assert!(cell.fail(StreamError::Denied), "{case}");
                });
                match first {
                    "drop" => drop(at_local),
                    "close" => local.session.send_close(1000, "").await.unwrap(),
                    _ => local.session.shutdown(),
                }
                let told = timeout(HANGS, at_peer.ended()).await.expect("no wait");
                assert_eq!(told.unwrap_err().code(), "stream_denied", "{case}");
            }
        }
    }
}

/// Runs a function when it is woken.
struct OnWake(Box<dyn Fn() + Send + Sync>);

impl std::task::Wake for OnWake {
    fn wake(self: Arc<Self>) {
        (self.0)();
    }
}

/// The task that tells the peer reports the close too. It can run as soon as `shutdown` has ended
/// the stream, here from the reader that this wakes, and must not give a poll one more event.
#[tokio::test]
async fn no_event_follows_a_session_shutdown() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (mut at_host, _at_client) = open_both((&host, &client), small()).await;
        let close: Box<dyn Fn() + Send + Sync> = with_end!(&host, |shared| {
            let shared = Arc::clone(shared);
            Box::new(move || {
                shared.attached.push(SessionEvent::Closed {
                    code: SessionCloseCode::NORMAL,
                    reason: String::new(),
                });
            })
        });
        let waker = std::task::Waker::from(Arc::new(OnWake(close)));
        let mut byte = [0];
        let read = tokio::io::AsyncRead::poll_read(
            std::pin::Pin::new(&mut at_host),
            &mut std::task::Context::from_waker(&waker),
            &mut tokio::io::ReadBuf::new(&mut byte),
        );
        assert!(read.is_pending(), "{wire:?}");

        host.session.shutdown();

        let events = timeout(HANGS, host.events()).await.expect("no wait");
        assert_eq!(events, [""; 0], "{wire:?}");
    }
}

/// `shutdown` of the session, called outside the runtime.
#[tokio::test]
async fn a_session_shutdown_ends_an_open_stream_as_an_abort_does() {
    for wire in WIRES {
        for by_host in [true, false] {
            for busy in EVERY_USE {
                let case = format!("{wire:?} by_host={by_host} {busy:?}");
                let (host, client_access) = StateHost::new(wire);
                host.state.set_stream_limits(1, 1);
                let (accepted, dialed) = meet(wire, &host, &client_access).await;
                let (at_host, at_client) = open_both((&accepted, &dialed), small()).await;
                let (local, at_local, at_peer) = if by_host {
                    (Arc::new(accepted), at_host, at_client)
                } else {
                    (Arc::new(dialed), at_client, at_host)
                };
                let (mut at_local, peer) = in_use(busy, at_local, at_peer).await;
                let poll = parked(&local).await;

                let session = Arc::clone(&local);
                std::thread::spawn(move || session.session.shutdown())
                    .join()
                    .unwrap();
                let ended = timeout(HANGS, poll).await.expect("the poll ends");
                assert_eq!(ended.unwrap(), Vec::<String>::new(), "{case}");
                assert_eq!(local.next().await, "end", "{case}");
                fails_everywhere(&mut at_local, busy, "stream_closed", &case).await;
                let mut at_peer = timeout(HANGS, peer).await.expect(&case).unwrap();
                let told = timeout(HANGS, at_peer.ended()).await.expect("no wait");
                assert_eq!(told.unwrap_err().code(), "stream_reset", "{case}");
                assert_eq!(code(at_peer.write(b"x").await), "stream_reset", "{case}");
                if by_host {
                    // The handles are still there.
                    timeout(HANGS, async {
                        while host.meet(wire, &client_access, STREAM).await.0.is_err() {
                            sleep(Duration::from_millis(5)).await;
                        }
                    })
                    .await
                    .expect("the slot is free");
                }
                local.session.shutdown();
            }
        }
    }
}

/// The roster stays locked meanwhile, and a close that already runs waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abort_and_a_session_shutdown_need_no_roster() {
    for wire in WIRES {
        for first_abort in [true, false] {
            let case = format!("{wire:?} first_abort={first_abort}");
            let (host, client) = pair(wire).await;
            let (at_host, at_client) = open_both((&host, &client), small()).await;
            let (host, at_host) = (Arc::new(host), Arc::new(at_host));
            let (done, returned) = mpsc::channel();
            let caller = {
                let (host, at_host) = (Arc::clone(&host), Arc::clone(&at_host));
                std::thread::spawn(move || {
                    let access = host.access.clone();
                    let _held = lock(access.roster());
                    if first_abort {
                        at_host.abort();
                    } else {
                        host.session.shutdown();
                    }
                    // The close runs into the lock.
                    while with_end!(host, |shared| shared.close.try_lock().is_ok()) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    at_host.abort();
                    host.session.shutdown();
                    done.send(()).unwrap();
                })
            };
            let returned = tokio::task::spawn_blocking(move || returned.recv_timeout(HANGS));
            returned.await.unwrap().expect("both calls return");
            caller.join().unwrap();
            let told = timeout(HANGS, at_client.ended()).await.expect("no wait");
            assert_eq!(told.unwrap_err().code(), "stream_reset", "{case}");
        }
    }
}

/// The peer opened its side, or waits for this one, when the session is shut down.
#[tokio::test]
async fn a_session_shutdown_ends_a_running_open_and_tells_the_peer() {
    for wire in WIRES {
        // An open that comes later finds the stop.
        for first in [true, false] {
            for peer_opens in [true, false] {
                let case = format!("{wire:?} first={first} peer_opens={peer_opens}");
                let (host, client) = pair(wire).await;
                let (host, client) = (Arc::new(host), Arc::new(client));
                let peer = || {
                    let client = Arc::clone(&client);
                    tokio::spawn(async move { client.refused(patient()).await })
                };
                let early = (peer_opens && first).then(&peer);
                if first {
                    host.session.shutdown();
                    let refused = host.refused(patient()).await;
                    assert_eq!(refused, "stream_closed", "{case}");
                } else {
                    let opening = {
                        let host = Arc::clone(&host);
                        tokio::spawn(async move { host.refused(patient()).await })
                    };
                    until_attached(&host).await;
                    host.session.shutdown();
                    let refused = timeout(HANGS, opening).await.expect("an answer");
                    assert_eq!(refused.unwrap(), "stream_closed", "{case}");
                }
                let told = early.unwrap_or_else(peer);
                let told = timeout(HANGS, told).await.expect("an answer").unwrap();
                assert_eq!(told, "stream_reset", "{case}");
            }
        }
    }
}

/// Waits longer for the peer than a test waits for anything.
fn patient() -> SessionStreamConfig {
    small().open_timeout(2 * HANGS)
}

async fn until_attached(end: &End) {
    let attached = async {
        while with_end!(end, |shared| shared.attached.cell().is_none()) {
            sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(HANGS, attached).await.expect("a stream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_shutdown_beside_an_open_never_leaves_the_peer_waiting() {
    for wire in WIRES {
        for turn in 0..60 {
            let case = format!("{wire:?} turn {turn}");
            let (host, client) = pair(wire).await;
            let (host, client) = (Arc::new(host), Arc::new(client));
            let at_client = tokio::spawn(async move {
                match client.open(patient()).await {
                    Ok(stream) => stream.ended().await.unwrap_err().code(),
                    Err(err) => err.code(),
                }
            });
            let poll = parked(&host).await;
            let opening = {
                let host = Arc::clone(&host);
                tokio::spawn(async move { host.open(patient()).await })
            };
            let stopping = {
                let host = Arc::clone(&host);
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_micros(turn * 40));
                    host.session.shutdown();
                })
            };
            let opened = timeout(HANGS, opening).await.expect(&case).unwrap();
            let code = match opened {
                Ok(stream) => {
                    let ended = timeout(HANGS, stream.ended()).await.expect(&case);
                    ended.unwrap_err().code()
                }
                Err(err) => err.code(),
            };
            assert_eq!(code, "stream_closed", "{case}");
            stopping.join().unwrap();
            let told = timeout(HANGS, at_client).await.expect(&case).unwrap();
            assert_eq!(told, "stream_reset", "{case}");
            let ended = timeout(HANGS, poll).await.expect("the poll ends");
            ended.unwrap();
        }
    }
}

/// The stream was dropped after its own shutdown and waits for the peer to end its side.
#[tokio::test]
async fn a_session_shutdown_ends_a_background_finish() {
    for wire in WIRES {
        for by_host in [true, false] {
            let case = format!("{wire:?} by_host={by_host}");
            let (host, client) = pair(wire).await;
            let cfg = small().without_keepalive();
            let (at_host, at_client) = open_both((&host, &client), cfg).await;
            let (local, mut at_local, mut at_peer) = if by_host {
                (host, at_host, at_client)
            } else {
                (client, at_client, at_host)
            };
            at_local.write_all(b"last").await.unwrap();
            at_local.shutdown().await.unwrap();
            at_peer.read_exact(&mut [0; 4]).await.unwrap();
            assert_eq!(at_peer.read(&mut [0; 1]).await.unwrap(), 0, "{case}");
            drop(at_local);
            let_tasks_run().await;

            local.session.shutdown();
            let told = timeout(HANGS, at_peer.ended()).await.expect("no wait");
            assert_eq!(told.unwrap_err().code(), "stream_reset", "{case}");
            // The handle of the session is still there.
            assert_eq!(local.next().await, "end", "{case}");
        }
    }
}

/// Nothing new is sent for a stream that both sides finished.
#[tokio::test]
async fn a_session_shutdown_after_the_stream_keeps_a_clean_end() {
    for wire in WIRES {
        for dropped in [true, false] {
            let case = format!("{wire:?} dropped={dropped}");
            let (host, client) = pair(wire).await;
            let (at_host, at_client) = open_both((&host, &client), small()).await;
            let both = async { tokio::join!(at_host.close(WAIT), at_client.close(WAIT)) };
            let (at_host_end, at_client_end) = both.await;
            at_host_end.unwrap();
            at_client_end.unwrap();
            let kept = (!dropped).then_some(at_host);
            host.session.shutdown();
            assert_eq!(client.events().await, ["closed 1000 "], "{case}");
            at_client.ended().await.unwrap();
            drop(kept);
        }
    }
}

/// A write is in progress when the session is shut down, and others wait for it.
#[tokio::test]
async fn only_the_reset_is_sealed_after_a_session_shutdown() {
    for wire in WIRES {
        let (host_id, client_id) = identities();
        let gate = Gate::default();
        let (mut host, client) = StateHost::new(wire);
        host.gate = Some(gate.clone());
        let (host, client) = meet(wire, &host, &client).await;
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        let host = Arc::new(host);
        gate.set(Writes::Hold);
        at_host.write_all(b"in progress").await.unwrap();
        gate.held().await;
        let ping = {
            let host = Arc::clone(&host);
            tokio::spawn(async move { host.session.ping(1).await })
        };
        let grant = {
            let host = Arc::clone(&host);
            tokio::spawn(async move {
                let grant = host
                    .session
                    .grant(&host.access, &host_id, &["files.read"], 600);
                grant.await.map(|_| ())
            })
        };
        // Once it is minted it waits for the writer.
        let minted = || {
            let roster = lock(host.access.roster());
            let peer = roster.get(&client_id.device_id()).unwrap();
            !peer.grants.is_empty()
        };
        timeout(HANGS, async {
            while !minted() {
                sleep(Duration::from_millis(1)).await;
            }
            sleep(Duration::from_millis(50)).await;
        })
        .await
        .unwrap();

        // The clock stands still, so the 100 ms cannot pass before the write is done.
        tokio::time::pause();
        host.session.shutdown();
        gate.set(Writes::Pass);
        for _ in 0..20 {
            let_tasks_run().await;
        }
        tokio::time::resume();
        for (what, sent) in [("ping", ping), ("grant", grant)] {
            let sent = timeout(HANGS, sent).await.expect("an answer").unwrap();
            assert_eq!(sent.unwrap_err().code(), "closed", "{wire:?} {what}");
        }
        let mut got = Vec::new();
        let read = timeout(HANGS, at_client.read_to_end(&mut got)).await;
        assert_eq!(code(read.expect("no wait")), "stream_reset", "{wire:?}");
        assert_eq!(client.events().await, ["closed 1000 "], "{wire:?}");
    }
}

#[tokio::test]
async fn a_close_after_a_session_shutdown_joins_the_reset() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (_at_host, at_client) = open_both((&host, &client), small()).await;
        host.session.shutdown();
        // No other task runs before this one.
        let closed = host.session.send_close(4000, "own").await;
        assert_eq!(closed.unwrap_err().code(), "closed", "{wire:?}");
        let told = timeout(HANGS, at_client.ended()).await.expect("no wait");
        assert_eq!(told.unwrap_err().code(), "stream_reset", "{wire:?}");
        assert_eq!(client.events().await, ["closed 1000 "], "{wire:?}");
    }
}

#[derive(Debug, Clone, Copy)]
enum Before {
    ShutDown,
    Aborted,
    SessionClosed,
    ClosedByThePeer,
    Finished,
}

#[tokio::test]
async fn a_second_open_of_a_session_that_is_over_fails_as_closed() {
    for wire in WIRES {
        for before in [
            Before::ShutDown,
            Before::Aborted,
            Before::SessionClosed,
            Before::ClosedByThePeer,
            Before::Finished,
        ] {
            let case = format!("{wire:?} {before:?}");
            let (host, client) = pair(wire).await;
            let (at_host, at_client) = open_both((&host, &client), small()).await;
            assert_eq!(host.refused(small()).await, "stream_already_open", "{case}");
            match before {
                Before::ShutDown => host.session.shutdown(),
                Before::Aborted => at_host.abort(),
                Before::SessionClosed => host.session.send_close(1000, "").await.unwrap(),
                Before::ClosedByThePeer => {
                    client.session.send_close(1000, "").await.unwrap();
                    until_ended(&host).await;
                }
                Before::Finished => {
                    let both = async { tokio::join!(at_host.close(WAIT), at_client.close(WAIT)) };
                    let (one, two) = both.await;
                    one.unwrap();
                    two.unwrap();
                }
            }
            assert_eq!(host.refused(small()).await, "stream_closed", "{case}");
        }
    }
}

/// Both sides have finished, but the last frames of this one are still to be written.
#[tokio::test]
async fn a_session_shutdown_after_both_ends_lets_the_last_frames_leave() {
    for wire in WIRES {
        let gate = Gate::default();
        let (mut host, client) = StateHost::new(wire);
        host.gate = Some(gate.clone());
        let (host, client) = meet(wire, &host, &client).await;
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        at_host.shutdown().await.unwrap();
        assert_eq!(at_client.read(&mut [0; 1]).await.unwrap(), 0, "{wire:?}");
        gate.set(Writes::Hold);
        at_client.shutdown().await.unwrap();
        assert_eq!(at_host.read(&mut [0; 1]).await.unwrap(), 0, "{wire:?}");
        gate.held().await;
        at_host.ended().await.unwrap();
        let host = Arc::new(host);
        let ping = {
            let host = Arc::clone(&host);
            tokio::spawn(async move { host.session.ping(1).await })
        };
        let_tasks_run().await;
        host.session.shutdown();
        let close = {
            let host = Arc::clone(&host);
            tokio::spawn(async move { host.session.send_close(4000, "own").await })
        };
        let_tasks_run().await;
        assert_eq!(host.next().await, "end", "{wire:?}");
        gate.set(Writes::Pass);
        for sent in [ping, close] {
            let sent = timeout(HANGS, sent).await.expect("an answer").unwrap();
            assert_eq!(sent.unwrap_err().code(), "closed", "{wire:?}");
        }
        at_client.close(WAIT).await.unwrap();
        assert_eq!(client.events().await, ["closed 1000 "], "{wire:?}");
    }
}

#[tokio::test]
async fn a_reset_that_crosses_an_end_wins() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        at_host.write_all(b"tail").await.unwrap();
        let (ended, ()) = tokio::join!(at_host.shutdown(), async { at_client.abort() });
        // The abort can have arrived already.
        let _ = ended;
        let closed = at_host.close(WAIT).await.unwrap_err();
        assert_eq!(closed.code(), "stream_reset", "{wire:?}");
        assert_eq!(
            code(at_client.read(&mut [0; 8]).await),
            "stream_closed",
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn a_dropped_stream_finishes_only_after_its_shutdown() {
    for wire in WIRES {
        for shut_down in [true, false] {
            for outside in [true, false] {
                let case = format!("{wire:?} shut_down={shut_down} outside={outside}");
                let (host, client) = pair(wire).await;
                let (at_host, mut at_client) = open_both((&host, &client), small()).await;
                // The stream keeps its session.
                drop(host);
                let mut at_host = at_host;
                let sent = pattern(200 * KIB);
                at_host.write_all(&sent).await.unwrap();
                if shut_down {
                    at_host.shutdown().await.unwrap();
                }
                if outside {
                    std::thread::spawn(move || drop(at_host)).join().unwrap();
                } else {
                    drop(at_host);
                }
                let mut got = Vec::new();
                let read = timeout(HANGS, at_client.read_to_end(&mut got)).await;
                let read = read.expect("the stream ends");
                if shut_down {
                    read.unwrap_or_else(|err| panic!("{case}: {err}"));
                    assert!(got == sent, "{case}");
                    at_client.close(WAIT).await.unwrap();
                } else {
                    assert_eq!(code(read), "stream_reset", "{case}");
                }
                assert_eq!(client.events().await, ["closed 1000 "], "{case}");
            }
        }
    }
}

#[tokio::test]
async fn a_close_gives_up_after_its_linger() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (at_host, mut at_client) = open_both((&host, &client), small()).await;
        let closed = at_host.close(Duration::from_millis(200)).await;
        assert_eq!(closed.unwrap_err().code(), "stream_timeout", "{wire:?}");
        assert_eq!(client.events().await, ["closed 1000 "], "{wire:?}");
        let read = at_client.read(&mut [0; 8]).await;
        assert_eq!(code(read), "stream_reset", "{wire:?}");
    }
}

/// Nobody reads the bytes, and both directions are full.
/// Both sides have finished, but the last frames for the peer wait behind a held write.
#[tokio::test]
async fn a_close_whose_last_frames_do_not_leave_times_out() {
    for wire in WIRES {
        let gate = Gate::default();
        let (mut host, client) = StateHost::new(wire);
        host.gate = Some(gate.clone());
        let (host, client) = meet(wire, &host, &client).await;
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        at_host.shutdown().await.unwrap();
        assert_eq!(at_client.read(&mut [0; 1]).await.unwrap(), 0, "{wire:?}");
        gate.set(Writes::Hold);
        at_client.shutdown().await.unwrap();
        assert_eq!(at_host.read(&mut [0; 1]).await.unwrap(), 0, "{wire:?}");
        gate.held().await;
        let closed = at_host.close(Duration::from_millis(200)).await;
        assert_eq!(closed.unwrap_err().code(), "stream_timeout", "{wire:?}");
        gate.set(Writes::Pass);
        at_host.close(WAIT).await.unwrap();
        at_client.close(WAIT).await.unwrap();
    }
}

#[tokio::test]
async fn an_abort_drops_finished_input() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        client.frame(OPEN).await.unwrap();
        let mut stream = timeout(HANGS, host.open(small())).await.unwrap().unwrap();
        client.frame(StreamFrame::Bytes(b"last")).await.unwrap();
        client.frame(StreamFrame::Fin).await.unwrap();
        settled(&client, &host).await;
        drop(client);
        until_ended(&host).await;
        stream.read_exact(&mut [0; 1]).await.unwrap();
        stream.abort();
        let read = stream.read(&mut [0; 8]).await;
        assert_eq!(code(read), "stream_closed", "{wire:?}");
        assert_eq!(code(stream.flush().await), "stream_reset", "{wire:?}");
    }
}

#[tokio::test]
async fn an_unread_stream_still_answers_and_reports() {
    let (host_id, _) = identities();
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        tokio::join!(fill(&mut at_host), fill(&mut at_client));
        let heard = |end: &End| with_end!(end, |shared| shared.attached.cell().unwrap().silence());
        sleep(Duration::from_millis(50)).await;
        let before = heard(&host);
        host.session.ping(3).await.unwrap();
        timeout(HANGS, async {
            while heard(&host) >= before {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the PONG arrives");
        let grant = host
            .session
            .grant(&host.access, &host_id, &["files.read"], 600);
        grant.await.unwrap();
        assert!(client.next().await.starts_with("GrantUpdated"), "{wire:?}");
        host.session.send_close(1000, "full").await.unwrap();
        assert_eq!(client.events().await, ["closed 1000 full"], "{wire:?}");
    }
}

#[tokio::test]
async fn events_nobody_takes_keep_the_last_ones() {
    let (host_id, _) = identities();
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (_at_host, _at_client) = open_both((&host, &client), small()).await;
        for turn in 0..70 {
            let caps = [&*format!("files.read{turn}")];
            let grant = host.session.grant(&host.access, &host_id, &caps, 600);
            grant.await.unwrap();
        }
        host.session.send_close(1000, "").await.unwrap();
        until_ended(&client).await;
        let events = client.events().await;
        assert_eq!(events.len(), 64, "{wire:?}");
        assert!(
            events[62].contains("files.read69"),
            "{wire:?}: {}",
            events[62]
        );
        assert_eq!(events[63], "closed 1000 ", "{wire:?}");
    }
}

/// Waits in real time for bytes on loopback while the paused clock stands still: it moves only
/// for a runtime without work. `false` when it takes too long.
async fn clock_stands_until(ready: impl Fn() -> bool) -> bool {
    let started = std::time::Instant::now();
    while !ready() {
        if started.elapsed() > HANGS {
            return false;
        }
        std::thread::sleep(Duration::from_micros(100));
        tokio::task::yield_now().await;
    }
    true
}

async fn until_ended(end: &End) {
    timeout(HANGS, async {
        while with_end!(end, |shared| shared.attached.cell().unwrap().error()).is_none() {
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the stream ends");
}

#[tokio::test]
async fn a_silent_peer_ends_a_stream_with_keepalive() {
    let kept = || small().keepalive(Duration::from_secs(1));
    for wire in WIRES {
        // This peer opened the stream and then reads nothing.
        let (host, client) = pair(wire).await;
        client.frame(OPEN).await.unwrap();
        let mut stream = timeout(HANGS, host.open(kept())).await.unwrap().unwrap();
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let read = timeout(Duration::from_secs(120), stream.read(&mut [0; 1])).await;
        let ended = code(read.expect("the silence is noticed"));
        let waited = started.elapsed();
        tokio::time::resume();
        assert_eq!(ended, "stream_timeout", "{wire:?}");
        assert!(waited >= Duration::from_secs(10), "{wire:?}: {waited:?}");

        // This one only answers PINGs.
        let (host, client) = pair(wire).await;
        let opened = tokio::join!(host.open(kept()), client.open(small()));
        let (mut at_host, mut at_client) = (opened.0.unwrap(), opened.1.unwrap());
        let round = Duration::from_millis(1_100);
        tokio::time::pause();
        for _ in 0..20 {
            sleep(round).await;
            let answered =
                || with_end!(host, |shared| shared.attached.cell().unwrap().silence()) < round;
            assert!(clock_stands_until(answered).await, "{wire:?}: no PONG");
        }
        tokio::time::resume();
        at_host.write_all(b"on").await.unwrap();
        at_client.read_exact(&mut [0; 2]).await.unwrap();
    }
}

/// How a stream ends while its waiters are the only users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Over {
    Finished,
    ResetByThePeer,
    Revoked,
    /// In the mutex only, without a signal.
    RevokedSilently,
}

#[tokio::test]
async fn ended_waits_for_the_end_and_changes_nothing() {
    for wire in WIRES {
        for (over, want) in [
            (Over::Finished, "ok"),
            (Over::ResetByThePeer, "stream_reset"),
            (Over::Revoked, "peer_revoked"),
            (Over::RevokedSilently, "peer_revoked"),
        ] {
            let case = format!("{wire:?} {over:?}");
            let (host, client) = pair(wire).await;
            let (at_host, mut at_client) = open_both((&host, &client), small()).await;
            let at_host = Arc::new(at_host);
            let wait = |stream: &Arc<SessionStream>| {
                let stream = Arc::clone(stream);
                tokio::spawn(async move { stream.ended().await })
            };
            let waits = [wait(&at_host), wait(&at_host)];
            let given_up = wait(&at_host);
            let_tasks_run().await;
            given_up.abort();
            // A stream in use goes on, and so does one whose sides have not both finished.
            at_client.write_all(b"on").await.unwrap();
            (&*at_host).read_exact(&mut [0; 2]).await.unwrap();
            (&*at_host).write_all(b"on").await.unwrap();
            at_client.read_exact(&mut [0; 2]).await.unwrap();
            if over == Over::Finished {
                at_client.shutdown().await.unwrap();
                assert_eq!((&*at_host).read(&mut [0; 1]).await.unwrap(), 0, "{case}");
            }
            sleep(Duration::from_millis(50)).await;
            assert!(waits.iter().all(|wait| !wait.is_finished()), "{case}");
            match over {
                Over::Finished => {
                    (&*at_host).shutdown().await.unwrap();
                    assert_eq!(at_client.read(&mut [0; 1]).await.unwrap(), 0, "{case}");
                }
                Over::ResetByThePeer => at_client.abort(),
                Over::Revoked => {
                    let revoked = host.access.update(|roster| {
                        Revoke::Notified.apply(roster);
                        Ok(())
                    });
                    revoked.unwrap();
                }
                Over::RevokedSilently => Revoke::Notified.apply(&mut lock(host.access.roster())),
            }
            let told =
                |ended: Result<(), RuntimeError>| ended.map_or_else(|err| err.code(), |()| "ok");
            for wait in waits {
                let ended = timeout(HANGS, wait).await.expect("it wakes").unwrap();
                assert_eq!(told(ended), want, "{case}");
            }
            assert_eq!(told(at_host.ended().await), want, "{case} after the end");
        }
    }
}

/// A peer that is gone without a word does not keep its slot, without any setting.
#[tokio::test]
async fn an_accepted_stream_with_a_dead_peer_gives_its_slot_back() {
    let peer = identities().1.device_id();
    for wire in WIRES {
        let (host, client) = StateHost::new(wire);
        host.state.set_stream_limits(1, 1);
        let slot = || host.state.stream_slots().take(peer.clone());
        // This peer opened the stream and then reads nothing.
        let (at_host, at_client) = meet(wire, &host, &client).await;
        at_client.frame(OPEN).await.unwrap();
        let mut stream = timeout(HANGS, at_host.open(small()))
            .await
            .unwrap()
            .unwrap();
        assert!(slot().is_none(), "{wire:?}");
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let read = timeout(Duration::from_secs(600), stream.read(&mut [0; 1])).await;
        let waited = started.elapsed();
        tokio::time::resume();
        assert_eq!(code(read.expect("an end")), "stream_timeout", "{wire:?}");
        // 60 s and 10 s, seen on a tick of 1 s.
        let bounds = Duration::from_secs(69)..=Duration::from_secs(72);
        assert!(bounds.contains(&waited), "{wire:?}: {waited:?}");
        timeout(HANGS, async {
            while slot().is_none() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the slot is free");
    }
}

/// A process that was stopped gives its peer time to answer before it calls it gone.
#[tokio::test]
async fn a_stopped_process_does_not_count_its_own_silence() {
    let kept = |secs| small().keepalive(Duration::from_secs(secs));
    let silence = |end: &End| with_end!(end, |shared| shared.attached.cell().unwrap().silence());
    let second = Duration::from_secs(1);
    for wire in WIRES {
        // Longer than the keepalive and its grace, and too short for the next PING to be due.
        for (keepalive, stopped) in [(30, 50), (3_600, 20)] {
            let case = format!("{wire:?} keepalive {keepalive} s, stopped {stopped} s");
            let (host, client) = pair(wire).await;
            let opened = tokio::join!(host.open(kept(keepalive)), client.open(small()));
            let (mut at_host, mut at_client) = (opened.0.unwrap(), opened.1.unwrap());
            tokio::time::pause();
            tokio::time::advance(stopped * second).await;
            let asked = clock_stands_until(|| silence(&client) < second).await;
            assert!(asked, "{case}: no PING at once");
            for _ in 0..3 {
                let round = Duration::from_secs(31);
                sleep(round).await;
                if keepalive < 31 {
                    let answered = clock_stands_until(|| silence(&host) < round).await;
                    assert!(answered, "{case}: no PONG");
                }
            }
            tokio::time::resume();
            at_host.write_all(b"on").await.unwrap();
            at_client.read_exact(&mut [0; 2]).await.unwrap();
        }

        // This peer never answers.
        let (host, client) = pair(wire).await;
        client.frame(OPEN).await.unwrap();
        let mut stream = timeout(HANGS, host.open(kept(30))).await.unwrap().unwrap();
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        tokio::time::advance(50 * second).await;
        let read = timeout(600 * second, stream.read(&mut [0; 1])).await;
        let waited = started.elapsed();
        tokio::time::resume();
        assert_eq!(code(read.expect("an end")), "stream_timeout", "{wire:?}");
        // The stop, then 30 s and 10 s, seen on a tick of 1 s.
        assert!(
            (89 * second..=92 * second).contains(&waited),
            "{wire:?}: {waited:?}"
        );
    }
}

/// The dialed side sends no PING on its own, and the accepted side none when it is told so.
#[tokio::test]
async fn who_sends_a_ping_by_default() {
    let off = || small().without_keepalive();
    for wire in WIRES {
        for (at_host, at_client, host_hears, client_hears) in [
            (small(), small(), true, true),
            (off(), small(), false, false),
            // The setting goes to either side.
            (
                off(),
                small().keepalive(Duration::from_secs(60)),
                true,
                true,
            ),
        ] {
            let case = format!("{wire:?} {host_hears} {client_hears}");
            let (host, client) = pair(wire).await;
            let opened = tokio::join!(host.open(at_host), client.open(at_client));
            let (mut at_host, mut at_client) = (opened.0.unwrap(), opened.1.unwrap());
            let silence =
                |end: &End| with_end!(end, |shared| shared.attached.cell().unwrap().silence());
            let round = Duration::from_secs(61);
            tokio::time::pause();
            for _ in 0..5 {
                sleep(round).await;
                let both = || silence(&host) < round && silence(&client) < round;
                if host_hears && client_hears {
                    assert!(clock_stands_until(both).await, "{case}: no PING");
                }
            }
            let quiet = 4 * round;
            let heard = (silence(&host) < quiet, silence(&client) < quiet);
            tokio::time::resume();
            assert_eq!(heard, (host_hears, client_hears), "{case}");
            at_host.write_all(b"on").await.unwrap();
            at_client.read_exact(&mut [0; 2]).await.unwrap();
        }
    }
}

/// A stream that sends nothing still changes its key.
#[tokio::test]
async fn an_idle_stream_rekeys() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (mut at_host, mut at_client) = open_both((&host, &client), small()).await;
        let rekeyed = || with_end!(host, |shared| shared.rekeyed_ms.load(Ordering::Acquire));
        assert_eq!(rekeyed(), 0, "{wire:?}");
        host.make_rekey_due();
        timeout(HANGS, async {
            while rekeyed() == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the guard asks for a REKEY");
        at_host.write_all(b"on").await.unwrap();
        at_client.read_exact(&mut [0; 2]).await.unwrap();
    }
}

#[tokio::test]
async fn a_write_over_the_limit_ends_the_stream() {
    for wire in WIRES {
        let gate = Gate::default();
        let (mut host, client) = StateHost::new(wire);
        host.gate = Some(gate.clone());
        let (host, client) = meet(wire, &host, &client).await;
        let (mut at_host, _at_client) = open_both((&host, &client), small()).await;
        host.session.set_write_timeout(Duration::from_secs(1));
        gate.set(Writes::Hold);
        at_host.write_all(b"stuck").await.unwrap();
        let read = timeout(HANGS, at_host.read(&mut [0; 1])).await;
        assert_eq!(
            code(read.expect("the stream ends")),
            "stream_timeout",
            "{wire:?}"
        );
    }
}

/// Exactly the unread window is held for an application that does not read.
#[tokio::test]
async fn a_sender_stops_at_the_window() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        let (at_host, mut at_client) = open_both((&host, &client), small()).await;
        let sent = pattern(MORE_THAN_FITS);
        let copy = sent.clone();
        let send = tokio::spawn(async move {
            at_client.write_all(&copy).await.unwrap();
            at_client.shutdown().await.unwrap();
            at_client
        });
        sleep(Duration::from_millis(300)).await;
        assert!(
            !send.is_finished(),
            "{wire:?}: nothing holds the sender back"
        );
        let mut at_host = at_host;
        let mut got = Vec::new();
        let read = timeout(HANGS, at_host.read_to_end(&mut got)).await;
        read.expect("the bytes arrive").unwrap();
        assert!(got == sent, "{wire:?}");
        drop(send.await.unwrap());
    }
}
