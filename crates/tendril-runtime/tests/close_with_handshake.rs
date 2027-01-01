//! A peer that finishes the handshake, sends and closes at once. A host that is slow to read
//! gets all of it in one piece, and must treat it as if every frame had come alone.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tendril_core::noise::{NoiseHfsHandshakeBuilder, NoiseTransport};
use tendril_core::policy::ProviderId;
use tendril_core::roster::Roster;
use tendril_core::wire::{
    InnerFrameType, Intent, Preamble, SessionHello, decode_inner_frame, encode_frame,
    encode_inner_frame,
};
use tendril_runtime::{
    DEFAULT_PRE_AUTH_TIMEOUT, MAX_OUTER_FRAME_LEN, PathReader, PathStream, PathWriter,
    PreAuthConfig, PreAuthRateLimiter, RefusalState, RuntimeError, SessionDriver, SessionEvent,
    SessionStreamConfig,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::timeout;

mod common;
use common::NeverCloses;
use common::links::{Driver, Session, StateHost, Wire, dial_asking, identities, now};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
/// Longer than any answer takes on a busy machine.
const HANGS: Duration = Duration::from_secs(20);

/// How the host reads what the peer sends after the first answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// Everything up to the end of the connection, as much as fits, in one read.
    Joined,
    /// Each write of the peer in a read of its own.
    Single,
}

/// What the host did with its end.
#[derive(Default)]
struct Seen {
    /// The length of each write.
    wrote: Mutex<Vec<usize>>,
    /// How many bytes it took.
    read: Mutex<usize>,
    /// The peer is gone: writes fail from the first one after the answer on.
    answers_fail: AtomicBool,
}

struct Incoming {
    from_peer: UnboundedReceiver<Vec<u8>>,
    held: Vec<u8>,
    joins: bool,
    seen: Arc<Seen>,
}

struct Outgoing {
    to_peer: UnboundedSender<Vec<u8>>,
    seen: Arc<Seen>,
}

/// The host's end of a connection in memory.
struct HostEnd {
    incoming: Incoming,
    outgoing: Outgoing,
    reads: Reads,
}

/// The peer's end. The host sees the end of the connection when this is dropped.
struct PeerEnd {
    to_host: UnboundedSender<Vec<u8>>,
    from_host: UnboundedReceiver<Vec<u8>>,
    held: Vec<u8>,
}

fn connection(reads: Reads) -> (HostEnd, PeerEnd, Arc<Seen>) {
    let (to_host, from_peer) = unbounded_channel();
    let (to_peer, from_host) = unbounded_channel();
    let seen = Arc::new(Seen::default());
    let host = HostEnd {
        incoming: Incoming {
            from_peer,
            held: Vec::new(),
            joins: false,
            seen: Arc::clone(&seen),
        },
        outgoing: Outgoing {
            to_peer,
            seen: Arc::clone(&seen),
        },
        reads,
    };
    let peer = PeerEnd {
        to_host,
        from_host,
        held: Vec::new(),
    };
    (host, peer, seen)
}

/// Hands out the first bytes of `held`, as many as fit.
fn take(held: &mut Vec<u8>, buf: &mut [u8]) -> usize {
    let len = held.len().min(buf.len());
    buf[..len].copy_from_slice(&held[..len]);
    held.drain(..len);
    len
}

#[async_trait]
impl PathReader for Incoming {
    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        while self.held.is_empty() || self.joins {
            match self.from_peer.recv().await {
                Some(bytes) => self.held.extend(bytes),
                None => break,
            }
        }
        let len = take(&mut self.held, buf);
        *self.seen.read.lock().unwrap() += len;
        Ok(len)
    }
}

#[async_trait]
impl PathWriter for Outgoing {
    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        let first = {
            let mut wrote = self.seen.wrote.lock().unwrap();
            wrote.push(bytes.len());
            wrote.len() == 1
        };
        if !first && self.seen.answers_fail.load(Ordering::SeqCst) {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
        }
        let _ = self.to_peer.send(bytes.to_vec());
        Ok(())
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        Ok(())
    }
}

#[async_trait]
impl PathStream for HostEnd {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Direct
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        None
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.incoming.joins = self.reads == Reads::Joined;
        self.outgoing.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.incoming.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.outgoing.close().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        (Box::new(self.incoming), Box::new(self.outgoing))
    }
}

#[async_trait]
impl PathStream for PeerEnd {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Direct
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        None
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        let _ = self.to_host.send(bytes.to_vec());
        Ok(())
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        if self.held.is_empty()
            && let Some(bytes) = self.from_host.recv().await
        {
            self.held = bytes;
        }
        Ok(take(&mut self.held, buf))
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        unreachable!("the peer is not split")
    }
}

type Frame = (InnerFrameType, Vec<u8>);

fn data(text: &str) -> Frame {
    (InnerFrameType::Data, text.as_bytes().to_vec())
}

fn ping(cookie: u64) -> Frame {
    (InnerFrameType::Ping, cookie.to_be_bytes().to_vec())
}

fn close(code: u16, reason: &str) -> Frame {
    let mut payload = code.to_be_bytes().to_vec();
    payload.extend(reason.as_bytes());
    (InnerFrameType::Close, payload)
}

fn hello() -> SessionHello {
    SessionHello {
        device_id: identities().1.device_id(),
        grant: None,
        crl_seq: None,
        groups: None,
        route_seq: None,
        upgrade: Vec::new(),
        group_v2: None,
        groups_v2: None,
        quorum_grant: None,
        share_claim: None,
    }
}

/// A Wire v1 peer that seals `frames` right behind `msg3` in one chunk and keeps the connection
/// open so the caller can observe replies or drop the end later.
async fn v1_peer_open(
    mut end: PeerEnd,
    hello: SessionHello,
    frames: Vec<Frame>,
) -> (PeerEnd, NoiseTransport) {
    let preamble = Preamble::v1(Intent::Session).encode();
    let mut noise = NoiseHfsHandshakeBuilder::new()
        .local_private_key(identities().1.static_key().secret_bytes())
        .prologue(&preamble)
        .build_initiator()
        .unwrap();
    let mut first = preamble.to_vec();
    first.extend(encode_frame(&noise.write_message_vec(&[]).unwrap()).unwrap());
    end.send_chunk(&first).await.unwrap();

    let mut answer = Vec::new();
    let mut buf = vec![0; MAX_OUTER_FRAME_LEN];
    let body = loop {
        if let Some((len, body)) = answer.split_first_chunk::<2>()
            && body.len() >= usize::from(u16::from_be_bytes(*len))
        {
            break body;
        }
        let len = end.recv_chunk(&mut buf).await.unwrap();
        assert_ne!(len, 0, "the host left before it answered");
        answer.extend(&buf[..len]);
    };
    noise.read_message_vec(body).unwrap();
    let last = noise
        .write_message_vec(&serde_json::to_vec(&hello).unwrap())
        .unwrap();
    let mut sealer = noise.into_transport_mode().unwrap();
    let mut batch = encode_frame(&last).unwrap();
    for (kind, payload) in frames {
        let inner = encode_inner_frame(kind, &payload).unwrap();
        let sealed = sealer.write_message_vec(&inner).unwrap();
        batch.extend(encode_frame(&sealed).unwrap());
    }
    end.send_chunk(&batch).await.unwrap();
    (end, sealer)
}

/// Reads and decrypts one inner frame sent by the host, returning `None` on EOF.
async fn read_peer_frame(
    end: &mut PeerEnd,
    sealer: &mut NoiseTransport,
    buf: &mut Vec<u8>,
) -> Option<(InnerFrameType, Vec<u8>)> {
    let mut chunk = vec![0; MAX_OUTER_FRAME_LEN];
    loop {
        if let Some((len_bytes, rest)) = buf.split_first_chunk::<2>() {
            let body_len = usize::from(u16::from_be_bytes(*len_bytes));
            if rest.len() >= body_len {
                let body = rest[..body_len].to_vec();
                buf.drain(..2 + body_len);
                let pt = sealer.read_message_vec(&body).unwrap();
                let (kind, payload) = decode_inner_frame(&pt).unwrap();
                return Some((kind, payload.to_vec()));
            }
        }
        let n = end.recv_chunk(&mut chunk).await.unwrap();
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// A Wire v1 peer that seals whatever it is told, also after its CLOSE. Runs `leaving` when
/// everything is sent, then drops the connection.
async fn v1_peer(
    mut end: PeerEnd,
    hello: SessionHello,
    frames: Vec<Frame>,
    leaving: impl FnOnce(),
) {
    let preamble = Preamble::v1(Intent::Session).encode();
    let mut noise = NoiseHfsHandshakeBuilder::new()
        .local_private_key(identities().1.static_key().secret_bytes())
        .prologue(&preamble)
        .build_initiator()
        .unwrap();
    let mut first = preamble.to_vec();
    first.extend(encode_frame(&noise.write_message_vec(&[]).unwrap()).unwrap());
    end.send_chunk(&first).await.unwrap();

    let mut answer = Vec::new();
    let mut buf = vec![0; MAX_OUTER_FRAME_LEN];
    let body = loop {
        if let Some((len, body)) = answer.split_first_chunk::<2>()
            && body.len() >= usize::from(u16::from_be_bytes(*len))
        {
            break body;
        }
        let len = end.recv_chunk(&mut buf).await.unwrap();
        assert_ne!(len, 0, "the host left before it answered");
        answer.extend(&buf[..len]);
    };
    noise.read_message_vec(body).unwrap();
    let last = noise
        .write_message_vec(&serde_json::to_vec(&hello).unwrap())
        .unwrap();
    let mut sealer = noise.into_transport_mode().unwrap();
    end.send_chunk(&encode_frame(&last).unwrap()).await.unwrap();
    for (kind, payload) in frames {
        let inner = encode_inner_frame(kind, &payload).unwrap();
        let sealed = sealer.write_message_vec(&inner).unwrap();
        end.send_chunk(&encode_frame(&sealed).unwrap())
            .await
            .unwrap();
    }
    leaving();
}

/// A session before or after it is split.
enum Host {
    Whole(Driver),
    Split(Session),
}

impl Host {
    fn new(driver: Driver, split: bool) -> Self {
        if split {
            Self::Split(driver.into_session())
        } else {
            Self::Whole(driver)
        }
    }

    async fn next(&mut self, roster: &Mutex<Roster>) -> Result<Option<SessionEvent>, RuntimeError> {
        let next = async {
            match self {
                Self::Whole(driver) => driver.next_locked(roster).await,
                Self::Split(session) => session.next(roster).await,
            }
        };
        timeout(HANGS, next).await.expect("a poll hangs")
    }

    /// Everything until the end of the events, and that end.
    async fn rest(&mut self, roster: &Mutex<Roster>) -> (Vec<SessionEvent>, String) {
        let mut events = Vec::new();
        loop {
            match self.next(roster).await {
                Ok(Some(event)) => events.push(event),
                Ok(None) => return (events, "end".to_owned()),
                Err(err) => return (events, format!("{err:?}")),
            }
        }
    }
}

/// What came of one connection.
#[derive(Debug, PartialEq)]
struct Outcome {
    accepted: Result<(), String>,
    events: Vec<SessionEvent>,
    end: String,
    wrote: Vec<usize>,
}

async fn accept(host: &StateHost, wire: Wire, end: HostEnd) -> Result<Driver, RuntimeError> {
    timeout(HANGS, host.accept(wire, Box::new(end)))
        .await
        .expect("the accept hangs")
}

/// Accepts a Wire v1 peer that sends `frames` right behind its handshake.
async fn accept_v1(
    host: &StateHost,
    reads: Reads,
    frames: Vec<Frame>,
) -> (Result<Driver, RuntimeError>, Arc<Seen>) {
    let (end, peer, seen) = connection(reads);
    let (accepted, ()) = tokio::join!(
        accept(host, Wire::V1, end),
        v1_peer(peer, hello(), frames, || ())
    );
    (accepted, seen)
}

async fn outcome(host: &StateHost, reads: Reads, split: bool, frames: &[Frame]) -> Outcome {
    let (accepted, seen) = accept_v1(host, reads, frames.to_vec()).await;
    let (accepted, (events, end)) = match accepted {
        Ok(driver) => (
            Ok(()),
            Host::new(driver, split).rest(host.access.roster()).await,
        ),
        Err(err) => (Err(format!("{err:?}")), (Vec::new(), String::new())),
    };
    let wrote = seen.wrote.lock().unwrap().clone();
    Outcome {
        accepted,
        events,
        end,
        wrote,
    }
}

fn messages(events: &[SessionEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            SessionEvent::AppData(data) => Some(String::from_utf8(data.clone()).unwrap()),
            _ => None,
        })
        .collect()
}

fn closed(code: u16, reason: &str) -> SessionEvent {
    SessionEvent::Closed {
        code,
        reason: reason.to_owned(),
    }
}

fn app_data(text: &str) -> SessionEvent {
    SessionEvent::AppData(text.as_bytes().to_vec())
}

#[tokio::test]
async fn messages_read_with_the_close_come_once_in_order_and_before_it() {
    let (host, _) = StateHost::new(Wire::V1);
    let frames = [data("one"), data("two"), data("three"), close(1000, "bye")];
    let want = [
        app_data("one"),
        app_data("two"),
        app_data("three"),
        closed(1000, "bye"),
    ];
    for split in [false, true] {
        let single = outcome(&host, Reads::Single, split, &frames).await;
        assert_eq!(single.events, want, "split={split}");
        assert_eq!(single.end, "end", "split={split}");
        let joined = outcome(&host, Reads::Joined, split, &frames).await;
        assert_eq!(joined, single, "split={split}");
    }
}

#[tokio::test]
async fn every_close_code_is_reported_behind_the_message() {
    let (host, _) = StateHost::new(Wire::V1);
    for code in [0, 1002, 1008, 1011, 4001, 4004, 4999] {
        for split in [false, true] {
            let frames = [data("last"), close(code, "why")];
            let single = outcome(&host, Reads::Single, split, &frames).await;
            assert_eq!(single.events, [app_data("last"), closed(code, "why")]);
            let joined = outcome(&host, Reads::Joined, split, &frames).await;
            assert_eq!(joined, single, "code={code} split={split}");
        }
    }
}

#[tokio::test]
async fn nothing_after_the_close_is_delivered() {
    let (host, _) = StateHost::new(Wire::V1);
    let late = [data("late"), close(1002, "again")];
    for split in [false, true] {
        let before = [data("first"), close(1000, "bye")];
        let frames = [&before[..], &late[..]].concat();
        let single = outcome(&host, Reads::Single, split, &frames).await;
        assert_eq!(single.events, [app_data("first"), closed(1000, "bye")]);
        let joined = outcome(&host, Reads::Joined, split, &frames).await;
        assert_eq!(joined, single, "split={split}");

        let frames = [&[close(1000, "bye")][..], &late[..]].concat();
        let joined = outcome(&host, Reads::Joined, split, &frames).await;
        assert_eq!(joined.accepted, Err("Closed".to_owned()));
        assert!(joined.events.is_empty());
    }
}

/// A peer that only connects and leaves has sent nothing to hand out.
#[tokio::test]
async fn a_close_without_a_message_still_fails_the_accept() {
    let (host, _) = StateHost::new(Wire::V1);
    let ping = (InnerFrameType::Ping, vec![7; 8]);
    for frames in [vec![close(1000, "")], vec![ping, close(1000, "")]] {
        let joined = outcome(&host, Reads::Joined, false, &frames).await;
        assert_eq!(joined.accepted, Err("Closed".to_owned()));
    }
}

/// The PONG has nobody to go to, and a write that fails must not cost the message.
#[tokio::test]
async fn a_ping_before_the_close_does_not_cost_the_message() {
    let (host, _) = StateHost::new(Wire::V1);
    let ping = (InnerFrameType::Ping, vec![7; 8]);
    for split in [false, true] {
        let (end, peer, seen) = connection(Reads::Joined);
        seen.answers_fail.store(true, Ordering::SeqCst);
        let frames = vec![data("last"), ping.clone(), close(1000, "")];
        let (accepted, ()) = tokio::join!(
            accept(&host, Wire::V1, end),
            v1_peer(peer, hello(), frames, || ())
        );
        let mut session = Host::new(accepted.unwrap(), split);
        let (events, end) = session.rest(host.access.roster()).await;
        assert_eq!(events, [app_data("last"), closed(1000, "")]);
        assert_eq!(end, "end");
        assert_eq!(seen.wrote.lock().unwrap().len(), 1, "nothing is answered");
    }
}

/// One read bounds what is kept for a peer that is not accepted yet.
#[tokio::test]
async fn a_full_read_is_delivered_and_no_more_is_taken_before_the_accept() {
    let (host, _) = StateHost::new(Wire::V1);
    let text = |n: usize| format!("{n:04}{}", "x".repeat(496));
    // Fits into one read, with the handshake and the CLOSE.
    let fits: Vec<_> = (0..100).map(text).collect();
    // Four reads.
    let exceeds: Vec<_> = (0..500).map(text).collect();
    for (want, split) in [
        (&fits, false),
        (&fits, true),
        (&exceeds, false),
        (&exceeds, true),
    ] {
        let mut frames: Vec<_> = want.iter().map(|text| data(text)).collect();
        frames.push(close(1000, "bye"));
        let (accepted, seen) = accept_v1(&host, Reads::Joined, frames).await;
        let accepted = accepted.unwrap();
        // The first message of the handshake and one read.
        let taken = *seen.read.lock().unwrap();
        assert!(taken <= 2 * MAX_OUTER_FRAME_LEN, "{taken} bytes");
        let (events, end) = Host::new(accepted, split).rest(host.access.roster()).await;
        assert_eq!(messages(&events), *want);
        assert_eq!(events.last(), Some(&closed(1000, "bye")));
        assert_eq!(end, "end");
    }
}

/// Changes the host's entry of the peer.
type Change = fn(&mut Roster, &str);

fn revoke(roster: &mut Roster, peer: &str) {
    roster.revoke_peer_at(peer, true, now()).unwrap();
}

fn revoke_silently(roster: &mut Roster, peer: &str) {
    roster.revoke_peer_at(peer, false, now()).unwrap();
}

fn forget(roster: &mut Roster, _: &str) {
    *roster = Roster::new();
}

fn unconfirm(roster: &mut Roster, _: &str) {
    *roster = Roster::new();
    let key = *identities().1.static_key().public_bytes();
    roster
        .record_pending_pair(key, None, "Cli".into(), "cli".into(), "1234".into())
        .unwrap();
}

fn require_wire_v2(roster: &mut Roster, peer: &str) {
    roster.set_peer_min_wire_version(peer, 2).unwrap();
}

/// One 21-byte frame, the refusal of `spec/wire-v1.md` Section 5.4.1.
const REFUSAL: &[usize] = &[21];

/// A peer that is not admitted gets nothing through, and learns as much as one that sends
/// nothing behind its handshake.
#[tokio::test]
async fn a_refused_peer_delivers_nothing() {
    let peer_id = identities().1.device_id();
    let cases: [(&str, Change, &str, bool, &[usize]); 7] = [
        ("unknown", forget, "PeerNotFound", true, &[]),
        ("pending", unconfirm, "PeerPending", true, REFUSAL),
        ("pending, silent host", unconfirm, "PeerPending", false, &[]),
        ("revoked", revoke, "PeerRevoked", true, REFUSAL),
        ("revoked, silent host", revoke, "PeerRevoked", false, &[]),
        (
            "revoked silently",
            revoke_silently,
            "PeerRevoked",
            true,
            &[],
        ),
        (
            "pinned to v2",
            require_wire_v2,
            "VersionDowngrade",
            true,
            &[],
        ),
    ];
    let sent = [data("one"), data("two"), close(1000, "bye")];
    for (name, change, error, refuses, refusal) in cases {
        // Before the connection, or while the host waits for the end of the handshake.
        for during in [false, true] {
            let mut results = Vec::new();
            for frames in [&[][..], &sent[..]] {
                let audits = Arc::new(Mutex::new(Vec::new()));
                let sink = Arc::clone(&audits);
                let refusals = RefusalState::with_audit_sink(move |audit| {
                    sink.lock().unwrap().push(format!("{audit:?}"));
                });
                let (mut host, _) = StateHost::new(Wire::V1);
                host.state = host.state.with_refusal_state(refusals);
                host.refuses = refuses;
                let apply = || change(&mut host.access.roster().lock().unwrap(), &peer_id);
                if !during {
                    apply();
                }
                let (end, peer, seen) = connection(Reads::Joined);
                let leaving = || {
                    if during {
                        apply();
                    }
                };
                let (accepted, ()) = tokio::join!(
                    accept(&host, Wire::V1, end),
                    v1_peer(peer, hello(), frames.to_vec(), leaving)
                );
                let Err(err) = accepted else {
                    panic!("{name}, during={during}: admitted");
                };
                let wrote = seen.wrote.lock().unwrap().clone();
                let audits = audits.lock().unwrap().clone();
                results.push((format!("{err:?}"), wrote, audits));
            }
            let case = format!("{name}, during={during}");
            assert!(results[0].0.contains(error), "{case}: {}", results[0].0);
            assert_eq!(results[0].1[1..], *refusal, "{case}");
            assert_eq!(results[0].2.len(), refusal.len(), "{case}");
            assert_eq!(results[0], results[1], "{case}");
        }
    }
}

/// The accept is over, but nobody has read the session yet. The refusal is reported once,
/// followed by a plain end on later polls.
#[tokio::test]
async fn a_peer_revoked_before_the_first_read_delivers_nothing() {
    let peer_id = identities().1.device_id();
    for split in [false, true] {
        for read_before in [0, 1] {
            let mut ends = Vec::new();
            for reads in [Reads::Single, Reads::Joined] {
                let (host, _) = StateHost::new(Wire::V1);
                let roster = host.access.roster();
                let frames = vec![data("one"), data("two"), close(1000, "bye")];
                let mut session =
                    Host::new(accept_v1(&host, reads, frames).await.0.unwrap(), split);
                for _ in 0..read_before {
                    let event = session.next(roster).await.unwrap();
                    assert_eq!(event, Some(app_data("one")));
                }
                revoke(&mut roster.lock().unwrap(), &peer_id);
                let (events, end) = session.rest(roster).await;
                assert_eq!(messages(&events), [""; 0], "{reads:?} split={split}");
                assert!(
                    end.contains("PeerRevoked"),
                    "{reads:?} split={split}: {end}"
                );
                assert_eq!(
                    session.next(roster).await.unwrap(),
                    None,
                    "later poll must end plainly: {reads:?} split={split}"
                );
                ends.push(end);
            }
            assert_eq!(ends[0], ends[1], "split={split}");
        }
    }
}

/// Revoking after every queued event of a closed-with-handshake session has been delivered leaves
/// a plain end.
#[tokio::test]
async fn a_revoke_after_draining_a_closed_handshake_session_leaves_a_plain_end() {
    let peer_id = identities().1.device_id();
    for split in [false, true] {
        let (host, _) = StateHost::new(Wire::V1);
        let roster = host.access.roster();
        let frames = vec![data("one"), close(1000, "bye")];
        let mut session = Host::new(
            accept_v1(&host, Reads::Joined, frames).await.0.unwrap(),
            split,
        );
        assert_eq!(session.next(roster).await.unwrap(), Some(app_data("one")));
        assert_eq!(
            session.next(roster).await.unwrap(),
            Some(closed(1000, "bye"))
        );
        revoke(&mut roster.lock().unwrap(), &peer_id);
        assert_eq!(session.next(roster).await.unwrap(), None, "split={split}");
    }
}

/// An open split Wire v1 session with multiple messages queued from one read drops all remaining
/// messages after a direct locked-roster revocation, reports the refusal once, then ends plainly.
#[tokio::test]
async fn an_open_split_v1_session_drops_queued_messages_after_direct_revoke() {
    let peer_id = identities().1.device_id();
    let (host, _) = StateHost::new(Wire::V1);
    let roster = host.access.roster();
    let (end, peer, _) = connection(Reads::Single);
    let frames = vec![data("one"), data("two"), data("three")];
    let (accepted, (_peer_end, _sealer)) = tokio::join!(
        accept(&host, Wire::V1, end),
        v1_peer_open(peer, hello(), frames)
    );
    let mut session = Host::new(accepted.unwrap(), true);
    assert_eq!(session.next(roster).await.unwrap(), Some(app_data("one")));
    revoke(&mut roster.lock().unwrap(), &peer_id);
    let (events, end) = session.rest(roster).await;
    assert_eq!(messages(&events), [""; 0]);
    assert!(end.contains("PeerRevoked"), "{end}");
    assert_eq!(session.next(roster).await.unwrap(), None);
}

/// A host that reloads its roster behind the accept checks the peer with a tick.
#[tokio::test]
async fn a_tick_finds_a_peer_that_was_revoked_after_it_left() {
    let (host, _) = StateHost::new(Wire::V1);
    let frames = vec![data("one"), close(1000, "bye")];
    let mut admitted = host.access.load().unwrap();
    let mut revoked = admitted.clone();
    revoke(&mut revoked, &identities().1.device_id());

    let (accepted, _) = accept_v1(&host, Reads::Joined, frames.clone()).await;
    let mut driver = accepted.unwrap();
    driver.tick(now(), &admitted).await.unwrap();
    let event = driver.next(&mut admitted).await.unwrap();
    assert_eq!(event, Some(app_data("one")));

    let (accepted, _) = accept_v1(&host, Reads::Joined, frames.clone()).await;
    let mut driver = accepted.unwrap();
    assert!(driver.tick(now(), &revoked).await.is_err());

    let (accepted, _) = accept_v1(&host, Reads::Joined, frames).await;
    let session = accepted.unwrap().into_session();
    let revoked = Mutex::new(revoked);
    assert!(session.tick(now(), &revoked).await.is_err());
    let (events, _) = Host::Split(session).rest(&revoked).await;
    assert_eq!(messages(&events), [""; 0]);
}

#[tokio::test]
async fn a_session_that_ended_with_the_handshake_counts_as_one() {
    let (host, _) = StateHost::new(Wire::V1);
    let limiter = PreAuthRateLimiter::new(PreAuthConfig {
        peer_burst: 1,
        peer_refill_per_sec: 0,
        ..PreAuthConfig::default()
    });
    let mut accepted = Vec::new();
    for _ in 0..2 {
        let (end, peer, _) = connection(Reads::Joined);
        let host_id = identities().0;
        let accept = SessionDriver::accept_locked_with_state(
            Box::new(end),
            &host_id,
            host.access.roster(),
            now(),
            &host.state,
            Some(&limiter),
            None,
            DEFAULT_PRE_AUTH_TIMEOUT,
            Vec::new(),
            None,
        );
        let frames = vec![data("one"), close(1000, "")];
        let (session, ()) = tokio::join!(accept, v1_peer(peer, hello(), frames, || ()));
        assert_eq!(limiter.active_half_open(), 0, "the handshake is over");
        accepted.push(session);
    }
    let second = accepted.pop().unwrap().err().unwrap();
    assert!(matches!(second, RuntimeError::RateLimited(_)), "{second:?}");
    let first = accepted.pop().unwrap().unwrap();
    let peer = identities().1;
    assert_eq!(first.peer_device_id(), Some(peer.device_id().as_str()));
    assert_eq!(
        first.peer_static_pub(),
        Some(peer.static_key().public_bytes())
    );
}

/// What an application does with a new session must neither hang nor hide the message.
#[tokio::test]
async fn sending_on_a_session_the_peer_has_left_fails_and_keeps_the_message() {
    let (host, _) = StateHost::new(Wire::V1);
    let roster = host.access.roster();
    let frames = vec![data("one"), close(1000, "bye")];
    let want = [app_data("one"), closed(1000, "bye")];
    let within = |what| timeout(HANGS, what);

    let (accepted, _) = accept_v1(&host, Reads::Joined, frames.clone()).await;
    let mut driver = accepted.unwrap();
    driver.send(b"hello").await.unwrap_err();
    driver.ping(1).await.unwrap_err();
    driver.send_close(1000, "").await.unwrap_err();
    assert_eq!(Host::Whole(driver).rest(roster).await.0, want);

    let (accepted, seen) = accept_v1(&host, Reads::Joined, frames).await;
    let session = accepted.unwrap().into_session();
    session.follow_roster(&host.access);
    // A route set that nobody reads any more does not fail the session.
    let sink = session.route_sink();
    let routed = sink.send_route_set_authorized(b"{}", &|| true).await;
    assert!(!routed.unwrap());
    within(session.send(b"hello")).await.unwrap().unwrap_err();
    session.tick(now(), roster).await.unwrap();
    assert_eq!(session.next(roster).await.unwrap().as_ref(), Some(&want[0]));
    timeout(HANGS, session.send_close(1000, ""))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(session.next(roster).await.unwrap().as_ref(), Some(&want[1]));
    assert_eq!(session.next(roster).await.unwrap(), None);
    assert_eq!(seen.wrote.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_transport_that_never_closes_does_not_hold_the_message() {
    let (host, _) = StateHost::new(Wire::V1);
    let (end, peer, _) = connection(Reads::Joined);
    let frames = vec![data("one"), close(1000, "")];
    let accept = host.accept(Wire::V1, Box::new(NeverCloses(Box::new(end))));
    let (accepted, ()) = tokio::join!(
        timeout(HANGS, accept),
        v1_peer(peer, hello(), frames, || ())
    );
    let mut session = Host::new(accepted.unwrap().unwrap(), true);
    let (events, _) = session.rest(host.access.roster()).await;
    assert_eq!(events, [app_data("one"), closed(1000, "")]);
}

/// Wire v2 keeps what it read behind the handshake and takes it frame by frame.
#[tokio::test]
async fn both_wires_deliver_a_message_read_with_the_close() {
    for wire in WIRES {
        for split in [false, true] {
            let (host, client) = StateHost::new(wire);
            let (end, peer, _) = connection(Reads::Joined);
            let sends = async {
                let mut peer = dial_asking(wire, Box::new(peer), &client, &[])
                    .await
                    .unwrap();
                peer.send(b"one").await.unwrap();
                peer.send(b"two").await.unwrap();
                peer.send_close(1000, "bye").await.unwrap();
            };
            let (accepted, ()) = tokio::join!(accept(&host, wire, end), sends);
            let mut session = Host::new(accepted.unwrap(), split);
            let (events, end) = session.rest(host.access.roster()).await;
            let want = [app_data("one"), app_data("two"), closed(1000, "bye")];
            assert_eq!(events, want, "{wire:?} split={split}");
            assert_eq!(end, "end", "{wire:?} split={split}");
        }
    }
}

/// A peer may send no stream data before the host has opened its side, so an OPEN is all that
/// such a session can lose. It is not handed out and takes no slot.
#[tokio::test]
async fn a_stream_session_that_ended_with_the_handshake_is_not_accepted() {
    let (host, _) = StateHost::new(Wire::V1);
    host.state.set_stream_limits(1, 1);
    let open = (InnerFrameType::Data, vec![1, 0, 1, 0, 0]);
    let hello = SessionHello {
        upgrade: vec!["stream/v1".to_owned()],
        ..hello()
    };
    for (frames, admitted) in [
        (vec![open.clone(), close(1000, "")], false),
        (vec![open.clone(), close(1000, "")], false),
        (vec![open], true),
    ] {
        let (end, peer, _) = connection(Reads::Joined);
        let (accepted, ()) = tokio::join!(
            accept(&host, Wire::V1, end),
            v1_peer(peer, hello.clone(), frames, || ())
        );
        match accepted {
            Ok(driver) => assert!(admitted && driver.is_stream()),
            Err(err) => assert!(!admitted && matches!(err, RuntimeError::Closed), "{err:?}"),
        }
    }
}

/// A peer that sends handshake, DATA, and PING in one piece must receive no PONG when the
/// per-peer rate limiter refuses the connection after the handshake.
#[tokio::test]
async fn a_rate_limited_peer_gets_no_pong_for_a_ping_with_the_handshake() {
    let (host, _) = StateHost::new(Wire::V1);
    let limiter = PreAuthRateLimiter::new(PreAuthConfig {
        peer_burst: 1,
        peer_refill_per_sec: 0,
        ..PreAuthConfig::default()
    });
    let host_id = identities().0;

    let (end1, peer1, seen1) = connection(Reads::Single);
    let accept1 = SessionDriver::accept_locked_with_state(
        Box::new(end1),
        &host_id,
        host.access.roster(),
        now(),
        &host.state,
        Some(&limiter),
        None,
        DEFAULT_PRE_AUTH_TIMEOUT,
        Vec::new(),
        None,
    );
    let (res1, (_peer_end1, _sealer1)) = tokio::join!(
        accept1,
        v1_peer_open(peer1, hello(), vec![data("one"), ping(11)])
    );
    let _driver1 = res1.unwrap();
    assert_eq!(seen1.wrote.lock().unwrap().len(), 1, "no PONG before poll");

    let (end2, peer2, seen2) = connection(Reads::Single);
    let accept2 = SessionDriver::accept_locked_with_state(
        Box::new(end2),
        &host_id,
        host.access.roster(),
        now(),
        &host.state,
        Some(&limiter),
        None,
        DEFAULT_PRE_AUTH_TIMEOUT,
        Vec::new(),
        None,
    );
    let (res2, (mut peer_end2, mut sealer2)) = tokio::join!(
        accept2,
        v1_peer_open(peer2, hello(), vec![data("two"), ping(22)])
    );
    let err = res2.err().unwrap();
    assert!(matches!(err, RuntimeError::RateLimited(_)), "{err:?}");
    assert_eq!(
        seen2.wrote.lock().unwrap().len(),
        1,
        "rate-limited peer received bytes beyond msg2"
    );
    let mut buf = Vec::new();
    let frame = timeout(
        HANGS,
        read_peer_frame(&mut peer_end2, &mut sealer2, &mut buf),
    )
    .await
    .expect("peer read hangs");
    assert!(
        frame.is_none(),
        "unexpected reply to rate-limited peer: {frame:?}"
    );
}

/// On Wire v1 accept, a PING read with the handshake is answered only once the session is
/// admitted and polled, never before polling or after a pre-poll revocation.
#[tokio::test]
async fn a_wire_v1_pong_with_the_handshake_waits_for_admission_and_poll() {
    let peer_id = identities().1.device_id();
    for split in [false, true] {
        // Admitted peer: no PONG before poll, PONG arrives once polled.
        let (host, _) = StateHost::new(Wire::V1);
        let roster = host.access.roster();
        let (end, peer, seen) = connection(Reads::Single);
        let (accepted, (mut peer_end, mut sealer)) = tokio::join!(
            accept(&host, Wire::V1, end),
            v1_peer_open(peer, hello(), vec![data("one"), ping(42)])
        );
        let driver = accepted.unwrap();
        assert_eq!(
            seen.wrote.lock().unwrap().len(),
            1,
            "no PONG during accept (split={split})"
        );
        let mut session = Host::new(driver, split);
        assert_eq!(
            seen.wrote.lock().unwrap().len(),
            1,
            "no PONG before poll (split={split})"
        );
        assert_eq!(session.next(roster).await.unwrap(), Some(app_data("one")));
        let mut buf = Vec::new();
        let reply = timeout(HANGS, read_peer_frame(&mut peer_end, &mut sealer, &mut buf))
            .await
            .expect("PONG timed out");
        assert_eq!(
            reply,
            Some((InnerFrameType::Pong, 42u64.to_be_bytes().to_vec())),
            "split={split}"
        );

        // Revoked before first poll: no PONG is ever sent.
        let (host, _) = StateHost::new(Wire::V1);
        let roster = host.access.roster();
        let (end, peer, seen) = connection(Reads::Single);
        let (accepted, (mut peer_end, mut sealer)) = tokio::join!(
            accept(&host, Wire::V1, end),
            v1_peer_open(peer, hello(), vec![data("one"), ping(99)])
        );
        let driver = accepted.unwrap();
        assert_eq!(seen.wrote.lock().unwrap().len(), 1);
        let mut session = Host::new(driver, split);
        revoke(&mut roster.lock().unwrap(), &peer_id);
        let (events, end_reason) = session.rest(roster).await;
        assert_eq!(messages(&events), [""; 0], "split={split}");
        assert!(
            end_reason.contains("PeerRevoked"),
            "split={split}: {end_reason}"
        );
        drop(session);
        let mut buf = Vec::new();
        while let Some((kind, _)) =
            timeout(HANGS, read_peer_frame(&mut peer_end, &mut sealer, &mut buf))
                .await
                .expect("peer drain hangs")
        {
            assert_ne!(
                kind,
                InnerFrameType::Pong,
                "revoked peer received PONG (split={split})"
            );
        }
    }
}

/// A Wire v1 stream session defers PONGs read with the handshake: a peer refused by stream slot
/// limits receives no PONG, and an admitted stream session answers once opened/polled.
#[tokio::test]
async fn a_stream_session_defers_handshake_pongs_until_admitted_and_polled() {
    let (host, _) = StateHost::new(Wire::V1);
    host.state.set_stream_limits(1, 1);
    let open = (InnerFrameType::Data, vec![1, 0, 1, 0, 0]);
    let stream_hello = SessionHello {
        upgrade: vec!["stream/v1".to_owned()],
        ..hello()
    };

    // First stream session is admitted and holds the single slot.
    let (end1, peer1, seen1) = connection(Reads::Single);
    let (accepted1, (mut peer_end1, mut sealer1)) = tokio::join!(
        accept(&host, Wire::V1, end1),
        v1_peer_open(peer1, stream_hello.clone(), vec![open.clone(), ping(55)])
    );
    let driver1 = accepted1.unwrap();
    assert!(driver1.is_stream());
    assert_eq!(seen1.wrote.lock().unwrap().len(), 1, "no PONG before poll");

    // Second stream session exceeds the limit and must receive no PONG.
    let (end2, peer2, _) = connection(Reads::Single);
    let (accepted2, (mut peer_end2, mut sealer2)) = tokio::join!(
        accept(&host, Wire::V1, end2),
        v1_peer_open(peer2, stream_hello, vec![open, ping(77)])
    );
    assert!(
        matches!(accepted2, Err(RuntimeError::CapacityExceeded(_))),
        "expected stream capacity error"
    );
    let mut buf2 = Vec::new();
    while let Some((kind, _)) = timeout(
        HANGS,
        read_peer_frame(&mut peer_end2, &mut sealer2, &mut buf2),
    )
    .await
    .expect("refused stream peer read hangs")
    {
        assert_ne!(
            kind,
            InnerFrameType::Pong,
            "capacity-refused stream peer received PONG"
        );
    }

    // Opening the admitted stream starts its reader task and flushes the deferred PONG.
    let Session::V1(session1) = driver1.into_session() else {
        unreachable!("expected Wire v1 session");
    };
    assert_eq!(
        seen1.wrote.lock().unwrap().len(),
        1,
        "no PONG before open_stream / poll"
    );
    let _stream = session1
        .open_stream(host.access.clone(), SessionStreamConfig::new())
        .await
        .unwrap();
    let mut buf1 = Vec::new();
    loop {
        let frame = timeout(
            HANGS,
            read_peer_frame(&mut peer_end1, &mut sealer1, &mut buf1),
        )
        .await
        .expect("waiting for stream PONG timed out")
        .expect("stream host closed before sending PONG");
        if frame.0 == InnerFrameType::Pong {
            assert_eq!(frame.1, 55u64.to_be_bytes().to_vec());
            break;
        }
    }
}
