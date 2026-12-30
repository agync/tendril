//! `stream/v1` sessions without a pump: the frames are written by hand.

use tendril_core::roster::RefusalPolicy;
use tendril_core::stream::{ByteStream, ByteStreamConfig, ResetCode, StreamFrame};
use tendril_core::wire::InnerFrameType;

use std::pin::pin;

use super::links::{Driver, StateHost, revocation};
use super::*;

const STREAM: &[&str] = &["stream/v1"];
const OPEN: StreamFrame<'_> = StreamFrame::Open { window: 65_536 };

/// One end of a session, with the roster its process holds.
struct End {
    session: Session,
    access: RosterAccess,
}

/// Runs `$body` with the shared state of either wire.
macro_rules! with_end {
    ($end:expr, |$shared:ident| $body:expr) => {
        match &$end.session {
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

mod pump;

impl End {
    fn new(driver: Result<Driver, RuntimeError>, access: &RosterAccess) -> Self {
        let driver = driver.unwrap_or_else(|err| panic!("no session: {err}"));
        Self {
            session: driver.into_session(),
            access: access.clone(),
        }
    }

    async fn write(&self, payload: &[u8]) -> Result<(), RuntimeError> {
        let roster = self.access.roster();
        with_end!(self, |shared| shared
            .write_stream_frame(payload, roster)
            .await)
    }

    async fn frame(&self, frame: StreamFrame<'_>) -> Result<(), RuntimeError> {
        self.write(&encoded(frame)).await
    }

    async fn next(&self) -> String {
        let next = self.session.next(self.access.roster());
        show(&timeout(WAIT, next).await.expect("an event or the end"))
    }

    /// Every event up to the end, and why the stream is over.
    async fn rest(&self) -> (Vec<String>, &'static str) {
        let mut got = Vec::new();
        loop {
            let next = self.next().await;
            if next == "end" || next.starts_with("error") {
                return (got, self.cause());
            }
            got.push(next);
        }
    }

    /// What opening the stream would give now.
    fn cause(&self) -> &'static str {
        let mut stream = ByteStream::new(ByteStreamConfig::default()).unwrap();
        with_end!(self, |shared| lock(&shared.core).attach_stream(&mut stream))
            .map_or_else(|err| err.code(), |()| "open")
    }
}

fn encoded(frame: StreamFrame<'_>) -> Vec<u8> {
    let mut payload = Vec::new();
    frame.encode_into(&mut payload);
    payload
}

/// The host's end and the client's end of a stream session.
async fn meet(wire: Wire, host: &StateHost, client: &RosterAccess) -> (End, End) {
    let (accepted, dialed) = host.meet(wire, client, STREAM).await;
    let (accepted, dialed) = (End::new(accepted, &host.access), End::new(dialed, client));
    assert!(accepted.session.is_stream() && dialed.session.is_stream());
    (accepted, dialed)
}

async fn pair(wire: Wire) -> (End, End) {
    let (host, client) = StateHost::new(wire);
    meet(wire, &host, &client).await
}

/// Returns once the peer of `end` has handled what `end` sent.
async fn settled(end: &End, peer: &End) {
    end.session.ping(7).await.unwrap();
    tokio::select! {
        biased;
        event = peer.next() => panic!("the peer got {event}"),
        pong = end.next() => assert_eq!(pong, "pong 7"),
    }
}

#[tokio::test]
async fn frames_before_the_open_are_held_or_a_violation() {
    let bytes = encoded(StreamFrame::Bytes(b"x"));
    let busy = encoded(StreamFrame::Reset(ResetCode::Busy));
    for wire in WIRES {
        for (payloads, cause, violation) in [
            (vec![encoded(OPEN)], "open", false),
            (vec![busy.clone()], "stream_busy", false),
            (vec![encoded(OPEN), busy.clone()], "stream_busy", false),
            (vec![bytes.clone()], "stream_protocol", true),
            (vec![encoded(OPEN), encoded(OPEN)], "stream_protocol", true),
            (vec![b"{\"app\":1}".to_vec()], "stream_protocol", true),
        ] {
            let (host, client) = pair(wire).await;
            for payload in &payloads {
                client.write(payload).await.unwrap();
            }
            if violation {
                let (host, (events, _)) = tokio::join!(host.rest(), client.rest());
                assert_eq!(host, (vec![], cause), "{wire:?} {payloads:02x?}");
                assert!(
                    matches!(&events[..], [close] if close.starts_with("closed 1002 ")),
                    "{wire:?} {payloads:02x?}: {events:?}"
                );
            } else {
                settled(&client, &host).await;
                assert_eq!(host.cause(), cause, "{wire:?} {payloads:02x?}");
            }
        }
    }
}

/// The poll of a session that is not split sends the recorded CLOSE too.
#[tokio::test]
async fn a_violation_ends_a_session_that_is_not_split() {
    for wire in WIRES {
        let (host, client) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client, STREAM).await;
        let mut accepted = accepted.unwrap_or_else(|err| panic!("{err}"));
        let client = End::new(dialed, &client);
        client.frame(StreamFrame::Fin).await.unwrap();
        let mut roster = lock(host.access.roster()).clone();
        let next = timeout(WAIT, accepted.next(&mut roster)).await.unwrap();
        assert_eq!(show(&next), "end", "{wire:?}");
        let (events, _) = client.rest().await;
        assert!(
            events[0].starts_with("closed 1002 "),
            "{wire:?}: {events:?}"
        );
    }
}

/// The handshake can bring a violation with it, and the peer then waits.
#[tokio::test]
async fn a_close_recorded_before_the_first_poll_goes_out() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        with_end!(host, |shared| lock(&shared.core).request_close(
            StreamClose {
                code: 1002,
                reason: "early",
            }
        ));
        let (ended, (events, _)) = tokio::join!(host.rest(), client.rest());
        assert_eq!(ended.0, Vec::<String>::new(), "{wire:?}");
        assert_eq!(events, ["closed 1002 early"], "{wire:?}");
    }
}

/// The Wire v1 arm is the core's and is tested there.
#[tokio::test]
async fn a_path_upgrade_on_a_stream_session_closes_1002() {
    let offer = br#"{"type":"offer","upgrade_id":1,"protocol":"webrtc/v1","sdp":"v=0"}"#;
    let (host, client) = pair(Wire::V2).await;
    let Session::V2(session) = &client.session else {
        unreachable!()
    };
    session
        .shared
        .write(
            || Ok(()),
            |core, now_ms| core.seal_any_for_test(InnerFrameType::PathUpgrade, offer, now_ms),
        )
        .await
        .unwrap();
    assert_eq!(host.rest().await, (vec![], "stream_protocol"));
    let (events, cause) = client.rest().await;
    assert!(events[0].starts_with("closed 1002 "), "{events:?}");
    assert_eq!(cause, "stream_protocol");
}

#[tokio::test]
async fn messages_are_refused_before_they_are_sealed() {
    for wire in WIRES {
        let (host, client) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client, STREAM).await;
        let mut accepted = accepted.unwrap_or_else(|err| panic!("{err}"));
        let refused = accepted.send(b"text").await.unwrap_err();
        assert_eq!(refused.code(), "stream_session", "{wire:?}");

        let (host, client) = (
            End::new(Ok(accepted), &host.access),
            End::new(dialed, &client),
        );
        let refused = client.session.send(b"text").await.unwrap_err();
        assert_eq!(refused.code(), "stream_session", "{wire:?}");
        let authority = || panic!("nothing is written that needs an authority");
        let refused = match &client.session {
            Session::V1(s) => s.send_data_authorized(b"text", authority).await,
            Session::V2(s) => s.send_data_authorized(b"text", authority).await,
        };
        assert_eq!(refused.unwrap_err().code(), "stream_session", "{wire:?}");
        settled(&client, &host).await;
        settled(&host, &client).await;
    }
}

/// What the peer sent, and why the stream is then over, on the accepting and the dialing side.
#[tokio::test]
async fn each_end_from_the_peer_has_its_cause() {
    let unknown = [&encoded(StreamFrame::Reset(ResetCode::Busy))[..1], &[0, 9]].concat();
    let resets = [
        (
            encoded(StreamFrame::Reset(ResetCode::Cancelled)),
            "stream_reset",
        ),
        (
            encoded(StreamFrame::Reset(ResetCode::CapabilityDenied)),
            "stream_denied",
        ),
        (
            encoded(StreamFrame::Reset(ResetCode::Internal)),
            "stream_reset",
        ),
        (encoded(StreamFrame::Reset(ResetCode::Busy)), "stream_busy"),
        (unknown, "stream_reset"),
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
    for wire in WIRES {
        for to_host in [true, false] {
            let case = format!("{wire:?} to_host={to_host}");
            let ends = || async {
                let (host, client) = pair(wire).await;
                if to_host {
                    (client, host)
                } else {
                    (host, client)
                }
            };
            for (payload, cause) in &resets {
                let (from, to) = ends().await;
                from.write(payload).await.unwrap();
                // The first cause stays, whatever the CLOSE says.
                from.session.send_close(1002, "").await.unwrap();
                assert_eq!(to.rest().await.1, *cause, "{case} {payload:02x?}");
            }
            for (code, accepting, dialing) in closes {
                let (from, to) = ends().await;
                from.session.send_close(code, "").await.unwrap();
                let cause = if to_host { accepting } else { dialing };
                let want = (vec![format!("closed {code} ")], cause);
                assert_eq!(to.rest().await, want, "{case} CLOSE {code}");
                assert_eq!(from.cause(), "stream_closed", "{case} CLOSE {code}");
            }
            for cut_record in [false, true] {
                let (from, to) = ends().await;
                if cut_record {
                    with_end!(from, |shared| shared.writer.lock().await)
                        .send_chunk(&[0, 0, 0, 99, 1, 2, 3])
                        .await
                        .unwrap();
                }
                drop(from);
                assert_eq!(to.rest().await.1, "stream_reset", "{case} {cut_record}");
            }
        }
    }
}

#[tokio::test]
async fn a_stream_frame_with_a_pending_close_does_not_deliver_or_change_the_error() {
    for wire in WIRES {
        let (host, client) = pair(wire).await;
        client.frame(OPEN).await.unwrap();
        client.session.ping(7).await.unwrap();
        // Drive reads directly so a concurrent roster change cannot trigger check_peer first.
        macro_rules! feed_late {
            ($session:expr) => {{
                let shared = &$session.shared;
                let read = &mut *$session.reader.lock().await;
                let ctx = PollContext {
                    activity: &IdleActivity::new(None),
                    ingest: &IngestSlot::default(),
                    store: None,
                    #[cfg(feature = "webrtc")]
                    webrtc: &Mutex::new(None),
                };
                while let Some(input) = shared.next_input(read, None).unwrap() {
                    shared.feed(read, &ctx, input, now(), host.access.roster());
                }
                {
                    let deadline = tokio::time::Instant::now() + WAIT;
                    let mut pong = pin!(client.next());
                    loop {
                        tokio::select! {
                            biased;
                            got = &mut pong => {
                                assert_eq!(got, "pong 7", "{wire:?}");
                                break;
                            }
                            received = tokio::time::timeout_at(
                                deadline,
                                read.reader.recv_chunk(&mut read.recv_buf),
                            ) => {
                                let received = received.unwrap().unwrap();
                                assert!(received > 0, "{wire:?}: unexpected eof");
                                if let Some(input) =
                                    shared.next_input(read, Some(received)).unwrap()
                                {
                                    shared.feed(read, &ctx, input, now(), host.access.roster());
                                }
                                while let Some(input) = shared.next_input(read, None).unwrap() {
                                    shared.feed(read, &ctx, input, now(), host.access.roster());
                                }
                            }
                        }
                    }
                }
                {
                    let mut core = lock(&shared.core);
                    core.fail_stream(StreamError::PeerRevoked);
                    core.request_close(StreamClose {
                        code: 4001,
                        reason: "",
                    });
                }
                client.frame(StreamFrame::Bytes(b"late")).await.unwrap();
                client.frame(StreamFrame::Fin).await.unwrap();
                let input = loop {
                    if let Some(input) = shared.next_input(read, None).unwrap() {
                        break input;
                    }
                    let received = timeout(WAIT, read.reader.recv_chunk(&mut read.recv_buf))
                        .await
                        .unwrap()
                        .unwrap();
                    if let Some(input) = shared.next_input(read, Some(received)).unwrap() {
                        break input;
                    }
                };
                shared.feed(read, &ctx, input, now(), host.access.roster());
            }};
        }
        match &host.session {
            Session::V1(session) => feed_late!(session),
            Session::V2(session) => feed_late!(session),
        }
        assert!(
            with_end!(host, |shared| lock(&shared.unfed).is_some()),
            "{wire:?}"
        );
        assert_eq!(host.rest().await, (vec![], "peer_revoked"), "{wire:?}");
        let (events, _) = client.rest().await;
        assert_eq!(events, ["closed 4001 "], "{wire:?}");
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revoke {
    Notified,
    Silent,
    NoTtl,
    /// The client revokes its host.
    OfTheHost,
}

impl Revoke {
    fn apply(self, roster: &mut Roster) {
        let (host, client) = identities();
        match self {
            Self::Notified => roster.revoke_peer_at(&client.device_id(), true, now()),
            Self::Silent => roster.revoke_peer_at(&client.device_id(), false, now()),
            Self::NoTtl => {
                roster.set_refusal_policy(RefusalPolicy {
                    revoked_notice_ttl_secs: 0,
                    ..RefusalPolicy::default()
                });
                roster.revoke_peer_at(&client.device_id(), true, now())
            }
            Self::OfTheHost => roster.revoke_peer(host.host_id()),
        }
        .unwrap();
    }

    /// The code on the wire, and the cause the revoked side sees.
    const fn told(self) -> (u16, &'static str) {
        match self {
            Self::Notified => (4001, "refused_revoked"),
            Self::Silent | Self::NoTtl => (1000, "stream_reset"),
            Self::OfTheHost => (1008, "stream_denied"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum While {
    Idle,
    Sending,
    Receiving,
}

/// `4001` goes out only beside a live refusal notice, and from the host only.
#[tokio::test]
async fn a_revoke_ends_the_stream_with_its_close_code() {
    for wire in WIRES {
        for revoke in [
            Revoke::Notified,
            Revoke::Silent,
            Revoke::NoTtl,
            Revoke::OfTheHost,
        ] {
            for when in [While::Idle, While::Sending, While::Receiving] {
                let case = format!("{wire:?} {revoke:?} {when:?}");
                let (host, client) = pair(wire).await;
                let (local, peer) = if revoke == Revoke::OfTheHost {
                    (client, host)
                } else {
                    (host, client)
                };
                let ended = match when {
                    While::Idle => {
                        let mut rest = pin!(local.rest());
                        assert!(rest.as_mut().now_or_never().is_none(), "{case}: parked");
                        local
                            .access
                            .update(|roster| {
                                revoke.apply(roster);
                                Ok(())
                            })
                            .unwrap();
                        rest.await
                    }
                    While::Sending => {
                        revoke.apply(&mut lock(local.access.roster()));
                        let err = local.frame(OPEN).await.unwrap_err();
                        assert_eq!(err.code(), "peer_revoked", "{case}");
                        local.rest().await
                    }
                    While::Receiving => {
                        let mut rest = pin!(local.rest());
                        assert!(rest.as_mut().now_or_never().is_none(), "{case}: parked");
                        // This change comes without the signal.
                        revoke.apply(&mut lock(local.access.roster()));
                        peer.frame(OPEN).await.unwrap();
                        rest.await
                    }
                };
                assert_eq!(ended, (vec![], "peer_revoked"), "{case}");
                let (code, cause) = revoke.told();
                let want = (vec![format!("closed {code} ")], cause);
                assert_eq!(peer.rest().await, want, "{case}");
            }
        }
    }
}

/// What looks the peer up besides a stream frame and the roster signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    Rekey,
    Revocation,
    Tick,
}

/// Every way to find a revoke of this side's own roster sends the one CLOSE with its code. The
/// received list revokes nobody; it only makes this side look the peer up.
#[tokio::test]
async fn a_revoke_found_by_another_frame_or_a_tick_sends_the_close() {
    for wire in WIRES {
        for revoke in [Revoke::Notified, Revoke::OfTheHost] {
            for found in [Found::Rekey, Found::Revocation, Found::Tick] {
                for split in [true, false] {
                    let case = format!("{wire:?} {revoke:?} {found:?} split={split}");
                    let (host, client) = StateHost::new(wire);
                    let (accepted, dialed) = host.meet(wire, &client, STREAM).await;
                    let ((local, access), (peer, peers)) = if revoke == Revoke::OfTheHost {
                        ((dialed, &client), (accepted, &host.access))
                    } else {
                        ((accepted, &host.access), (dialed, &client))
                    };
                    let peer = End::new(peer, peers);
                    let send = async || match found {
                        Found::Rekey => peer.session.rekey().await.unwrap(),
                        Found::Revocation => {
                            peer.session.revoke(&revocation(1, &[])).await.unwrap();
                        }
                        Found::Tick => {}
                    };
                    if split {
                        let local = End::new(local, access);
                        let mut rest = pin!(local.rest());
                        assert!(rest.as_mut().now_or_never().is_none(), "{case}: parked");
                        revoke.apply(&mut lock(access.roster()));
                        send().await;
                        if found == Found::Tick {
                            let ticked = local.session.tick(now(), access.roster()).await;
                            assert_eq!(ticked.unwrap_err().code(), "peer_revoked", "{case}");
                        }
                        assert_eq!(rest.await, (vec![], "peer_revoked"), "{case}");
                    } else {
                        let mut local = local.unwrap_or_else(|err| panic!("{case}: {err}"));
                        let mut roster = lock(access.roster()).clone();
                        revoke.apply(&mut roster);
                        send().await;
                        if found == Found::Tick {
                            let ticked = local.tick(now(), &roster).await;
                            assert_eq!(ticked.unwrap_err().code(), "peer_revoked", "{case}");
                        }
                        let next = timeout(WAIT, local.next(&mut roster)).await.unwrap();
                        assert_eq!(show(&next), "end", "{case}");
                    }
                    let (code, cause) = revoke.told();
                    let (mut events, got) = peer.rest().await;
                    events.retain(|event| !event.starts_with("Rekeyed"));
                    assert_eq!(
                        (events, got),
                        (vec![format!("closed {code} ")], cause),
                        "{case}"
                    );
                }
            }
        }
    }
}

/// A list that revokes the device it is sent to ends the session there at once. No CLOSE leaves,
/// so the host learns only that the path is gone.
#[tokio::test]
async fn a_received_list_that_revokes_this_device_ends_the_session_bare() {
    let client_id = identities().1.device_id();
    for wire in WIRES {
        for opened in [false, true] {
            let case = format!("{wire:?} opened={opened}");
            let (host, client) = pair(wire).await;
            if opened {
                client.frame(OPEN).await.unwrap();
                host.frame(OPEN).await.unwrap();
            }
            let list = revocation(1, &[&client_id]);
            host.session.revoke(&list).await.unwrap();
            let (_, cause) = client.rest().await;
            assert_eq!(cause, "peer_revoked", "{case}");
            assert_eq!(host.rest().await, (vec![], "stream_reset"), "{case}");
        }
    }
}

/// What ends an accepted session while the application keeps its handle, or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Over {
    Dropped,
    ShutDown,
    Closed,
    ClosedByThePeer,
    PathLost,
    Violation,
    Revoked,
    DroppedBeforeTheSplit,
    LostBeforeTheSplit,
    /// The driver is kept and never polled.
    WriteFailedBeforeTheSplit,
}

const EVERY_END: [Over; 10] = [
    Over::Dropped,
    Over::ShutDown,
    Over::Closed,
    Over::ClosedByThePeer,
    Over::PathLost,
    Over::Violation,
    Over::Revoked,
    Over::DroppedBeforeTheSplit,
    Over::LostBeforeTheSplit,
    Over::WriteFailedBeforeTheSplit,
];

#[tokio::test]
async fn a_stream_over_the_limit_is_busy_until_another_ends() {
    for wire in WIRES {
        for over in EVERY_END {
            let case = format!("{wire:?} {over:?}");
            let (mut host, client) = StateHost::new(wire);
            host.state.set_stream_limits(1, 1);
            let gate = Gate::default();
            host.gate = Some(gate.clone());
            let (accepted, dialed) = host.meet(wire, &client, STREAM).await;
            host.gate = None;
            let dialed = End::new(dialed, &client);

            for _ in 0..2 {
                let (refused, busy) = host.meet(wire, &client, STREAM).await;
                let refused = refused.err().expect("over the limit");
                assert_eq!(refused.code(), "capacity_exceeded", "{case}");
                let busy = End::new(busy, &client).rest().await;
                assert_eq!(busy, (vec!["closed 1000 ".to_owned()], "stream_busy"));
            }
            let (message, _dialed) = host.meet(wire, &client, &[]).await;
            assert!(message.is_ok(), "{case}: a message session needs no slot");

            // Kept until the end of the test.
            let mut kept = None;
            let mut unsplit = None;
            let mut roster = lock(host.access.roster()).clone();
            match over {
                Over::DroppedBeforeTheSplit => drop(accepted),
                Over::LostBeforeTheSplit => {
                    drop(dialed);
                    let mut accepted = accepted.unwrap_or_else(|err| panic!("{err}"));
                    let next = timeout(WAIT, accepted.next(&mut roster)).await.unwrap();
                    assert!(!matches!(next, Ok(Some(_))), "{case}: {next:?}");
                    unsplit = Some(accepted);
                }
                Over::WriteFailedBeforeTheSplit => {
                    let mut accepted = accepted.unwrap_or_else(|err| panic!("{err}"));
                    gate.set(Writes::Fail);
                    accepted.ping(1).await.unwrap_err();
                    unsplit = Some(accepted);
                }
                _ => {
                    let accepted = End::new(accepted, &host.access);
                    match over {
                        Over::ShutDown => accepted.session.shutdown(),
                        Over::Closed => accepted.session.send_close(1000, "").await.unwrap(),
                        Over::ClosedByThePeer => {
                            dialed.session.send_close(1000, "").await.unwrap();
                        }
                        Over::PathLost => drop(dialed),
                        Over::Violation => dialed.frame(StreamFrame::Fin).await.unwrap(),
                        Over::Revoked => Revoke::Silent.apply(&mut lock(host.access.roster())),
                        _ => {}
                    }
                    if over != Over::Dropped {
                        accepted.rest().await;
                        kept = Some(accepted);
                    }
                }
            }
            *lock(host.access.roster()) = roster;

            // The transport of a session that ends by itself closes in a task.
            timeout(WAIT, async {
                while host.meet(wire, &client, STREAM).await.0.is_err() {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{case}: the slot is not free again"));
            drop((kept, unsplit));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_accepts_at_once_get_one_slot() {
    for wire in WIRES {
        for _ in 0..10 {
            let (host, client) = StateHost::new(wire);
            host.state.set_stream_limits(8, 1);
            let host = Arc::new(host);
            let meet = || {
                let (host, client) = (Arc::clone(&host), client.clone());
                tokio::spawn(async move { host.meet(wire, &client, STREAM).await })
            };
            // Both dialed ends stay open until both accepts are done.
            let (one, two) = tokio::join!(meet(), meet());
            let ends = [one.unwrap(), two.unwrap()];
            let mut codes = ends
                .each_ref()
                .map(|(accepted, _)| accepted.as_ref().map_or_else(RuntimeError::code, |_| "ok"));
            codes.sort_unstable();
            assert_eq!(codes, ["capacity_exceeded", "ok"], "{wire:?}");
        }
    }
}

/// Without the roster no frame is sealed, so there is nothing to wait for.
#[tokio::test]
async fn a_refusal_without_a_roster_does_not_linger() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open_or_create(dir.path()).unwrap();
    std::fs::write(dir.path().join("roster.json"), "no roster").unwrap();
    let (host, client) = StateHost::new(Wire::V2);
    let (accepted, dialed) = host.meet(Wire::V2, &client, STREAM).await;
    let Ok(Driver::V2(accepted)) = accepted else {
        panic!("no session")
    };
    let refusal = host.state.refusal_state();
    let refused = accepted
        .refuse_from_store_for_test(&store, refusal.clone())
        .await;
    assert_eq!(refused.code(), "capacity_exceeded");
    assert_eq!(refusal.drains_in_flight(), 0);
    let ended = End::new(dialed, &client).rest().await;
    assert_eq!(ended, (vec![], "stream_reset"));
}
