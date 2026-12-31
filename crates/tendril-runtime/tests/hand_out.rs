//! Data that waits in a session is checked when it is handed to the application. What waits from
//! a peer that the roster no longer admits is dropped, and only that: the events that tell what
//! happened still come out, in their order.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::links::{Driver, Gate, Session, StateHost, Wire, Writes, identities, now};
use tendril_core::error::CoreError;
use tendril_core::roster::Roster;
use tendril_runtime::{
    RosterAccess, RuntimeError, SessionEvent, SessionStream, SessionStreamConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
const LIMIT: Duration = Duration::from_secs(5);
/// Longer than it takes to hand out what waits.
const QUIET: Duration = Duration::from_millis(500);
const BYE: (u16, &str) = (1000, "bye");

/// How the application revokes the peer.
#[derive(Debug, Clone, Copy)]
enum Revoke {
    /// Through the shared handle, as an endpoint does.
    Access,
    /// In the roster it has locked itself.
    Direct,
}

impl Revoke {
    fn client(self, access: &RosterAccess) {
        let id = identities().1.device_id();
        match self {
            Self::Access => access
                .update(|r| Ok(r.revoke_peer_at(&id, true, now())?))
                .unwrap(),
            Self::Direct => access
                .roster()
                .lock()
                .unwrap()
                .revoke_peer_at(&id, true, now())
                .unwrap(),
        }
    }
}

/// The host's end, as one driver or split for concurrent use.
enum End {
    Whole(Driver),
    Split(Session),
}

impl End {
    fn new(driver: Driver, split: bool) -> Self {
        if split {
            Self::Split(driver.into_session())
        } else {
            Self::Whole(driver)
        }
    }

    async fn next(&mut self, roster: &Mutex<Roster>) -> Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::Whole(driver) => driver.next_locked(roster).await,
            Self::Split(session) => session.next(roster).await,
        }
    }
}

/// What the polls returned until the session ended, or until nothing came for a while.
#[derive(Debug, Default)]
struct Polled {
    data: Vec<String>,
    others: Vec<SessionEvent>,
    /// How often a poll said that the peer is revoked.
    revoked: usize,
    ended: bool,
}

async fn poll_all(end: &mut End, roster: &Mutex<Roster>) -> Polled {
    let mut polled = Polled::default();
    while let Ok(result) = timeout(QUIET, end.next(roster)).await {
        match result {
            Ok(Some(SessionEvent::AppData(data))) => {
                polled.data.push(String::from_utf8(data).unwrap());
            }
            Ok(Some(event)) => polled.others.push(event),
            Ok(None) => {
                polled.ended = true;
                break;
            }
            Err(RuntimeError::Core(CoreError::PeerRevoked(_))) => polled.revoked += 1,
            Err(err) => panic!("{err:?} after {polled:?}"),
        }
    }
    polled
}

fn is_bye(event: &SessionEvent) -> bool {
    matches!(event, SessionEvent::Closed { code, reason } if (*code, reason.as_str()) == BYE)
}

/// The client sends five messages, and a CLOSE when `closes`. The application reads the first,
/// revokes the client and polls on.
async fn revoke_after_the_first(wire: Wire, split: bool, how: Revoke, closes: bool) -> Polled {
    let (host, client_access) = StateHost::new(wire);
    let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
    let mut end = End::new(accepted.unwrap(), split);
    let client = dialed.unwrap().into_session();
    for text in ["1", "2", "3", "4", "5"] {
        client.send(text.as_bytes()).await.unwrap();
    }
    if closes {
        client.send_close(BYE.0, BYE.1).await.unwrap();
    }
    // The application is busy meanwhile.
    sleep(Duration::from_millis(100)).await;
    let first = timeout(LIMIT, end.next(host.access.roster())).await;
    let first = first.unwrap().unwrap();
    assert_eq!(first, Some(SessionEvent::AppData(b"1".to_vec())));
    how.client(&host.access);
    poll_all(&mut end, host.access.roster()).await
}

/// A peer that sent and closed is refused like one that is still there.
async fn a_closed_session_drops_what_waits(split: bool, how: Revoke) {
    let polled = revoke_after_the_first(Wire::V1, split, how, true).await;
    assert_eq!(polled.data, [""; 0], "data after the revoke: {polled:?}");
    assert!(
        matches!(polled.others.as_slice(), [close] if is_bye(close)),
        "the close is still told, and nothing else: {polled:?}"
    );
    assert_eq!(polled.revoked, 1, "the reason comes once: {polled:?}");
    assert!(polled.ended, "{polled:?}");
}

#[tokio::test]
async fn a_split_session_the_peer_closed_drops_waiting_data_after_a_revoke() {
    a_closed_session_drops_what_waits(true, Revoke::Access).await;
}

#[tokio::test]
async fn a_split_session_the_peer_closed_drops_waiting_data_after_a_direct_revoke() {
    a_closed_session_drops_what_waits(true, Revoke::Direct).await;
}

#[tokio::test]
async fn a_driver_the_peer_closed_drops_waiting_data_after_a_revoke() {
    a_closed_session_drops_what_waits(false, Revoke::Access).await;
}

#[tokio::test]
async fn a_driver_the_peer_closed_drops_waiting_data_after_a_direct_revoke() {
    a_closed_session_drops_what_waits(false, Revoke::Direct).await;
}

/// Wire v2 opens a frame only when a poll needs it, so the CLOSE is not read any more.
#[tokio::test]
async fn a_wire_v2_session_the_peer_closed_drops_waiting_data_after_a_revoke() {
    for split in [true, false] {
        for how in [Revoke::Access, Revoke::Direct] {
            let polled = revoke_after_the_first(Wire::V2, split, how, true).await;
            let what = format!("split {split}, {how:?}: {polled:?}");
            assert_eq!(polled.data, [""; 0], "{what}");
            assert_eq!(polled.revoked, 1, "{what}");
            assert!(polled.ended, "{what}");
        }
    }
}

#[tokio::test]
async fn an_open_session_drops_waiting_data_after_a_revoke() {
    for (wire, split, how) in [
        (Wire::V1, true, Revoke::Access),
        (Wire::V1, true, Revoke::Direct),
        (Wire::V1, false, Revoke::Access),
        (Wire::V1, false, Revoke::Direct),
        (Wire::V2, true, Revoke::Access),
        (Wire::V2, true, Revoke::Direct),
        (Wire::V2, false, Revoke::Access),
        (Wire::V2, false, Revoke::Direct),
    ] {
        let polled = revoke_after_the_first(wire, split, how, false).await;
        let what = format!("{wire:?}, split {split}, {how:?}: {polled:?}");
        assert_eq!(polled.data, [""; 0], "{what}");
        assert_eq!(polled.revoked, 1, "{what}");
        assert!(polled.ended, "{what}");
    }
}

/// A peer that sent its last messages and left is read to the end.
#[tokio::test]
async fn a_closed_session_hands_out_what_waits_from_a_peer_that_stays_admitted() {
    for wire in WIRES {
        for split in [true, false] {
            let (host, client_access) = StateHost::new(wire);
            let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
            let mut end = End::new(accepted.unwrap(), split);
            let client = dialed.unwrap().into_session();
            for text in ["1", "2", "3"] {
                client.send(text.as_bytes()).await.unwrap();
            }
            client.send_close(BYE.0, BYE.1).await.unwrap();
            sleep(Duration::from_millis(100)).await;
            let polled = poll_all(&mut end, host.access.roster()).await;
            let what = format!("{wire:?}, split {split}: {polled:?}");
            assert_eq!(polled.data, ["1", "2", "3"], "{what}");
            assert!(
                matches!(polled.others.as_slice(), [close] if is_bye(close)),
                "{what}"
            );
            assert_eq!(polled.revoked, 0, "{what}");
            assert!(polled.ended, "{what}");
        }
    }
}

/// An application that names the roster for its sends gets no other answer from its polls.
#[tokio::test]
async fn a_session_that_follows_a_roster_drops_waiting_data_after_a_direct_revoke() {
    for wire in WIRES {
        let (host, client_access) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
        let session = accepted.unwrap().into_session();
        session.follow_roster(&host.access);
        let mut end = End::Split(session);
        let client = dialed.unwrap().into_session();
        for text in ["1", "2", "3"] {
            client.send(text.as_bytes()).await.unwrap();
        }
        sleep(Duration::from_millis(100)).await;
        let first = end.next(host.access.roster()).await.unwrap();
        assert_eq!(first, Some(SessionEvent::AppData(b"1".to_vec())));
        Revoke::Direct.client(&host.access);
        let polled = poll_all(&mut end, host.access.roster()).await;
        assert_eq!(polled.data, [""; 0], "{wire:?}: {polled:?}");
        assert_eq!(polled.revoked, 1, "{wire:?}: {polled:?}");
        assert!(polled.ended, "{wire:?}: {polled:?}");
    }
}

/// It does not matter which side closed first.
#[tokio::test]
async fn a_session_this_side_closed_drops_waiting_data_after_a_revoke() {
    for wire in WIRES {
        for how in [Revoke::Access, Revoke::Direct] {
            let (host, client_access) = StateHost::new(wire);
            let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
            let session = accepted.unwrap().into_session();
            let client = dialed.unwrap().into_session();
            for text in ["1", "2", "3"] {
                client.send(text.as_bytes()).await.unwrap();
            }
            sleep(Duration::from_millis(100)).await;
            let first = session.next(host.access.roster()).await.unwrap();
            assert_eq!(first, Some(SessionEvent::AppData(b"1".to_vec())));
            session.send_close(BYE.0, BYE.1).await.unwrap();
            how.client(&host.access);
            let polled = poll_all(&mut End::Split(session), host.access.roster()).await;
            let what = format!("{wire:?}, {how:?}: {polled:?}");
            assert_eq!(polled.data, [""; 0], "{what}");
            assert!(polled.revoked <= 1, "{what}");
            assert!(polled.ended, "{what}");
        }
    }
}

/// With nothing left to hand out, the end of a closed session stays a plain one.
#[tokio::test]
async fn a_revoke_after_the_last_message_leaves_a_plain_end() {
    for wire in WIRES {
        for split in [true, false] {
            let (host, client_access) = StateHost::new(wire);
            let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
            let mut end = End::new(accepted.unwrap(), split);
            let client = dialed.unwrap().into_session();
            client.send(b"1").await.unwrap();
            client.send_close(BYE.0, BYE.1).await.unwrap();
            sleep(Duration::from_millis(100)).await;
            for _ in 0..2 {
                end.next(host.access.roster()).await.unwrap().unwrap();
            }
            Revoke::Access.client(&host.access);
            let polled = poll_all(&mut end, host.access.roster()).await;
            let what = format!("{wire:?}, split {split}: {polled:?}");
            assert!(
                polled.others.is_empty() && polled.revoked == 0 && polled.ended,
                "{what}"
            );
        }
    }
}

async fn open_stream(end: Driver, access: &RosterAccess) -> SessionStream {
    let config = SessionStreamConfig::new();
    match end.into_session() {
        Session::V1(session) => session.open_stream(access.clone(), config).await,
        Session::V2(session) => session.open_stream(access.clone(), config).await,
    }
    .unwrap()
}

/// The runtime of the test has one thread, so no task of the stream runs between the revoke and
/// the read.
#[tokio::test]
async fn a_stream_gives_no_byte_after_a_revoke() {
    for wire in WIRES {
        for how in [Revoke::Access, Revoke::Direct] {
            for finished in [false, true] {
                let what = format!("{wire:?}, {how:?}, finished {finished}");
                let (host, client_access) = StateHost::new(wire);
                let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
                let (mut stream, mut client) = tokio::join!(
                    open_stream(accepted.unwrap(), &host.access),
                    open_stream(dialed.unwrap(), &client_access)
                );
                client.write_all(&[7; 1000]).await.unwrap();
                if finished {
                    client.shutdown().await.unwrap();
                }
                sleep(Duration::from_millis(100)).await;
                let mut first = [0; 1];
                stream.read_exact(&mut first).await.unwrap();
                how.client(&host.access);
                let mut rest = [0; 2000];
                let read = timeout(LIMIT, stream.read(&mut rest)).await.unwrap();
                let err = read.expect_err(&what);
                assert!(err.to_string().contains("revoked"), "{what}: {err}");
                let again = timeout(LIMIT, stream.read(&mut rest)).await.unwrap();
                assert!(again.is_err(), "{what}: {again:?}");
            }
        }
    }
}

/// The application revokes the peer in a copy of the roster and puts that in place later.
#[tokio::test]
async fn a_stream_gives_no_byte_once_a_roster_without_the_peer_is_in_place() {
    for wire in WIRES {
        for finished in [false, true] {
            let what = format!("{wire:?}, finished {finished}");
            let (host, client_access) = StateHost::new(wire);
            let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
            let (mut stream, mut client) = tokio::join!(
                open_stream(accepted.unwrap(), &host.access),
                open_stream(dialed.unwrap(), &client_access)
            );
            client.write_all(&[7; 1000]).await.unwrap();
            if finished {
                client.shutdown().await.unwrap();
            }
            sleep(Duration::from_millis(100)).await;
            let mut next = host.access.roster().lock().unwrap().clone();
            next.revoke_peer_at(&identities().1.device_id(), true, now())
                .unwrap();
            let mut first = [0; 1];
            stream.read_exact(&mut first).await.unwrap();
            *host.access.roster().lock().unwrap() = next;
            let mut rest = [0; 2000];
            let read = timeout(LIMIT, stream.read(&mut rest)).await.unwrap();
            let err = read.expect_err(&what);
            assert!(err.to_string().contains("revoked"), "{what}: {err}");
        }
    }
}

/// A change about somebody else is no reason to lose a byte.
#[tokio::test]
async fn a_stream_of_a_peer_that_stays_admitted_is_read_to_the_end() {
    for wire in WIRES {
        let (host, client_access) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
        let (mut stream, mut client) = tokio::join!(
            open_stream(accepted.unwrap(), &host.access),
            open_stream(dialed.unwrap(), &client_access)
        );
        client.write_all(&[7; 1000]).await.unwrap();
        client.shutdown().await.unwrap();
        sleep(Duration::from_millis(100)).await;
        let mut got = Vec::new();
        while got.len() < 1000 {
            // Borrowed for a change, so the numbers of the roster move.
            let _ =
                host.access
                    .roster()
                    .lock()
                    .unwrap()
                    .revoke_peer_at("somebody-else", true, now());
            host.access.update(|_| Ok(())).unwrap();
            let mut part = [0; 300];
            let n = timeout(LIMIT, stream.read(&mut part)).await.unwrap();
            got.extend_from_slice(&part[..n.unwrap()]);
        }
        let mut rest = [0; 1];
        let end = timeout(LIMIT, stream.read(&mut rest)).await.unwrap();
        assert_eq!((got.len(), end.unwrap()), (1000, 0), "{wire:?}");
    }
}

async fn open_stream_on(
    session: &Session,
    access: &RosterAccess,
    config: SessionStreamConfig,
) -> SessionStream {
    match session {
        Session::V1(s) => s.open_stream(access.clone(), config).await,
        Session::V2(s) => s.open_stream(access.clone(), config).await,
    }
    .unwrap()
}

fn mint_client_grant(
    host: &StateHost,
    caps: &[&str],
    nonce: [u8; 16],
) -> tendril_core::grants::Grant {
    let (host_id, client_id) = identities();
    host.access
        .roster()
        .lock()
        .unwrap()
        .mint_grant(
            &host_id,
            &client_id.device_id(),
            caps.iter().map(|c| (*c).to_owned()).collect(),
            now(),
            now() + 600,
            nonce,
        )
        .unwrap()
}

#[tokio::test]
async fn a_stream_gives_no_byte_after_deliver_grant_narrows_it() {
    let (host_id, _) = identities();
    let mut failures = Vec::new();
    for wire in WIRES {
        let (host, client_access) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
        let host_session = accepted.unwrap().into_session();
        let client_session = dialed.unwrap().into_session();
        host_session
            .grant(
                &host.access,
                &host_id,
                &["files.read:/x", "files.write:/x"],
                600,
            )
            .await
            .unwrap();
        let (mut at_host, mut at_client) = tokio::join!(
            open_stream_on(
                &host_session,
                &host.access,
                SessionStreamConfig::new().required_cap("files.write:/x")
            ),
            open_stream_on(&client_session, &client_access, SessionStreamConfig::new())
        );
        at_client.write_all(&[7; 1000]).await.unwrap();
        let narrower = mint_client_grant(&host, &["files.read:/x"], [0x22; 16]);
        let mut first = [0u8; 1];
        timeout(LIMIT, at_host.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        host_session
            .deliver_grant(&narrower, host.access.roster())
            .await
            .unwrap();
        let mut rest = [0u8; 2000];
        let read = timeout(LIMIT, at_host.read(&mut rest)).await.unwrap();
        if read.is_ok() {
            failures.push(format!(
                "{wire:?}: read after deliver_grant returned {read:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test]
async fn a_stream_gives_no_byte_after_session_grant_narrows_it() {
    let (host_id, client_id) = identities();
    let mut failures = Vec::new();
    for wire in WIRES {
        let (mut host, client_access) = StateHost::new(wire);
        let gate = Gate::default();
        host.gate = Some(gate.clone());
        let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
        let host_session = Arc::new(accepted.unwrap().into_session());
        let client_session = dialed.unwrap().into_session();
        host_session
            .grant(
                &host.access,
                &host_id,
                &["files.read:/x", "files.write:/x"],
                600,
            )
            .await
            .unwrap();
        let (mut at_host, mut at_client) = tokio::join!(
            open_stream_on(
                &host_session,
                &host.access,
                SessionStreamConfig::new().required_cap("files.write:/x")
            ),
            open_stream_on(&client_session, &client_access, SessionStreamConfig::new())
        );
        at_client.write_all(&[7; 1000]).await.unwrap();
        let mut first = [0u8; 1];
        timeout(LIMIT, at_host.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();

        gate.set(Writes::Hold);
        let held = tokio::spawn({
            let s = Arc::clone(&host_session);
            async move { s.ping(7).await }
        });
        gate.held().await;

        let grants_before = host
            .access
            .roster()
            .lock()
            .unwrap()
            .get(&client_id.device_id())
            .map_or(0, |e| e.grants.len());
        let granted = tokio::spawn({
            let s = Arc::clone(&host_session);
            let a = host.access.clone();
            let id = host_id.clone();
            async move { s.grant(&a, &id, &["files.read:/x"], 600).await }
        });
        timeout(LIMIT, async {
            while host
                .access
                .roster()
                .lock()
                .unwrap()
                .get(&client_id.device_id())
                .is_none_or(|e| e.grants.len() <= grants_before)
            {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        timeout(LIMIT, at_host.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();

        gate.set(Writes::Pass);
        timeout(LIMIT, held).await.unwrap().unwrap().unwrap();
        timeout(LIMIT, granted).await.unwrap().unwrap().unwrap();

        let mut rest = [0u8; 2000];
        let read = timeout(LIMIT, at_host.read(&mut rest)).await.unwrap();
        if read.is_ok() {
            failures.push(format!(
                "{wire:?}: read after session.grant returned {read:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test]
async fn a_stream_loses_no_byte_on_an_equal_or_wider_new_grant() {
    let (host_id, _) = identities();
    let mut failures = Vec::new();
    for wire in WIRES {
        let (host, client_access) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
        let host_session = accepted.unwrap().into_session();
        let client_session = dialed.unwrap().into_session();
        host_session
            .grant(
                &host.access,
                &host_id,
                &["files.read:/x", "files.write:/x"],
                600,
            )
            .await
            .unwrap();
        let (mut at_host, mut at_client) = tokio::join!(
            open_stream_on(
                &host_session,
                &host.access,
                SessionStreamConfig::new().required_cap("files.write:/x")
            ),
            open_stream_on(&client_session, &client_access, SessionStreamConfig::new())
        );
        at_client.write_all(&[7; 1000]).await.unwrap();
        at_client.shutdown().await.unwrap();
        let equal = mint_client_grant(&host, &["files.read:/x", "files.write:/x"], [0x31; 16]);
        let wider = mint_client_grant(
            &host,
            &["files.read:/x", "files.write:/x", "files.admin:/x"],
            [0x32; 16],
        );
        let mut got = Vec::new();
        let mut first = [0u8; 1];
        timeout(LIMIT, at_host.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        got.extend_from_slice(&first);
        host_session
            .deliver_grant(&equal, host.access.roster())
            .await
            .unwrap();
        let mut mid = [0u8; 300];
        timeout(LIMIT, at_host.read_exact(&mut mid))
            .await
            .unwrap()
            .unwrap();
        got.extend_from_slice(&mid);
        host_session
            .deliver_grant(&wider, host.access.roster())
            .await
            .unwrap();
        let mut tail = Vec::new();
        let read = timeout(LIMIT, at_host.read_to_end(&mut tail))
            .await
            .unwrap();
        match read {
            Ok(_) => {
                got.extend_from_slice(&tail);
                if got.len() != 1000 || !got.iter().all(|&b| b == 7) {
                    failures.push(format!("{wire:?}: got len={}", got.len()));
                }
            }
            Err(err) => failures.push(format!("{wire:?}: read_to_end failed: {err}")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test]
async fn a_stream_without_a_required_cap_loses_no_byte_when_grant_narrows() {
    let (host_id, _) = identities();
    let mut failures = Vec::new();
    for wire in WIRES {
        let (host, client_access) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
        let host_session = accepted.unwrap().into_session();
        let client_session = dialed.unwrap().into_session();
        host_session
            .grant(
                &host.access,
                &host_id,
                &["files.read:/x", "files.write:/x"],
                600,
            )
            .await
            .unwrap();
        let (mut at_host, mut at_client) = tokio::join!(
            open_stream_on(&host_session, &host.access, SessionStreamConfig::new()),
            open_stream_on(&client_session, &client_access, SessionStreamConfig::new())
        );
        at_client.write_all(&[9; 1000]).await.unwrap();
        at_client.shutdown().await.unwrap();
        let narrower = mint_client_grant(&host, &["files.read:/x"], [0x41; 16]);
        let mut got = Vec::new();
        let mut first = [0u8; 1];
        timeout(LIMIT, at_host.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        got.extend_from_slice(&first);
        host_session
            .deliver_grant(&narrower, host.access.roster())
            .await
            .unwrap();
        let mut tail = Vec::new();
        let read = timeout(LIMIT, at_host.read_to_end(&mut tail))
            .await
            .unwrap();
        match read {
            Ok(_) => {
                got.extend_from_slice(&tail);
                if got.len() != 1000 || !got.iter().all(|&b| b == 9) {
                    failures.push(format!("{wire:?}: got len={}", got.len()));
                }
            }
            Err(err) => failures.push(format!("{wire:?}: read_to_end failed: {err}")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test]
async fn a_waiting_stream_read_fails_when_the_grant_becomes_narrower() {
    let (host_id, _) = identities();
    let mut failures = Vec::new();
    for wire in WIRES {
        let (host, client_access) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
        let host_session = accepted.unwrap().into_session();
        let client_session = dialed.unwrap().into_session();
        host_session
            .grant(
                &host.access,
                &host_id,
                &["files.read:/x", "files.write:/x"],
                600,
            )
            .await
            .unwrap();
        let (mut at_host, mut at_client) = tokio::join!(
            open_stream_on(
                &host_session,
                &host.access,
                SessionStreamConfig::new().required_cap("files.write:/x")
            ),
            open_stream_on(&client_session, &client_access, SessionStreamConfig::new())
        );
        at_client.write_all(&[5]).await.unwrap();
        let mut first = [0u8; 1];
        timeout(LIMIT, at_host.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        let reading = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            at_host.read(&mut buf).await
        });
        sleep(Duration::from_millis(50)).await;
        assert!(!reading.is_finished(), "{wire:?}: read finished early");
        let narrower = mint_client_grant(&host, &["files.read:/x"], [0x51; 16]);
        host_session
            .deliver_grant(&narrower, host.access.roster())
            .await
            .unwrap();
        let result = timeout(Duration::from_millis(500), reading).await;
        match result {
            Ok(Ok(Err(_))) => {}
            other => failures.push(format!(
                "{wire:?}: waiting read did not fail promptly: {other:?}"
            )),
        }
        drop(at_client);
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test]
async fn a_stream_gives_no_byte_after_an_in_band_grant_narrows_it() {
    let (host_id, _) = identities();
    let mut failures = Vec::new();
    for wire in WIRES {
        let (host, client_access) = StateHost::new(wire);
        let (accepted, dialed) = host.meet(wire, &client_access, &["stream/v1"]).await;
        let host_session = accepted.unwrap().into_session();
        let client_session = dialed.unwrap().into_session();
        host_session
            .grant(
                &host.access,
                &host_id,
                &["files.read:/x", "files.write:/x"],
                600,
            )
            .await
            .unwrap();
        timeout(LIMIT, async {
            loop {
                if matches!(
                    client_session.next(client_access.roster()).await.unwrap(),
                    Some(SessionEvent::GrantUpdated(_))
                ) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        let (mut at_host, mut at_client) = tokio::join!(
            open_stream_on(&host_session, &host.access, SessionStreamConfig::new()),
            open_stream_on(
                &client_session,
                &client_access,
                SessionStreamConfig::new().required_cap("files.write:/x")
            )
        );
        at_host.write_all(&[7; 1000]).await.unwrap();
        let narrower = mint_client_grant(&host, &["files.read:/x"], [0x61; 16]);
        let mut first = [0u8; 1];
        timeout(LIMIT, at_client.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        host_session
            .deliver_grant(&narrower, host.access.roster())
            .await
            .unwrap();
        timeout(LIMIT, async {
            loop {
                if matches!(
                    client_session.next(client_access.roster()).await.unwrap(),
                    Some(SessionEvent::GrantUpdated(_))
                ) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        let mut rest = [0u8; 2000];
        let read = timeout(LIMIT, at_client.read(&mut rest)).await.unwrap();
        if read.is_ok() {
            failures.push(format!(
                "{wire:?}: read after in-band grant returned {read:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
