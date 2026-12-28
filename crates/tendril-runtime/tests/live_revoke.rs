//! An open message session carries nothing more once the roster no longer admits its peer. The
//! peer gets one CLOSE that says no more than a refused dial would.

mod common;

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::links::{
    AFTER_THE_GRANT, Driver, Gate, Session, StateHost, Wire, Writes, accept_tendril, dial_asking,
    direct_pair, grant, identities, now, rosters,
};
use tendril_core::crypto::{StaticKeypair, device_id};
use tendril_core::error::CoreError;
use tendril_core::group_v2::{GroupSeqV2, group_id_from_genesis_hash};
use tendril_core::policy::ProviderId;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::v2::{PaddingPolicy, V2GroupMsg1Candidate};
use tendril_runtime::{
    PathReader, PathStream, PathWriter, RosterAccess, RuntimeError, SessionEvent, V2GroupV2Init,
    V2ResponderState, V2SessionDriver,
};
use tokio::time::{sleep, timeout};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
/// The signal of a change reaches a parked poll well within this.
const SOON: Duration = Duration::from_secs(1);
const LIMIT: Duration = Duration::from_secs(10);

struct Link {
    wire: Wire,
    host_access: RosterAccess,
    client_access: RosterAccess,
    host: Arc<Session>,
    client: Arc<Session>,
}

impl Link {
    async fn open(wire: Wire) -> Self {
        let (host, client_access) = StateHost::new(wire);
        Self::through(wire, &host, client_access).await
    }

    async fn through(wire: Wire, host: &StateHost, client_access: RosterAccess) -> Self {
        let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
        Self {
            wire,
            host_access: host.access.clone(),
            client_access,
            host: Arc::new(accepted.unwrap().into_session()),
            client: Arc::new(dialed.unwrap().into_session()),
        }
    }

    /// Both directions still carry data.
    async fn carries_data(&self, what: &str) {
        for (from, to, access) in [
            (&self.host, &self.client, &self.client_access),
            (&self.client, &self.host, &self.host_access),
        ] {
            from.send(what.as_bytes()).await.unwrap();
            loop {
                let event = timeout(LIMIT, to.next(access.roster())).await;
                match event.unwrap_or_else(|_| panic!("{:?}: {what}", self.wire)) {
                    Ok(Some(SessionEvent::AppData(data))) => {
                        assert_eq!(data, what.as_bytes());
                        break;
                    }
                    Ok(Some(_)) => {}
                    other => panic!("{:?}: {what}: {other:?}", self.wire),
                }
            }
        }
    }
}

fn client_id() -> String {
    identities().1.device_id()
}

fn revoke(access: &RosterAccess, id: &str, notify: bool) {
    access
        .update(|r| Ok(r.revoke_peer_at(id, notify, now())?))
        .unwrap();
}

/// Writes the state of an entry, as a roster another process stored can hold it.
fn set_state(roster: &mut Roster, id: &str, state: &str) {
    let mut json = serde_json::to_value(&*roster).unwrap();
    json["entries"][id]["state"] = serde_json::json!(state);
    *roster = serde_json::from_value(json).unwrap();
}

/// Reads until the session is over. No data may come. Returns the CLOSE that arrived.
async fn read_close(session: &Session, access: &RosterAccess, what: &str) -> Option<(u16, String)> {
    let mut close = None;
    let read = async {
        loop {
            match session.next(access.roster()).await {
                Ok(Some(SessionEvent::AppData(data))) => panic!("{what}: got {data:?}"),
                Ok(Some(SessionEvent::Closed { code, reason })) => {
                    assert!(close.is_none(), "{what}: a second close");
                    close = Some((code, reason));
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return,
            }
        }
    };
    timeout(LIMIT, read)
        .await
        .unwrap_or_else(|_| panic!("{what}: the session stays up"));
    close
}

fn is_revoked<T>(result: &Result<T, RuntimeError>) -> bool {
    matches!(result, Err(RuntimeError::Core(CoreError::PeerRevoked(_))))
}

/// The local side learns once why the session ended, then sees a plain end.
async fn ends_with(
    session: &Session,
    access: &RosterAccess,
    expected: fn(&RuntimeError) -> bool,
    what: &str,
) {
    let end = timeout(SOON, session.next(access.roster())).await;
    let end = end.unwrap_or_else(|_| panic!("{what}: the poll stays parked"));
    assert!(end.as_ref().is_err_and(expected), "{what}: {end:?}");
    let after = timeout(SOON, session.next(access.roster())).await.unwrap();
    assert!(matches!(after, Ok(None)), "{what}: {after:?}");
    assert!(session.send(b"after").await.is_err(), "{what}");
}

fn host_without_refusals(wire: Wire) -> (StateHost, RosterAccess) {
    let (mut host, client_access) = StateHost::new(wire);
    host.refuses = false;
    (host, client_access)
}

#[tokio::test]
async fn a_revoke_ends_an_idle_session_with_the_code_of_a_refused_dial() {
    for wire in WIRES {
        for (notify, refuses, code) in
            [(true, true, 4001), (false, true, 1000), (true, false, 1000)]
        {
            let what = format!("{wire:?}, notice {notify}, refusals {refuses}");
            let (host, client_access) = if refuses {
                StateHost::new(wire)
            } else {
                host_without_refusals(wire)
            };
            let link = Link::through(wire, &host, client_access).await;
            let poll = {
                let (session, access) = (Arc::clone(&link.host), link.host_access.clone());
                let what = what.clone();
                tokio::spawn(async move {
                    let revoked = |err: &RuntimeError| {
                        matches!(err, RuntimeError::Core(CoreError::PeerRevoked(_)))
                    };
                    let end = timeout(LIMIT, session.next(access.roster())).await.unwrap();
                    assert!(end.as_ref().is_err_and(revoked), "{what}: {end:?}");
                    let after = session.next(access.roster()).await;
                    assert!(matches!(after, Ok(None)), "{what}: {after:?}");
                })
            };
            sleep(Duration::from_millis(50)).await;
            revoke(&link.host_access, &client_id(), notify);
            timeout(SOON, poll).await.expect(&what).unwrap();
            assert!(link.host.send(b"late").await.is_err(), "{what}");
            let close = read_close(&link.client, &link.client_access, &what).await;
            assert_eq!(close, Some((code, String::new())), "{what}");
        }
    }
}

#[tokio::test]
async fn a_client_that_no_longer_admits_its_host_ends_the_session() {
    type Change = fn(&mut Roster, &str);
    type Expected = fn(&RuntimeError) -> bool;
    let changes: [(&str, Change, Expected); 3] = [
        (
            "revoked",
            |r, id| r.revoke_peer(id).unwrap(),
            |err| matches!(err, RuntimeError::Core(CoreError::PeerRevoked(_))),
        ),
        (
            "removed",
            |r, _| r.retain_active(|_, _| false),
            |err| matches!(err, RuntimeError::Core(CoreError::PeerNotFound(_))),
        ),
        (
            "pending",
            |r, id| set_state(r, id, "pending"),
            |err| matches!(err, RuntimeError::Core(CoreError::PeerPending(_))),
        ),
    ];
    for wire in WIRES {
        for (name, change, expected) in changes {
            let what = format!("{wire:?}, {name}");
            let link = Link::open(wire).await;
            link.carries_data("before").await;
            let host_id = identities().0.host_id().to_owned();
            link.client_access
                .update(|r| {
                    change(r, &host_id);
                    Ok(())
                })
                .unwrap();
            ends_with(&link.client, &link.client_access, expected, &what).await;
            let close = read_close(&link.host, &link.host_access, &what).await;
            assert_eq!(close, Some((1008, String::new())), "{what}");
        }
    }
}

#[tokio::test]
async fn a_host_that_only_sends_is_stopped_at_its_next_send() {
    for wire in WIRES {
        let what = format!("{wire:?}");
        let link = Link::open(wire).await;
        link.host.follow_roster(&link.host_access);
        link.host.send(b"before").await.unwrap();
        link.client.receive(link.client_access.roster(), 6).await;

        revoke(&link.host_access, &client_id(), true);
        let refused = timeout(SOON, link.host.send(b"after")).await.unwrap();
        assert!(is_revoked(&refused), "{what}: {refused:?}");
        assert!(link.host.send(b"again").await.is_err(), "{what}");
        let close = read_close(&link.client, &link.client_access, &what).await;
        assert_eq!(close, Some((4001, String::new())), "{what}");
    }
}

/// A second roster handle with a copy of its own, as an endpoint can dial with.
#[tokio::test]
async fn a_send_follows_the_roster_that_was_named_last() {
    for wire in WIRES {
        let link = Link::open(wire).await;
        let copy = link.host_access.roster().lock().unwrap().clone();
        let copy = RosterAccess::new(None, Arc::new(std::sync::Mutex::new(copy)));
        link.host.follow_roster(&copy);
        link.host.send(b"before").await.unwrap();
        revoke(&link.host_access, &client_id(), true);
        link.host.send(b"the copy admits it").await.unwrap();

        // No roster changes between this call and the send.
        link.host.follow_roster(&link.host_access);
        let refused = timeout(SOON, link.host.send(b"after")).await.unwrap();
        assert!(is_revoked(&refused), "{wire:?}: {refused:?}");
    }
}

#[tokio::test]
async fn data_that_waits_for_a_poll_is_dropped_by_a_revoke() {
    for wire in WIRES {
        let what = format!("{wire:?}");
        let link = Link::open(wire).await;
        for _ in 0..8 {
            link.client.send(b"x").await.unwrap();
        }
        sleep(Duration::from_millis(50)).await;
        link.host.receive(link.host_access.roster(), 1).await;
        revoke(&link.host_access, &client_id(), true);
        let revoked =
            |err: &RuntimeError| matches!(err, RuntimeError::Core(CoreError::PeerRevoked(_)));
        ends_with(&link.host, &link.host_access, revoked, &what).await;
    }
}

/// How a session learns of the revoke before its next poll.
#[derive(Debug, Clone, Copy)]
enum FoundBy {
    Send,
    Tick,
}

/// Data that waits when a send or a tick finds the revoke is not handed out by a later poll. The
/// other events are, in their order, and the reason comes once.
#[tokio::test]
async fn a_send_or_a_tick_that_finds_a_revoke_withholds_waiting_data() {
    for wire in WIRES {
        for split in [true, false] {
            for found_by in [FoundBy::Send, FoundBy::Tick] {
                let what = format!("{wire:?}, split {split}, {found_by:?}");
                let (host, client_access) = StateHost::new(wire);
                let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
                let (mut accepted, client) = (accepted.unwrap(), dialed.unwrap().into_session());
                accepted.set_route_ingest(&host.access);
                // One read takes them all, so all but the first wait in the session.
                for data in [b"1", b"2", b"3"] {
                    client.send(data).await.unwrap();
                }
                let mut unsigned = grant();
                unsigned.nonce.push('x');
                client.send_grant(&unsigned).await.unwrap();
                client.send(b"4").await.unwrap();
                sleep(Duration::from_millis(50)).await;

                let mut events = Vec::new();
                let mut errors = 0;
                if split {
                    let session = accepted.into_session();
                    let first = session.next(host.access.roster()).await.unwrap();
                    assert_eq!(first, Some(SessionEvent::AppData(b"1".to_vec())), "{what}");
                    revoke(&host.access, &client_id(), true);
                    let found = match found_by {
                        FoundBy::Send => session.send(b"late").await,
                        FoundBy::Tick => session.tick(now(), host.access.roster()).await,
                    };
                    assert!(is_revoked(&found), "{what}: {found:?}");
                    loop {
                        let polled = timeout(LIMIT, session.next(host.access.roster())).await;
                        match polled.unwrap() {
                            Ok(Some(event)) => events.push(event),
                            Ok(None) => break,
                            end => errors += usize::from(is_revoked(&end)),
                        }
                    }
                } else {
                    let first = accepted.next_locked(host.access.roster()).await.unwrap();
                    assert_eq!(first, Some(SessionEvent::AppData(b"1".to_vec())), "{what}");
                    revoke(&host.access, &client_id(), true);
                    let roster = host.access.roster().lock().unwrap().clone();
                    let found = match found_by {
                        FoundBy::Send => accepted.send(b"late").await,
                        FoundBy::Tick => accepted.tick(now(), &roster).await,
                    };
                    assert!(is_revoked(&found), "{what}: {found:?}");
                    loop {
                        let polled = accepted.next_locked(host.access.roster());
                        match timeout(LIMIT, polled).await.unwrap() {
                            Ok(Some(event)) => events.push(event),
                            Ok(None) => break,
                            end => errors += usize::from(is_revoked(&end)),
                        }
                    }
                }
                // Wire v2 opens the next frame only when a poll needs it, so none waits there.
                let rejected = |e: &SessionEvent| matches!(e, SessionEvent::GrantRejected { .. });
                let waiting = usize::from(wire == Wire::V1);
                assert_eq!(events.len(), waiting, "{what}: {events:?}");
                assert!(events.iter().all(rejected), "{what}: {events:?}");
                // A tick has returned the reason itself.
                let reasons = usize::from(matches!(found_by, FoundBy::Send));
                assert_eq!(errors, reasons, "{what}");
                let close = read_close(&client, &client_access, &what).await;
                assert_eq!(close, Some((4001, String::new())), "{what}");
            }
        }
    }
}

#[tokio::test]
async fn a_send_that_waits_behind_another_is_refused_after_a_revoke() {
    for wire in WIRES {
        let what = format!("{wire:?}");
        let gate = Gate::default();
        let (mut host, client_access) = StateHost::new(wire);
        host.gate = Some(gate.clone());
        let link = Link::through(wire, &host, client_access).await;
        link.host.follow_roster(&link.host_access);
        gate.set(Writes::Hold);
        let send = |data: &'static [u8]| {
            let session = Arc::clone(&link.host);
            tokio::spawn(async move { session.send(data).await })
        };
        let first = send(b"sealed");
        gate.held().await;
        let second = send(b"waits");
        sleep(Duration::from_millis(50)).await;
        revoke(&link.host_access, &client_id(), false);
        gate.set(Writes::Pass);

        timeout(LIMIT, first).await.unwrap().unwrap().unwrap();
        let refused = timeout(LIMIT, second).await.unwrap().unwrap();
        assert!(is_revoked(&refused), "{what}: {refused:?}");
        link.client.receive(link.client_access.roster(), 6).await;
        let close = read_close(&link.client, &link.client_access, &what).await;
        assert_eq!(close, Some((1000, String::new())), "{what}");
    }
}

#[tokio::test]
async fn one_revoked_entry_of_a_key_ends_the_session_in_any_order() {
    let key = *identities().1.static_key().public_bytes();
    for wire in WIRES {
        for other in ["!first", "~last"] {
            for revoke_other in [false, true] {
                for read_again in [false, true] {
                    let what = format!("{wire:?}, {other}, {revoke_other}, {read_again}");
                    let link = Link::open(wire).await;
                    link.host_access
                        .update(|r| {
                            r.insert_pinned_host(other.into(), "o".into(), key, None, 0, vec![])?;
                            Ok(())
                        })
                        .unwrap();
                    link.carries_data("both active").await;
                    let revoked = if revoke_other { other } else { &client_id() };
                    link.host_access
                        .update(|r| {
                            // Only this entry, as an older roster can hold it.
                            set_state(r, revoked, "revoked");
                            if read_again {
                                *r = serde_json::from_value(serde_json::to_value(&*r).unwrap())
                                    .unwrap();
                            }
                            Ok(())
                        })
                        .unwrap();
                    let cut = |err: &RuntimeError| {
                        matches!(err, RuntimeError::Core(CoreError::PeerRevoked(_)))
                    };
                    ends_with(&link.host, &link.host_access, cut, &what).await;
                }
            }
        }
    }
}

/// An app may change the roster through its own lock, or poll with another roster. No signal
/// tells the session, so the next frame does.
#[tokio::test]
async fn a_roster_changed_without_a_signal_counts_at_the_next_frame() {
    for wire in WIRES {
        for swapped in [false, true] {
            let what = format!("{wire:?}, swapped {swapped}");
            let link = Link::open(wire).await;
            link.carries_data("before").await;
            let access = if swapped {
                let mut other = link.host_access.roster().lock().unwrap().clone();
                other.revoke_peer(&client_id()).unwrap();
                RosterAccess::memory(other)
            } else {
                let mut roster = link.host_access.roster().lock().unwrap();
                roster.revoke_peer(&client_id()).unwrap();
                link.host_access.clone()
            };
            link.client.send(b"after").await.unwrap();
            let cut =
                |err: &RuntimeError| matches!(err, RuntimeError::Core(CoreError::PeerRevoked(_)));
            ends_with(&link.host, &access, cut, &what).await;
            let close = read_close(&link.client, &link.client_access, &what).await;
            assert_eq!(close, Some((1000, String::new())), "{what}");
        }
    }
}

#[tokio::test]
async fn a_tick_tells_the_peer_as_well() {
    for wire in WIRES {
        for split in [true, false] {
            let what = format!("{wire:?}, split {split}");
            let (host, client_access) = StateHost::new(wire);
            let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
            let (mut accepted, client) = (accepted.unwrap(), dialed.unwrap().into_session());
            let refused = if split {
                let session = accepted.into_session();
                revoke(&host.access, &client_id(), true);
                session.tick(now(), host.access.roster()).await
            } else {
                revoke(&host.access, &client_id(), true);
                let roster = host.access.roster().lock().unwrap().clone();
                accepted.tick(now(), &roster).await
            };
            assert!(is_revoked(&refused), "{what}: {refused:?}");
            let close = read_close(&client, &client_access, &what).await;
            assert_eq!(close, Some((4001, String::new())), "{what}");
        }
    }
}

#[tokio::test]
async fn a_driver_that_is_not_split_stops_too() {
    for wire in WIRES {
        let what = format!("{wire:?}");
        let open = || async {
            let (host, client_access) = StateHost::new(wire);
            let (accepted, dialed) = host.meet(wire, &client_access, &[]).await;
            (host, client_access, accepted.unwrap(), dialed.unwrap())
        };

        // Parked in a poll with a shared roster.
        let (host, client_access, mut accepted, client) = open().await;
        let access = host.access.clone();
        let poll = tokio::spawn(async move { accepted.next_locked(access.roster()).await });
        sleep(Duration::from_millis(50)).await;
        revoke(&host.access, &client_id(), true);
        let end = timeout(SOON, poll).await.expect(&what).unwrap();
        assert!(is_revoked(&end), "{what}: {end:?}");
        let close = read_close(&client.into_session(), &client_access, &what).await;
        assert_eq!(close, Some((4001, String::new())), "{what}");

        // Data that has arrived, read with a borrowed roster.
        let (host, client_access, mut accepted, mut client) = open().await;
        for _ in 0..4 {
            client.send(b"x").await.unwrap();
        }
        sleep(Duration::from_millis(50)).await;
        let mut roster = host.access.roster().lock().unwrap().clone();
        let first = accepted.next(&mut roster).await.unwrap();
        assert_eq!(first, Some(SessionEvent::AppData(b"x".to_vec())), "{what}");
        roster.revoke_peer(&client_id()).unwrap();
        let end = accepted.next(&mut roster).await;
        assert!(is_revoked(&end), "{what}: {end:?}");
        let end = accepted.next(&mut roster).await;
        assert!(matches!(end, Ok(None)), "{what}: {end:?}");
        let close = read_close(&client.into_session(), &client_access, &what).await;
        assert_eq!(close, Some((1000, String::new())), "{what}");

        // A client that follows its roster refuses to send.
        let (host, client_access, accepted, mut client) = open().await;
        client.set_route_ingest(&client_access);
        client.send(b"before").await.unwrap();
        revoke(&client_access, identities().0.host_id(), false);
        let refused = client.send(b"after").await;
        assert!(is_revoked(&refused), "{what}: {refused:?}");
        let session = accepted.into_session();
        session.receive(host.access.roster(), 6).await;
        let close = read_close(&session, &host.access, &what).await;
        assert_eq!(close, Some((1008, String::new())), "{what}");
    }
}

#[tokio::test]
async fn what_does_not_change_who_is_admitted_leaves_the_session_alone() {
    for wire in WIRES {
        let (host, client_access) = StateHost::new(wire);
        let (accepted, dialed) = host
            .meet_with_grant(wire, &client_access, &[], Some(&grant()))
            .await;
        let link = Link {
            wire,
            host_access: host.access.clone(),
            client_access,
            host: Arc::new(accepted.unwrap().into_session()),
            client: Arc::new(dialed.unwrap().into_session()),
        };
        link.host.follow_roster(&link.host_access);
        link.client.follow_roster(&link.client_access);
        link.carries_data("start").await;
        let revision = || link.host_access.roster().lock().unwrap().revision();
        let before = revision();

        link.host
            .tick(AFTER_THE_GRANT, link.host_access.roster())
            .await
            .unwrap();
        link.carries_data("the grant has expired").await;
        let host_id = identities().0;
        link.host_access
            .update(|r| {
                let caps = vec!["files.read".to_owned()];
                Ok(r.mint_grant(&host_id, &client_id(), caps, now(), now() + 60, [7; 16])?)
            })
            .unwrap();
        link.carries_data("a grant was minted").await;
        link.host_access
            .update(|r| {
                r.update_relay_hints(&client_id(), vec!["direct:127.0.0.1:9".into()])?;
                Ok(())
            })
            .unwrap();
        link.carries_data("a route has changed").await;
        assert_eq!(
            revision(),
            before,
            "{wire:?}: none is a reason to look again"
        );

        let other = *StaticKeypair::from_scalar([0x55; 32]).public_bytes();
        link.host_access
            .update(|r| {
                r.record_pending_pair(other, None, "o".into(), "cli".into(), "1".into())?;
                r.confirm_peer(&device_id(&other), Some("1"))?;
                Ok(())
            })
            .unwrap();
        link.carries_data("another device has paired").await;
        revoke(&link.host_access, &device_id(&other), true);
        assert_ne!(revision(), before);
        link.carries_data("another device is revoked").await;
    }
}

#[tokio::test]
async fn a_grant_from_a_peer_that_is_no_longer_admitted_is_not_taken() {
    for wire in WIRES {
        for from_host in [true, false] {
            let what = format!("{wire:?}, from the host {from_host}");
            let link = Link::open(wire).await;
            link.carries_data("before").await;
            let (from, to, access, id) = if from_host {
                let id = identities().0.host_id().to_owned();
                (&link.host, &link.client, &link.client_access, id)
            } else {
                (&link.client, &link.host, &link.host_access, client_id())
            };
            // Without a signal, so that the frame itself meets the check.
            access.roster().lock().unwrap().revoke_peer(&id).unwrap();
            from.send_grant(&grant()).await.unwrap();
            let first = timeout(LIMIT, to.next(access.roster())).await.unwrap();
            assert!(is_revoked(&first), "{what}: {first:?}");
            assert!(!to.authorizes("files.read", access.roster()), "{what}");
        }
    }
}

/// The roster need not know a peer that a group secret admitted. It ends the session only when
/// it holds the peer as revoked.
#[tokio::test]
async fn a_peer_admitted_by_a_group_secret_is_cut_only_when_revoked() {
    let (host_id, cli_id) = identities();
    let secret = [0x47; 32];
    let client_access = {
        let mut roster = rosters(&host_id, &cli_id, None).1;
        let secrets = V2PeerSecrets::new(secret, [0x48; 32]);
        roster
            .upgrade_peer_to_v2(host_id.host_id(), secrets)
            .unwrap();
        RosterAccess::memory(roster)
    };
    let host_access = RosterAccess::memory(Roster::new());
    let (mut listener, stream) = direct_pair().await;
    let state = V2ResponderState::new();
    let accept = async {
        V2SessionDriver::accept_locked_with_group_v2(
            accept_tendril(&mut listener).await,
            &host_id,
            host_access.roster(),
            now(),
            &state,
            None,
            None,
            Duration::from_secs(5),
            None,
            vec![V2GroupMsg1Candidate::from_secret(secret, None)],
        )
        .await
    };
    let group = GroupSeqV2 {
        group_id: group_id_from_genesis_hash(&[0x49; 32]),
        seq: 1,
        root_epoch: 1,
        crl_epoch: None,
        crl_seq: None,
    };
    let dial = V2SessionDriver::connect_with_group_v2(
        stream,
        &cli_id,
        host_id.host_id(),
        secret,
        PaddingPolicy::v2_default(),
        client_access.roster(),
        V2GroupV2Init::group(group, None),
        now(),
    );
    let (accepted, dialed) = tokio::join!(accept, dial);
    let accepted = accepted.unwrap();
    assert!(accepted.matched_via_group_v2());
    let link = Link {
        wire: Wire::V2,
        host_access,
        client_access,
        host: Arc::new(Driver::V2(Box::new(accepted)).into_session()),
        client: Arc::new(Driver::V2(Box::new(dialed.unwrap())).into_session()),
    };
    link.carries_data("not in the roster").await;
    link.host_access
        .update(|r| {
            *r = rosters(&host_id, &cli_id, None).0;
            Ok(())
        })
        .unwrap();
    link.carries_data("in the roster").await;
    revoke(&link.host_access, &client_id(), false);
    let revoked = |err: &RuntimeError| matches!(err, RuntimeError::Core(CoreError::PeerRevoked(_)));
    ends_with(&link.host, &link.host_access, revoked, "revoked").await;
    let close = read_close(&link.client, &link.client_access, "revoked").await;
    assert_eq!(close, Some((1000, String::new())));
}

/// Counts what the host writes.
struct Tap<T: ?Sized> {
    written: Arc<Mutex<Vec<usize>>>,
    inner: Box<T>,
}

#[async_trait]
impl PathWriter for Tap<dyn PathWriter> {
    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.written.lock().unwrap().push(bytes.len());
        self.inner.send_chunk(bytes).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }
}

#[async_trait]
impl PathStream for Tap<dyn PathStream> {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.inner.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.inner.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    fn peer_authenticated(&mut self) {
        self.inner.peer_authenticated();
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        let (reader, inner) = self.inner.into_split();
        let writer: Box<Tap<dyn PathWriter>> = Box::new(Tap {
            written: self.written,
            inner,
        });
        (reader, writer)
    }
}

/// A revoke puts the same bytes on the wire as a plain close: a silent one, and one on a host
/// that refuses nobody, cannot be told from it at all, and a notice only by its code.
#[tokio::test]
async fn the_peer_sees_no_more_than_a_plain_close() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum End {
        Plain,
        Silent,
        Notice,
        NoticeWithoutRefusals,
    }
    for wire in WIRES {
        let mut seen = Vec::new();
        for end in [
            End::Plain,
            End::Silent,
            End::Notice,
            End::NoticeWithoutRefusals,
        ] {
            let (host, client_access) = if end == End::NoticeWithoutRefusals {
                host_without_refusals(wire)
            } else {
                StateHost::new(wire)
            };
            let written = Arc::default();
            let (mut listener, stream) = direct_pair().await;
            let accept = async {
                let tapped: Box<Tap<dyn PathStream>> = Box::new(Tap {
                    written: Arc::clone(&written),
                    inner: accept_tendril(&mut listener).await,
                });
                host.accept(wire, tapped).await
            };
            let (accepted, client) =
                tokio::join!(accept, dial_asking(wire, stream, &client_access, &[]));
            let session = accepted.unwrap().into_session();
            let client = client.unwrap().into_session();
            session.send(b"before").await.unwrap();
            client.receive(client_access.roster(), 6).await;
            written.lock().unwrap().clear();

            if end == End::Plain {
                session.send_close(1000, "").await.unwrap();
            } else {
                revoke(&host.access, &client_id(), end != End::Silent);
                let polled = timeout(SOON, session.next(host.access.roster())).await;
                assert!(is_revoked(&polled.unwrap()), "{wire:?}, {end:?}");
            }
            let what = format!("{wire:?}, {end:?}");
            let close = read_close(&client, &client_access, &what).await;
            seen.push((close.unwrap(), written.lock().unwrap().clone()));
        }
        let [plain, silent, notice, without] = seen.as_slice() else {
            unreachable!()
        };
        assert_eq!(plain.0, (1000, String::new()), "{wire:?}");
        assert_eq!(silent, plain, "{wire:?}");
        assert_eq!(without, plain, "{wire:?}");
        assert_eq!(notice.0, (4001, String::new()), "{wire:?}");
        assert_eq!(notice.1, plain.1, "{wire:?}: the same sizes");
    }
}

/// Sends and polls run on several threads at both ends while the host revokes the client. Each
/// round must end by itself, once for each side.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_under_traffic_ends_each_side_once() {
    const ROUNDS: usize = 200;
    const SIDE_BY_SIDE: usize = 4;
    let rounds = (0..SIDE_BY_SIDE).map(|lane| {
        tokio::spawn(async move {
            for round in 0..ROUNDS / SIDE_BY_SIDE {
                let wire = WIRES[(lane + round) % 2];
                let what = format!("{wire:?}, lane {lane}, round {round}");
                timeout(LIMIT, revoke_under_traffic(wire, round, &what))
                    .await
                    .unwrap_or_else(|_| panic!("{what}: stuck"));
            }
        })
    });
    for lane in rounds.collect::<Vec<_>>() {
        lane.await.unwrap();
    }
}

async fn revoke_under_traffic(wire: Wire, round: usize, what: &str) {
    let link = Link::open(wire).await;
    link.host.follow_roster(&link.host_access);
    let spawn_senders = |session: &Arc<Session>| {
        for _ in 0..2 {
            let session = Arc::clone(session);
            tokio::spawn(async move { while session.send(&[7; 256]).await.is_ok() {} });
        }
    };
    spawn_senders(&link.host);
    spawn_senders(&link.client);

    let delivered = Arc::new(AtomicUsize::new(0));
    let reasons = Arc::new(AtomicUsize::new(0));
    let polls: Vec<_> = (0..2)
        .map(|_| {
            let (session, access) = (Arc::clone(&link.host), link.host_access.clone());
            let (delivered, reasons) = (Arc::clone(&delivered), Arc::clone(&reasons));
            tokio::spawn(async move {
                loop {
                    match session.next(access.roster()).await {
                        Ok(Some(SessionEvent::AppData(_))) => {
                            delivered.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Some(SessionEvent::Closed { .. })) => panic!("the host got a close"),
                        Ok(Some(_)) => {}
                        Ok(None) => return,
                        Err(RuntimeError::Core(CoreError::PeerRevoked(_))) => {
                            reasons.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => panic!("{err:?}"),
                    }
                }
            })
        })
        .collect();
    let client = {
        let (session, access) = (Arc::clone(&link.client), link.client_access.clone());
        tokio::spawn(async move {
            let mut closes = Vec::new();
            while let Ok(Some(event)) = session.next(access.roster()).await {
                if let SessionEvent::Closed { code, reason } = event {
                    closes.push((code, reason));
                }
            }
            closes
        })
    };
    while delivered.load(Ordering::Relaxed) < 1 + round % 5 {
        tokio::task::yield_now().await;
    }
    revoke(&link.host_access, &client_id(), true);
    for poll in polls {
        poll.await.unwrap();
    }
    assert_eq!(reasons.load(Ordering::Relaxed), 1, "{what}");
    assert_eq!(client.await.unwrap(), [(4001, String::new())], "{what}");
}
