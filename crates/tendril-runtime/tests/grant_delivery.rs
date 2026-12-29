//! A host grants on an open session, and the client keeps the grant and presents it later
//! (`spec/grants-v1.md` Section 6, `spec/conformance.md` Section 5).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::grants::{Grant, sign_crl};
use tendril_core::group::{
    GroupBuildParams, GroupMember, GroupSigner, add_member, create_group, group_id_from_root,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::RoutePolicy;
use tendril_core::roster::{OperatorEndpoint, Roster, V2PeerSecrets};
use tendril_core::session::RekeyDirection;
use tendril_runtime::providers::hints::{HintDialerConfig, HintDialers};
use tendril_runtime::{
    ConnectOpts, DEFAULT_PRE_AUTH_TIMEOUT, DirectDialer, DirectListener, GroupPool,
    GroupPoolConfig, RosterAccess, RuntimeError, SessionDriver, SessionEvent, StateStore,
    V2ResponderState, V2SessionDriver,
};
use tokio::time::{sleep, timeout};

mod common;
use common::links::accept_tendril;
use common::links::{Driver, Gate, Session, Wire, Writes, connect_gated_host, now};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
const WAIT: Duration = Duration::from_secs(10);
/// The longest an event or the end of a session waits for the store of the client.
const STORE_WAIT: Duration = Duration::from_secs(2);
/// The JSON size limit of a delivered grant.
const LARGEST: usize = 32 * 1024;

/// An endpoint with a state directory.
struct Node {
    dir: TempDir,
    identity: EndpointIdentity,
    access: RosterAccess,
}

impl Node {
    fn new(tag: u8) -> Self {
        Self::named(tag, None)
    }

    /// With a host id of its own, when there is one.
    fn named(tag: u8, host_id: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let mut identity = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([tag; 32]),
            SigningKeypair::from_seed([tag.wrapping_add(1); 32]),
        );
        if let Some(host_id) = host_id {
            identity = identity.with_host_id(host_id);
        }
        Self {
            access: RosterAccess::from_store(Arc::new(store))
                .unwrap()
                .with_local_signer(
                    identity.host_id(),
                    identity.signing_key().public_key().clone(),
                ),
            dir,
            identity,
        }
    }

    /// Opens the state directory again, as another process would.
    fn stored(&self) -> Roster {
        StateStore::open_or_create(self.dir.path())
            .unwrap()
            .load_roster()
            .unwrap()
    }

    fn restart(&mut self) {
        let store = StateStore::open_or_create(self.dir.path()).unwrap();
        self.access = RosterAccess::from_store(Arc::new(store)).unwrap();
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    /// The grant this client would present to `host` now.
    fn held_from(&self, host: &Self) -> Option<Grant> {
        self.stored()
            .held_grant(host.identity.host_id(), &self.id(), now())
    }

    /// Every grant stored in the entry of `host`, usable or not.
    fn stored_from(&self, host: &Self) -> Vec<Grant> {
        let stored = self.stored();
        let entry = stored.get(host.identity.host_id());
        entry.map_or_else(Vec::new, |entry| entry.grants.clone())
    }

    fn session_roster(&self) -> &Mutex<Roster> {
        self.access.roster()
    }

    /// Rewrites the stored roster, for states no public call produces.
    fn edit(&self, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut json = serde_json::to_value(self.stored()).unwrap();
        edit(&mut json);
        let store = self.access.store().unwrap();
        store
            .save_roster(&serde_json::from_value(json).unwrap())
            .unwrap();
        self.access.reload().unwrap();
    }
}

/// Holds the roster file lock of a node, as another process can.
struct FileLock {
    release: Option<mpsc::Sender<()>>,
    holder: Option<std::thread::JoinHandle<()>>,
}

impl FileLock {
    fn take(node: &Node) -> Self {
        let store = StateStore::open_or_create(node.dir.path()).unwrap();
        let (locked, is_locked) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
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
            holder: Some(holder),
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        self.release.take();
        if let Some(holder) = self.holder.take() {
            let _ = holder.join();
        }
    }
}

fn secrets() -> V2PeerSecrets {
    V2PeerSecrets::new([0x5A; 32], [0x5B; 32])
}

/// `client` pairs with `host`.
fn pair(host: &Node, client: &Node, wire: Wire) {
    admit(host, client, wire);
    pin(client, host, wire);
}

/// The host side of a pairing.
fn admit(host: &Node, client: &Node, wire: Wire) {
    let client_id = client.id();
    host.access
        .update(|r| {
            r.record_pending_pair(
                *client.identity.static_key().public_bytes(),
                Some(client.identity.signing_key().public_key().clone()),
                "Client".into(),
                "cli".into(),
                "1234".into(),
            )?;
            r.confirm_peer(&client_id, Some("1234"))?;
            if wire == Wire::V2 {
                r.upgrade_peer_to_v2(&client_id, secrets())?;
            }
            Ok(())
        })
        .unwrap();
}

/// The client side of a pairing.
fn pin(client: &Node, host: &Node, wire: Wire) {
    let host_id = host.identity.host_id();
    client
        .access
        .update(|r| {
            r.insert_pinned_host(
                host_id.to_owned(),
                "Host".into(),
                *host.identity.static_key().public_bytes(),
                Some(host.identity.signing_key().public_key().clone()),
                host.identity.rotation_seq(),
                vec![],
            )?;
            if wire == Wire::V2 {
                r.upgrade_peer_to_v2(host_id, secrets())?;
            }
            Ok(())
        })
        .unwrap();
}

fn world(wire: Wire) -> (Node, Node) {
    let (host, client) = (Node::new(0x21), Node::new(0x41));
    pair(&host, &client, wire);
    (host, client)
}

/// Which grant the options of a connect name.
#[derive(Clone, Copy)]
enum Present<'a> {
    /// The default.
    Held,
    Own(&'a Grant),
    SkipHeld,
    OwnSkipHeld(&'a Grant),
}

async fn try_link(
    wire: Wire,
    host: &Node,
    client: &Node,
    host_roster: &Mutex<Roster>,
    present: Present<'_>,
) -> (Result<Session, RuntimeError>, Session) {
    let (accepted, dialed) = handshake(wire, host, client, (host_roster, now()), present).await;
    (accepted.map(Driver::into_session), dialed.into_session())
}

/// `client` connects to `host` over its stored route. The host checks with
/// `host_roster` at the time `host_now`.
async fn handshake(
    wire: Wire,
    host: &Node,
    client: &Node,
    (host_roster, host_now): (&Mutex<Roster>, u64),
    present: Present<'_>,
) -> (Result<Driver, RuntimeError>, Driver) {
    let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let host_id = host.identity.host_id();
    let route = OperatorEndpoint {
        hint: format!("direct:{}", listener.local_addr()),
        relay_key: None,
    };
    client
        .access
        .update(|r| Ok(r.set_routes(host_id, vec![route]).map(drop)?))
        .unwrap();
    let accept = async {
        let stream = accept_tendril(&mut listener).await;
        let limit = DEFAULT_PRE_AUTH_TIMEOUT;
        match wire {
            Wire::V1 => SessionDriver::accept_locked(
                stream,
                &host.identity,
                host_roster,
                host_now,
                None,
                None,
                limit,
            )
            .await
            .map(|d| Driver::V1(Box::new(d))),
            Wire::V2 => V2SessionDriver::accept_locked(
                stream,
                &host.identity,
                host_roster,
                host_now,
                &V2ResponderState::new(),
                None,
                None,
                limit,
            )
            .await
            .map(|d| Driver::V2(Box::new(d))),
        }
    };
    let dial = async {
        let mut opts = ConnectOpts::new(Arc::new(HintDialers::new(HintDialerConfig::default())));
        match present {
            Present::Held => {}
            Present::Own(grant) => opts.grant = Some(grant.clone()),
            Present::SkipHeld => opts.skip_held_grant = true,
            Present::OwnSkipHeld(grant) => {
                opts.grant = Some(grant.clone());
                opts.skip_held_grant = true;
            }
        }
        let me = Arc::new(client.identity.clone());
        match wire {
            Wire::V1 => Driver::V1(Box::new(
                SessionDriver::connect_with_policy_and_store(me, host_id, &client.access, opts)
                    .await
                    .unwrap()
                    .session,
            )),
            Wire::V2 => Driver::V2(Box::new(
                V2SessionDriver::connect_with_policy_and_store(me, host_id, &client.access, opts)
                    .await
                    .unwrap()
                    .session,
            )),
        }
    };
    timeout(WAIT, async { tokio::join!(accept, dial) })
        .await
        .expect("both ends finish")
}

/// The host's and the client's end of a new session.
async fn link(wire: Wire, host: &Node, client: &Node) -> (Session, Session) {
    let (accepted, dialed) =
        try_link(wire, host, client, host.session_roster(), Present::Held).await;
    (accepted.expect("the host accepts"), dialed)
}

async fn next(session: &Session, node: &Node) -> Option<SessionEvent> {
    timeout(WAIT, session.next(node.session_roster()))
        .await
        .expect("an event")
        .expect("no error")
}

/// Reads to the end of a session and returns its events.
async fn read_out(session: &Session, node: &Node) -> Vec<SessionEvent> {
    let mut events = Vec::new();
    loop {
        match timeout(WAIT, session.next(node.session_roster()))
            .await
            .unwrap_or_else(|_| panic!("the session does not end after {events:?}"))
        {
            Ok(Some(event)) => events.push(event),
            Ok(None) | Err(_) => return events,
        }
    }
}

/// `host` grants `caps` on a session of its own and the client stores it.
async fn deliver(wire: Wire, host: &Node, client: &Node, caps: &[&str], ttl: u64) -> Grant {
    let (accepted, dialed) = link(wire, host, client).await;
    let grant = accepted
        .grant(&host.access, &host.identity, caps, ttl)
        .await
        .unwrap();
    assert_eq!(
        next(&dialed, client).await,
        Some(SessionEvent::GrantUpdated(grant.clone()))
    );
    dialed.send_close(1000, "done").await.unwrap();
    grant
}

/// A grant that `issuer` signs for `subject`, outside the rosters of the test.
fn signed(issuer: &EndpointIdentity, subject: &Node, (from, until): (u64, u64)) -> Grant {
    let mut roster = Roster::new();
    roster
        .record_pending_pair(
            *subject.identity.static_key().public_bytes(),
            None,
            "Subject".into(),
            "cli".into(),
            "1234".into(),
        )
        .unwrap();
    roster.confirm_peer(&subject.id(), Some("1234")).unwrap();
    let caps = vec!["foreign.cap".to_owned()];
    roster
        .mint_grant(issuer, &subject.id(), caps, from, until, [0x77; 16])
        .unwrap()
}

/// GRD-01.
#[tokio::test]
async fn a_grant_works_on_the_host_at_once_and_on_the_client_with_its_event() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        assert!(!accepted.authorizes("notes.sync", host.session_roster()));
        let grant = accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        assert!(accepted.authorizes("notes.sync", host.session_roster()));
        assert!(!accepted.authorizes("notes.admin", host.session_roster()));

        assert_eq!(
            next(&dialed, &client).await,
            Some(SessionEvent::GrantUpdated(grant.clone()))
        );
        assert!(dialed.authorizes("notes.sync", client.session_roster()));
        // The event is delivered after the grant is on disk.
        assert_eq!(client.held_from(&host), Some(grant), "{wire:?}");
    }
}

/// GRD-02.
#[tokio::test]
async fn a_client_presents_the_grant_it_kept() {
    for wire in WIRES {
        let (host, mut client) = world(wire);
        let first = deliver(wire, &host, &client, &["notes.sync"], 3600).await;
        client.restart();

        let (accepted, dialed) = link(wire, &host, &client).await;
        assert!(accepted.authorizes("notes.sync", host.session_roster()));
        assert!(dialed.authorizes("notes.sync", client.session_roster()));
        dialed.send_close(1000, "done").await.unwrap();

        // A grant of the application's own wins, and does not replace the one held.
        let own = host
            .access
            .update(|r| {
                Ok(r.mint_grant(
                    &host.identity,
                    &client.id(),
                    vec!["own.cap".into()],
                    now(),
                    now() + 3600,
                    [9; 16],
                )?)
            })
            .unwrap();
        for present in [Present::Own(&own), Present::OwnSkipHeld(&own)] {
            let (accepted, dialed) =
                try_link(wire, &host, &client, host.session_roster(), present).await;
            let accepted = accepted.unwrap();
            assert!(accepted.authorizes("own.cap", host.session_roster()));
            assert!(!accepted.authorizes("notes.sync", host.session_roster()));
            dialed.send_close(1000, "done").await.unwrap();
            assert_eq!(client.held_from(&host).as_ref(), Some(&first), "{wire:?}");
        }
    }
}

/// Why a client does not present the grant it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stale {
    /// Less is left than the margin of a held grant.
    RunsOut,
    HostKeyRotated,
    /// Its nonce is on a list this client holds.
    Revoked,
}

/// GRD-03. What fails the check of the client stays stored until the next delivery.
#[tokio::test]
async fn a_stale_held_grant_is_left_out_and_a_new_one_restores_access() {
    for wire in WIRES {
        for stale in [Stale::RunsOut, Stale::HostKeyRotated, Stale::Revoked] {
            let case = format!("{wire:?} {stale:?}");
            let (mut host, client) = world(wire);
            let ttl = if stale == Stale::RunsOut { 30 } else { 3600 };
            let old = deliver(wire, &host, &client, &["notes.sync"], ttl).await;
            match stale {
                Stale::RunsOut => {}
                Stale::HostKeyRotated => {
                    host.identity
                        .rotate(
                            StaticKeypair::from_scalar([0x31; 32]),
                            SigningKeypair::from_seed([0x32; 32]),
                            now(),
                        )
                        .unwrap();
                }
                Stale::Revoked => {
                    let list = host
                        .access
                        .update(|r| Ok(r.revoke_nonce(&host.identity, &old.nonce, now())?))
                        .unwrap();
                    let lists = [(host.identity.host_id().to_owned(), list)];
                    let merged = client.access.update(|r| Ok(r.merge_crl_evidence(&lists)));
                    assert_eq!(merged.unwrap(), 1);
                }
            }

            let (accepted, dialed) = link(wire, &host, &client).await;
            assert!(
                !accepted.authorizes("notes.sync", host.session_roster()),
                "{case}"
            );
            assert_eq!(client.stored_from(&host), [old], "{case}: deleted");
            let grant = accepted
                .grant(&host.access, &host.identity, &["notes.sync"], 3600)
                .await
                .unwrap();
            assert!(
                accepted.authorizes("notes.sync", host.session_roster()),
                "{case}"
            );
            next(&dialed, &client).await;
            assert_eq!(
                client.stored_from(&host),
                std::slice::from_ref(&grant),
                "{case}"
            );
            assert_eq!(client.held_from(&host), Some(grant), "{case}");
        }
    }
}

/// The reason of a grant that failed its check.
fn rejected(reason: &'static str) -> Option<SessionEvent> {
    Some(SessionEvent::GrantRejected { reason })
}

/// Data arrives in both directions, before any other event.
async fn talk(
    case: &str,
    (accepted, host): (&Session, &Node),
    (dialed, client): (&Session, &Node),
) {
    let expected = Some(SessionEvent::AppData(b"on it goes".to_vec()));
    accepted.send(b"on it goes").await.unwrap();
    assert_eq!(next(dialed, client).await, expected, "{case}: client");
    dialed.send(b"on it goes").await.unwrap();
    assert_eq!(next(accepted, host).await, expected, "{case}: host");
}

/// GRD-07. The client does not know that its grant is revoked, and presents it.
#[tokio::test]
async fn a_held_grant_revoked_only_on_the_host_counts_as_no_grant() {
    for wire in WIRES {
        let case = format!("{wire:?}");
        let (host, client) = world(wire);
        let grant = deliver(wire, &host, &client, &["notes.sync"], 3600).await;
        host.access
            .update(|r| Ok(r.revoke_nonce(&host.identity, &grant.nonce, now())?))
            .unwrap();
        let connect = |present| try_link(wire, &host, &client, host.session_roster(), present);

        let (accepted, dialed) = connect(Present::SkipHeld).await;
        let accepted = accepted.expect("no grant in the hello");
        assert!(!accepted.authorizes("notes.sync", host.session_roster()));
        talk(&case, (&accepted, &host), (&dialed, &client)).await;
        dialed.send_close(1000, "done").await.unwrap();

        let (accepted, dialed) = connect(Present::Held).await;
        let accepted = accepted.expect("a failed grant is no grant");
        assert_eq!(next(&accepted, &host).await, rejected("grant_denied"));
        assert!(!accepted.authorizes("notes.sync", host.session_roster()));
        talk(&case, (&accepted, &host), (&dialed, &client)).await;
        assert_eq!(client.stored_from(&host), [grant], "{case}: deleted");

        let renewed = accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        assert!(accepted.authorizes("notes.sync", host.session_roster()));
        assert_eq!(
            next(&dialed, &client).await,
            Some(SessionEvent::GrantUpdated(renewed.clone()))
        );
        dialed.send_close(1000, "done").await.unwrap();
        assert_eq!(client.stored_from(&host), [renewed], "{case}");
        let (accepted, _dialed) = connect(Present::Held).await;
        assert!(
            accepted
                .unwrap()
                .authorizes("notes.sync", host.session_roster()),
            "{case}"
        );
    }
}

/// Grants that fail, and a host whose clock is behind or ahead of the issuing one.
#[tokio::test]
async fn a_presented_grant_that_fails_opens_the_session_without_it() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let stranger = Node::new(0x51);
        let own = &host.identity;
        let impostor = stranger.identity.clone().with_host_id(own.host_id());
        let valid = (now() - 10, now() + 3600);
        let mut altered = signed(own, &client, valid);
        altered.caps.push("more.cap".into());
        for (what, grant, reason, host_now) in [
            (
                "expired",
                signed(own, &client, (now() - 7200, now() - 3600)),
                "grant_denied",
                now(),
            ),
            (
                "another subject",
                signed(own, &stranger, valid),
                "grant_denied",
                now(),
            ),
            (
                "another issuer",
                signed(&stranger.identity, &client, valid),
                "grant_denied",
                now(),
            ),
            (
                "another key",
                signed(&impostor, &client, valid),
                "invalid_signature",
                now(),
            ),
            ("altered", altered, "invalid_signature", now()),
            (
                "clock behind",
                signed(own, &client, valid),
                "grant_denied",
                now() - 120,
            ),
            (
                "clock ahead",
                signed(own, &client, (now() - 10, now() + 60)),
                "grant_denied",
                now() + 120,
            ),
        ] {
            let case = format!("{wire:?} {what}");
            let (accepted, dialed) = handshake(
                wire,
                &host,
                &client,
                (host.session_roster(), host_now),
                Present::Own(&grant),
            )
            .await;
            let accepted = accepted.unwrap_or_else(|err| panic!("{case}: {err}"));
            assert_eq!(accepted.active_grant(), None, "{case}");
            let (accepted, dialed) = (accepted.into_session(), dialed.into_session());
            for cap in ["foreign.cap", "more.cap", "notes.sync"] {
                assert!(!accepted.authorizes(cap, host.session_roster()), "{case}");
            }
            assert_eq!(next(&accepted, &host).await, rejected(reason), "{case}");
            talk(&case, (&accepted, &host), (&dialed, &client)).await;

            let good = accepted
                .grant(&host.access, own, &["notes.sync"], 3600)
                .await
                .unwrap();
            assert!(
                accepted.authorizes("notes.sync", host.session_roster()),
                "{case}"
            );
            assert_eq!(
                next(&dialed, &client).await,
                Some(SessionEvent::GrantUpdated(good)),
                "{case}"
            );
        }
    }
}

#[tokio::test]
async fn a_failed_grant_sent_to_the_host_leaves_the_earlier_one() {
    for wire in WIRES {
        let case = format!("{wire:?}");
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        let bad = signed(&host.identity, &client, (now() - 7200, now() - 3600));
        for earlier in [false, true] {
            dialed.send_grant(&bad).await.unwrap();
            assert_eq!(next(&accepted, &host).await, rejected("grant_denied"));
            assert!(!accepted.authorizes("foreign.cap", host.session_roster()));
            let kept = accepted.authorizes("notes.sync", host.session_roster());
            assert_eq!(kept, earlier, "{case}");
            talk(&case, (&accepted, &host), (&dialed, &client)).await;
            accepted
                .grant(&host.access, &host.identity, &["notes.sync"], 3600)
                .await
                .unwrap();
            next(&dialed, &client).await;
        }
    }
}

/// GRD-08. Both ends, whose clocks need not agree on when that is.
#[tokio::test]
async fn a_grant_that_expires_on_an_open_session_only_ends_the_grant() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        let grant = accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        next(&dialed, &client).await;
        let later = now() + 7200;
        let ends = [(&accepted, &host), (&dialed, &client)];
        for (session, node) in ends {
            let roster = node.session_roster();
            assert!(!session.authorizes_at(later, "notes.sync", roster));
            // The verdict alone drops nothing.
            assert!(session.authorizes("notes.sync", roster), "{wire:?}");
            for _ in 0..2 {
                session.tick(later, roster).await.unwrap();
            }
            assert_eq!(next(session, node).await, rejected("grant_denied"));
            // Gone for good, also for a clock that is set back.
            assert!(!session.authorizes("notes.sync", roster), "{wire:?}");
            assert!(!session.authorizes("other.cap", roster), "{wire:?}");
        }
        talk(&format!("{wire:?}"), ends[0], ends[1]).await;
        assert_eq!(client.stored_from(&host), [grant], "{wire:?}: deleted");
        accepted
            .grant(&host.access, &host.identity, &["other.cap"], 3600)
            .await
            .unwrap();
        next(&dialed, &client).await;
        for (session, node) in ends {
            assert!(session.authorizes("other.cap", node.session_roster()));
        }
    }
}

/// The drivers that are not split follow the same rules.
#[tokio::test]
async fn a_driver_that_is_not_split_drops_a_failed_grant_too() {
    async fn poll(end: &mut Driver, roster: &mut Roster) -> Option<SessionEvent> {
        let event = timeout(WAIT, end.next(roster)).await;
        event.expect("an event").expect("no error")
    }
    for wire in WIRES {
        let (host, client) = world(wire);
        let (mut hosts, mut clients) = (host.stored(), client.stored());
        let own = &host.identity;
        let good = signed(own, &client, (now() - 10, now() + 3600));
        let bad = signed(own, &client, (now() - 7200, now() - 3600));
        let connect = |grant| {
            let host_view = (host.session_roster(), now());
            handshake(wire, &host, &client, host_view, Present::Own(grant))
        };

        let (accepted, _dialed) = connect(&bad).await;
        let mut accepted = accepted.unwrap();
        assert_eq!(accepted.active_grant(), None, "{wire:?}");
        assert_eq!(
            poll(&mut accepted, &mut hosts).await,
            rejected("grant_denied")
        );

        let (accepted, mut dialed) = connect(&good).await;
        let mut accepted = accepted.unwrap();
        for (end, roster) in [(&mut accepted, &mut hosts), (&mut dialed, &mut clients)] {
            assert_eq!(end.active_grant(), Some(&good), "{wire:?}");
            for _ in 0..2 {
                end.tick(now() + 7200, roster).await.unwrap();
            }
            assert_eq!(end.active_grant(), None, "{wire:?}");
            assert_eq!(poll(end, roster).await, rejected("grant_denied"));
        }
        let expected = Some(SessionEvent::AppData(b"on it goes".to_vec()));
        accepted.send(b"on it goes").await.unwrap();
        assert_eq!(poll(&mut dialed, &mut clients).await, expected);
        dialed.send(b"on it goes").await.unwrap();
        assert_eq!(poll(&mut accepted, &mut hosts).await, expected);
    }
}

/// The checks after a received list and a received REKEY.
#[tokio::test]
async fn a_revoked_grant_ends_with_the_next_list_or_rekey() {
    for wire in WIRES {
        for by_rekey in [false, true] {
            let case = format!("{wire:?} rekey {by_rekey}");
            let (host, client) = world(wire);
            let (accepted, dialed) = link(wire, &host, &client).await;
            let grant = accepted
                .grant(&host.access, &host.identity, &["notes.sync"], 3600)
                .await
                .unwrap();
            next(&dialed, &client).await;
            let list = host
                .access
                .update(|r| Ok(r.revoke_nonce(&host.identity, &grant.nonce, now())?))
                .unwrap();
            let mut events = Vec::new();
            let companion = if by_rekey {
                let lists = [(host.identity.host_id().to_owned(), list)];
                let merged = client.access.update(|r| Ok(r.merge_crl_evidence(&lists)));
                assert_eq!(merged.unwrap(), 1);
                accepted.rekey().await.unwrap();
                SessionEvent::Rekeyed {
                    direction: RekeyDirection::Incoming,
                }
            } else {
                accepted.revoke(&list).await.unwrap();
                SessionEvent::RevocationUpdated {
                    issuer: list.issuer.clone(),
                    seq: list.seq,
                }
            };
            for _ in 0..2 {
                events.push(next(&dialed, &client).await);
            }
            // Two events, one of each; `talk` shows that no other follows.
            for expected in [rejected("grant_denied"), Some(companion)] {
                assert!(events.contains(&expected), "{case}: {events:?}");
            }
            assert!(!dialed.authorizes("notes.sync", client.session_roster()));
            // The sender of a REKEY gets an event of its own.
            if by_rekey {
                assert!(matches!(
                    next(&accepted, &host).await,
                    Some(SessionEvent::Rekeyed { .. })
                ));
            }
            talk(&case, (&accepted, &host), (&dialed, &client)).await;
        }
    }
}

/// A peer that is no longer admitted is closed with the same error, whatever its grant.
#[tokio::test]
async fn a_peer_revoked_while_its_grant_fails_is_still_closed() {
    #[derive(Debug, Clone, Copy)]
    enum Held {
        Nothing,
        Valid,
        Expired,
        Dropped,
    }
    for wire in WIRES {
        for held in [Held::Nothing, Held::Valid, Held::Expired, Held::Dropped] {
            let case = format!("{wire:?} {held:?}");
            let (host, client) = world(wire);
            let (accepted, _dialed) = link(wire, &host, &client).await;
            let roster = host.session_roster();
            if !matches!(held, Held::Nothing) {
                accepted
                    .grant(&host.access, &host.identity, &["notes.sync"], 3600)
                    .await
                    .unwrap();
            }
            if matches!(held, Held::Dropped) {
                accepted.tick(now() + 7200, roster).await.unwrap();
                next(&accepted, &host).await;
            }
            host.access
                .update(|r| Ok(r.revoke_peer(&client.id())?))
                .unwrap();
            let at = match held {
                Held::Expired => now() + 7200,
                _ => now(),
            };
            let ended = accepted.tick(at, roster).await.unwrap_err();
            assert_eq!(ended.code(), "peer_revoked", "{case}");
            assert_eq!(read_out(&accepted, &host).await, [], "{case}");
        }
    }
}

/// A host that the client revoked under another name, by key or by id, and a host whose own list
/// names it. These checks do not need a grant.
#[tokio::test]
async fn a_revoked_host_ends_the_session_with_and_without_a_grant() {
    #[derive(Debug, Clone, Copy)]
    enum How {
        SameKey,
        ListedByAnother,
        ListsItself,
    }
    for wire in WIRES {
        for how in [How::SameKey, How::ListedByAnother, How::ListsItself] {
            for granted in [false, true] {
                let case = format!("{wire:?} {how:?} granted {granted}");
                let (host, client) = world(wire);
                let (accepted, dialed) = link(wire, &host, &client).await;
                if granted {
                    accepted
                        .grant(&host.access, &host.identity, &["notes.sync"], 3600)
                        .await
                        .unwrap();
                    next(&dialed, &client).await;
                }
                let host_id = host.identity.host_id().to_owned();
                let stranger = Node::new(0x51).identity;
                let naming_host = |issuer: &EndpointIdentity| {
                    let mut list = Roster::new()
                        .revoke_nonce(issuer, "unrelated", now())
                        .unwrap()
                        .unsigned();
                    list.revoked_devices.push(host_id.clone());
                    serde_json::to_value(sign_crl(list, issuer.signing_key()).unwrap()).unwrap()
                };
                let (session, node) = match how {
                    How::SameKey => {
                        client.edit(|json| {
                            let mut entry = json["entries"][&host_id].clone();
                            entry["state"] = "revoked".into();
                            json["entries"]["earlier-name"] = entry;
                        });
                        (&dialed, &client)
                    }
                    How::ListedByAnother => {
                        let list = naming_host(&stranger);
                        client.edit(|json| json["crls"][stranger.host_id()] = list);
                        (&dialed, &client)
                    }
                    How::ListsItself => {
                        let list = naming_host(&host.identity);
                        host.edit(|json| json["crls"][&host_id] = list);
                        (&accepted, &host)
                    }
                };
                let ended = session.tick(now(), node.session_roster()).await;
                assert_eq!(ended.expect_err(&case).code(), "peer_revoked", "{case}");
            }
        }
    }
}

/// The write of a second grant is lost after both grants ran out.
#[tokio::test]
async fn an_unsent_grant_does_not_bring_a_dropped_one_back() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, _client) = connect_gated_host(wire, &gate, None).await;
        let identity = common::links::identities().0;
        let access = RosterAccess::memory(host.roster.lock().unwrap().clone());
        let roster = access.roster();
        host.session
            .grant(&access, &identity, &["first.cap"], 3600)
            .await
            .unwrap();
        assert!(host.session.authorizes("first.cap", roster), "{wire:?}");

        gate.set(Writes::Hold);
        let second = host
            .session
            .grant(&access, &identity, &["second.cap"], 3600);
        let drop_both = async {
            gate.held().await;
            host.session.tick(now() + 7200, roster).await.unwrap();
            gate.set(Writes::Fail);
        };
        let (second, ()) = timeout(WAIT, async { tokio::join!(second, drop_both) })
            .await
            .expect("no hang");
        second.unwrap_err();
        for cap in ["first.cap", "second.cap"] {
            assert!(!host.session.authorizes(cap, roster), "{wire:?} {cap}");
        }
    }
}

/// The event is not traffic of the application.
#[tokio::test]
async fn a_dropped_grant_does_not_put_off_the_idle_timeout() {
    const IDLE: Duration = Duration::from_secs(3);
    for wire in WIRES {
        let (host, client) = world(wire);
        let mut own = client.stored();
        let grant = signed(&host.identity, &client, (now() - 10, now() + 3600));
        let host_view = (host.session_roster(), now());
        let (_accepted, dialed) =
            handshake(wire, &host, &client, host_view, Present::Own(&grant)).await;
        // From here only the timers move the clock, however busy the machine is.
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let mut dialed = dialed.with_idle_timeout(IDLE);
        sleep(IDLE / 2).await;
        dialed.tick(now() + 7200, &own).await.unwrap();
        assert_eq!(
            dialed.next(&mut own).await.unwrap(),
            rejected("grant_denied")
        );
        let end = timeout(WAIT, dialed.next(&mut own)).await.unwrap();
        assert_eq!(end.unwrap(), None, "{wire:?}");
        let took = started.elapsed();
        tokio::time::resume();
        assert!(took < IDLE + IDLE / 3, "{wire:?}: {took:?}");
    }
}

/// GRD-05.
#[tokio::test]
async fn a_peer_that_is_not_admitted_gets_no_grant_and_no_frame() {
    #[derive(Debug, Clone, Copy)]
    enum Out {
        Revoked,
        Listed,
        Pending,
        Removed,
    }
    for wire in WIRES {
        for (out, code) in [
            (Out::Revoked, "peer_revoked"),
            (Out::Listed, "peer_revoked"),
            (Out::Pending, "peer_pending"),
            (Out::Removed, "peer_not_found"),
        ] {
            let case = format!("{wire:?} {out:?}");
            let (host, client) = world(wire);
            let (accepted, dialed) = link(wire, &host, &client).await;
            let id = client.id();
            let ready = host
                .access
                .update(|r| {
                    let caps = vec!["notes.sync".into()];
                    Ok(r.mint_grant(&host.identity, &id, caps, now(), now() + 3600, [8; 16])?)
                })
                .unwrap();
            match out {
                Out::Revoked => host.access.update(|r| Ok(r.revoke_peer(&id)?)).unwrap(),
                Out::Listed => {
                    let mut list = host
                        .stored()
                        .revoke_nonce(&host.identity, "unrelated", now())
                        .unwrap()
                        .unsigned();
                    list.revoked_devices.push(id.clone());
                    let list = sign_crl(list, host.identity.signing_key()).unwrap();
                    host.edit(|json| {
                        json["crls"][host.identity.host_id()] =
                            serde_json::to_value(&list).unwrap();
                    });
                }
                Out::Pending => host.edit(|json| {
                    json["entries"][id.as_str()]["state"] = "pending".into();
                }),
                Out::Removed => host.edit(|json| {
                    json["entries"].as_object_mut().unwrap().remove(&id);
                }),
            }
            let before = serde_json::to_value(host.stored()).unwrap();

            let refused = accepted
                .grant(&host.access, &host.identity, &["notes.sync"], 3600)
                .await
                .unwrap_err();
            assert_eq!(refused.code(), code, "{case}");
            // The check of the install is one of its own.
            let refused = accepted
                .deliver_grant(&ready, host.session_roster())
                .await
                .unwrap_err();
            assert_eq!(refused.code(), code, "{case}");
            assert_eq!(serde_json::to_value(host.stored()).unwrap(), before);
            // An old snapshot shows whether a grant was installed all the same.
            let admitted = world(wire).0;
            assert!(!accepted.authorizes("notes.sync", admitted.session_roster()));

            accepted.send(b"still open").await.unwrap();
            assert_eq!(
                next(&dialed, &client).await,
                Some(SessionEvent::AppData(b"still open".to_vec())),
                "{case}: a frame was sent"
            );
        }
    }
}

/// A revocation that lands after the mint and before the install.
#[tokio::test]
async fn a_peer_revoked_while_the_grant_waits_for_the_writer_is_refused() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect_gated_host(wire, &gate, None).await;
        let (identity, client_identity) = common::links::identities();
        let access = RosterAccess::memory(host.roster.lock().unwrap().clone());
        let admitted = Mutex::new(access.roster().lock().unwrap().clone());

        gate.set(Writes::Hold);
        let session = Arc::clone(&host.session);
        let blocked = tokio::spawn(async move { session.send(b"first").await });
        gate.held().await;
        let granted = host.session.grant(&access, &identity, &["late.cap"], 3600);
        tokio::pin!(granted);
        // The mint is done and saved while the writer is busy.
        let minted = async {
            while access
                .roster()
                .lock()
                .unwrap()
                .get(&client_identity.device_id())
                .is_none_or(|entry| entry.grants.is_empty())
            {
                sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::select! {
            _ = &mut granted => panic!("the writer is busy"),
            () = minted => {}
        }
        access
            .update(|r| Ok(r.revoke_peer(&client_identity.device_id())?))
            .unwrap();
        gate.set(Writes::Pass);
        let refused = timeout(WAIT, granted).await.unwrap().unwrap_err();
        assert_eq!(refused.code(), "peer_revoked", "{wire:?}");
        assert!(!host.session.authorizes("late.cap", &admitted), "{wire:?}");

        blocked.await.unwrap().unwrap();
        host.session.send(b"second").await.unwrap();
        for expected in [&b"first"[..], b"second"] {
            assert_eq!(
                client.session.next(&client.roster).await.unwrap(),
                Some(SessionEvent::AppData(expected.to_vec()))
            );
        }
    }
}

#[tokio::test]
async fn a_grant_replaces_one_that_has_lapsed() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 5)
            .await
            .unwrap();
        timeout(WAIT, async {
            while accepted.authorizes("notes.sync", host.session_roster()) {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the grant runs out");
        let renewed = accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        assert!(accepted.authorizes("notes.sync", host.session_roster()));
        // The client ignores the first grant, which has run out by now, and takes the second.
        assert_eq!(
            next(&dialed, &client).await,
            Some(SessionEvent::GrantUpdated(renewed)),
            "{wire:?}"
        );
    }
}

/// GRD-04.
#[tokio::test]
async fn a_client_ignores_a_delivered_grant_that_does_not_verify() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        let good = accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        next(&dialed, &client).await;

        let stranger = Node::new(0x51);
        let own = &host.identity;
        // The host's name with another key.
        let impostor = stranger.identity.clone().with_host_id(own.host_id());
        let valid = (now() - 10, now() + 3600);
        for bad in [
            signed(own, &stranger, valid),
            signed(&stranger.identity, &client, valid),
            signed(&impostor, &client, valid),
            signed(own, &client, (now() - 7200, now() - 3600)),
            signed(own, &client, (now() + 3600, now() + 7200)),
        ] {
            accepted.send_grant(&bad).await.unwrap();
        }
        accepted.send(b"on it goes").await.unwrap();
        assert_eq!(
            next(&dialed, &client).await,
            Some(SessionEvent::AppData(b"on it goes".to_vec())),
            "{wire:?}"
        );
        assert!(dialed.authorizes("notes.sync", client.session_roster()));
        assert!(!dialed.authorizes("foreign.cap", client.session_roster()));
        assert_eq!(client.held_from(&host), Some(good));
    }
}

/// Under default host ids each device is host and client of the other in one roster entry.
#[tokio::test]
async fn held_and_minted_grants_of_a_two_way_pair_leave_each_other_alone() {
    for wire in WIRES {
        let (tower, laptop) = world(wire);
        let minted = laptop
            .access
            .update(|r| {
                Ok(r.mint_grant(
                    &laptop.identity,
                    &tower.id(),
                    vec!["laptop.files".into()],
                    now(),
                    now() + 3600,
                    [7; 16],
                )?)
            })
            .unwrap();

        let held = deliver(wire, &tower, &laptop, &["tower.files"], 3600).await;
        let stored = laptop.stored();
        let grants = &stored.get(&tower.id()).unwrap().grants;
        assert_eq!(grants, &[minted.clone(), held.clone()], "{wire:?}");

        // Granting the other way keeps the held one.
        let (accepted, dialed) = link(wire, &laptop, &tower).await;
        accepted
            .grant(&laptop.access, &laptop.identity, &["laptop.mail"], 3600)
            .await
            .unwrap();
        next(&dialed, &tower).await;
        assert_eq!(laptop.held_from(&tower), Some(held));
        let stored = laptop.stored();
        let grants = &stored.get(&tower.id()).unwrap().grants;
        assert_eq!(grants.len(), 3, "{wire:?}");
        assert!(grants.contains(&minted));
    }
}

#[tokio::test]
async fn only_an_open_host_session_grants() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        let rosters = || (host.stored(), client.stored()).to_json();
        let before = rosters();
        let refused = dialed
            .grant(&client.access, &client.identity, &["notes.sync"], 3600)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "not_ready", "{wire:?}");

        accepted.send_close(1000, "done").await.unwrap();
        for session in [&accepted, &dialed] {
            let _ = read_out(session, &host).await;
        }
        let refused = accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "closed", "{wire:?}");
        // Closed or not, a dialed session never grants.
        let refused = dialed
            .grant(&client.access, &client.identity, &["notes.sync"], 3600)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "not_ready", "{wire:?}");
        assert_eq!(rosters(), before, "{wire:?}: something was minted");
    }
}

trait ToJson {
    fn to_json(&self) -> serde_json::Value;
}

impl ToJson for (Roster, Roster) {
    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value([&self.0, &self.1]).unwrap()
    }
}

/// Bad input mints nothing and leaves the session as it was.
#[tokio::test]
async fn a_bad_capability_or_lifetime_is_refused_before_anything_is_sent() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, _dialed) = link(wire, &host, &client).await;
        for (cap, ttl, code) in [
            ("no spaces", 3600, "invalid_capability"),
            ("notes.sync", 0, "invalid_timestamp"),
        ] {
            let refused = accepted
                .grant(&host.access, &host.identity, &[cap], ttl)
                .await
                .unwrap_err();
            assert_eq!(refused.code(), code, "{wire:?}");
        }
        let stored = host.stored();
        assert!(stored.get(&client.id()).unwrap().grants.is_empty());
    }
}

#[derive(Debug, Clone, Copy)]
enum Loss {
    Fail,
    FailHalf,
    /// The caller drops the call while its frame is half written.
    Dropped,
}

#[tokio::test]
async fn a_grant_that_was_not_sent_leaves_the_earlier_one() {
    for wire in WIRES {
        for earlier in [false, true] {
            for loss in [Loss::Fail, Loss::FailHalf, Loss::Dropped] {
                let case = format!("{wire:?} earlier {earlier} {loss:?}");
                let gate = Gate::default();
                let (host, _client) = connect_gated_host(wire, &gate, None).await;
                let (identity, client_identity) = common::links::identities();
                let access = RosterAccess::memory(host.roster.lock().unwrap().clone());
                if earlier {
                    host.session
                        .grant(&access, &identity, &["first.cap"], 3600)
                        .await
                        .unwrap();
                }
                gate.set(match loss {
                    Loss::Fail => Writes::Fail,
                    Loss::FailHalf => Writes::FailHalf,
                    Loss::Dropped => Writes::HangHalf,
                });
                let second = host
                    .session
                    .grant(&access, &identity, &["second.cap"], 3600);
                if matches!(loss, Loss::Dropped) {
                    let dropped = timeout(Duration::from_millis(500), second).await;
                    assert!(dropped.is_err(), "{case}: it does not hang");
                } else {
                    timeout(WAIT, second).await.expect("no hang").unwrap_err();
                }
                let roster = access.roster();
                assert_eq!(
                    host.session.authorizes("first.cap", roster),
                    earlier,
                    "{case}"
                );
                assert!(!host.session.authorizes("second.cap", roster), "{case}");
                // Minted and saved, but not known to be delivered.
                let grants = roster
                    .lock()
                    .unwrap()
                    .get(&client_identity.device_id())
                    .unwrap()
                    .grants
                    .len();
                assert_eq!(grants, usize::from(earlier) + 1, "{case}");
                // The nonce sequence is broken, so nothing more is sent.
                let after = host.session.grant(&access, &identity, &["third.cap"], 3600);
                assert_eq!(after.await.unwrap_err().code(), "closed", "{case}");
            }
        }
    }
}

/// The newest of many grants is what the next connect presents, also when the application drops
/// its polls and closes right away.
#[tokio::test]
async fn the_newest_of_many_grants_is_kept() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        let send = async {
            let mut last = None;
            for n in 0..50 {
                let cap = format!("cap.n{n}");
                let grant = accepted
                    .grant(&host.access, &host.identity, &[&cap], 3600)
                    .await
                    .unwrap();
                last = Some(grant);
            }
            last
        };
        // The client reads while the host sends: a socket holds only so much unread data.
        let receive = async {
            let mut seen = 0;
            while seen < 50 {
                tokio::select! {
                    biased;
                    event = dialed.next(client.session_roster()) => {
                        assert!(matches!(event, Ok(Some(SessionEvent::GrantUpdated(_)))));
                        seen += 1;
                    }
                    // Every poll that is not ready at once is dropped.
                    () = tokio::task::yield_now() => {}
                }
            }
        };
        let (last, ()) = tokio::join!(send, receive);
        dialed.send_close(1000, "done").await.unwrap();
        assert_eq!(client.held_from(&host), last, "{wire:?}");
    }
}

#[tokio::test]
async fn a_grant_that_cannot_be_stored_still_works_on_the_session() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let earlier = deliver(wire, &host, &client, &["notes.read"], 3600).await;
        let (accepted, dialed) = link(wire, &host, &client).await;
        let elsewhere = tempfile::tempdir().unwrap();
        let moved = elsewhere.path().join("state");
        std::fs::rename(client.dir.path(), &moved).unwrap();
        let grant = accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        assert_eq!(
            next(&dialed, &client).await,
            Some(SessionEvent::GrantUpdated(grant)),
            "{wire:?}"
        );
        assert!(dialed.authorizes("notes.sync", client.session_roster()));
        dialed.send(b"still open").await.unwrap();
        assert_eq!(
            next(&accepted, &host).await,
            Some(SessionEvent::AppData(b"still open".to_vec())),
            "{wire:?}"
        );
        dialed.send_close(1000, "done").await.unwrap();
        // Nothing was written, and the next connect presents what was stored before.
        assert!(
            !client.dir.path().exists(),
            "{wire:?}: a write went through"
        );
        std::fs::rename(&moved, client.dir.path()).unwrap();
        assert_eq!(client.stored_from(&host), [earlier], "{wire:?}");
        let (accepted, _dialed) = link(wire, &host, &client).await;
        assert!(accepted.authorizes("notes.read", host.session_roster()));
        assert!(!accepted.authorizes("notes.sync", host.session_roster()));
    }
}

/// A client session, split or not.
enum Dialed {
    Split(Session),
    Whole(Driver, Box<Roster>),
}

impl Dialed {
    fn new(driver: Driver, split: bool, client: &Node) -> Self {
        if split {
            Self::Split(driver.into_session())
        } else {
            Self::Whole(driver, Box::new(client.stored()))
        }
    }

    async fn next(&mut self, client: &Node) -> Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::Split(session) => session.next(client.session_roster()).await,
            Self::Whole(driver, roster) => driver.next(roster).await,
        }
    }

    async fn send_close(&mut self) -> Result<(), RuntimeError> {
        match self {
            Self::Split(session) => session.send_close(1000, "done").await,
            Self::Whole(driver, _) => driver.send_close(1000, "done").await,
        }
    }
}

/// Another process holds the roster file of the client. The session goes on and ends all the
/// same, and the grant is stored as soon as the file is free.
#[tokio::test]
async fn a_session_ends_while_its_store_is_blocked() {
    async fn scenario(wire: Wire, split: bool, client_ends: bool) {
        let case = format!("{wire:?} split {split} client_ends {client_ends}");
        let (host, client) = world(wire);
        let (accepted, dialed) = handshake(
            wire,
            &host,
            &client,
            (host.session_roster(), now()),
            Present::Held,
        )
        .await;
        let accepted = accepted.unwrap().into_session();
        let mut dialed = Dialed::new(dialed, split, &client);
        let lock = FileLock::take(&client);
        let grant = accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        let event = timeout(WAIT, dialed.next(&client)).await;
        assert_eq!(
            event
                .unwrap_or_else(|_| panic!("{case}: no event"))
                .unwrap(),
            Some(SessionEvent::GrantUpdated(grant.clone())),
            "{case}"
        );
        let ended = async {
            if client_ends {
                return dialed.send_close().await.unwrap();
            }
            accepted.send_close(1000, "done").await.unwrap();
            while let Ok(Some(_)) = dialed.next(&client).await {}
        };
        timeout(WAIT, ended)
            .await
            .unwrap_or_else(|_| panic!("{case}: it does not end"));
        drop(dialed);

        drop(lock);
        timeout(WAIT, async {
            while client.held_from(&host).as_ref() != Some(&grant) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{case}: the grant is lost"));
    }

    let cases = WIRES.into_iter().flat_map(|wire| {
        [false, true].into_iter().flat_map(move |split| {
            [false, true].map(move |client_ends| Box::pin(scenario(wire, split, client_ends)))
        })
    });
    join_all(cases).await;
}

/// A poll that is dropped while the grant is stored does not let the next one report it early.
#[tokio::test]
async fn a_grant_event_waits_for_its_store_across_dropped_polls() {
    for wire in WIRES {
        for split in [false, true] {
            let case = format!("{wire:?} split {split}");
            let (host, client) = world(wire);
            let (accepted, dialed) = handshake(
                wire,
                &host,
                &client,
                (host.session_roster(), now()),
                Present::Held,
            )
            .await;
            let mut dialed = Dialed::new(dialed, split, &client);
            let mut lock = Some(FileLock::take(&client));
            let begun = Instant::now();
            let grant = accepted
                .unwrap()
                .into_session()
                .grant(&host.access, &host.identity, &["notes.sync"], 3600)
                .await
                .unwrap();
            let mut dropped = 0;
            let event = timeout(WAIT, async {
                loop {
                    let poll = timeout(Duration::from_millis(50), dialed.next(&client));
                    match poll.await {
                        Ok(event) => return event.unwrap(),
                        Err(_) => dropped += 1,
                    }
                    if dropped == 5 {
                        lock = None;
                    }
                }
            })
            .await
            .expect("an event");
            assert_eq!(event, Some(SessionEvent::GrantUpdated(grant.clone())));
            // Past the limit the event comes without the store.
            assert!(
                begun.elapsed() >= STORE_WAIT
                    || (lock.is_none() && client.held_from(&host) == Some(grant)),
                "{case}: after {dropped} dropped polls"
            );
        }
    }
}

/// `set_route_ingest` on a session that is split already, after a low-level connect.
#[tokio::test]
async fn a_split_session_keeps_grants_once_it_has_a_store() {
    for wire in WIRES {
        let (host, client) = common::links::connect(wire, None, |listen| listen).await;
        let (identity, me) = common::links::identities();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(StateStore::open_or_create(dir.path()).unwrap());
        store
            .save_roster(&client.roster.lock().unwrap().clone())
            .unwrap();
        let access = RosterAccess::from_store(Arc::clone(&store)).unwrap();
        match &*client.session {
            Session::V1(session) => session.set_route_ingest(access, RoutePolicy::AllSigned),
            Session::V2(session) => session.set_route_ingest(access, RoutePolicy::AllSigned),
        }
        let hosts = RosterAccess::memory(host.roster.lock().unwrap().clone());
        let grant = host
            .session
            .grant(&hosts, &identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        let event = timeout(WAIT, client.session.next(&client.roster)).await;
        assert_eq!(
            event.unwrap().unwrap(),
            Some(SessionEvent::GrantUpdated(grant.clone()))
        );
        let stored = store.load_roster().unwrap();
        let held = stored.held_grant(identity.host_id(), &me.device_id(), now());
        assert_eq!(held, Some(grant), "{wire:?}");
    }
}

/// Laptop and tower know each other only as hosts. The tower can grant to the laptop when the
/// host id of the laptop is its device id, and otherwise once the laptop pairs with it.
#[tokio::test]
async fn a_peer_known_only_as_a_host_gets_a_grant_only_by_its_device_id() {
    for wire in WIRES {
        for label in [None, Some("laptop")] {
            let case = format!("{wire:?} {label:?}");
            let (tower, laptop) = (Node::new(0x21), Node::named(0x41, label));
            pin(&laptop, &tower, wire);
            pin(&tower, &laptop, wire);
            let caps = ["notes.sync"];
            if label.is_some() {
                let (accepted, dialed) = link(wire, &tower, &laptop).await;
                let before = serde_json::to_value(tower.stored()).unwrap();
                let refused = accepted
                    .grant(&tower.access, &tower.identity, &caps, 3600)
                    .await
                    .unwrap_err();
                assert_eq!(refused.code(), "peer_not_found", "{case}");
                assert!(refused.to_string().contains("only as a host"), "{refused}");
                let after = serde_json::to_value(tower.stored()).unwrap();
                assert_eq!(after, before, "{case}: something was minted");
                let ready = tower
                    .stored()
                    .mint_grant(
                        &tower.identity,
                        "laptop",
                        vec!["notes.sync".into()],
                        now(),
                        now() + 3600,
                        [8; 16],
                    )
                    .unwrap();
                let refused = accepted
                    .deliver_grant(&ready, tower.session_roster())
                    .await
                    .unwrap_err();
                assert_eq!(refused.code(), "peer_not_found", "{case}");
                assert!(!accepted.authorizes("notes.sync", tower.session_roster()));
                accepted.send(b"still open").await.unwrap();
                assert_eq!(
                    next(&dialed, &laptop).await,
                    Some(SessionEvent::AppData(b"still open".to_vec())),
                    "{case}: a frame was sent"
                );
                admit(&tower, &laptop, wire);
            }
            let grant = deliver(wire, &tower, &laptop, &caps, 3600).await;
            assert_eq!(laptop.held_from(&tower), Some(grant), "{case}");
            let (accepted, _dialed) = link(wire, &tower, &laptop).await;
            assert!(
                accepted.authorizes("notes.sync", tower.session_roster()),
                "{case}"
            );
        }
    }
}

#[tokio::test]
async fn the_largest_grant_survives_a_reconnect_and_a_larger_one_is_not_minted() {
    let size = |grant: &Grant| serde_json::to_vec(grant).unwrap().len();
    let filler = |n: usize| format!("notes.sync:{}", "x".repeat(n));
    for wire in WIRES {
        let (host, client) = world(wire);
        let mint = |n: usize| {
            let caps = vec!["notes.sync".into(), filler(n)];
            let id = client.id();
            host.stored()
                .mint_grant(&host.identity, &id, caps, now(), now() + 3600, [4; 16])
                .unwrap()
        };
        let most = 1 + LARGEST - size(&mint(1));
        let caps = ["notes.sync", &filler(most)];
        let grant = deliver(wire, &host, &client, &caps, 3600).await;
        assert_eq!(size(&grant), LARGEST, "{wire:?}");
        let (accepted, dialed) = link(wire, &host, &client).await;
        assert!(accepted.authorizes("notes.sync", host.session_roster()));

        let before = serde_json::to_value(host.stored()).unwrap();
        let refused = accepted
            .grant(
                &host.access,
                &host.identity,
                &["notes.sync", &filler(most + 1)],
                3600,
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "frame_too_large", "{wire:?}");
        let after = serde_json::to_value(host.stored()).unwrap();
        assert_eq!(after, before, "{wire:?}: something was minted");

        // Another host can still send one. The session takes it, the roster does not.
        let larger = mint(most + 1);
        accepted.send_grant(&larger).await.unwrap();
        assert_eq!(
            next(&dialed, &client).await,
            Some(SessionEvent::GrantUpdated(larger)),
            "{wire:?}"
        );
        assert!(dialed.authorizes("notes.sync", client.session_roster()));
        dialed.send_close(1000, "done").await.unwrap();
        assert_eq!(client.stored_from(&host), [grant], "{wire:?}");
    }
}

/// GRD-06.
#[tokio::test]
async fn an_earlier_wider_grant_still_works_after_it_was_replaced() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let wide = deliver(wire, &host, &client, &["notes.sync", "notes.admin"], 3600).await;
        let narrow = deliver(wire, &host, &client, &["notes.sync"], 3600).await;
        assert_eq!(client.stored_from(&host), [narrow], "{wire:?}");
        let (accepted, _dialed) = link(wire, &host, &client).await;
        assert!(!accepted.authorizes("notes.admin", host.session_roster()));

        let connect = || {
            let present = Present::Own(&wide);
            try_link(wire, &host, &client, host.session_roster(), present)
        };
        let (accepted, _dialed) = connect().await;
        let accepted = accepted.unwrap();
        assert!(
            accepted.authorizes("notes.admin", host.session_roster()),
            "{wire:?}"
        );
        host.access
            .update(|r| Ok(r.revoke_nonce(&host.identity, &wide.nonce, now())?))
            .unwrap();
        assert!(!accepted.authorizes("notes.admin", host.session_roster()));
        let (accepted, _dialed) = connect().await;
        let accepted = accepted.unwrap();
        assert!(
            !accepted.authorizes("notes.admin", host.session_roster()),
            "{wire:?}"
        );
    }
}

/// Both reach the client, and the later one counts on both sides and on disk.
#[tokio::test]
async fn two_grants_at_once_leave_the_same_one_everywhere() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        let grant = |cap: &'static str| {
            let (session, host) = (&accepted, &host);
            async move {
                let caps = [cap];
                session
                    .grant(&host.access, &host.identity, &caps, 3600)
                    .await
            }
        };
        let (one, two) = tokio::join!(grant("cap.one"), grant("cap.two"));
        let (one, two) = (one.unwrap(), two.unwrap());
        let mut last = None;
        for _ in 0..2 {
            let Some(SessionEvent::GrantUpdated(grant)) = next(&dialed, &client).await else {
                panic!("{wire:?}: no grant");
            };
            assert!(grant == one || grant == two);
            assert_ne!(last.replace(grant.clone()), Some(grant), "{wire:?}");
        }
        let last = last.unwrap();
        for cap in ["cap.one", "cap.two"] {
            let counts = last.caps == [cap];
            assert_eq!(accepted.authorizes(cap, host.session_roster()), counts);
            assert_eq!(dialed.authorizes(cap, client.session_roster()), counts);
        }
        dialed.send_close(1000, "done").await.unwrap();
        assert_eq!(client.held_from(&host), Some(last), "{wire:?}");
    }
}

/// A revoke by the process that serves the session, right after the grant was installed.
#[tokio::test]
async fn a_revoke_after_the_install_ends_the_session() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, _dialed) = link(wire, &host, &client).await;
        accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        accepted.tick(now(), host.session_roster()).await.unwrap();
        host.access
            .update(|r| Ok(r.revoke_peer(&client.id())?))
            .unwrap();
        assert!(!accepted.authorizes("notes.sync", host.session_roster()));
        let ended = accepted.tick(now(), host.session_roster()).await;
        assert_eq!(ended.unwrap_err().code(), "peer_revoked", "{wire:?}");
        assert_eq!(read_out(&accepted, &host).await, [], "{wire:?}");
        // The end is for good, also for a roster that still admits the peer.
        let admitted = world(wire).0;
        accepted.send(b"more").await.unwrap_err();
        assert!(!accepted.authorizes("notes.sync", admitted.session_roster()));
    }
}

/// Another process on the same state directory. An open session does not see its revoke, and the
/// next mint does.
#[tokio::test]
async fn a_revoke_by_another_process_counts_from_the_next_load() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, _dialed) = link(wire, &host, &client).await;
        let caps = ["notes.sync"];
        accepted
            .grant(&host.access, &host.identity, &caps, 3600)
            .await
            .unwrap();
        StateStore::open_or_create(host.dir.path())
            .unwrap()
            .update_roster(|r| Ok(r.revoke_peer(&client.id())?))
            .unwrap();
        assert!(accepted.authorizes("notes.sync", host.session_roster()));
        let refused = accepted
            .grant(&host.access, &host.identity, &caps, 3600)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "peer_revoked", "{wire:?}");
        host.access.reload().unwrap();
        assert!(!accepted.authorizes("notes.sync", host.session_roster()));
        let ended = accepted.tick(now(), host.session_roster()).await;
        assert_eq!(ended.unwrap_err().code(), "peer_revoked", "{wire:?}");
    }
}

/// The drivers that are not split store by the same rules.
#[tokio::test]
async fn a_sequential_client_keeps_grants_too() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let mut own = client.stored();
        let (accepted, mut dialed) = handshake(
            wire,
            &host,
            &client,
            (host.session_roster(), now()),
            Present::Held,
        )
        .await;
        let accepted = accepted.unwrap().into_session();
        let caps = ["notes.sync"];
        let grant = accepted
            .grant(&host.access, &host.identity, &caps, 3600)
            .await
            .unwrap();
        assert_eq!(
            dialed.next(&mut own).await.unwrap(),
            Some(SessionEvent::GrantUpdated(grant.clone()))
        );
        assert_eq!(client.held_from(&host), Some(grant), "{wire:?}");
        // This one waits for its turn, and the close writes it.
        let grant = accepted
            .grant(&host.access, &host.identity, &caps, 3600)
            .await
            .unwrap();
        dialed.next(&mut own).await.unwrap();
        dialed.send_close(1000, "done").await.unwrap();
        assert_eq!(client.held_from(&host), Some(grant), "{wire:?}");
    }
}

/// Granting, storing the grant and other roster updates of both ends at once.
#[test]
fn granting_and_storing_grants_keeps_the_lock_order() {
    async fn scenario(wire: Wire) {
        let (host, client) = world(wire);
        let (host, client) = (Arc::new(host), Arc::new(client));
        let (accepted, dialed) = link(wire, &host, &client).await;
        let stop = Arc::new(AtomicBool::new(false));
        let writers: Vec<_> = [
            (&host, client.id()),
            (&client, host.identity.host_id().into()),
        ]
        .map(|(node, peer): (&Arc<Node>, String)| {
            let (node, stop) = (Arc::clone(node), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut rounds = 0;
                while !stop.load(Ordering::Acquire) {
                    // Every round rewrites the roster file, then the copy in memory.
                    node.access
                        .update(|r| {
                            assert!(r.get(&peer).is_some());
                            Ok(())
                        })
                        .unwrap();
                    rounds += 1;
                }
                rounds
            })
        })
        .into();

        let granting = async {
            let mut last = None;
            for _ in 0..30 {
                let caps = ["notes.sync"];
                let grant = accepted.grant(&host.access, &host.identity, &caps, 3600);
                last = Some(grant.await.unwrap());
                assert!(accepted.authorizes("notes.sync", host.session_roster()));
            }
            last
        };
        let reading = async {
            for _ in 0..30 {
                next(&dialed, &client).await;
                assert!(dialed.authorizes("notes.sync", client.session_roster()));
            }
        };
        let (last, ()) = tokio::join!(granting, reading);
        dialed.send_close(1000, "done").await.unwrap();
        stop.store(true, Ordering::Release);
        for writer in writers {
            assert!(writer.join().unwrap() > 0, "the updates ran in between");
        }
        assert_eq!(client.held_from(&host), last, "{wire:?}");
    }

    let (tx, rx) = std::sync::mpsc::channel();
    // A deadlock leaves this thread blocked, and the test fails on its limit.
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for wire in WIRES {
                scenario(wire).await;
            }
        });
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(120))
        .expect("no deadlock and no failed assertion");
}

/// The application opens the session of a WebRTC upgrade itself, with the grant it holds.
#[cfg(feature = "webrtc")]
#[tokio::test]
async fn a_held_grant_moves_to_the_session_of_a_webrtc_upgrade() {
    use tendril_core::policy::ProviderId;
    use tendril_runtime::{PathListener, WebRtcActiveDialer, WebRtcUpgradeEndpoint};

    for wire in WIRES {
        let (host, client) = world(wire);
        let (accepted, dialed) = link(wire, &host, &client).await;
        accepted
            .grant(&host.access, &host.identity, &["notes.sync"], 3600)
            .await
            .unwrap();
        next(&dialed, &client).await;

        let any = "127.0.0.1:0".parse().unwrap();
        let (handle, mut channels) = WebRtcUpgradeEndpoint::bind(any).await.unwrap();
        let channel =
            WebRtcActiveDialer::dial(
                any,
                |offer| async move { handle.accept_offer(&offer).await },
            );
        let (channel, answered) = timeout(WAIT, async { tokio::join!(channel, channels.accept()) })
            .await
            .expect("the channel opens");
        let (channel, answered) = (Box::new(channel.unwrap()), answered.unwrap());
        assert_eq!(answered.provider_id(), ProviderId::P2p);

        let held = client.held_from(&host);
        let (me, host_id) = (&client.identity, host.identity.host_id());
        let (peers, access) = (client.session_roster(), client.access.clone());
        let policy = RoutePolicy::AllSigned;
        let limit = DEFAULT_PRE_AUTH_TIMEOUT;
        let states = V2ResponderState::new();
        let (upgraded, direct) = match wire {
            Wire::V1 => {
                let (accepted, dialed) = tokio::join!(
                    SessionDriver::accept_locked(
                        answered,
                        &host.identity,
                        host.session_roster(),
                        now(),
                        None,
                        None,
                        limit,
                    ),
                    SessionDriver::connect_locked(channel, me, host_id, held, peers, now()),
                );
                let mut dialed = dialed.unwrap();
                dialed.set_route_ingest(access, policy);
                (
                    Session::V1(Arc::new(accepted.unwrap().into_concurrent())),
                    Session::V1(Arc::new(dialed.into_concurrent())),
                )
            }
            Wire::V2 => {
                let (accepted, dialed) = tokio::join!(
                    V2SessionDriver::accept_locked(
                        answered,
                        &host.identity,
                        host.session_roster(),
                        now(),
                        &states,
                        None,
                        None,
                        limit,
                    ),
                    V2SessionDriver::connect_locked(channel, me, host_id, held, peers, now()),
                );
                let mut dialed = dialed.unwrap();
                dialed.set_route_ingest(access, policy);
                (
                    Session::V2(Arc::new(accepted.unwrap().into_concurrent())),
                    Session::V2(Arc::new(dialed.into_concurrent())),
                )
            }
        };
        dialed.send_close(1000, "upgraded").await.unwrap();
        assert!(upgraded.authorizes("notes.sync", host.session_roster()));
        assert!(direct.authorizes("notes.sync", client.session_roster()));

        // Later grants arrive and are kept on the new session.
        let newer = upgraded
            .grant(&host.access, &host.identity, &["notes.sync"], 7200)
            .await
            .unwrap();
        next(&direct, &client).await;
        assert_eq!(client.held_from(&host), Some(newer), "{wire:?}");
    }
}

/// Host and client are also in one group. The client dials the host as a member.
#[tokio::test]
async fn a_group_dial_presents_no_held_grant() {
    for wire in WIRES {
        let (host, client) = world(wire);
        let grant = deliver(wire, &host, &client, &["notes.sync"], 3600).await;
        assert_eq!(client.held_from(&host), Some(grant), "{wire:?}");

        let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let root = host.identity.signing_key();
        let gid = group_id_from_root(root.public_key());
        let member = |node: &Node, name: &str, hints: Vec<String>| {
            GroupMember::new(
                node.identity.static_key().public_bytes(),
                name,
                node.identity.signing_key().public_key(),
                hints,
                vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
            )
        };
        let params = GroupBuildParams::new(now());
        let hints = vec![format!("direct:{}", listener.local_addr())];
        let version = if wire == Wire::V1 { 1 } else { 2 };
        let (manifest, keys) =
            create_group(root, "both", version, member(&host, "host", hints), params).unwrap();
        let joining = member(&client, "client", vec!["direct:127.0.0.1:9".into()]);
        let (manifest, keys) =
            add_member(&manifest, &GroupSigner::root(root), joining, &keys, params).unwrap();
        let store = StateStore::open_or_create(client.dir.path()).unwrap();
        store
            .update_group_book(|book| {
                book.ingest_group_manifest(&manifest, now(), None)?;
                Ok(book.install_secrets(&gid, keys.clone())?)
            })
            .unwrap();
        let bootstrap =
            store
                .load_group_book()
                .unwrap()
                .pair_bootstrap(&gid, &host.id(), &client.id(), now());

        // The host knows the client as its paired device, so a grant would count.
        let mut roster = host.stored();
        if wire == Wire::V2 {
            let secrets = V2PeerSecrets::new(*bootstrap.unwrap(), [0; 32]);
            roster.set_peer_v2_secrets(&client.id(), secrets).unwrap();
        }
        let pool = GroupPool::open(
            store,
            Arc::new(client.identity.clone()),
            &gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap();
        let accept = async {
            let stream = accept_tendril(&mut listener).await;
            match wire {
                Wire::V1 => {
                    let accepted =
                        SessionDriver::accept(stream, &host.identity, &mut roster, now(), None)
                            .await
                            .unwrap();
                    accepted.active_grant().cloned()
                }
                Wire::V2 => {
                    let state = V2ResponderState::new();
                    let me = &host.identity;
                    let accepted =
                        V2SessionDriver::accept(stream, me, &mut roster, now(), &state, None)
                            .await
                            .unwrap();
                    accepted.active_grant().cloned()
                }
            }
        };
        let (presented, _) = timeout(WAIT, async {
            tokio::join!(accept, pool.broadcast(None, b"hello"))
        })
        .await
        .expect("a group dial");
        assert_eq!(presented, None, "{wire:?}");
        pool.close();
    }
}
