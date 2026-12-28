//! Two devices that each serve and dial the other under a host id of their own, paired on Wire
//! v1 in one direction and on Wire v2 in the other. Each roster then has two entries for the
//! peer's static key, and only one of them holds the reconnect secret both directions use.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::error::CoreError;
use tendril_core::grants::{RevocationList, RevocationListUnsigned, sign_crl};
use tendril_core::identity::EndpointIdentity;
use tendril_core::policy::ProviderId;
use tendril_core::roster::{OperatorEndpoint, PeerState, Roster, V2PeerSecrets};
use tendril_runtime::providers::hints::{HintDialerConfig, HintDialers};
use tendril_runtime::{
    ConnectOpts, DEFAULT_PRE_AUTH_TIMEOUT, DirectDialer, DirectListener, GroupHub, GroupPoolConfig,
    InboundSession, PathDialer, PathReader, PathStream, PathWriter, RosterAccess, RuntimeError,
    SessionDriver, SessionEvent, StateStore, V2ResponderState, V2SessionDriver,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;

mod common;
use common::links::accept_tendril;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

struct Node {
    _dir: TempDir,
    store: StateStore,
    identity: Arc<EndpointIdentity>,
}

impl Node {
    fn new(tag: u8, host_id: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let identity = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([tag; 32]),
            SigningKeypair::from_seed([tag.wrapping_add(1); 32]),
        )
        .with_host_id(host_id);
        Self {
            _dir: dir,
            store,
            identity: Arc::new(identity),
        }
    }

    fn update(&self, edit: impl FnOnce(&mut Roster) -> Result<(), CoreError>) {
        self.store.update_roster(|r| Ok(edit(r)?)).unwrap();
    }

    /// Rewrites the stored roster, for states no public call produces.
    fn edit_json(&self, edit: impl FnOnce(&mut serde_json::Value)) {
        edit_stored(&self.store, edit);
    }
}

fn edit_stored(store: &StateStore, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut json = serde_json::to_value(store.load_roster().unwrap()).unwrap();
    edit(&mut json);
    store
        .save_roster(&serde_json::from_value(json).unwrap())
        .unwrap();
}

/// `client` pairs with `host`; `secrets` for a Wire v2 pairing.
fn pair(host: &Node, client: &Node, secrets: Option<&V2PeerSecrets>) {
    let (host_id, client_id) = (host.identity.host_id(), client.identity.device_id());
    host.update(|r| {
        r.record_pending_pair(
            *client.identity.static_key().public_bytes(),
            Some(client.identity.signing_key().public_key().clone()),
            "Client".into(),
            "cli".into(),
            "1234".into(),
        )?;
        r.confirm_peer(&client_id, Some("1234"))?;
        secrets.map_or(Ok(()), |s| r.upgrade_peer_to_v2(&client_id, s.clone()))
    });
    client.update(|r| {
        r.insert_pinned_host(
            host_id.to_owned(),
            "Host".into(),
            *host.identity.static_key().public_bytes(),
            Some(host.identity.signing_key().public_key().clone()),
            host.identity.rotation_seq(),
            vec![],
        )?;
        secrets.map_or(Ok(()), |s| r.upgrade_peer_to_v2(host_id, s.clone()))
    });
}

/// `(tower, laptop)`: `laptop` paired with `tower` on Wire v2 when `v2_first`, else on Wire v1,
/// and `tower` with `laptop` the other way round.
fn world(v2_first: bool) -> (Node, Node) {
    let (tower, laptop) = (Node::new(0x21, "tower"), Node::new(0x41, "laptop"));
    let secrets = V2PeerSecrets::new([0x5A; 32], [0x5B; 32]);
    pair(&tower, &laptop, v2_first.then_some(&secrets));
    pair(&laptop, &tower, (!v2_first).then_some(&secrets));
    (tower, laptop)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Serve {
    Disk,
    Group,
}

/// Runs `hook` once, after the first write.
struct AfterFirstSend<F> {
    inner: Box<dyn PathStream>,
    hook: Option<F>,
}

#[async_trait]
impl<F: FnOnce() + Send + Sync + 'static> PathStream for AfterFirstSend<F> {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.inner.send_chunk(bytes).await?;
        if let Some(hook) = self.hook.take() {
            hook();
        }
        Ok(())
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.inner.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        self.inner.into_split()
    }
}

/// Accepts one session on `host`. `after_msg2` runs once the host has answered `msg1`.
async fn accept(
    serve: Serve,
    host: &Node,
    mut listener: DirectListener,
    after_msg2: impl FnOnce() + Send + Sync + 'static,
) -> Result<V2SessionDriver, RuntimeError> {
    let stream = Box::new(AfterFirstSend {
        inner: accept_tendril(&mut listener).await,
        hook: Some(after_msg2),
    });
    let state = V2ResponderState::new();
    match serve {
        Serve::Disk => {
            V2SessionDriver::accept_with_store(
                stream,
                &host.identity,
                &host.store,
                &AsyncMutex::new(()),
                now(),
                &state,
                None,
                None,
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        }
        Serve::Group => {
            let hub = GroupHub::new(
                host.store.clone(),
                Arc::clone(&host.identity),
                GroupPoolConfig::new(vec![]),
                None,
            );
            match hub.accept(stream, &state, None, None).await? {
                InboundSession::OrdinaryV2 { session } => Ok(session),
                _ => panic!("not an ordinary Wire v2 session"),
            }
        }
    }
}

async fn listener() -> (DirectListener, String) {
    let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let addr = listener.local_addr().to_string();
    (listener, addr)
}

fn store_route(client: &Node, host: &Node, addr: &str) {
    let route = OperatorEndpoint {
        hint: format!("direct:{addr}"),
        relay_key: None,
    };
    client.update(|r| r.set_routes(host.identity.host_id(), vec![route]).map(drop));
}

/// `client` connects to `host` as an endpoint with a store, to `addr` or over the stored route.
async fn connect(
    client: &Node,
    host: &Node,
    addr: &str,
    by_route: bool,
) -> Result<V2SessionDriver, RuntimeError> {
    let host_id = host.identity.host_id();
    if by_route {
        let access = RosterAccess::from_store(Arc::new(client.store.clone()))?;
        let dialers = Arc::new(HintDialers::new(HintDialerConfig::default()));
        return V2SessionDriver::connect_with_policy_and_store(
            Arc::clone(&client.identity),
            host_id,
            &access,
            ConnectOpts::new(dialers),
        )
        .await
        .map(|won| won.session)
        .map_err(Into::into);
    }
    V2SessionDriver::connect_with_store(
        DirectDialer::new().dial(addr).await?,
        &client.identity,
        host_id,
        None,
        &client.store,
        &AsyncMutex::new(()),
        now(),
    )
    .await
}

/// `client` connects to `host` and sends one message.
async fn talk(client: &Node, host: &Node, serve: Serve, by_route: bool) -> Result<(), String> {
    let (listener, addr) = listener().await;
    store_route(client, host, &addr);
    let served = async {
        let mut session = accept(serve, host, listener, || {})
            .await
            .map_err(|err| format!("accept: {err}"))?;
        if session.peer_device_id() != client.identity.device_id() {
            return Err(format!("named {}", session.peer_device_id()));
        }
        let mut roster = host.store.load_roster().unwrap();
        match session.next_event_now(&mut roster).await {
            Ok(Some(SessionEvent::AppData(data))) if data == b"hello" => Ok(()),
            other => Err(format!("host read {other:?}")),
        }
    };
    let dialed = async {
        let mut session = connect(client, host, &addr, by_route)
            .await
            .map_err(|err| format!("connect: {err}"))?;
        session.send_data(b"hello").await.map_err(|e| e.to_string())
    };
    // The side that fails first ends the attempt: the other one would only time out.
    tokio::pin!(served, dialed);
    let limited = async {
        tokio::select! {
            served = &mut served => { served?; dialed.await }
            dialed = &mut dialed => { dialed?; served.await }
        }
    };
    timeout(Duration::from_secs(20), limited)
        .await
        .unwrap_or_else(|_| Err("timed out".into()))
}

#[tokio::test]
async fn a_mixed_two_way_pair_connects_on_wire_v2_in_both_directions() {
    let mut failed = Vec::new();
    for v2_first in [true, false] {
        for tower_dials in [true, false] {
            for serve in [Serve::Disk, Serve::Group] {
                for by_route in [true, false] {
                    let (tower, laptop) = world(v2_first);
                    let (client, host) = if tower_dials {
                        (&tower, &laptop)
                    } else {
                        (&laptop, &tower)
                    };
                    let before = secrets_of(&host.store);
                    let case = format!(
                        "v2_first {v2_first} tower_dials {tower_dials} {serve:?} by_route {by_route}"
                    );
                    if let Err(err) = talk(client, host, serve, by_route).await {
                        failed.push(format!("{case}: {err}"));
                    }
                    assert_eq!(secrets_of(&host.store), before, "{case}: secrets moved");
                }
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// `tower` rotates. `laptop` dials it under the entry without secrets and learns the new keys.
#[tokio::test]
async fn a_two_way_pair_reconnects_after_the_host_rotated() {
    let mut failed = Vec::new();
    for serve in [Serve::Disk, Serve::Group] {
        for by_route in [true, false] {
            let (mut tower, laptop) = world(false);
            Arc::make_mut(&mut tower.identity)
                .rotate(
                    StaticKeypair::from_scalar([0x31; 32]),
                    SigningKeypair::from_seed([0x32; 32]),
                    now(),
                )
                .unwrap();
            for connect in ["rotating", "next"] {
                if let Err(err) = talk(&laptop, &tower, serve, by_route).await {
                    failed.push(format!("{serve:?} by_route {by_route} {connect}: {err}"));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

fn rotate(node: &mut Node, seed: u8) {
    Arc::make_mut(&mut node.identity)
        .rotate(
            StaticKeypair::from_scalar([seed; 32]),
            SigningKeypair::from_seed([seed + 1; 32]),
            now(),
        )
        .unwrap();
}

/// `client` connects to `host` on `wire` over its stored route, and hangs up.
async fn dial(client: &Node, host: &Node, wire: u8) -> Result<(), RuntimeError> {
    if wire == 2 {
        return connect(client, host, "", true).await.map(drop);
    }
    let access = RosterAccess::from_store(Arc::new(client.store.clone()))?;
    let dialers = Arc::new(HintDialers::new(HintDialerConfig::default()));
    SessionDriver::connect_with_policy_and_store(
        Arc::clone(&client.identity),
        host.identity.host_id(),
        &access,
        ConnectOpts::new(dialers),
    )
    .await
    .map(drop)
    .map_err(Into::into)
}

/// `client` opens a session to `host` on `wire`; returns the name the host gives it.
async fn admitted_as(client: &Node, host: &Node, wire: u8) -> Result<String, String> {
    let (mut listener, addr) = listener().await;
    store_route(client, host, &addr);
    let served = async {
        if wire == 2 {
            let session = accept(Serve::Disk, host, listener, || {}).await;
            let session = session.map_err(|err| format!("accept: {err}"))?;
            return Ok((session.peer_device_id().to_owned(), Some(session), None));
        }
        let stream = accept_tendril(&mut listener).await;
        let mut roster = host.store.load_roster().unwrap();
        let session = SessionDriver::accept(stream, &host.identity, &mut roster, now(), None).await;
        let session = session.map_err(|err| format!("accept: {err}"))?;
        let name = session.peer_device_id().expect("established").to_owned();
        Ok::<_, String>((name, None, Some(session)))
    };
    let dialed = async {
        dial(client, host, wire)
            .await
            .map_err(|err| format!("connect: {err}"))
    };
    timeout(Duration::from_secs(20), async {
        tokio::try_join!(served, dialed).map(|((name, ..), ())| name)
    })
    .await
    .unwrap_or_else(|_| Err("timed out".into()))
}

/// `tower` rotates once or twice and `laptop` dials it each time. Both directions go on without
/// a new step, and revoking either entry ends both.
#[tokio::test]
async fn revoking_either_entry_ends_both_directions_after_the_peer_rotated() {
    for wire in [1, 2] {
        for rotations in [1, 2] {
            let (mut tower, laptop) = (Node::new(0x21, "tower"), Node::new(0x41, "laptop"));
            let secrets = V2PeerSecrets::new([0x5A; 32], [0x5B; 32]);
            pair(&tower, &laptop, (wire == 2).then_some(&secrets));
            pair(&laptop, &tower, (wire == 2).then_some(&secrets));
            let device = tower.identity.device_id();
            let laptop_id = laptop.identity.device_id();
            for turn in 0..rotations {
                let case = format!("wire {wire}, rotation {turn}");
                rotate(&mut tower, 0x31 + 2 * turn);
                let dialed = admitted_as(&laptop, &tower, wire).await;
                assert_eq!(dialed.as_ref(), Ok(&laptop_id), "{case}");
                let accepted = admitted_as(&tower, &laptop, wire).await;
                assert_eq!(accepted.as_ref(), Ok(&device), "{case}");
            }
            let paired = laptop.store.load_roster().unwrap();
            for id in [device.as_str(), "tower"] {
                let case = format!("wire {wire}, {rotations} rotations, revoked {id}");
                laptop.store.save_roster(&paired).unwrap();
                laptop.update(|r| r.revoke_peer(id));
                let accepted = admitted_as(&tower, &laptop, wire).await;
                assert!(accepted.is_err(), "{case}: accepted {accepted:?}");
                let stored = laptop.store.load_roster().unwrap();
                for (entry, peer) in stored.entries() {
                    assert_eq!(peer.state, PeerState::Revoked, "{case}: {entry}");
                }
                let dialed = dial(&laptop, &tower, wire).await;
                assert!(
                    matches!(dialed, Err(RuntimeError::Core(CoreError::PeerRevoked(_)))),
                    "{case}: dialed {dialed:?}"
                );
            }
        }
    }
}

/// Both entries are written together: a save that fails leaves both on the old keys, in the
/// store and in memory, and the next one moves both.
#[test]
fn a_failed_save_of_a_rotation_leaves_both_entries_on_the_old_keys() {
    let (mut tower, laptop) = world(true);
    let device = tower.identity.device_id();
    let old = *tower.identity.static_key().public_bytes();
    rotate(&mut tower, 0x31);
    let new = *tower.identity.static_key().public_bytes();
    let access = RosterAccess::from_store(Arc::new(laptop.store.clone())).unwrap();
    let keys = |access: &RosterAccess| {
        let (stored, memory) = (laptop.store.load_roster().unwrap(), access.roster().lock());
        let memory = memory.unwrap().clone();
        [&stored, &memory].map(|r| ["tower", &device].map(|id| r.get(id).unwrap().static_pub))
    };
    let apply = |fail: bool| {
        access.update(|r| {
            r.apply_verified_rotation(
                "tower",
                tower.identity.rotation_chain(),
                &new,
                tower.identity.signing_key().public_key(),
            )?;
            if fail {
                return Err(RuntimeError::Closed);
            }
            Ok(())
        })
    };

    assert!(apply(true).is_err());
    assert_eq!(keys(&access), [[old; 2]; 2]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = laptop.store.dir();
        let set_mode = |mode| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o500);
        let writable = std::fs::write(dir.join(".probe"), b"x").is_ok();
        let failed = (!writable).then(|| apply(false));
        set_mode(0o700);
        if let Some(failed) = failed {
            assert!(failed.is_err(), "the store write fails in a read-only dir");
            assert_eq!(keys(&access), [[old; 2]; 2]);
        }
    }
    apply(false).unwrap();
    assert_eq!(keys(&access), [[new; 2]; 2]);
}

/// Which entries hold v2 secrets.
fn secrets_of(store: &StateStore) -> Vec<(String, bool)> {
    let roster = store.load_roster().unwrap();
    let mut held: Vec<_> = roster
        .entries()
        .map(|(key, e)| (key.clone(), e.v2_secrets.is_some()))
        .collect();
    held.sort();
    held
}

/// Revokes only the entry `id`, which keeps its secrets, or lists it on the host's own CRL.
fn revoke_only(store: &StateStore, own: &EndpointIdentity, id: &str, by_list: bool) {
    if !by_list {
        edit_stored(store, |json| {
            json["entries"][id]["state"] = "revoked".into();
        });
        return;
    }
    let mut list = store
        .load_roster()
        .unwrap()
        .revoke_nonce(own, "unrelated", now())
        .unwrap()
        .unsigned();
    list.revoked_devices.push(id.to_owned());
    let list = sign_crl(list, own.signing_key()).unwrap();
    let issuer = own.host_id().to_owned();
    edit_stored(store, |json| {
        json["crls"][issuer] = serde_json::to_value(&list).unwrap();
    });
}

/// `tower` serves `laptop`, which it knows as `dev_..` and as `laptop`. Only one of the entries
/// holds the secrets; the test revokes `laptop`, with them or beside the entry that has them.
#[tokio::test]
async fn a_revoked_entry_refuses_the_peer_under_its_other_entry() {
    let cases = [false, true].into_iter().flat_map(|v2_first| {
        [false, true].into_iter().flat_map(move |by_list| {
            [Serve::Disk, Serve::Group]
                .into_iter()
                .flat_map(move |serve| {
                    [false, true].map(move |late| (v2_first, by_list, serve, late))
                })
        })
    });
    let mut admitted = Vec::new();
    for (v2_first, by_list, serve, late) in cases {
        let case = format!("v2_first {v2_first} by_list {by_list} {serve:?} late {late}");
        let (tower, laptop) = world(v2_first);
        let (store, own) = (tower.store.clone(), Arc::clone(&tower.identity));
        let revoke = move || revoke_only(&store, &own, "laptop", by_list);
        let (listener, addr) = listener().await;
        let hook: Box<dyn FnOnce() + Send + Sync> = if late {
            Box::new(revoke)
        } else {
            revoke();
            Box::new(|| {})
        };
        let dial = async {
            // The link stays up, so that only the host can end the attempt.
            let _session = connect(&laptop, &tower, &addr, false).await;
            std::future::pending::<()>().await;
        };
        let accepted = tokio::select! {
            accepted = accept(serve, &tower, listener, hook) => accepted,
            () = dial => unreachable!(),
            () = tokio::time::sleep(Duration::from_secs(20)) => panic!("{case}: no answer"),
        };
        if accepted.is_ok() {
            admitted.push(case);
        }
    }
    assert!(admitted.is_empty(), "admitted: {admitted:#?}");
}

/// `laptop` dials `tower`, whose secrets are on the entry it dials with `v2_first`, else on the
/// entry of the device `tower` is. That second entry is revoked.
#[tokio::test]
async fn a_dialer_uses_no_secrets_beside_a_revoked_entry() {
    let cases = [false, true].into_iter().flat_map(|v2_first| {
        [false, true].into_iter().flat_map(move |by_list| {
            [false, true].map(move |by_route| (v2_first, by_list, by_route))
        })
    });
    for (v2_first, by_list, by_route) in cases {
        let (tower, laptop) = world(v2_first);
        let sibling = tower.identity.device_id();
        let (_listener, addr) = listener().await;
        store_route(&laptop, &tower, &addr);
        if by_list {
            revoke_only(&laptop.store, &laptop.identity, &sibling, true);
        } else {
            laptop.edit_json(|json| {
                json["entries"][sibling.as_str()]["state"] = "revoked".into();
            });
        }
        let res = timeout(
            Duration::from_secs(20),
            connect(&laptop, &tower, &addr, by_route),
        )
        .await
        .expect("refused before a handshake");
        assert!(
            matches!(
                res.as_ref().err(),
                Some(RuntimeError::Core(CoreError::PeerRevoked(id))) if id == "tower"
            ),
            "v2_first {v2_first} by_list {by_list} by_route {by_route}: {:?}",
            res.err()
        );
    }
}

/// How `laptop` dials on Wire v1.
#[derive(Debug, Clone, Copy)]
enum DialV1 {
    Policy,
    Stream,
    LockedStream,
}

/// `laptop` pinned `tower` under two ids, both on Wire v1, and one of them is revoked.
#[tokio::test]
async fn a_wire_v1_dial_to_a_revoked_key_sends_nothing() {
    let mut failed = Vec::new();
    for by_list in [false, true] {
        for dial in [DialV1::Policy, DialV1::Stream, DialV1::LockedStream] {
            let case = format!("by_list {by_list} {dial:?}");
            let (tower, laptop) = (Node::new(0x21, "tower"), Node::new(0x41, "laptop"));
            pair(&tower, &laptop, None);
            pair(&laptop, &tower, None);
            let (mut listener, addr) = listener().await;
            store_route(&laptop, &tower, &addr);
            let sibling = tower.identity.device_id();
            revoke_only(&laptop.store, &laptop.identity, &sibling, by_list);

            let mut roster = laptop.store.load_roster().unwrap();
            let me = &laptop.identity;
            let dialed = async {
                match dial {
                    DialV1::Policy => {
                        let store = Arc::new(laptop.store.clone());
                        let access = RosterAccess::from_store(store).unwrap();
                        let dialers = Arc::new(HintDialers::new(HintDialerConfig::default()));
                        SessionDriver::connect_with_policy_and_store(
                            Arc::clone(me),
                            "tower",
                            &access,
                            ConnectOpts::new(dialers),
                        )
                        .await
                        .map(|won| won.session)
                        .map_err(Into::into)
                    }
                    DialV1::Stream => {
                        let stream = DirectDialer::new().dial(&addr).await?;
                        SessionDriver::connect(stream, me, "tower", None, &mut roster, now()).await
                    }
                    DialV1::LockedStream => {
                        let stream = DirectDialer::new().dial(&addr).await?;
                        let roster = Mutex::new(roster);
                        SessionDriver::connect_locked(stream, me, "tower", None, &roster, now())
                            .await
                    }
                }
            };
            // A dialer that sends its first message goes on only when the host answers.
            let seen = async {
                let stream = accept_tendril(&mut listener).await;
                let mut roster = tower.store.load_roster().unwrap();
                let accepted =
                    SessionDriver::accept(stream, &tower.identity, &mut roster, now(), None).await;
                format!("the host got a session: {}", accepted.is_ok())
            };
            tokio::pin!(seen);
            let outcome = tokio::select! {
                res = dialed => match res {
                    Err(RuntimeError::Core(CoreError::PeerRevoked(id))) if id == "tower" => {
                        timeout(Duration::from_millis(300), seen).await.ok()
                    }
                    Err(err) => Some(format!("{err:?}")),
                    Ok(_) => Some("the session opened".to_owned()),
                },
                seen = &mut seen => Some(seen),
            };
            failed.extend(outcome.map(|why| format!("{case}: {why}")));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// How the user paired with the other peer, which has one static key and named the signing key of
/// the genuine peer in the pairing whose label is `second`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Other {
    /// Twice as a host, once with its own signing key.
    TwoHosts,
    /// Once in each direction; this device then dials it under its device id.
    TwoWay,
}

fn use_default_host_id(node: &mut Node) {
    let id = node.identity.device_id();
    node.identity = Arc::new(node.identity.as_ref().clone().with_host_id(id));
}

fn list_from(host: &Node, named: &str) -> RevocationList {
    let list = RevocationListUnsigned {
        v: 1,
        issuer: host.identity.host_id().to_owned(),
        seq: 1,
        revoked_devices: vec![named.to_owned()],
        revoked_nonces: vec![],
        ts: "2026-11-20T00:00:00Z".to_owned(),
    };
    sign_crl(list, host.identity.signing_key()).unwrap()
}

/// `client` dials `host` through `access`, `host` sends `list`, and `client` reads events until the
/// session is over or the data behind the list has come.
async fn receive_list(
    client: &Node,
    access: &RosterAccess,
    host: &Node,
    wire: u8,
    list: &RevocationList,
) {
    let (mut listener, addr) = listener().await;
    let route = OperatorEndpoint {
        hint: format!("direct:{addr}"),
        relay_key: None,
    };
    access
        .update(|r| {
            Ok(r.set_routes(host.identity.host_id(), vec![route])
                .map(drop)?)
        })
        .unwrap();
    let opts = ConnectOpts::new(Arc::new(HintDialers::new(HintDialerConfig::default())));
    let target = host.identity.host_id();
    let me = Arc::clone(&client.identity);
    let memory = Arc::clone(access.roster());
    let more = |event: Result<Option<SessionEvent>, RuntimeError>| matches!(event, Ok(Some(e)) if !matches!(e, SessionEvent::AppData(_)));
    let run = async {
        if wire == 2 {
            let (mut served, dialed) = tokio::join!(
                async { accept(Serve::Disk, host, listener, || {}).await.unwrap() },
                V2SessionDriver::connect_with_policy_and_store(me, target, access, opts)
            );
            let mut session = dialed.map_err(RuntimeError::from).unwrap().session;
            served.send_revocation(list).await.unwrap();
            let _ = served.send_data(b"after").await;
            while more(session.next_event_locked_now(&memory).await) {}
        } else {
            let mut roster = host.store.load_roster().unwrap();
            let (mut served, dialed) = tokio::join!(
                async {
                    let stream = accept_tendril(&mut listener).await;
                    SessionDriver::accept(stream, &host.identity, &mut roster, now(), None)
                        .await
                        .unwrap()
                },
                SessionDriver::connect_with_policy_and_store(me, target, access, opts)
            );
            let mut session = dialed.map_err(RuntimeError::from).unwrap().session;
            served.send_revocation(list).await.unwrap();
            let _ = served.send_data(b"after").await;
            while more(session.next_event_locked_now(&memory).await) {}
        }
    };
    timeout(Duration::from_secs(20), run)
        .await
        .expect("in time");
}

/// The other peer sends its own list. The genuine peer goes on in both directions, with a roster
/// that lives in memory and with a stored one after a restart, and the other one is refused.
async fn a_received_list_reaches_only_its_sender(other: Other, wire: u8) {
    let mut failed = Vec::new();
    for (default_id, stored) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("{other:?}, wire {wire}, default id {default_id}, stored {stored}");
        let secrets = V2PeerSecrets::new([0x5A; 32], [0x5B; 32]);
        let secrets = (wire == 2).then_some(&secrets);
        let own_secrets = V2PeerSecrets::new([0x6A; 32], [0x6B; 32]);
        let own_secrets = (wire == 2).then_some(&own_secrets);
        let us = Node::new(0x21, "us");
        let mut genuine = Node::new(0x41, "studio");
        if default_id {
            use_default_host_id(&mut genuine);
        }
        pair(&us, &genuine, secrets);
        pair(&genuine, &us, secrets);

        let mut own = Node::new(0x61, "first");
        if other == Other::TwoWay {
            use_default_host_id(&mut own);
        }
        pair(&us, &own, own_secrets);
        pair(&own, &us, own_secrets);
        if other == Other::TwoHosts {
            us.edit_json(|json| {
                let entries = json["entries"].as_object_mut().unwrap();
                entries.remove(&own.identity.device_id());
            });
        }
        // Written directly: pairing refuses the second signing key.
        let second = Node::new(0x61, "second");
        us.edit_json(|json| {
            let mut entry = json["entries"][own.identity.host_id()].clone();
            entry["device_id"] = "second".into();
            entry["kind"] = "host".into();
            let named = genuine.identity.signing_key().public_key();
            entry["signing_pub"] = serde_json::to_value(named).unwrap();
            entry.as_object_mut().unwrap().remove("v2_secrets");
            json["entries"]["second"] = entry;
        });
        for (client, host) in [(&genuine, &us), (&us, &genuine), (&own, &us)] {
            let before = admitted_as(client, host, wire).await;
            assert!(before.is_ok(), "{case}: before the list: {before:?}");
        }

        let access = if stored {
            RosterAccess::from_store(Arc::new(us.store.clone())).unwrap()
        } else {
            RosterAccess::memory(us.store.load_roster().unwrap())
        };
        let list = list_from(&own, own.identity.host_id());
        receive_list(&us, &access, &own, wire, &list).await;
        // Opens the state directory again, as after a restart.
        let us = Node {
            store: StateStore::open_or_create(us.store.dir()).unwrap(),
            ..us
        };
        if !stored {
            let memory = access.roster().lock().unwrap().clone();
            us.store.save_roster(&memory).unwrap();
        }

        for host in [&own, &second] {
            let dialed = dial(&us, host, wire).await;
            assert!(
                matches!(dialed, Err(RuntimeError::Core(CoreError::PeerRevoked(_)))),
                "{case}: {} dialed: {dialed:?}",
                host.identity.host_id()
            );
        }
        let accepted = admitted_as(&own, &us, wire).await;
        assert!(accepted.is_err(), "{case}: accepted as {accepted:?}");
        for (client, host) in [(&genuine, &us), (&us, &genuine)] {
            // A revoked entry takes no route, so ask the roster first.
            let key = genuine.identity.static_key().public_bytes();
            let roster = us.store.load_roster().unwrap();
            if let Err(err) = roster.lookup_active_by_static(key) {
                failed.push(format!("{case}: {err}"));
            } else if let Err(err) = admitted_as(client, host, wire).await {
                failed.push(format!("{case}: {err}"));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[tokio::test]
async fn a_list_of_a_host_paired_twice_reaches_only_that_host_on_wire_v1() {
    a_received_list_reaches_only_its_sender(Other::TwoHosts, 1).await;
}

#[tokio::test]
async fn a_list_of_a_host_paired_twice_reaches_only_that_host_on_wire_v2() {
    a_received_list_reaches_only_its_sender(Other::TwoHosts, 2).await;
}

#[tokio::test]
async fn a_list_of_a_two_way_peer_reaches_only_that_peer_on_wire_v1() {
    a_received_list_reaches_only_its_sender(Other::TwoWay, 1).await;
}

#[tokio::test]
async fn a_list_of_a_two_way_peer_reaches_only_that_peer_on_wire_v2() {
    a_received_list_reaches_only_its_sender(Other::TwoWay, 2).await;
}
