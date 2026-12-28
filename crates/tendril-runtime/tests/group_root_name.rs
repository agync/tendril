//! A host chooses its own name. One that takes the device id of a group's root must not stop the
//! group of a device that pairs with it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::error::CoreError;
use tendril_core::grants::{RevocationListUnsigned, sign_crl};
use tendril_core::group::{
    GroupBuildParams, GroupMember, GroupSigner, add_member, create_group, group_id_from_root,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    PairOutcome, PairingCodeKind, PairingConfig, PairingManager, PairingUri,
};
use tendril_core::roster::{PeerState, Roster};
use tendril_core::v2::V2PairOutcome;
use tendril_runtime::providers::hints::{HintDialerConfig, HintDialers};
use tendril_runtime::{
    DirectDialer, DirectListener, GroupPool, GroupPoolConfig, PairPolicyOptions, PathListener,
    PathStream, PrefixedPathStream, RosterAccess, RuntimeError, StateStore, V2ResponderState,
    drive_pair_initiator_with_policy, drive_pair_responder, drive_v2_pair_initiator_with_policy,
    drive_v2_pake_pair_responder, pairing_path_kind_for_stream, peek_exact,
};
use tokio::task::JoinHandle;
use tokio::time::timeout;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

struct Node {
    _dir: TempDir,
    store: Arc<StateStore>,
    identity: Arc<EndpointIdentity>,
    addr: SocketAddr,
    listener: Option<DirectListener>,
}

impl Node {
    async fn new(tag: u8) -> Self {
        Self::with_identity(identity(tag)).await
    }

    async fn with_identity(identity: EndpointIdentity) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        Self {
            store: Arc::new(StateStore::open_or_create(dir.path()).unwrap()),
            _dir: dir,
            identity: Arc::new(identity),
            addr: listener.local_addr(),
            listener: Some(listener),
        }
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    fn member(&self, gid: &str) -> GroupMember {
        GroupMember::new(
            self.identity.static_key().public_bytes(),
            "node",
            self.identity.signing_key().public_key(),
            vec![format!("direct:{}", self.addr)],
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        )
    }

    fn update(&self, edit: impl FnOnce(&mut Roster) -> Result<(), CoreError>) {
        self.store.update_roster(|r| Ok(edit(r)?)).unwrap();
    }

    fn open(&self, gid: &str) -> Result<GroupPool, RuntimeError> {
        // A store opened again reads the files, as after a restart.
        GroupPool::open(
            StateStore::open_or_create(self.store.dir()).unwrap(),
            Arc::clone(&self.identity),
            gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
    }
}

fn identity(tag: u8) -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([tag; 32]),
        SigningKeypair::from_seed([tag.wrapping_add(0x40); 32]),
    )
}

/// An identity that rotated its keys once.
fn rotated(tag: u8) -> EndpointIdentity {
    let mut id = identity(tag);
    id.rotate(
        StaticKeypair::from_scalar([tag.wrapping_add(1); 32]),
        SigningKeypair::from_seed([tag.wrapping_add(0x41); 32]),
        now(),
    )
    .unwrap();
    id
}

/// A group of `root` and `member`, stored in both books.
fn seed_group(root: &Node, member: &Node, wire: u8) -> String {
    let key = root.identity.signing_key();
    let gid = group_id_from_root(key.public_key());
    let params = GroupBuildParams::new(now());
    let (m, s) = create_group(key, "home", wire, root.member(&gid), params).unwrap();
    let signer = GroupSigner::root(key);
    let (m, s) = add_member(&m, &signer, member.member(&gid), &s, params).unwrap();
    for node in [root, member] {
        node.store
            .update_group_book(|book| {
                book.ingest_group_manifest(&m, now(), None)?;
                book.install_secrets(&gid, s.clone())?;
                Ok(())
            })
            .unwrap();
    }
    gid
}

/// Asserts that `pool` still admits `peer` and reaches it.
async fn assert_works(pool: &GroupPool, peer: &Node, gid: &str, when: &str) {
    pool.authorize_peer(&peer.id(), &format!("group.send:{gid}"))
        .unwrap_or_else(|err| panic!("{when}: authorize: {err}"));
    let report = pool.broadcast(None, b"hello").await;
    let report = report.unwrap_or_else(|err| panic!("{when}: send: {err}"));
    assert_eq!(report.delivered, vec![peer.id()], "{when}: {report:?}");
    pool.sync()
        .await
        .unwrap_or_else(|err| panic!("{when}: sync: {err}"));
}

/// Serves one pairing of `host` over its listener. Returns the code and the task, which ends once
/// the roster of the host is stored.
fn serve_pairing(host: &mut Node, wire: u8) -> (String, JoinHandle<()>) {
    let manager = Arc::new(Mutex::new(PairingManager::new(PairingConfig::default())));
    let code = manager
        .lock()
        .unwrap()
        .issue_code(PairingCodeKind::Remote3Group, now())
        .unwrap();
    let mut listener = host.listener.take().unwrap();
    let (identity, store) = (Arc::clone(&host.identity), Arc::clone(&host.store));
    let served = tokio::spawn(async move {
        while let Ok(mut stream) = listener.accept().await {
            // Another local process may probe a new loopback port.
            let Ok(prefix) = peek_exact(stream.as_mut(), 3).await else {
                continue;
            };
            if !prefix.starts_with(b"TND") {
                continue;
            }
            let mut stream: Box<dyn PathStream> = Box::new(PrefixedPathStream::new(stream, prefix));
            let kind = pairing_path_kind_for_stream(stream.as_ref());
            let roster = Mutex::new(store.load_roster().unwrap());
            if wire == 1 {
                let _ = drive_pair_responder(
                    stream.as_mut(),
                    &identity,
                    &manager,
                    &roster,
                    kind,
                    now(),
                    None,
                )
                .await;
            } else {
                let _ = drive_v2_pake_pair_responder(
                    stream.as_mut(),
                    &identity,
                    &manager,
                    &roster,
                    kind,
                    now(),
                    &V2ResponderState::new(),
                    None,
                )
                .await;
            }
            store.save_roster(&roster.into_inner().unwrap()).unwrap();
            return;
        }
    });
    (code, served)
}

/// Pairs `client` with `host` by a typed code or by a scanned URI, and returns the check string.
async fn pair(
    client: &Node,
    host: &mut Node,
    wire: u8,
    scanned: bool,
) -> Result<String, RuntimeError> {
    let (code, served) = serve_pairing(host, wire);
    let hint = format!("direct:{}", host.addr);
    let dialers = Arc::new(HintDialers::new(HintDialerConfig::default()));
    let mut opts = PairPolicyOptions::new("Phone", "phone", &code, dialers);
    if scanned {
        let uri = PairingUri::new(
            "Studio",
            &code,
            *host.identity.static_key().public_bytes(),
            host.identity.signing_key().signing_pub_hash(),
            vec![hint],
            Some(host.identity.host_id().to_owned()),
            Some(host.identity.rotation_seq()),
        );
        opts.uri = Some(PairingUri::parse(&uri.try_encode().unwrap()).unwrap());
    } else {
        opts.operator_endpoint = Some(hint);
    }
    let access = RosterAccess::from_store(Arc::clone(&client.store)).unwrap();
    let me = Arc::clone(&client.identity);
    let sas = if wire == 1 {
        let res = drive_pair_initiator_with_policy(me, &access, opts).await;
        res.map(|res| match res.drive.outcome {
            PairOutcome::InitiatorPending { pairing_sas, .. } => pairing_sas,
            other => panic!("{other:?}"),
        })
    } else {
        let res = drive_v2_pair_initiator_with_policy(me, &access, opts).await;
        res.map(|res| match res.drive.outcome {
            V2PairOutcome::InitiatorPending { pairing_sas, .. } => pairing_sas,
            other => panic!("{other:?}"),
        })
    };
    let ended = timeout(Duration::from_secs(5), served).await;
    let sas = sas?;
    ended.expect("the host ends the pairing").unwrap();
    Ok(sas)
}

async fn refused_at_pairing(wire: u8, scanned: bool) {
    let mut me = Node::new(0x11).await;
    let mut member = Node::new(0x12).await;
    let gid = seed_group(&me, &member, wire);
    let pool = me.open(&gid).unwrap();
    pool.serve(Box::new(me.listener.take().unwrap()));
    let member_pool = member.open(&gid).unwrap();
    member_pool.serve(Box::new(member.listener.take().unwrap()));
    assert_works(&pool, &member, &gid, "before").await;

    let mut host = Node::with_identity(rotated(0x21).with_host_id(me.id())).await;
    let res = pair(&me, &mut host, wire, scanned).await;
    if let Ok(sas) = &res {
        me.update(|r| r.confirm_peer(&me.id(), Some(sas)).map(|_| ()));
    }
    assert_works(&pool, &member, &gid, "after the pairing").await;
    pool.close();
    let pool = me.open(&gid).expect("the pool opens after a restart");
    assert_works(&pool, &member, &gid, "after a restart").await;

    let err = res.expect_err("a host named like this device is refused");
    assert!(
        matches!(&err, RuntimeError::Core(e) if e.code() == "protocol_violation"),
        "{err:?}"
    );
    assert!(err.to_string().contains("own device id"), "{err}");
    let roster = me.store.load_roster().unwrap();
    assert_eq!(roster.entries().count(), 0);
    assert_eq!(roster.pending_hosts().count(), 0);
    // The host never got a claim, so it holds no entry either.
    assert_eq!(host.store.load_roster().unwrap().entries().count(), 0);
    pool.close();
    member_pool.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn v1_typed_pairing_with_a_host_named_like_this_device_is_refused() {
    refused_at_pairing(1, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v1_scanned_pairing_with_a_host_named_like_this_device_is_refused() {
    refused_at_pairing(1, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_typed_pairing_with_a_host_named_like_this_device_is_refused() {
    refused_at_pairing(2, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_scanned_pairing_with_a_host_named_like_this_device_is_refused() {
    refused_at_pairing(2, true).await;
}

/// A roster from before the refusal may hold such a host. The group of the local root works with
/// it, and the list of the root still decides who is in.
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_host_named_like_the_local_root_does_not_stop_its_group() {
    for wire in [1, 2] {
        for state in [PeerState::Active, PeerState::Revoked] {
            let when = format!("wire {wire}, {state:?}");
            let mut me = Node::new(0x31).await;
            let mut member = Node::new(0x32).await;
            let gid = seed_group(&me, &member, wire);
            let pool = me.open(&gid).unwrap();
            pool.serve(Box::new(me.listener.take().unwrap()));
            let member_pool = member.open(&gid).unwrap();
            member_pool.serve(Box::new(member.listener.take().unwrap()));

            let host = rotated(0x41);
            me.update(|r| {
                r.insert_pinned_host(
                    me.id(),
                    "Studio".into(),
                    *host.static_key().public_bytes(),
                    Some(host.signing_key().public_key().clone()),
                    host.rotation_seq(),
                    vec![],
                )?;
                if state == PeerState::Revoked {
                    r.revoke_peer(&me.id())?;
                }
                Ok(())
            });
            assert_works(&pool, &member, &gid, &when).await;
            pool.close();
            let pool = me
                .open(&gid)
                .unwrap_or_else(|err| panic!("{when}: the pool does not open: {err}"));
            assert_works(&pool, &member, &gid, &format!("{when}, restarted")).await;

            let list = sign_crl(
                RevocationListUnsigned {
                    v: 1,
                    issuer: me.id(),
                    seq: 1,
                    revoked_devices: vec![member.id()],
                    revoked_nonces: vec![],
                    ts: "2026-11-25T00:00:00Z".into(),
                },
                me.identity.signing_key(),
            )
            .unwrap();
            me.update(|r| r.ingest_crl(list, &me.id(), me.identity.signing_key().public_key()));
            let refused = pool.authorize_peer(&member.id(), &format!("group.send:{gid}"));
            assert!(
                matches!(
                    refused,
                    Err(RuntimeError::Core(CoreError::GroupMemberRevoked(_)))
                ),
                "{when}: {refused:?}"
            );
            pool.close();
            member_pool.close();
        }
    }
}

/// Two devices of one person, each serving and dialing the other, with default and own names,
/// one of which rotated and keeps its first device id as its name.
async fn honest_pairings(wire: u8) {
    let custom = |tag, name: &str| identity(tag).with_host_id(name);
    for (a, b) in [
        (identity(0x51), identity(0x53)),
        (custom(0x51, "laptop"), custom(0x53, "desktop")),
        // Equal names of one's own choice stay allowed on the dialing side.
        (custom(0x51, "home"), custom(0x53, "home")),
        (identity(0x51), rotated(0x53)),
        (rotated(0x51), identity(0x53)),
    ] {
        let name = |id: &EndpointIdentity| id.host_id().to_owned();
        let when = format!("wire {wire}, {} and {}", name(&a), name(&b));
        let mut nodes = [Node::with_identity(a).await, Node::with_identity(b).await];
        for scanned in [false, true] {
            for _ in 0..2 {
                let [client, host] = &mut nodes;
                host.listener = Some(
                    DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
                        .await
                        .unwrap(),
                );
                host.addr = host.listener.as_ref().unwrap().local_addr();
                let sas = pair(client, host, wire, scanned)
                    .await
                    .unwrap_or_else(|err| panic!("{when}, scanned {scanned}: {err}"));
                client.update(|r| {
                    r.confirm_peer(host.identity.host_id(), Some(&sas))
                        .map(|_| ())
                });
                host.update(|r| r.confirm_peer(&client.id(), Some(&sas)).map(|_| ()));
                nodes.reverse();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn v1_two_way_pairings_and_pairing_again_still_work() {
    honest_pairings(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_two_way_pairings_and_pairing_again_still_work() {
    honest_pairings(2).await;
}

/// The entry of a paired root holds its name: a host that takes it is never confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_named_like_a_paired_root_does_not_stop_the_group_of_a_member() {
    for wire in [1, 2] {
        let mut root = Node::new(0x61).await;
        let me = Node::new(0x62).await;
        let gid = seed_group(&root, &me, wire);
        me.update(|r| {
            r.insert_pinned_host(
                root.id(),
                "root".into(),
                *root.identity.static_key().public_bytes(),
                Some(root.identity.signing_key().public_key().clone()),
                0,
                vec![],
            )
            .map(|_| ())
        });
        let pool = me.open(&gid).unwrap();
        let root_pool = root.open(&gid).unwrap();
        root_pool.serve(Box::new(root.listener.take().unwrap()));

        let mut host = Node::with_identity(rotated(0x63).with_host_id(root.id())).await;
        if let Ok(sas) = pair(&me, &mut host, wire, false).await {
            let confirmed = me.store.update_roster(|r| {
                r.confirm_peer(&root.id(), Some(&sas))?;
                Ok(())
            });
            assert!(confirmed.is_err(), "wire {wire}");
        }
        assert_works(&pool, &root, &gid, &format!("wire {wire}")).await;
        pool.close();
        let pool = me.open(&gid).unwrap();
        assert_works(&pool, &root, &gid, &format!("wire {wire}, restarted")).await;
        pool.close();
        root_pool.close();
    }
}
