//! The root of a group may have a host id of its own and stores its revocation list under it. An
//! admin grant it ended stays ended whatever that name is, at the root and at the other members.

#![allow(deprecated, reason = "covers group v1 co-admins")]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::grants::{Grant, RevocationList};
use tendril_core::group::{
    GroupBuildParams, GroupManifest, GroupMember, GroupSigner, V2GroupSecrets, add_member,
    create_group, decode_group_rendezvous_frame, encode_group_rendezvous_frame, group_id_from_root,
    issue_admin_grant, renew_manifest,
};
use tendril_core::identity::EndpointIdentity;
use tendril_runtime::{
    DirectDialer, DirectListener, GroupEvent, GroupPool, GroupPoolConfig, StateStore,
    default_group_caps, ingest_pushed_manifest, ingest_pushed_rendezvous,
};

const OWN_NAME: &str = "studio";
const UNUSED: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn params() -> GroupBuildParams {
    GroupBuildParams::new(now())
}

struct Node {
    dir: TempDir,
    identity: EndpointIdentity,
    addr: SocketAddr,
}

impl Node {
    /// `addr` is where the node will listen, if it does.
    fn new(tag: u8, host_id: Option<&str>, addr: SocketAddr) -> Self {
        let mut identity = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([tag; 32]),
            SigningKeypair::from_seed([tag + 0x40; 32]),
        );
        if let Some(name) = host_id {
            identity = identity.try_with_host_id(name).unwrap();
        }
        Self {
            dir: tempfile::tempdir().unwrap(),
            identity,
            addr,
        }
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    /// Reads the files anew on every call, as a restarted process does.
    fn store(&self) -> StateStore {
        StateStore::open_or_create(self.dir.path()).unwrap()
    }

    fn member(&self, gid: &str) -> GroupMember {
        GroupMember::new(
            self.identity.static_key().public_bytes(),
            "node",
            self.identity.signing_key().public_key(),
            vec![format!("direct:{}", self.addr)],
            default_group_caps(gid),
        )
    }

    fn keep(&self, (manifest, secrets): &State) {
        self.store()
            .update_group_book(|book| {
                book.ingest_group_manifest(manifest, now(), None)?;
                book.install_secrets(&manifest.group_id, secrets.clone())?;
                Ok(())
            })
            .unwrap();
    }

    /// A pool wants the device id as host id, so an application whose device has another name opens
    /// it with the same keys under the device id.
    fn pool(&self, gid: &str, listener: DirectListener) -> GroupPool {
        let identity = self.identity.clone().try_with_host_id(self.id()).unwrap();
        let config = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
        let pool = GroupPool::open(self.store(), Arc::new(identity), gid, config, None).unwrap();
        pool.serve(Box::new(listener));
        pool
    }
}

/// `host` knows the device `client`, and `client` knows the host by its host id.
fn pair(host: &Node, client: &Node) {
    let (theirs, ours) = (&client.identity, &host.identity);
    host.store()
        .update_roster(|r| {
            let key = Some(theirs.signing_key().public_key().clone());
            let static_pub = *theirs.static_key().public_bytes();
            r.record_pending_pair(static_pub, key, "peer".into(), "peer".into(), "1111".into())?;
            r.confirm_peer(&client.id(), Some("1111"))?;
            Ok(())
        })
        .unwrap();
    client
        .store()
        .update_roster(|r| {
            let key = Some(ours.signing_key().public_key().clone());
            let static_pub = *ours.static_key().public_bytes();
            let id = ours.host_id().into();
            r.insert_pinned_host(id, "root".into(), static_pub, key, 0, vec![])?;
            Ok(())
        })
        .unwrap();
}

type State = (GroupManifest, V2GroupSecrets);

/// A root, a co-admin that signed the current manifest, and a member paired with the root.
struct World {
    gid: String,
    root: Node,
    co_admin: Node,
    member: Node,
    grant: Grant,
    current: State,
}

impl World {
    fn new(root_name: Option<&str>, addrs: [SocketAddr; 2]) -> Self {
        let root = Node::new(0x11, root_name, addrs[0]);
        assert_eq!(root.identity.host_id() == root.id(), root_name.is_none());
        let co_admin = Node::new(0x12, None, addrs[1]);
        let member = Node::new(0x13, None, UNUSED);
        let key = root.identity.signing_key();
        let gid = group_id_from_root(key.public_key());
        let mut state = create_group(key, "home", 1, root.member(&gid), params()).unwrap();
        for node in [&co_admin, &member] {
            pair(&root, node);
            let (signer, entry) = (GroupSigner::root(key), node.member(&gid));
            state = add_member(&state.0, &signer, entry, &state.1, params()).unwrap();
        }
        let signing = co_admin.identity.signing_key().public_key();
        let grant =
            issue_admin_grant(key, &root.id(), &gid, &co_admin.id(), signing, 0, params()).unwrap();
        let mut world = Self {
            gid,
            root,
            co_admin,
            member,
            grant,
            current: state,
        };
        world.current = world.next_of_co_admin(1);
        for node in [&world.root, &world.co_admin, &world.member] {
            node.keep(&world.current);
        }
        world
    }

    /// The manifest the co-admin signs `steps` after the current one.
    fn next_of_co_admin(&self, steps: usize) -> State {
        let key = self.co_admin.identity.signing_key();
        let signer = GroupSigner::co_admin(key, self.co_admin.id(), self.grant.clone());
        let mut next = self.current.clone();
        for _ in 0..steps {
            next = renew_manifest(&next.0, &signer, &next.1, params()).unwrap();
        }
        next
    }

    /// Ends the admin grant by its nonce at the root, as `tendril revoke-token` does.
    fn revoke_grant(&self) -> RevocationList {
        self.root
            .store()
            .update_roster(|r| Ok(r.revoke_nonce(&self.root.identity, &self.grant.nonce, now())?))
            .unwrap()
    }

    /// Whether `node` takes the key and then the next manifest of the co-admin.
    fn takes(&self, node: &Node) -> [bool; 2] {
        let (id, from) = (node.id(), self.co_admin.id());
        let (manifest, key) = &self.current;
        let payload =
            encode_group_rendezvous_frame(&self.gid, manifest.seq, key.group_rendezvous_key())
                .unwrap();
        let frame = decode_group_rendezvous_frame(&payload[..]).unwrap();
        let key = ingest_pushed_rendezvous(&node.store(), &id, &from, &frame).is_ok();
        let next = self.next_of_co_admin(1).0;
        let manifest = ingest_pushed_manifest(&node.store(), &id, &from, &next).is_ok();
        [key, manifest]
    }
}

/// Whether `text` from `from` comes out of `pool`. It is sent again until then, because a sender
/// can lose a message on a link the other side just closed.
async fn arrives(pool: &GroupPool, from: &GroupPool, text: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let _ = from.broadcast(None, text.as_bytes()).await;
        let until = Instant::now() + Duration::from_millis(250);
        while let Some(event) = pool
            .poll_event(until.saturating_duration_since(Instant::now()))
            .await
        {
            if matches!(event, GroupEvent::AppData { payload, .. } if payload == text.as_bytes()) {
                return true;
            }
        }
    }
    false
}

/// The admin grant is ended by its nonce: nothing of the co-admin counts at the root any more, nor
/// at a member that has the list of the root.
#[test]
fn an_ended_admin_grant_counts_whatever_the_root_is_called() {
    for name in [None, Some(OWN_NAME)] {
        let w = World::new(name, [UNUSED; 2]);
        for node in [&w.root, &w.member] {
            assert_eq!(w.takes(node), [true, true], "{name:?}");
        }

        let w = World::new(name, [UNUSED; 2]);
        let list = w.revoke_grant();
        let (label, key) = (
            w.root.identity.host_id(),
            w.root.identity.signing_key().public_key(),
        );
        w.member
            .store()
            .update_roster(|r| Ok(r.ingest_received_crl(list, label, key).map(|_| ())?))
            .unwrap();
        assert_eq!(w.takes(&w.member), [false, false], "{name:?}: member");
        assert_eq!(w.takes(&w.root), [false, false], "{name:?}: root");
    }
}

/// The member knows the root only as a trust anchor, with a name of its own.
#[test]
fn an_ended_admin_grant_counts_under_a_trust_anchor() {
    let w = World::new(Some(OWN_NAME), [UNUSED; 2]);
    let list = w.revoke_grant();
    let key = w.root.identity.signing_key().public_key();
    let member = Node::new(0x13, None, UNUSED);
    member.keep(&w.current);
    member
        .store()
        .update_roster(|r| {
            r.add_trust_anchor(OWN_NAME.into(), key.clone())?;
            r.ingest_crl(list, OWN_NAME, key)?;
            Ok(())
        })
        .unwrap();
    let carried = w.next_of_co_admin(1).0;
    let taken = ingest_pushed_manifest(&member.store(), &member.id(), &w.root.id(), &carried);
    assert!(taken.is_err(), "{taken:?}");
}

/// The same with an open pool at the root: the manifest comes over the link of the co-admin.
async fn seqs_taken_by_an_open_pool(name: Option<&str>, end_it: bool) -> u64 {
    let mut listeners = Vec::new();
    for _ in 0..2 {
        let addr = "127.0.0.1:0".parse().unwrap();
        listeners.push(DirectListener::bind(addr, None).await.unwrap());
    }
    let w = World::new(name, [listeners[0].local_addr(), listeners[1].local_addr()]);
    let from = w.co_admin.pool(&w.gid, listeners.pop().unwrap());
    let root = w.root.pool(&w.gid, listeners.pop().unwrap());
    assert!(arrives(&root, &from, "before").await);
    if end_it {
        w.revoke_grant();
    }
    let next = w.next_of_co_admin(2);
    w.co_admin.keep(&next);
    from.sync().await.unwrap();
    // Data still counts: the device itself is not ended.
    assert!(arrives(&root, &from, "after").await);
    let taken = root.manifest().unwrap().seq - w.current.0.seq;
    root.close();
    from.close();
    taken
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ended_admin_grant_counts_in_an_open_pool() {
    for name in [None, Some(OWN_NAME)] {
        assert_eq!(seqs_taken_by_an_open_pool(name, false).await, 2, "{name:?}");
        assert_eq!(seqs_taken_by_an_open_pool(name, true).await, 0, "{name:?}");
    }
}
