//! The root signs the next manifest also when it has no key for the manifest it stores, and the
//! members get the key it makes then.

#![allow(deprecated, reason = "covers group v1 co-admins")]

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::group::{
    GroupBook, GroupBuildParams, GroupManifest, GroupMember, GroupSigner, V2GroupSecrets,
    add_member, decode_group_rendezvous_frame, encode_group_rendezvous_frame, group_id_from_root,
    is_active_member, issue_admin_grant, renew_manifest,
};
use tendril_core::identity::EndpointIdentity;
use tendril_runtime::{
    DirectDialer, DirectListener, GroupEvent, GroupPool, GroupPoolConfig, RuntimeError, StateStore,
    default_group_caps, group_add_member, group_create, group_forget, group_remove_member,
    group_renew, ingest_pushed_manifest, ingest_pushed_rendezvous,
};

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
    _dir: TempDir,
    store: StateStore,
    identity: EndpointIdentity,
}

impl Node {
    fn new(tag: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            store: StateStore::open_or_create(dir.path()).unwrap(),
            _dir: dir,
            identity: EndpointIdentity::from_keys(
                StaticKeypair::from_scalar([tag; 32]),
                SigningKeypair::from_seed([tag + 0x40; 32]),
            ),
        }
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    fn pair(&self, peer: &Self) {
        self.store
            .update_roster(|r| {
                r.record_pending_pair(
                    *peer.identity.static_key().public_bytes(),
                    Some(peer.identity.signing_key().public_key().clone()),
                    "peer".into(),
                    "peer".into(),
                    "1111".into(),
                )?;
                r.confirm_peer(&peer.id(), Some("1111"))?;
                Ok(())
            })
            .unwrap();
    }

    fn book(&self) -> GroupBook {
        self.store.load_group_book().unwrap()
    }

    fn state(&self, gid: &str) -> (GroupManifest, V2GroupSecrets) {
        let book = self.book();
        (
            book.manifest(gid).unwrap().clone(),
            book.secrets(gid).unwrap().clone(),
        )
    }

    fn seq(&self, gid: &str) -> u64 {
        self.book().manifest(gid).unwrap().seq
    }

    fn take(&self, from: &Self, manifest: &GroupManifest) -> Result<(), RuntimeError> {
        ingest_pushed_manifest(&self.store, &self.id(), &from.id(), manifest).map(|_| ())
    }

    fn take_key(&self, from: &Self, gid: &str, key: &V2GroupSecrets) -> Result<(), RuntimeError> {
        let payload =
            encode_group_rendezvous_frame(gid, key.seq(), key.group_rendezvous_key()).unwrap();
        let frame = decode_group_rendezvous_frame(&payload[..]).unwrap();
        ingest_pushed_rendezvous(&self.store, &self.id(), &from.id(), &frame)
    }

    /// Takes the manifest and then the key that `from` stores, as a push delivers them.
    fn follow(&self, from: &Self, gid: &str) -> Result<(), RuntimeError> {
        let (manifest, key) = from.state(gid);
        self.take(from, &manifest)?;
        self.take_key(from, gid, &key)
    }

    fn pool(&self, gid: &str) -> GroupPool {
        GroupPool::open(
            self.store.clone(),
            Arc::new(self.identity.clone()),
            gid,
            GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]),
            None,
        )
        .unwrap()
    }
}

/// Whether two members can find each other for the first time under the key they hold.
fn meet(a: &Node, b: &Node, gid: &str) -> bool {
    let one = a.book().pair_bootstrap(gid, &a.id(), &b.id(), now());
    let two = b.book().pair_bootstrap(gid, &a.id(), &b.id(), now());
    matches!((one, two), (Ok(one), Ok(two)) if one == two)
}

/// A root, a co-admin, two members, and a device that is paired with the root only.
struct World {
    gid: String,
    root: Node,
    co_admin: Node,
    member: Node,
    other: Node,
    outside: Node,
}

impl World {
    fn new() -> Self {
        Self::with(1, None)
    }

    /// `hint` is where the member listens.
    fn with(wire: u8, hint: Option<String>) -> Self {
        let [root, co_admin, member, other, outside] =
            [0x11, 0x12, 0x13, 0x14, 0x15].map(Node::new);
        let gid = group_id_from_root(root.identity.signing_key().public_key());
        group_create(&root.store, &root.identity, "home", wire, vec![]).unwrap();
        for node in [&co_admin, &member, &other, &outside] {
            root.pair(node);
            node.pair(&root);
        }
        for (node, hint) in [(&co_admin, None), (&member, hint), (&other, None)] {
            let hints = hint.into_iter().collect();
            let (store, identity) = (&root.store, &root.identity);
            group_add_member(store, identity, &gid, &node.id(), vec![], hints).unwrap();
        }
        for node in [&co_admin, &member, &other] {
            node.follow(&root, &gid).unwrap();
        }
        Self {
            gid,
            root,
            co_admin,
            member,
            other,
            outside,
        }
    }

    /// The co-admin signs the next manifest on top of the stored one, with `added` as a new member.
    fn signed_by_co_admin(&self, added: Option<&Node>) -> (GroupManifest, V2GroupSecrets) {
        let key = self.co_admin.identity.signing_key();
        let grant = issue_admin_grant(
            self.root.identity.signing_key(),
            &self.root.id(),
            &self.gid,
            &self.co_admin.id(),
            key.public_key(),
            0,
            params(),
        )
        .unwrap();
        let signer = GroupSigner::co_admin(key, self.co_admin.id(), grant);
        let (manifest, secrets) = self.co_admin.state(&self.gid);
        let next = match added {
            None => renew_manifest(&manifest, &signer, &secrets, params()),
            Some(node) => {
                let member = GroupMember::new(
                    node.identity.static_key().public_bytes(),
                    "node",
                    node.identity.signing_key().public_key(),
                    vec![],
                    default_group_caps(&self.gid),
                );
                add_member(&manifest, &signer, member, &secrets, params())
            }
        }
        .unwrap();
        self.co_admin
            .store
            .update_group_book(|book| {
                book.ingest_group_manifest(&next.0, now(), None)?;
                book.install_secrets(&self.gid, next.1.clone())?;
                Ok(())
            })
            .unwrap();
        next
    }

    fn renew(&self) -> Result<GroupManifest, RuntimeError> {
        group_renew(&self.root.store, &self.root.identity, &self.gid, 86_400)
    }

    fn remove(&self, node: &Node) -> Result<GroupManifest, RuntimeError> {
        group_remove_member(&self.root.store, &self.root.identity, &self.gid, &node.id())
    }

    fn add(&self, node: &Node) -> Result<GroupManifest, RuntimeError> {
        let (store, identity) = (&self.root.store, &self.root.identity);
        group_add_member(store, identity, &self.gid, &node.id(), vec![], vec![])
    }
}

/// A member brings the root a manifest of a co-admin, and only an admin would send the key.
#[test]
fn a_root_without_the_current_key_signs_with_a_new_one() {
    for change in ["renew", "add", "remove"] {
        let w = World::new();
        let before = w.root.state(&w.gid).1;
        let (carried, key) = w.signed_by_co_admin(None);
        for node in [&w.member, &w.other] {
            node.take(&w.co_admin, &carried).unwrap();
            node.take_key(&w.co_admin, &w.gid, &key).unwrap();
        }
        w.root.take(&w.member, &carried).unwrap();

        let signed = match change {
            "renew" => w.renew(),
            "add" => w.add(&w.outside),
            _ => w.remove(&w.co_admin),
        }
        .unwrap_or_else(|err| panic!("{change}: {err}"));
        assert_eq!(signed.seq, carried.seq + 1, "{change}");
        let made = w.root.state(&w.gid).1;
        assert_eq!(made.seq(), signed.seq, "{change}");
        for old in [&before, &key] {
            assert_ne!(
                made.group_rendezvous_key(),
                old.group_rendezvous_key(),
                "{change}"
            );
        }

        assert!(
            w.co_admin
                .take_key(&w.root, &w.gid, &made)
                .is_err_and(|err| err.to_string().contains("ahead of the stored manifest"))
        );
        for node in [&w.member, &w.other] {
            node.follow(&w.root, &w.gid).unwrap();
        }
        assert!(meet(&w.member, &w.other, &w.gid), "{change}");
        assert!(meet(&w.member, &w.root, &w.gid), "{change}");
        if change == "add" {
            w.outside.follow(&w.root, &w.gid).unwrap();
            assert!(meet(&w.member, &w.outside, &w.gid));
        }
    }
}

/// A root that holds the key of the stored manifest goes on using it until a removal.
#[test]
fn a_root_with_the_current_key_keeps_it() {
    let w = World::new();
    let before = w.root.state(&w.gid).1;
    w.renew().unwrap();
    w.add(&w.outside).unwrap();
    let after = w.root.state(&w.gid).1;
    assert_eq!(after.group_rendezvous_key(), before.group_rendezvous_key());
    w.remove(&w.outside).unwrap();
    let rotated = w.root.state(&w.gid).1;
    assert_ne!(
        rotated.group_rendezvous_key(),
        before.group_rendezvous_key()
    );
}

/// The state of a root was put back to an older copy. The root takes its own later manifest, as a
/// member would push it, and the group goes on from there.
#[test]
fn a_root_goes_on_from_its_own_later_manifest() {
    let w = World::new();
    let old = w.root.book();
    let later = w.remove(&w.co_admin).unwrap();
    w.member.follow(&w.root, &w.gid).unwrap();
    w.root
        .store
        .update_group_book(|book| {
            *book = old;
            Ok(())
        })
        .unwrap();

    w.root.take(&w.member, &later).unwrap();
    let next = w.renew().unwrap();
    assert_eq!(next.seq, later.seq + 1);
    assert!(next.revoked_members.contains(&w.co_admin.id()));
    for node in [&w.member, &w.other] {
        node.follow(&w.root, &w.gid).unwrap();
    }
    assert!(meet(&w.member, &w.other, &w.gid));
}

/// The state of a root was put back to an older copy, and the root goes on without a member that
/// returns the later manifest. The members follow once the root has repeated what it lost.
#[test]
fn a_restored_root_repeats_its_lost_changes() {
    for ahead in [0, 2] {
        let w = World::new();
        let old = w.root.book();
        w.remove(&w.co_admin).unwrap();
        w.add(&w.outside).unwrap();
        for _ in 0..ahead {
            w.renew().unwrap();
        }
        for node in [&w.member, &w.other] {
            node.follow(&w.root, &w.gid).unwrap();
        }
        let lost = w.root.state(&w.gid).0;
        w.root
            .store
            .update_group_book(|book| {
                *book = old;
                Ok(())
            })
            .unwrap();
        let restored = w.root.state(&w.gid).0;
        assert!(is_active_member(&restored, &w.co_admin.id()), "back again");

        w.remove(&w.co_admin).unwrap();
        w.add(&w.outside).unwrap();
        if ahead > 0 {
            w.root.take(&w.member, &lost).unwrap();
        }
        w.renew().unwrap();
        for node in [&w.member, &w.other] {
            node.follow(&w.root, &w.gid).unwrap();
        }
        assert!(meet(&w.member, &w.other, &w.gid));
        let after = w.member.state(&w.gid).0;
        assert!(!is_active_member(&after, &w.co_admin.id()));
        assert!(is_active_member(&after, &w.outside.id()));
    }
}

/// A member holds a manifest and a key of a co-admin, and the root signed another manifest with
/// the same `seq`. The member follows the root from the next renewal on.
#[test]
fn a_member_with_another_key_for_the_same_seq_follows_the_next_renewal() {
    let w = World::new();
    let (theirs, key) = w.signed_by_co_admin(None);
    w.member.take(&w.co_admin, &theirs).unwrap();
    w.member.take_key(&w.co_admin, &w.gid, &key).unwrap();
    let ours = w.remove(&w.co_admin).unwrap();
    assert_eq!(ours.seq, theirs.seq);
    w.other.follow(&w.root, &w.gid).unwrap();

    assert!(w.member.take(&w.root, &ours).is_err());
    let made = w.root.state(&w.gid).1;
    let refused = w.member.take_key(&w.root, &w.gid, &made).unwrap_err();
    assert!(refused.to_string().contains("conflicting"), "{refused}");
    assert_eq!(w.member.state(&w.gid), (theirs, key));

    w.renew().unwrap();
    for node in [&w.member, &w.other] {
        node.follow(&w.root, &w.gid).unwrap();
    }
    assert!(meet(&w.member, &w.other, &w.gid));
}

/// The member holds a device that the root never listed, so it takes no renewal of the root. It
/// starts over once it has forgotten the group.
#[test]
fn a_member_that_cannot_follow_starts_over_after_forgetting_the_group() {
    let w = World::new();
    let (theirs, key) = w.signed_by_co_admin(Some(&w.outside));
    w.member.take(&w.co_admin, &theirs).unwrap();
    w.member.take_key(&w.co_admin, &w.gid, &key).unwrap();
    for _ in 0..3 {
        w.renew().unwrap();
        assert!(w.member.follow(&w.root, &w.gid).is_err());
    }
    assert_eq!(w.member.seq(&w.gid), theirs.seq);

    group_forget(&w.member.store, &w.member.id(), &w.gid).unwrap();
    for node in [&w.member, &w.other] {
        node.follow(&w.root, &w.gid).unwrap();
    }
    assert!(meet(&w.member, &w.other, &w.gid));
}

async fn arrives(to: &GroupPool, from: &GroupPool, text: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let _ = from.broadcast(None, text.as_bytes()).await;
        let until = Instant::now() + Duration::from_millis(250);
        while let Some(event) = to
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

/// `sync` brings the key the root made to a member, over the links that exist and over new ones.
#[tokio::test(flavor = "multi_thread")]
async fn sync_brings_the_new_key_to_a_member() {
    for wire in [1, 2] {
        let addr = "127.0.0.1:0".parse().unwrap();
        let listener = DirectListener::bind(addr, None).await.unwrap();
        let w = World::with(wire, Some(format!("direct:{}", listener.local_addr())));
        let root = w.root.pool(&w.gid);
        let member = w.member.pool(&w.gid);
        member.serve(Box::new(listener));
        assert!(arrives(&member, &root, "before").await, "wire {wire}");

        let (carried, key) = w.signed_by_co_admin(None);
        w.member.take(&w.co_admin, &carried).unwrap();
        w.member.take_key(&w.co_admin, &w.gid, &key).unwrap();
        w.root.take(&w.member, &carried).unwrap();
        for relink in [false, true] {
            if relink {
                root.disconnect_all();
            }
            // The first renewal makes the key, the second one keeps it.
            w.renew().unwrap();
            let made = w.root.state(&w.gid);
            assert_ne!(made.1.group_rendezvous_key(), key.group_rendezvous_key());
            let deadline = Instant::now() + Duration::from_secs(8);
            while w.member.state(&w.gid) != made && Instant::now() < deadline {
                root.sync().await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(w.member.state(&w.gid), made, "wire {wire}, {relink}");
            assert!(arrives(&member, &root, "after").await, "wire {wire}");
        }
        root.close();
        member.close();
    }
}
