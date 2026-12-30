//! Interleave tests that need the pool's test-only hooks.

use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair};
use tendril_core::error::CoreError;
use tendril_core::grants::{RevocationList, RevocationListUnsigned, sign_crl};
use tendril_core::group::GroupSeq;
use tendril_core::group::{
    GroupBuildParams, GroupManifest, GroupMember, GroupSigner, V2GroupSecrets, add_member,
    create_group, group_id_from_root, remove_member, renew_manifest, sign_group_manifest,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::policy::ProviderId;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::v2::PaddingPolicy;
use tokio::sync::oneshot;

use super::{GroupEvent, GroupHub, GroupPool, GroupPoolConfig, InboundSession, LinkIo};
use crate::driver::{SessionEvent, current_unix_secs};
use crate::error::RuntimeError;
use crate::provider::{PathDialer, PathListener, PathReader, PathStream, PathWriter};
use crate::providers::{DirectDialer, DirectListener};
use crate::store::StateStore;
use crate::v2_driver::{V2ResponderState, V2SessionDriver};

struct Node {
    _dir: TempDir,
    store: StateStore,
    identity: Arc<EndpointIdentity>,
    listener: Option<DirectListener>,
    hint: String,
}

impl Node {
    async fn new(n: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let identity = Arc::new(EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x41 + n; 32]),
            SigningKeypair::from_seed([0x51 + n; 32]),
        ));
        let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let hint = format!("direct:{}", listener.local_addr());
        Self {
            _dir: dir,
            store,
            identity,
            listener: Some(listener),
            hint,
        }
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    fn member(&self, gid: &str) -> GroupMember {
        GroupMember::new(
            self.identity.static_key().public_bytes(),
            "m",
            self.identity.signing_key().public_key(),
            vec![self.hint.clone()],
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        )
    }

    fn serve(&mut self, gid: &str) -> GroupPool {
        let dialers: Vec<Arc<dyn PathDialer>> = vec![Arc::new(DirectDialer::new())];
        let pool = GroupPool::open(
            self.store.clone(),
            Arc::clone(&self.identity),
            gid,
            GroupPoolConfig::new(dialers),
            None,
        )
        .unwrap();
        pool.serve(Box::new(self.listener.take().unwrap()));
        pool
    }
}

/// Builds a group rooted at `root` with `others` as members and stores it, with its key, in
/// every node's book.
fn seed(root: &Node, others: &[&Node], wire: u8) -> (String, GroupManifest, V2GroupSecrets) {
    let gid = group_id_from_root(root.identity.signing_key().public_key());
    let params = GroupBuildParams::new(current_unix_secs());
    let (mut manifest, mut secrets) = create_group(
        root.identity.signing_key(),
        "hooks",
        wire,
        root.member(&gid),
        params,
    )
    .unwrap();
    let signer = GroupSigner::root(root.identity.signing_key());
    for node in others {
        (manifest, secrets) =
            add_member(&manifest, &signer, node.member(&gid), &secrets, params).unwrap();
    }
    for node in std::iter::once(root).chain(others.iter().copied()) {
        store(node, &manifest, Some(&secrets));
    }
    (gid, manifest, secrets)
}

fn store(node: &Node, manifest: &GroupManifest, secrets: Option<&V2GroupSecrets>) {
    node.store
        .update_group_book(|book| {
            book.ingest_group_manifest(manifest, current_unix_secs(), None)?;
            if let Some(s) = secrets {
                book.install_secrets(&manifest.group_id, s.clone())?;
            }
            Ok(())
        })
        .unwrap();
}

fn arm(hook: &super::TestHook, f: impl FnOnce() + Send + 'static) {
    *hook.lock().unwrap() = Some(Box::new(f));
}

fn hook_fired(hook: &super::TestHook) -> bool {
    hook.lock().unwrap().is_none()
}

async fn wait_until(mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "condition not reached");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn no_app_data(pool: &GroupPool, payload: &[u8]) {
    let deadline = Instant::now() + Duration::from_millis(400);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool.poll_event(left).await {
            Some(GroupEvent::AppData { payload: p, .. }) if p == payload => {
                panic!("unexpected app data {payload:?}")
            }
            Some(_) => {}
            None => return,
        }
    }
}

fn key_of(node: &Node, gid: &str) -> Option<[u8; 32]> {
    node.store
        .load_group_book()
        .unwrap()
        .secrets(gid)
        .map(|s| *s.group_rendezvous_key())
}

/// G2: a revocation and key rotation landing between pairwise persistence and the refresh in
/// `install` must refuse the link: no slot, no pairwise secret, and no rotated key pushed.
#[tokio::test]
async fn revoke_and_rotate_after_pairwise_persistence_refuses_the_link() {
    let mut b = Node::new(1).await;
    let mut c = Node::new(2).await;
    let (gid, m2, s2) = seed(&b, &[&c], 2);
    let pool_b = b.serve(&gid);
    let pool_c = c.serve(&gid);
    let (m3, s3) = remove_member(
        &m2,
        &GroupSigner::root(b.identity.signing_key()),
        &c.id(),
        &s2,
        GroupBuildParams::new(current_unix_secs()),
    )
    .unwrap();
    let rotated = *s3.group_rendezvous_key();
    let b_store = b.store.clone();
    arm(&pool_b.inner.hooks.after_pairwise_persist, move || {
        b_store
            .update_group_book(|book| {
                book.ingest_group_manifest(&m3, current_unix_secs(), None)?;
                book.install_secrets(&m3.group_id, s3)?;
                Ok(())
            })
            .unwrap();
    });

    let report = pool_b.broadcast(None, b"race").await.unwrap();
    assert!(hook_fired(&pool_b.inner.hooks.after_pairwise_persist));
    assert!(!report.delivered.contains(&c.id()), "{report:?}");
    assert!(!pool_b.connected_peers().contains(&c.id()));
    let book = b.store.load_group_book().unwrap();
    assert!(book.pairwise_secrets(&gid, &c.id()).is_none());
    no_app_data(&pool_c, b"race").await;
    assert_ne!(
        key_of(&c, &gid),
        Some(rotated),
        "revoked member got the rotated key"
    );
    pool_b.close();
    pool_c.close();
}

/// G1: a root CRL entry landing after `sync` picked its targets but before the write must stop
/// both the `0x0A` and the `0x0B` to that member.
#[tokio::test]
async fn crl_entry_before_the_write_blocks_admin_sync_frames() {
    let mut b = Node::new(3).await;
    let mut c = Node::new(4).await;
    let (gid, m2, s2) = seed(&b, &[&c], 2);
    let pool_b = b.serve(&gid);
    let pool_c = c.serve(&gid);
    let report = pool_b.sync().await.unwrap();
    assert_eq!(report.delivered, vec![c.id()], "{report:?}");

    let (m3, s3) = renew_manifest(
        &m2,
        &GroupSigner::root(b.identity.signing_key()),
        &s2,
        GroupBuildParams::new(current_unix_secs()),
    )
    .unwrap();
    store(&b, &m3, Some(&s3));
    let crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: b.id(),
            seq: 1,
            revoked_devices: vec![c.id()],
            revoked_nonces: vec![],
            ts: "2026-11-22T00:00:00Z".to_owned(),
        },
        b.identity.signing_key(),
    )
    .unwrap();
    let b_store = b.store.clone();
    let issuer = b.id();
    let issuer_pub = b.identity.signing_key().public_key().clone();
    arm(&pool_b.inner.hooks.before_write, move || {
        b_store
            .update_roster(|r| r.ingest_crl(crl, &issuer, &issuer_pub).map_err(Into::into))
            .unwrap();
    });

    let report = pool_b.sync().await.unwrap();
    assert!(hook_fired(&pool_b.inner.hooks.before_write));
    assert!(report.delivered.is_empty(), "{report:?}");
    assert!(!pool_b.connected_peers().contains(&c.id()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let c_book = c.store.load_group_book().unwrap();
    assert_eq!(c_book.manifest(&gid).unwrap().seq, m2.seq, "0x0A was sent");
    assert_eq!(
        c_book.secrets(&gid).unwrap().seq(),
        s2.seq(),
        "0x0B was sent"
    );
    pool_b.close();
    pool_c.close();
}

/// G3: a capability removed while a write waits for the writer lock invalidates that write;
/// the link itself stays up.
#[tokio::test]
async fn capability_removed_before_the_writer_lock_drops_the_write() {
    let mut b = Node::new(5).await;
    let mut c = Node::new(6).await;
    let (gid, m2, _) = seed(&b, &[&c], 1);
    let pool_b = b.serve(&gid);
    let pool_c = c.serve(&gid);
    let report = pool_b.broadcast(None, b"warm").await.unwrap();
    assert_eq!(report.delivered, vec![c.id()], "{report:?}");

    let mut unsigned = m2.unsigned();
    unsigned.seq += 1;
    let target = unsigned
        .members
        .iter_mut()
        .find(|m| m.device_id == c.id())
        .unwrap();
    target.caps.retain(|cap| !cap.starts_with("group.recv"));
    let m3 = sign_group_manifest(unsigned, b.identity.signing_key()).unwrap();
    let b_store = b.store.clone();
    arm(&pool_b.inner.hooks.before_write, move || {
        b_store
            .update_group_book(|book| {
                book.ingest_group_manifest(&m3, current_unix_secs(), None)?;
                Ok(())
            })
            .unwrap();
    });

    let report = pool_b.broadcast(None, b"after").await.unwrap();
    assert!(hook_fired(&pool_b.inner.hooks.before_write));
    assert!(report.delivered.is_empty(), "{report:?}");
    assert_eq!(report.failed.len(), 1, "{report:?}");
    no_app_data(&pool_c, b"after").await;
    assert!(pool_b.connected_peers().contains(&c.id()));
    wait_until(|| pool_b.manifest().unwrap().seq == m2.seq + 1).await;
    pool_b.close();
    pool_c.close();
}

/// Ordinarily pairs the root `root` with `member` over Wire v1.
fn pair_v1(root: &Node, member: &Node) {
    root.store
        .update_roster(|r| {
            r.record_pending_pair(
                *member.identity.static_key().public_bytes(),
                Some(member.identity.signing_key().public_key().clone()),
                "peer".into(),
                "peer".into(),
                "1111".into(),
            )?;
            r.confirm_peer(&member.id(), Some("1111"))?;
            Ok(())
        })
        .unwrap();
    member
        .store
        .update_roster(|r| {
            r.insert_pinned_host(
                root.id(),
                "root".into(),
                *root.identity.static_key().public_bytes(),
                Some(root.identity.signing_key().public_key().clone()),
                0,
                vec![],
            )?;
            Ok(())
        })
        .unwrap();
}

/// G1 on the onboarding path: a root CRL entry landing after the admin push opened the
/// member's ordinary session but before the write stops both the `0x0A` and the `0x0B`.
#[tokio::test]
async fn crl_entry_before_the_write_blocks_an_ordinary_admin_push() {
    let mut b = Node::new(7).await;
    let mut c = Node::new(8).await;
    let (gid, m2, _) = seed(&b, &[&c], 2);
    c.store
        .update_group_book(|book| {
            book.forget_group(&gid);
            book.ingest_group_manifest(&m2, current_unix_secs(), None)?;
            Ok(())
        })
        .unwrap();
    pair_v1(&b, &c);
    let pool_b = b.serve(&gid);
    let pool_c = c.serve(&gid);
    let crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: b.id(),
            seq: 1,
            revoked_devices: vec![c.id()],
            revoked_nonces: vec![],
            ts: "2026-11-22T00:00:00Z".to_owned(),
        },
        b.identity.signing_key(),
    )
    .unwrap();
    let b_store = b.store.clone();
    let issuer = b.id();
    let issuer_pub = b.identity.signing_key().public_key().clone();
    arm(&pool_b.inner.hooks.before_write, move || {
        b_store
            .update_roster(|r| r.ingest_crl(crl, &issuer, &issuer_pub).map_err(Into::into))
            .unwrap();
    });

    let report = pool_b.sync().await.unwrap();
    assert!(hook_fired(&pool_b.inner.hooks.before_write));
    assert!(report.delivered.is_empty(), "{report:?}");
    assert_eq!(report.failed.len(), 1, "{report:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(key_of(&c, &gid).is_none(), "0x0B was sent");
    pool_b.close();
    pool_c.close();
}

fn signed_list(
    issuer: &str,
    seq: u64,
    revoked: Vec<String>,
    key: &SigningKeypair,
) -> RevocationList {
    sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: issuer.to_owned(),
            seq,
            revoked_devices: revoked,
            revoked_nonces: vec![],
            ts: "2026-11-22T00:00:00Z".to_owned(),
        },
        key,
    )
    .unwrap()
}

/// `member` pins `root` under `label` and stores `list` there, signed by `root`.
fn pin_root_with_list(member: &Node, root: &Node, label: &str, list: RevocationList) {
    let key = root.identity.signing_key().public_key().clone();
    member
        .store
        .update_roster(|r| {
            r.insert_pinned_host(
                label.to_owned(),
                "root".into(),
                *root.identity.static_key().public_bytes(),
                Some(key.clone()),
                0,
                vec![],
            )?;
            r.ingest_crl(list, label, &key)?;
            Ok(())
        })
        .unwrap();
}

fn open_pool(node: &Node, gid: &str) -> GroupPool {
    open_pool_with(node, gid, |config| config)
}

fn open_pool_with(
    node: &Node,
    gid: &str,
    configure: impl FnOnce(GroupPoolConfig) -> GroupPoolConfig,
) -> GroupPool {
    let dialers: Vec<Arc<dyn PathDialer>> = vec![Arc::new(DirectDialer::new())];
    GroupPool::open(
        node.store.clone(),
        Arc::clone(&node.identity),
        gid,
        configure(GroupPoolConfig::new(dialers)),
        None,
    )
    .unwrap()
}

/// A root CRL stored under a host label applies to pool and hub decisions, and a rotated
/// root keyed by its `device_id` fails every decision closed.
#[tokio::test]
async fn root_crl_under_a_host_label_applies_to_pool_decisions() {
    let mut a = Node::new(9).await;
    drop(a.listener.take());
    let mut b = Node::new(10).await;
    let mut c = Node::new(11).await;
    drop(c.listener.take());
    let mut d = Node::new(14).await;
    let (gid, _, _) = seed(&a, &[&b, &c, &d], 1);
    let list = signed_list("root-host", 1, vec![c.id()], a.identity.signing_key());
    pin_root_with_list(&b, &a, "root-host", list);
    let send = format!("group.send:{gid}");
    let pool_b = open_pool(&b, &gid);
    let r = pool_b.authorize_peer(&c.id(), &send);
    assert!(
        matches!(r, Err(RuntimeError::Core(CoreError::GroupMemberRevoked(_)))),
        "{r:?}"
    );
    pool_b.authorize_peer(&a.id(), &send).unwrap();
    pool_b.close();

    // Hub: the root entry has a Wire v2 floor, the group and the session are Wire v1, so the
    // wire floor narrowing drops the root entry. Its CRL now revokes the local device `b` too
    // and must still empty the group's pins, so the handshake itself refuses the unrevoked `d`.
    let both = signed_list(
        "root-host",
        2,
        vec![c.id(), b.id()],
        a.identity.signing_key(),
    );
    let a_pub = a.identity.signing_key().public_key().clone();
    b.store
        .update_roster(|r| {
            r.ingest_crl(both, "root-host", &a_pub)?;
            r.set_peer_min_wire_version("root-host", 2)?;
            Ok(())
        })
        .unwrap();
    let dialers: Vec<Arc<dyn PathDialer>> = vec![Arc::new(DirectDialer::new())];
    let hub = Arc::new(GroupHub::new(
        b.store.clone(),
        Arc::clone(&b.identity),
        GroupPoolConfig::new(dialers),
        None,
    ));
    assert_eq!(hub.sync().unwrap().len(), 1);
    let mut listener = b.listener.take().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let server_hub = Arc::clone(&hub);
    tokio::spawn(async move {
        let state = V2ResponderState::new();
        while let Ok(stream) = listener.accept().await {
            let verdict = match server_hub.accept(stream, &state, None, None).await {
                Ok(InboundSession::Group { peer_device_id, .. }) => {
                    format!("group:{peer_device_id}")
                }
                Ok(_) => "ordinary".to_owned(),
                Err(err) => format!("refused:{err}"),
            };
            let _ = tx.send(verdict);
        }
    });
    let pool_d = d.serve(&gid);
    pool_d.broadcast(None, b"revoked").await.unwrap();
    // Another dial can come first. `b` may have the port that an offline member had before, and it
    // stays silent to a handshake for somebody else until the dialer closes.
    let verdict = loop {
        let verdict = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        if !verdict.contains("invalid preamble") && !verdict.contains("stream closed") {
            break verdict;
        }
    };
    assert!(verdict.starts_with("refused:"), "{verdict}");
    assert!(
        verdict.contains("peer not found"),
        "the hub pinned members of a group whose root CRL revokes the local device: {verdict}"
    );
    pool_d.close();
    hub.close();

    // A root keyed by its device id rotates; its re-signed list no longer verifies under the
    // founding key, so every decision of the pool fails closed and keeps failing.
    let r = Node::new(12).await;
    let m = Node::new(13).await;
    let (gid, _, _) = seed(&r, &[&m], 2);
    let first = signed_list(&r.id(), 1, vec![], r.identity.signing_key());
    pin_root_with_list(&m, &r, &r.id(), first);
    let send = format!("group.send:{gid}");
    let pool_m = open_pool(&m, &gid);
    pool_m.authorize_peer(&r.id(), &send).unwrap();
    let mut rotated = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x41 + 12; 32]),
        SigningKeypair::from_seed([0x51 + 12; 32]),
    );
    rotated
        .rotate(
            StaticKeypair::from_scalar([0xD1; 32]),
            SigningKeypair::from_seed([0xD2; 32]),
            current_unix_secs(),
        )
        .unwrap();
    let resigned = signed_list(&r.id(), 2, vec![], rotated.signing_key());
    let new_pub = rotated.signing_key().public_key().clone();
    m.store
        .update_roster(|roster| {
            roster.apply_verified_rotation(
                &r.id(),
                rotated.rotation_chain(),
                rotated.static_key().public_bytes(),
                &new_pub,
            )?;
            roster.ingest_crl(resigned, &r.id(), &new_pub)?;
            Ok(())
        })
        .unwrap();
    for peer in [r.id(), m.id(), r.id()] {
        let res = pool_m.authorize_peer(&peer, &send);
        assert!(
            matches!(
                res,
                Err(RuntimeError::Core(CoreError::GroupUnauthorized(_)))
            ),
            "{res:?}"
        );
    }
    pool_m.close();
}

/// A warm link is closed once the root CRL becomes unresolvable: the member applies the root's
/// verified rotation, and its pool drops the slot instead of only refusing new decisions.
#[tokio::test]
async fn unresolvable_root_crl_closes_warm_links() {
    let mut b = Node::new(15).await;
    let mut c = Node::new(16).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let list = signed_list(&b.id(), 1, vec![], b.identity.signing_key());
    pin_root_with_list(&c, &b, &b.id(), list);
    let pool_b = b.serve(&gid);
    let pool_c = c.serve(&gid);
    let report = pool_b.broadcast(None, b"warm").await.unwrap();
    assert_eq!(report.delivered, vec![c.id()], "{report:?}");
    wait_until(|| pool_c.connected_peers().contains(&b.id())).await;

    let mut rotated = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x41 + 15; 32]),
        SigningKeypair::from_seed([0x51 + 15; 32]),
    );
    rotated
        .rotate(
            StaticKeypair::from_scalar([0xD3; 32]),
            SigningKeypair::from_seed([0xD4; 32]),
            current_unix_secs(),
        )
        .unwrap();
    let new_pub = rotated.signing_key().public_key().clone();
    c.store
        .update_roster(|roster| {
            roster.apply_verified_rotation(
                &b.id(),
                rotated.rotation_chain(),
                rotated.static_key().public_bytes(),
                &new_pub,
            )?;
            Ok(())
        })
        .unwrap();
    wait_until(|| pool_c.connected_peers().is_empty()).await;
    let send = format!("group.send:{gid}");
    let res = pool_c.authorize_peer(&b.id(), &send);
    assert!(
        matches!(
            res,
            Err(RuntimeError::Core(CoreError::GroupUnauthorized(_)))
        ),
        "{res:?}"
    );
    assert!(pool_c.connected_peers().is_empty());
    pool_b.close();
    pool_c.close();
}

/// A plain member that is paired with this device in both directions rotates its keys and this
/// device follows it: the group goes on for the other members.
#[tokio::test]
async fn a_group_goes_on_after_a_followed_rotation_of_a_member() {
    for wire in [1, 2] {
        let root = Node::new(17).await;
        let mut us = Node::new(18).await;
        let mut other = Node::new(19).await;
        let member = Node::new(20).await;
        let (gid, _, _) = seed(&root, &[&us, &other, &member], wire);
        let mut rotated = member.identity.as_ref().clone();
        let signing = rotated.signing_key().public_key().clone();
        let static_pub = *rotated.static_key().public_bytes();
        us.store
            .update_roster(|r| {
                let (name, kind) = ("m".to_owned(), "cli".to_owned());
                r.record_pending_pair(static_pub, Some(signing.clone()), name, kind, "s".into())?;
                r.confirm_peer(&member.id(), Some("s"))?;
                r.insert_pinned_host(
                    "studio".into(),
                    "m".into(),
                    static_pub,
                    Some(signing.clone()),
                    0,
                    vec![],
                )?;
                Ok(())
            })
            .unwrap();
        let pool_us = us.serve(&gid);
        let pool_other = other.serve(&gid);
        let report = pool_us.broadcast(None, b"before").await.unwrap();
        assert_eq!(
            report.delivered,
            vec![other.id()],
            "wire {wire}: {report:?}"
        );

        rotated
            .rotate(
                StaticKeypair::from_scalar([0xD5; 32]),
                SigningKeypair::from_seed([0xD6; 32]),
                current_unix_secs(),
            )
            .unwrap();
        us.store
            .update_roster(|r| {
                r.apply_verified_rotation(
                    "studio",
                    rotated.rotation_chain(),
                    rotated.static_key().public_bytes(),
                    rotated.signing_key().public_key(),
                )?;
                Ok(())
            })
            .unwrap();
        let send = format!("group.send:{gid}");
        pool_us.authorize_peer(&other.id(), &send).unwrap();
        let report = pool_us.broadcast(None, b"after").await.unwrap();
        assert_eq!(
            report.delivered,
            vec![other.id()],
            "wire {wire}: {report:?}"
        );
        pool_us.close();
        pool_other.close();
    }
}

/// Counts the responder's transport writes.
struct CountingStream {
    inner: Box<dyn PathStream>,
    writes: Arc<AtomicUsize>,
}

struct CountingWriter {
    inner: Box<dyn PathWriter>,
    writes: Arc<AtomicUsize>,
}

#[async_trait]
impl PathWriter for CountingWriter {
    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.writes.fetch_add(1, AtomicOrdering::SeqCst);
        self.inner.send_chunk(bytes).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }
}

#[async_trait]
impl PathStream for CountingStream {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.writes.fetch_add(1, AtomicOrdering::SeqCst);
        self.inner.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.inner.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        let writes = self.writes;
        let (r, w) = self.inner.into_split();
        (r, Box::new(CountingWriter { inner: w, writes }))
    }
}

/// A raw Wire v2 sibling session from `b` into `pool_c.accept`.
struct Raw {
    driver: V2SessionDriver,
    roster: Roster,
    accept: tokio::task::JoinHandle<Result<String, RuntimeError>>,
    writes: Arc<AtomicUsize>,
}

/// `b`'s current `pair_bootstrap` with `c`.
fn bootstrap_of(b: &Node, c: &Node, gid: &str) -> V2PeerSecrets {
    let book = b.store.load_group_book().unwrap();
    super::bootstrap_secrets(&book, gid, &b.id(), &c.id(), current_unix_secs()).unwrap()
}

/// Dials a raw initiator from `b` with `secret` into `pool_c.accept` over a counted stream.
async fn raw_initiator(b: &Node, c: &Node, pool_c: &GroupPool, secret: &V2PeerSecrets) -> Raw {
    raw_initiator_over(b, c, pool_c, secret, |s| s).await
}

/// [`raw_initiator`] with the initiator's dialed stream wrapped by `wrap`.
async fn raw_initiator_over(
    b: &Node,
    c: &Node,
    pool_c: &GroupPool,
    secret: &V2PeerSecrets,
    wrap: impl FnOnce(Box<dyn PathStream>) -> Box<dyn PathStream>,
) -> Raw {
    let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let addr = listener.local_addr();
    let writes = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&writes);
    let pool = pool_c.clone();
    let accept = tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        pool.accept(Box::new(CountingStream {
            inner: stream,
            writes: counted,
        }))
        .await
    });
    let gid = pool_c.group_id().to_owned();
    let seq = pool_c.manifest().unwrap().seq;
    let mut roster = Roster::new();
    roster
        .insert_pinned_host(
            c.id(),
            "sibling".into(),
            *c.identity.static_key().public_bytes(),
            None,
            0,
            vec![],
        )
        .unwrap();
    roster
        .pin_signing_hash(&c.id(), c.identity.signing_key().public_key().sha256_hash())
        .unwrap();
    roster.upgrade_peer_to_v2(&c.id(), secret.clone()).unwrap();
    let locked = Mutex::new(roster);
    let stream = wrap(DirectDialer::new().dial(&addr.to_string()).await.unwrap());
    let driver = V2SessionDriver::connect_group_member(
        stream,
        &b.identity,
        &c.id(),
        *secret.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &locked,
        vec![GroupSeq { group_id: gid, seq }],
        current_unix_secs(),
    )
    .await
    .unwrap();
    Raw {
        driver,
        roster: locked.into_inner().unwrap(),
        accept,
        writes,
    }
}

/// Arms `gate`; returns its `reached` receiver and `release` sender.
fn arm_gate(gate: &super::TestGate) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (reached_tx, reached_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    *gate.lock().unwrap() = Some((reached_tx, release_rx));
    (reached_rx, release_tx)
}

fn gate_armed(gate: &super::TestGate) -> bool {
    gate.lock().unwrap().is_some()
}

async fn reached(rx: oneshot::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("gate not reached")
        .unwrap();
}

async fn verdict(
    accept: tokio::task::JoinHandle<Result<String, RuntimeError>>,
) -> Result<String, RuntimeError> {
    tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .expect("accept did not finish")
        .unwrap()
}

fn pairwise_of(node: &Node, gid: &str, peer: &Node) -> Option<V2PeerSecrets> {
    node.store
        .load_group_book()
        .unwrap()
        .pairwise_secrets(gid, &peer.id())
        .cloned()
}

fn permits_free(pool: &GroupPool) -> bool {
    pool.inner.pending_commits.available_permits() == super::MAX_PENDING_BOOTSTRAP_COMMITS
}

fn slot_initiator(pool: &GroupPool, peer: &Node) -> Option<String> {
    pool.inner
        .lock_state()
        .slots
        .get(&peer.id())
        .map(|l| l.initiator_id.clone())
}

/// A PING committing a bootstrap session: the responder writes nothing (no PONG) and persists
/// nothing until the commit; the PONG follows the install.
#[tokio::test]
async fn bootstrap_commit_on_ping_writes_nothing_before_persistence() {
    let b = Node::new(20).await;
    let c = Node::new(21).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let (staged, release_staged) = arm_gate(&pool_c.inner.hooks.staged_inbound);
    let (committed, release_committed) = arm_gate(&pool_c.inner.hooks.committed_inbound);
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    reached(staged).await;
    let w0 = raw.writes.load(AtomicOrdering::SeqCst);
    release_staged.send(()).unwrap();
    raw.driver.send_ping(7).await.unwrap();
    reached(committed).await;
    assert_eq!(
        raw.writes.load(AtomicOrdering::SeqCst),
        w0,
        "wrote before commit"
    );
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    release_committed.send(()).unwrap();
    loop {
        let ev = tokio::time::timeout(
            Duration::from_secs(5),
            raw.driver.next_event(current_unix_secs(), &mut raw.roster),
        )
        .await
        .unwrap()
        .unwrap();
        match ev {
            Some(SessionEvent::PongReceived(7)) => break,
            Some(_) => {}
            None => panic!("closed before PONG"),
        }
    }
    assert_eq!(
        pairwise_of(&c, &gid, &b).as_ref(),
        raw.driver.exported_v2_secrets()
    );
    assert_eq!(verdict(raw.accept).await.unwrap(), b.id());
    pool_c.close();
}

/// An eventless cover frame commits.
#[tokio::test]
async fn bootstrap_commit_on_cover_frame() {
    let b = Node::new(22).await;
    let c = Node::new(23).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let (committed, release) = arm_gate(&pool_c.inner.hooks.committed_inbound);
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    raw.driver.send_dummy_cover(256).await.unwrap();
    reached(committed).await;
    release.send(()).unwrap();
    assert_eq!(verdict(raw.accept).await.unwrap(), b.id());
    assert_eq!(
        pairwise_of(&c, &gid, &b).as_ref(),
        raw.driver.exported_v2_secrets()
    );
    pool_c.close();
}

/// The committing DATA frame is not lost: it is delivered after the install.
#[tokio::test]
async fn bootstrap_first_data_frame_is_delivered_after_commit() {
    let b = Node::new(24).await;
    let c = Node::new(25).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    raw.driver.send_data(b"first").await.unwrap();
    assert_eq!(verdict(raw.accept).await.unwrap(), b.id());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool_c.poll_event(left).await {
            Some(GroupEvent::AppData { payload, .. }) if payload == b"first" => break,
            Some(_) => {}
            None => panic!("first data frame lost"),
        }
    }
    pool_c.close();
}

/// A pool link keeps the pool's write limit, not the longer session default.
#[tokio::test]
async fn a_pool_link_keeps_the_pool_write_limit() {
    let b = Node::new(46).await;
    let c = Node::new(47).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let limit = Duration::from_millis(2500);
    let pool_c = open_pool_with(&c, &gid, |config| config.with_write_timeout(limit));
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    raw.driver.send_data(b"first").await.unwrap();
    assert_eq!(verdict(raw.accept).await.unwrap(), b.id());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool_c.poll_event(left).await {
            Some(GroupEvent::AppData { .. }) => break,
            Some(_) => {}
            None => panic!("no data from the link"),
        }
    }

    assert_eq!(
        pool_c.inner.lock_state().slots[&b.id()].io.write_limit(),
        limit
    );
    pool_c.close();
}

/// A pool shuts a dropped link down and still tells the member why.
#[tokio::test]
async fn a_dropped_pool_link_sends_its_close() {
    let b = Node::new(48).await;
    let c = Node::new(49).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    raw.driver.send_data(b"first").await.unwrap();
    assert_eq!(verdict(raw.accept).await.unwrap(), b.id());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool_c.poll_event(left).await {
            Some(GroupEvent::AppData { .. }) => break,
            Some(_) => {}
            None => panic!("no data from the link"),
        }
    }

    let link = Arc::clone(&pool_c.inner.lock_state().slots[&b.id()]);
    link.close_transport();

    let reason = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match raw.driver.next_event_now(&mut raw.roster).await {
                Ok(Some(SessionEvent::Closed { reason, .. })) => break reason,
                Ok(Some(_)) => {}
                other => panic!("no CLOSE from the pool: {other:?}"),
            }
        }
    })
    .await
    .expect("the link ends");
    assert_eq!(reason, "group member closed");
    pool_c.close();
}

/// CLOSE, EOF, or no frame within the commit timeout drop the session without persisting.
#[tokio::test]
async fn bootstrap_close_or_eof_before_commit_persists_nothing() {
    let b = Node::new(26).await;
    let c = Node::new(27).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let secret = bootstrap_of(&b, &c, &gid);
    for case in ["close", "eof", "timeout"] {
        let (_committed, _release) = arm_gate(&pool_c.inner.hooks.committed_inbound);
        if case == "timeout" {
            *pool_c.inner.hooks.commit_timeout.lock().unwrap() = Some(Duration::from_millis(50));
        }
        let mut raw = raw_initiator(&b, &c, &pool_c, &secret).await;
        let silent = match case {
            "close" => {
                raw.driver.send_close(1000, "bye").await.unwrap();
                None
            }
            "eof" => {
                drop(raw.driver);
                None
            }
            _ => Some(raw.driver),
        };
        let res = verdict(raw.accept).await;
        assert!(res.is_err(), "{case}: {res:?}");
        assert!(
            gate_armed(&pool_c.inner.hooks.committed_inbound),
            "{case}: committed"
        );
        assert_eq!(pairwise_of(&c, &gid, &b), None, "{case}");
        assert!(permits_free(&pool_c), "{case}");
        assert!(!pool_c.connected_peers().contains(&b.id()), "{case}");
        drop(silent);
    }
    pool_c.close();
}

/// Closing the pool cancels a session waiting for its commit frame.
#[tokio::test]
async fn close_cancels_a_pending_bootstrap_commit() {
    let b = Node::new(28).await;
    let c = Node::new(29).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let (staged, release) = arm_gate(&pool_c.inner.hooks.staged_inbound);
    let raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    reached(staged).await;
    pool_c.close();
    release.send(()).unwrap();
    let res = verdict(raw.accept).await;
    assert!(matches!(res, Err(RuntimeError::Closed)), "{res:?}");
    assert!(permits_free(&pool_c));
    drop(raw.driver);
}

/// Bootstrap sessions over the pending cap are refused at once and persist nothing.
#[tokio::test]
async fn pending_bootstrap_commits_are_capped() {
    let b = Node::new(30).await;
    let c = Node::new(31).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let secret = bootstrap_of(&b, &c, &gid);
    let held = Arc::clone(&pool_c.inner.pending_commits)
        .try_acquire_many_owned(u32::try_from(super::MAX_PENDING_BOOTSTRAP_COMMITS).unwrap())
        .unwrap();
    let raw = raw_initiator(&b, &c, &pool_c, &secret).await;
    let res = verdict(raw.accept).await;
    assert!(matches!(res, Err(RuntimeError::RateLimited(_))), "{res:?}");
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    drop(held);
    let mut raw = raw_initiator(&b, &c, &pool_c, &secret).await;
    raw.driver.send_ping(1).await.unwrap();
    assert_eq!(verdict(raw.accept).await.unwrap(), b.id());
    assert_eq!(
        pairwise_of(&c, &gid, &b).as_ref(),
        raw.driver.exported_v2_secrets()
    );
    pool_c.close();
}

/// A rotation landing while a bootstrap session waits for its commit refuses it at the commit.
#[tokio::test]
async fn rotation_before_commit_refuses_the_staged_session() {
    let b = Node::new(32).await;
    let c = Node::new(33).await;
    let (gid, m2, s2) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let (committed, release) = arm_gate(&pool_c.inner.hooks.committed_inbound);
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    raw.driver.send_ping(3).await.unwrap();
    reached(committed).await;
    let (m3, _) = renew_manifest(
        &m2,
        &GroupSigner::root(b.identity.signing_key()),
        &s2,
        GroupBuildParams::new(current_unix_secs()),
    )
    .unwrap();
    let s3 = V2GroupSecrets::generate(m3.seq).unwrap();
    store(&c, &m3, Some(&s3));
    release.send(()).unwrap();
    let res = verdict(raw.accept).await;
    assert!(
        matches!(
            res,
            Err(RuntimeError::Core(CoreError::GroupUnauthorized(_)))
        ),
        "{res:?}"
    );
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    pool_c.close();
}

/// Close landing after the commit frame authenticated and before the install (close's flag
/// and slot drain run in that window) publishes and persists nothing.
#[tokio::test]
async fn close_after_the_commit_frame_publishes_and_persists_nothing() {
    let b = Node::new(60).await;
    let c = Node::new(61).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let (committed, release) = arm_gate(&pool_c.inner.hooks.committed_inbound);
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    raw.driver.send_ping(5).await.unwrap();
    reached(committed).await;
    pool_c
        .inner
        .closed
        .store(true, std::sync::atomic::Ordering::Release);
    pool_c.disconnect_all();
    release.send(()).unwrap();
    let res = verdict(raw.accept).await;
    assert!(matches!(res, Err(RuntimeError::Closed)), "{res:?}");
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    assert!(pool_c.inner.lock_state().slots.is_empty());
    assert!(permits_free(&pool_c));
    pool_c.close();
}

/// A first REKEY commits; the DATA after it is delivered under the advanced receive key.
#[tokio::test]
async fn bootstrap_commit_on_rekey_then_data() {
    let b = Node::new(62).await;
    let c = Node::new(63).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let (committed, release) = arm_gate(&pool_c.inner.hooks.committed_inbound);
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    raw.driver.send_rekey().await.unwrap();
    reached(committed).await;
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    release.send(()).unwrap();
    assert_eq!(verdict(raw.accept).await.unwrap(), b.id());
    raw.driver.send_data(b"after rekey").await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool_c.poll_event(left).await {
            Some(GroupEvent::AppData { payload, .. }) if payload == b"after rekey" => break,
            Some(_) => {}
            None => panic!("data after the committing rekey lost"),
        }
    }
    assert_eq!(
        pairwise_of(&c, &gid, &b).as_ref(),
        raw.driver.exported_v2_secrets()
    );
    pool_c.close();
}

/// Flips the last byte of every chunk written once `armed` is set.
struct TamperStream {
    inner: Box<dyn PathStream>,
    armed: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait]
impl PathStream for TamperStream {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        if !self.armed.load(AtomicOrdering::SeqCst) || bytes.is_empty() {
            return self.inner.send_chunk(bytes).await;
        }
        let mut tampered = bytes.to_vec();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        self.inner.send_chunk(&tampered).await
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

/// A first frame that fails authentication drops the session without persisting.
#[tokio::test]
async fn bootstrap_first_frame_failing_authentication_persists_nothing() {
    let b = Node::new(64).await;
    let c = Node::new(65).await;
    let (gid, _, _) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    *pool_c.inner.hooks.commit_timeout.lock().unwrap() = Some(Duration::from_secs(2));
    let (_committed, _release) = arm_gate(&pool_c.inner.hooks.committed_inbound);
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&armed);
    let raw = raw_initiator_over(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid), |s| {
        Box::new(TamperStream {
            inner: s,
            armed: flag,
        })
    })
    .await;
    let mut driver = raw.driver;
    armed.store(true, AtomicOrdering::SeqCst);
    driver.send_ping(9).await.unwrap();
    let res = verdict(raw.accept).await;
    assert!(res.is_err(), "{res:?}");
    assert!(gate_armed(&pool_c.inner.hooks.committed_inbound));
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    assert!(permits_free(&pool_c));
    pool_c.close();
}

/// A rotation landing between pairwise persistence and the second admission check, with the
/// membership unchanged, refuses the session and removes the secrets it persisted.
#[tokio::test]
async fn rotation_after_persistence_refuses_and_removes_the_secrets() {
    let b = Node::new(66).await;
    let c = Node::new(67).await;
    let (gid, m2, s2) = seed(&b, &[&c], 2);
    let pool_c = open_pool(&c, &gid);
    let (m3, _) = renew_manifest(
        &m2,
        &GroupSigner::root(b.identity.signing_key()),
        &s2,
        GroupBuildParams::new(current_unix_secs()),
    )
    .unwrap();
    let s3 = V2GroupSecrets::generate(m3.seq).unwrap();
    let c_store = c.store.clone();
    arm(&pool_c.inner.hooks.after_pairwise_persist, move || {
        c_store
            .update_group_book(|book| {
                book.ingest_group_manifest(&m3, current_unix_secs(), None)?;
                book.install_secrets(&m3.group_id, s3)?;
                Ok(())
            })
            .unwrap();
    });
    let mut raw = raw_initiator(&b, &c, &pool_c, &bootstrap_of(&b, &c, &gid)).await;
    raw.driver.send_ping(4).await.unwrap();
    let res = verdict(raw.accept).await;
    assert!(hook_fired(&pool_c.inner.hooks.after_pairwise_persist));
    assert!(
        matches!(
            res,
            Err(RuntimeError::Core(CoreError::GroupUnauthorized(_)))
        ),
        "{res:?}"
    );
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    assert!(pool_c.inner.lock_state().slots.is_empty());
    pool_c.close();
}

/// Both members dial each other on first contact: both ends keep the link whose initiator has
/// the smaller id and hold its secrets, so a later pairwise-only reconnect works.
#[tokio::test]
async fn simultaneous_first_contact_keeps_the_lower_initiator_link() {
    let mut b = Node::new(34).await;
    let mut c = Node::new(35).await;
    let (gid, m2, s2) = seed(&b, &[&c], 2);
    let pool_b = b.serve(&gid);
    let pool_c = c.serve(&gid);
    let (b_staged, b_release) = arm_gate(&pool_b.inner.hooks.staged_inbound);
    let (c_staged, c_release) = arm_gate(&pool_c.inner.hooks.staged_inbound);
    let (b_done, b_done_release) = arm_gate(&pool_b.inner.hooks.inbound_done);
    let (c_done, c_done_release) = arm_gate(&pool_c.inner.hooks.inbound_done);
    let sender_b = pool_b.clone();
    let sender_c = pool_c.clone();
    let from_b = tokio::spawn(async move { sender_b.broadcast(None, b"from-b").await });
    let from_c = tokio::spawn(async move { sender_c.broadcast(None, b"from-c").await });
    reached(b_staged).await;
    reached(c_staged).await;
    for (sent, peer) in [(from_b, c.id()), (from_c, b.id())] {
        let report = tokio::time::timeout(Duration::from_secs(10), sent)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(report.delivered, vec![peer], "{report:?}");
    }
    b_release.send(()).unwrap();
    c_release.send(()).unwrap();
    reached(b_done).await;
    reached(c_done).await;
    b_done_release.send(()).unwrap();
    c_done_release.send(()).unwrap();
    let lower = std::cmp::min(b.id(), c.id());
    wait_until(|| {
        slot_initiator(&pool_b, &c).as_deref() == Some(lower.as_str())
            && slot_initiator(&pool_c, &b).as_deref() == Some(lower.as_str())
    })
    .await;
    let pw = pairwise_of(&b, &gid, &c);
    assert!(pw.is_some());
    assert_eq!(pairwise_of(&c, &gid, &b), pw);

    let (m3, _) = renew_manifest(
        &m2,
        &GroupSigner::root(b.identity.signing_key()),
        &s2,
        GroupBuildParams::new(current_unix_secs()),
    )
    .unwrap();
    store(&b, &m3, None);
    store(&c, &m3, None);
    wait_until(|| {
        pool_b.manifest().unwrap().seq == m3.seq && pool_c.manifest().unwrap().seq == m3.seq
    })
    .await;
    pool_b.disconnect_all();
    pool_c.disconnect_all();
    let report = pool_b.broadcast(None, b"pairwise-only").await.unwrap();
    assert_eq!(report.delivered, vec![c.id()], "{report:?}");
    assert_eq!(pairwise_of(&b, &gid, &c), pw);
    assert_eq!(pairwise_of(&c, &gid, &b), pw);
    pool_b.close();
    pool_c.close();
}

/// One peer holding more than its share of pending commits is refused, while another
/// member's bootstrap session still commits.
#[tokio::test]
async fn one_peer_cannot_hold_every_pending_bootstrap_commit() {
    let b = Node::new(36).await;
    let c = Node::new(37).await;
    let d = Node::new(38).await;
    let (gid, _, _) = seed(&b, &[&c, &d], 2);
    let pool_c = open_pool(&c, &gid);
    let from_b = bootstrap_of(&b, &c, &gid);
    let mut silent = Vec::new();
    for _ in 0..super::MAX_PENDING_BOOTSTRAP_COMMITS_PER_PEER {
        silent.push(raw_initiator(&b, &c, &pool_c, &from_b).await);
    }
    wait_until(|| {
        pool_c.inner.pending_commits.available_permits()
            == super::MAX_PENDING_BOOTSTRAP_COMMITS - super::MAX_PENDING_BOOTSTRAP_COMMITS_PER_PEER
    })
    .await;
    let over = raw_initiator(&b, &c, &pool_c, &from_b).await;
    let res = verdict(over.accept).await;
    assert!(matches!(res, Err(RuntimeError::RateLimited(_))), "{res:?}");

    let mut other = raw_initiator(&d, &c, &pool_c, &bootstrap_of(&d, &c, &gid)).await;
    other.driver.send_ping(9).await.unwrap();
    assert_eq!(verdict(other.accept).await.unwrap(), d.id());
    assert_eq!(
        pairwise_of(&c, &gid, &d).as_ref(),
        other.driver.exported_v2_secrets()
    );
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    drop(silent);
    pool_c.close();
}

/// Builds a Wire v2 group rooted at `root` whose members advertise `hints[i]` (root first),
/// and stores it with its key in every node's book.
fn seed_hinted(
    root: &Node,
    others: &[&Node],
    hints: &[Vec<String>],
) -> (String, GroupManifest, V2GroupSecrets) {
    seed_hinted_wire(root, others, hints, 2)
}

/// [`seed_hinted`] with the given wire floor.
fn seed_hinted_wire(
    root: &Node,
    others: &[&Node],
    hints: &[Vec<String>],
    wire: u8,
) -> (String, GroupManifest, V2GroupSecrets) {
    let gid = group_id_from_root(root.identity.signing_key().public_key());
    let params = GroupBuildParams::new(current_unix_secs());
    let hinted = |node: &Node, i: usize| {
        let mut m = node.member(&gid);
        m.endpoints.clone_from(&hints[i]);
        m
    };
    let (mut manifest, mut secrets) = create_group(
        root.identity.signing_key(),
        "relay",
        wire,
        hinted(root, 0),
        params,
    )
    .unwrap();
    let signer = GroupSigner::root(root.identity.signing_key());
    for (i, node) in others.iter().enumerate() {
        (manifest, secrets) =
            add_member(&manifest, &signer, hinted(node, i + 1), &secrets, params).unwrap();
    }
    for node in std::iter::once(root).chain(others.iter().copied()) {
        store(node, &manifest, Some(&secrets));
    }
    (gid, manifest, secrets)
}

fn relay_pool(node: &Node, gid: &str) -> GroupPool {
    GroupPool::open(
        node.store.clone(),
        Arc::clone(&node.identity),
        gid,
        GroupPoolConfig::new(vec![]).with_relay_listen(true),
        None,
    )
    .unwrap()
}

async fn local_relay() -> crate::providers::EmbeddedRelay {
    crate::providers::EmbeddedRelay::start(tendril_relay::RelayConfig {
        host: "127.0.0.1".to_owned(),
        ..tendril_relay::RelayConfig::default()
    })
    .await
    .unwrap()
}

/// `group_mailbox(device)` under `secrets`.
fn mailbox_of(secrets: &V2GroupSecrets, device: &str) -> [u8; 32] {
    *tendril_core::group::derive_group_mailbox_secret(
        secrets.group_rendezvous_key(),
        secrets.seq(),
        device,
    )
}

async fn probe(secret: [u8; 32], url: &str, epoch: u64) -> Result<(), RuntimeError> {
    crate::providers::RelayV2Dialer::new(secret)
        .connect_for_epoch(url, epoch)
        .await
        .map(drop)
}

fn is_offline(res: &Result<(), RuntimeError>) -> bool {
    matches!(res, Err(e @ RuntimeError::RelayOffline(_)) if e.to_string() == "v2 relay dial rejected: offline")
}

async fn wait_registered(secret: [u8; 32], url: &str, epoch: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe(secret, url, epoch).await.is_err() {
        assert!(Instant::now() < deadline, "mailbox never registered");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_offline(secret: [u8; 32], url: &str, epoch: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let res = probe(secret, url, epoch).await;
        if is_offline(&res) {
            return;
        }
        assert!(res.is_ok(), "unexpected probe error: {res:?}");
        assert!(Instant::now() < deadline, "mailbox never released");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn epoch_now() -> u64 {
    tendril_core::v2::epoch_for_unix(current_unix_secs())
}

/// Closing a pool while its mailbox listener is about to bind registers nothing.
#[tokio::test]
async fn close_during_mailbox_bind_registers_nothing() {
    let relay = local_relay().await;
    let url = relay.ws_v2_url();
    let epoch = epoch_now();
    let b = Node::new(40).await;
    let (gid, _, secrets) = seed_hinted(&b, &[], &[vec![url.clone()]]);
    let pool = relay_pool(&b, &gid);
    let (reached_rx, mut release) = arm_gate(&pool.inner.hooks.before_mailbox_bind);
    reached(reached_rx).await;
    pool.close();
    tokio::time::timeout(Duration::from_secs(5), release.closed())
        .await
        .expect("mailbox task not dropped");
    let res = probe(mailbox_of(&secrets, &b.id()), &url, epoch).await;
    assert!(is_offline(&res), "{res:?}");
    assert!(pool.inner.relay_mailboxes.lock().unwrap().is_empty());
    assert!(pool.inner.tasks.lock().unwrap().is_empty());
}

/// The watcher of the stored state ends with its runtime. The next call starts one on its own.
#[test]
fn one_book_watcher_runs_at_a_time_and_none_after_close() {
    let first = tokio::runtime::Runtime::new().unwrap();
    let node = first.block_on(Node::new(44));
    let (gid, _, _) = seed(&node, &[], 2);
    let pool = first.block_on(async { open_pool(&node, &gid) });
    let running = || {
        let tasks = pool.inner.tasks.lock().unwrap();
        tasks.iter().filter(|task| !task.is_finished()).count()
    };
    assert_eq!(running(), 1);
    drop(first);
    assert_eq!(running(), 0);

    let second = tokio::runtime::Runtime::new().unwrap();
    std::thread::scope(|threads| {
        for _ in 0..8 {
            threads.spawn(|| {
                let _guard = second.enter();
                pool.ensure_book_watcher();
            });
        }
    });
    assert_eq!(running(), 1);
    pool.close();
    let _guard = second.enter();
    pool.ensure_book_watcher();
    assert_eq!(running(), 0);
}

/// A task tracked after close is aborted at once.
#[tokio::test]
async fn track_after_close_aborts_the_task() {
    let b = Node::new(41).await;
    let (gid, _, _) = seed(&b, &[], 2);
    let pool = open_pool(&b, &gid);
    pool.close();
    let task = tokio::spawn(std::future::pending::<()>());
    pool.inner.track(task.abort_handle());
    let res = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap();
    assert!(res.unwrap_err().is_cancelled());
}

/// A rotation landing while a relay-arrived bootstrap session waits for its commit refuses
/// the session and moves the registration to the new mailbox.
#[tokio::test]
async fn rotation_during_an_inflight_relay_accept_refuses_and_rotates() {
    let relay = local_relay().await;
    let url = relay.ws_v2_url();
    let epoch = epoch_now();
    let b = Node::new(42).await;
    let c = Node::new(43).await;
    let (gid, m2, s2) = seed_hinted(&b, &[&c], &[vec![], vec![url.clone()]]);
    let pool_b = relay_pool(&b, &gid);
    let pool_c = relay_pool(&c, &gid);
    let old_c = mailbox_of(&s2, &c.id());
    wait_registered(old_c, &url, epoch).await;
    let (staged, release_staged) = arm_gate(&pool_c.inner.hooks.staged_inbound);
    let (done, release_done) = arm_gate(&pool_c.inner.hooks.inbound_done);
    let sender = pool_b.clone();
    let sent = tokio::spawn(async move { sender.broadcast(None, b"relay").await });
    reached(staged).await;
    let (m3, _) = renew_manifest(
        &m2,
        &GroupSigner::root(b.identity.signing_key()),
        &s2,
        GroupBuildParams::new(current_unix_secs()),
    )
    .unwrap();
    let s3 = V2GroupSecrets::generate(m3.seq).unwrap();
    store(&c, &m3, Some(&s3));
    release_staged.send(()).unwrap();
    reached(done).await;
    assert_eq!(pairwise_of(&c, &gid, &b), None);
    assert!(slot_initiator(&pool_c, &b).is_none());
    release_done.send(()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(10), sent).await;
    wait_offline(old_c, &url, epoch).await;
    wait_registered(mailbox_of(&s3, &c.id()), &url, epoch).await;
    pool_b.close();
    pool_c.close();
}

#[tokio::test]
async fn relay_mailbox_plan_rules() {
    let b = Node::new(44).await;
    let c = Node::new(45).await;
    let hints = vec![
        "wss://relay.example/v2/relay".to_owned(),
        "wss://relay.example:443/v2/relay".to_owned(),
        "wss://other.example/v1/relay".to_owned(),
    ];
    let (gid, m2, s2) = seed_hinted(&b, &[&c], &[vec![], hints]);
    let now = current_unix_secs();
    let book = c.store.load_group_book().unwrap();
    let plan = super::relay_mailbox_plan(&book, None, &gid, &c.id(), now, true);
    assert_eq!(plan.len(), 1, "one entry per relay host");
    assert_eq!(plan[0].0, "relay.example");
    assert_eq!(plan[0].1, "wss://relay.example/v2/relay");
    assert_eq!(*plan[0].2, mailbox_of(&s2, &c.id()));
    let v1 = super::relay_v1_plan(&book, None, &gid, &c.id(), now, true, &[]);
    assert_eq!(
        v1,
        vec![(
            "other.example".to_owned(),
            "wss://other.example/v1/relay".to_owned()
        )]
    );
    let served = ["wss://other.example:443/v1/relay".to_owned()];
    assert!(super::relay_v1_plan(&book, None, &gid, &c.id(), now, true, &served).is_empty());

    assert!(super::relay_mailbox_plan(&book, None, &gid, &c.id(), now, false).is_empty());
    assert!(super::relay_v1_plan(&book, None, &gid, &c.id(), now, false, &[]).is_empty());
    let expired = now + 365 * 24 * 3600;
    assert!(super::relay_mailbox_plan(&book, None, &gid, &c.id(), expired, true).is_empty());
    assert!(super::relay_v1_plan(&book, None, &gid, &c.id(), expired, true, &[]).is_empty());
    let crl = signed_list(&b.id(), 1, vec![c.id()], b.identity.signing_key());
    assert!(super::relay_mailbox_plan(&book, Some(&crl), &gid, &c.id(), now, true).is_empty());
    assert!(super::relay_v1_plan(&book, Some(&crl), &gid, &c.id(), now, true, &[]).is_empty());

    let mut keyless = book.clone();
    keyless.drop_secrets(&gid);
    assert!(super::relay_mailbox_plan(&keyless, None, &gid, &c.id(), now, true).is_empty());

    let (m3, _) = remove_member(
        &m2,
        &GroupSigner::root(b.identity.signing_key()),
        &c.id(),
        &s2,
        GroupBuildParams::new(now),
    )
    .unwrap();
    let mut removed = book.clone();
    removed.ingest_group_manifest(&m3, now, None).unwrap();
    assert!(super::relay_mailbox_plan(&removed, None, &gid, &c.id(), now, true).is_empty());
    assert!(super::relay_v1_plan(&removed, None, &gid, &c.id(), now, true, &[]).is_empty());

    let d = Node::new(46).await;
    let e = Node::new(47).await;
    let v2_only = vec!["wss://relay.example/v2/relay".to_owned()];
    let (gid1, _, _) = seed_hinted_wire(&d, &[&e], &[vec![], v2_only], 1);
    let book1 = e.store.load_group_book().unwrap();
    assert!(
        super::relay_mailbox_plan(&book1, None, &gid1, &e.id(), now, true).is_empty(),
        "a wire floor 1 group registers no group mailbox"
    );
}

#[test]
fn is_v2_relay_url_accepts_only_v2_paths() {
    for ok in [
        "ws://h/v2/relay",
        "wss://h:1/v2/relay?x",
        "relay:ws://h/v2/relay",
    ] {
        assert!(super::is_v2_relay_url(ok), "{ok}");
    }
    for no in ["ws://h/v1/relay", "ws://h/v2/relayx", "https://h/v2/relay"] {
        assert!(!super::is_v2_relay_url(no), "{no}");
    }
}

/// A duplicate `/v1/relay` mailbox claim in one process is declined, and the first claim is
/// released on drop.
#[test]
fn duplicate_v1_mailbox_claim_is_declined() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let first = super::V1MailboxClaim::take("dup-relay-pub", "dup.example");
        let second = super::V1MailboxClaim::take("dup-relay-pub", "dup.example");
        let _ = tx.send((first.is_some(), second.is_some()));
        drop(first);
        let again = super::V1MailboxClaim::take("dup-relay-pub", "dup.example");
        let _ = tx.send((again.is_some(), false));
    });
    let wait = Duration::from_secs(5);
    let claimed = rx.recv_timeout(wait).expect("duplicate claim hung");
    assert_eq!(claimed, (true, false));
    let again = rx.recv_timeout(wait).expect("claim not released");
    assert!(again.0);
}

fn v1_claim_held(node: &Node, host: &str) -> bool {
    let relay_pub =
        tendril_core::crypto::b64url_encode(node.identity.signing_key().ed25519_public_bytes());
    super::V1_MAILBOX_CLAIMS
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|c| c.contains(&(relay_pub, host.to_owned())))
}

/// A refresh that fails closed (here the root CRL turns unresolvable after the root's key
/// rotation) releases every relay mailbox, `/v2/relay` registration and `/v1/relay` claim alike,
/// and keeps them released while it keeps failing.
#[tokio::test]
async fn failing_refresh_releases_relay_mailboxes() {
    let relay = local_relay().await;
    let v2_url = relay.ws_v2_url();
    let v1_url = relay.ws_url();
    let epoch = epoch_now();
    let b = Node::new(70).await;
    let c = Node::new(71).await;
    let (gid, _, s1) = seed_hinted(&b, &[&c], &[vec![], vec![v2_url.clone(), v1_url]]);
    let list = signed_list(&b.id(), 1, vec![], b.identity.signing_key());
    pin_root_with_list(&c, &b, &b.id(), list);
    let pool_c = relay_pool(&c, &gid);
    let mc = mailbox_of(&s1, &c.id());
    wait_registered(mc, &v2_url, epoch).await;
    wait_until(|| v1_claim_held(&c, "127.0.0.1")).await;

    let mut rotated = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x41 + 70; 32]),
        SigningKeypair::from_seed([0x51 + 70; 32]),
    );
    rotated
        .rotate(
            StaticKeypair::from_scalar([0xD5; 32]),
            SigningKeypair::from_seed([0xD6; 32]),
            current_unix_secs(),
        )
        .unwrap();
    let new_pub = rotated.signing_key().public_key().clone();
    c.store
        .update_roster(|roster| {
            roster.apply_verified_rotation(
                &b.id(),
                rotated.rotation_chain(),
                rotated.static_key().public_bytes(),
                &new_pub,
            )?;
            Ok(())
        })
        .unwrap();
    wait_offline(mc, &v2_url, epoch).await;
    wait_until(|| !v1_claim_held(&c, "127.0.0.1")).await;
    wait_until(|| pool_c.inner.relay_mailboxes.lock().unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let res = probe(mc, &v2_url, epoch).await;
    assert!(is_offline(&res), "re-registered while failing: {res:?}");
    pool_c.close();
}

/// Close landing between the reconcile's `closed` check and the spawn: the spawned task never
/// reaches its bind, even when a worker runs it before the spawner tracks it.
#[test]
fn close_racing_the_mailbox_spawn_never_starts_the_task() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let b = rt.block_on(Node::new(72));
    let (gid, _, _) = seed(&b, &[], 2);
    // Opened outside the runtime: no book watcher, so only this test reconciles.
    let pool = open_pool(&b, &gid);
    let (mut bind_reached, _release) = arm_gate(&pool.inner.hooks.before_mailbox_bind);
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&started);
    let racing = pool.clone();
    arm(&pool.inner.hooks.after_mailbox_spawn, move || {
        racing
            .inner
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if bind_reached.try_recv().is_ok() {
                seen.store(true, AtomicOrdering::SeqCst);
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let plan = vec![(
        "v2 127.0.0.1".to_owned(),
        "ws://127.0.0.1:9/v2/relay".to_owned(),
        Some(zeroize::Zeroizing::new([7u8; 32])),
    )];
    rt.block_on(async {
        pool.inner.reconcile_relay_mailboxes(plan);
        let task = pool
            .inner
            .relay_mailboxes
            .lock()
            .unwrap()
            .values()
            .next()
            .map(|m| m.task.clone())
            .expect("task recorded");
        wait_until(|| task.is_finished()).await;
    });
    assert!(hook_fired(&pool.inner.hooks.after_mailbox_spawn));
    assert!(
        !started.load(AtomicOrdering::SeqCst),
        "mailbox task started after close"
    );
    assert!(gate_armed(&pool.inner.hooks.before_mailbox_bind));
    pool.close();
    drop(pool);
    drop(b);
}

#[test]
fn group_candidates_from_hints_suppress_v1_p2p_only_when_v2_p2p_active() {
    let hints = vec![
        "direct:127.0.0.1:9000".to_owned(),
        "iroh://abcdefghijklmnopqrstuvwxyz234567".to_owned(),
        "p2p:iroh://v2?relay=https://r1.example".to_owned(),
        "wss://relay.example/v2/relay".to_owned(),
        "wss://relay.example/v1/relay".to_owned(),
    ];
    let with_v2 = super::candidates_from_hints(&hints, true, true);
    let addrs_v2: Vec<(&str, usize)> = with_v2.iter().map(|c| (c.addr.as_str(), c.id)).collect();
    assert_eq!(
        addrs_v2,
        vec![
            ("127.0.0.1:9000", 0),
            ("iroh://v2?relay=https://r1.example", 1),
            ("wss://relay.example/v2/relay", 2),
            ("wss://relay.example/v1/relay", 3),
        ]
    );

    let without_v2_p2p = super::candidates_from_hints(&hints, true, false);
    let addrs_v1: Vec<(&str, usize)> = without_v2_p2p
        .iter()
        .map(|c| (c.addr.as_str(), c.id))
        .collect();
    assert_eq!(
        addrs_v1,
        vec![
            ("127.0.0.1:9000", 0),
            ("iroh://abcdefghijklmnopqrstuvwxyz234567", 1),
            ("wss://relay.example/v2/relay", 2),
            ("wss://relay.example/v1/relay", 3),
        ]
    );
}

#[cfg(feature = "p2p-iroh")]
#[tokio::test]
async fn p2p_v2_plan_deduplicates_relay_sets_and_respects_floor_and_revocation() {
    use tendril_core::group::GroupBook;
    let a = Node::new(71).await;
    let b = Node::new(72).await;
    let c = Node::new(73).await;
    let b_hints = vec![
        "iroh://v2?relay=https://r2.example&relay=https://r1.example".to_owned(),
        "iroh://v2?relay=https://r1.example/&relay=https://r2.example/".to_owned(),
        "iroh://v2?relay=https://r2.example&relay=https://r3.example".to_owned(),
    ];
    let now_ts = current_unix_secs();
    let params = GroupBuildParams::new(now_ts);
    let gid = group_id_from_root(a.identity.signing_key().public_key());
    let (m1, secrets) = create_group(
        a.identity.signing_key(),
        "p2p-plan-v2",
        2,
        a.member(&gid),
        params,
    )
    .unwrap();
    let signer = GroupSigner::root(a.identity.signing_key());
    let mut b_member = b.member(&gid);
    b_member.endpoints = b_hints.clone();
    let (manifest, s2) = add_member(&m1, &signer, b_member, &secrets, params).unwrap();
    let mut book = GroupBook::default();
    book.ingest_group_manifest(&manifest, now_ts, None).unwrap();
    book.install_secrets(&gid, s2.clone()).unwrap();

    let plan = super::p2p_v2_plan(&book, None, &gid, &b.id(), now_ts, true, None);
    assert_eq!(
        plan.len(),
        1,
        "overlapping relay sets must collapse into one merged listener"
    );
    assert_eq!(
        plan[0].0,
        "custom:https://r1.example/ https://r2.example/ https://r3.example/"
    );
    assert_eq!(
        super::p2p_v2_plan(&book, None, &gid, &b.id(), now_ts, false, None).len(),
        0,
        "relay_listen=false produces empty plan"
    );

    // min_wire_version < 2 yields empty p2p plan.
    let (v1_m1, v1_s1) = create_group(
        a.identity.signing_key(),
        "p2p-plan-v1",
        1,
        a.member(&gid),
        params,
    )
    .unwrap();
    let mut v1_member = c.member(&gid);
    v1_member.endpoints = b_hints;
    let (v1_m2, v1_s2) = add_member(&v1_m1, &signer, v1_member, &v1_s1, params).unwrap();
    let mut v1_book = GroupBook::default();
    v1_book.ingest_group_manifest(&v1_m2, now_ts, None).unwrap();
    v1_book.install_secrets(&gid, v1_s2).unwrap();
    assert!(super::p2p_v2_plan(&v1_book, None, &gid, &c.id(), now_ts, true, None).is_empty());

    // Member removal yields empty p2p plan.
    let (m3, s3) = remove_member(&manifest, &signer, &b.id(), &s2, params).unwrap();
    let mut rem_book = GroupBook::default();
    rem_book.ingest_group_manifest(&m3, now_ts, None).unwrap();
    rem_book.install_secrets(&gid, s3).unwrap();
    assert!(super::p2p_v2_plan(&rem_book, None, &gid, &b.id(), now_ts, true, None).is_empty());
}

#[cfg(feature = "p2p-iroh")]
#[tokio::test]
async fn p2p_v2_plan_preserves_hint_order_cap_and_keeps_explicit_relays_pure() {
    use tendril_core::group::GroupBook;
    use zeroize::Zeroizing;

    use crate::providers::{P2pOptions, P2pRelayAuth, P2pRelayMode};

    let a = Node::new(76).await;
    let b = Node::new(77).await;
    let now_ts = current_unix_secs();
    let params = GroupBuildParams::new(now_ts);
    let gid = group_id_from_root(a.identity.signing_key().public_key());
    let (m1, secrets) = create_group(
        a.identity.signing_key(),
        "p2p-plan-cap",
        2,
        a.member(&gid),
        params,
    )
    .unwrap();
    let signer = GroupSigner::root(a.identity.signing_key());

    // 1. Nine unique explicit ?relay= hints: manifest order must keep the first 8 before sorting.
    let mut cap_member = b.member(&gid);
    cap_member.endpoints = vec![
        "iroh://v2?relay=https://z9.example".to_owned(),
        "iroh://v2?relay=https://a1.example&relay=https://a2.example&relay=https://a3.example&relay=https://a4.example".to_owned(),
        "iroh://v2?relay=https://a5.example&relay=https://a6.example&relay=https://a7.example&relay=https://a8.example".to_owned(),
    ];
    let (cap_m, cap_s) = add_member(&m1, &signer, cap_member, &secrets, params).unwrap();
    let mut cap_book = GroupBook::default();
    cap_book
        .ingest_group_manifest(&cap_m, now_ts, None)
        .unwrap();
    cap_book.install_secrets(&gid, cap_s).unwrap();
    let cap_plan = super::p2p_v2_plan(&cap_book, None, &gid, &b.id(), now_ts, true, None);
    assert_eq!(cap_plan.len(), 1);
    assert!(
        cap_plan[0].0.contains("https://z9.example/"),
        "first hinted relay must survive the 8-URL cap before canonical sort"
    );
    for idx in 1..=7 {
        assert!(
            cap_plan[0].0.contains(&format!("https://a{idx}.example/")),
            "hint {idx} must be retained"
        );
    }
    assert!(
        !cap_plan[0].0.contains("https://a8.example/"),
        "9th unique relay in manifest order must be truncated"
    );

    // 2. Explicit ?relay= hints paired with a bare iroh://v2 hint must not mix default relays,
    // so authenticated custom relays retain relay_auth.
    let mut auth_member = b.member(&gid);
    auth_member.endpoints = vec![
        "iroh://v2?relay=https://op.example.test".to_owned(),
        "iroh://v2".to_owned(),
    ];
    let (auth_m, auth_s) = add_member(&m1, &signer, auth_member, &secrets, params).unwrap();
    let mut auth_book = GroupBook::default();
    auth_book
        .ingest_group_manifest(&auth_m, now_ts, None)
        .unwrap();
    auth_book.install_secrets(&gid, auth_s).unwrap();
    let auth_plan = super::p2p_v2_plan(&auth_book, None, &gid, &b.id(), now_ts, true, None);
    assert_eq!(auth_plan.len(), 1);
    assert_eq!(auth_plan[0].0, "custom:https://op.example.test/");
    let mut cfg_opts =
        P2pOptions::for_dialer(P2pRelayMode::Custom("https://op.example.test/".to_owned()));
    cfg_opts.relay_auth = Some(P2pRelayAuth::BearerToken(Zeroizing::new(
        "secret-tok".to_owned(),
    )));
    let listener_opts =
        super::build_group_p2p_v2_listener_options(auth_plan[0].1.clone(), Some(&cfg_opts), None);
    assert!(
        listener_opts.relay_auth.is_some(),
        "explicit authenticated custom relay must keep relay_auth even alongside bare hint"
    );

    // 3. Bare-only hints still resolve to the configured default relay mode.
    let mut bare_member = b.member(&gid);
    bare_member.endpoints = vec!["iroh://v2".to_owned()];
    let (bare_m, bare_s) = add_member(&m1, &signer, bare_member, &secrets, params).unwrap();
    let mut bare_book = GroupBook::default();
    bare_book
        .ingest_group_manifest(&bare_m, now_ts, None)
        .unwrap();
    bare_book.install_secrets(&gid, bare_s).unwrap();
    let default_bare = super::p2p_v2_plan(&bare_book, None, &gid, &b.id(), now_ts, true, None);
    assert_eq!(default_bare.len(), 1);
    assert_eq!(default_bare[0].0, "default");
    let custom_bare = super::p2p_v2_plan(
        &bare_book,
        None,
        &gid,
        &b.id(),
        now_ts,
        true,
        Some(&cfg_opts),
    );
    assert_eq!(custom_bare.len(), 1);
    assert_eq!(custom_bare[0].0, "custom:https://op.example.test/");

    // 4. Unconfigured loopback manifest ?relay= hints must fail closed when allow_private_addrs=false.
    let loopback_opts = super::build_group_p2p_v2_listener_options(
        P2pRelayMode::Custom("http://127.0.0.1:9/".to_owned()),
        None,
        Some(false),
    );
    let bind_err = match crate::providers::P2pV2Listener::bind(
        loopback_opts,
        Arc::new(|| Some(Zeroizing::new([0x44; 32]))),
    )
    .await
    {
        Ok(listener) => {
            listener.close().await;
            panic!("unconfigured loopback manifest relay must fail closed");
        }
        Err(err) => err,
    };
    assert!(
        bind_err.to_string().contains("forbidden address"),
        "expected forbidden address error, got: {bind_err}"
    );
}

#[cfg(feature = "p2p-iroh")]
#[test]
fn group_p2p_v2_listener_options_preserve_split_defaults_and_gate_relay_auth() {
    use crate::providers::{
        P2pOptions, P2pRelayAuth, P2pRelayMode, default_p2p_listener_port_mapping,
    };
    use zeroize::Zeroizing;

    let mut cfg_opts =
        P2pOptions::for_dialer(P2pRelayMode::Custom("https://op.example.test/".to_owned()));
    cfg_opts.relay_auth = Some(P2pRelayAuth::BearerToken(Zeroizing::new(
        "secret-tok".to_owned(),
    )));
    assert!(
        !cfg_opts.port_mapping,
        "dialer cfg_opts defaults port_mapping to false"
    );

    // None listener override keeps D5 listener default even when dialer cfg_opts has false.
    let n0_listener =
        super::build_group_p2p_v2_listener_options(P2pRelayMode::N0Public, Some(&cfg_opts), None);
    assert_eq!(
        n0_listener.port_mapping,
        default_p2p_listener_port_mapping()
    );
    assert!(
        n0_listener.relay_auth.is_none(),
        "N0Public must never receive operator P2pRelayAuth"
    );

    let disabled_listener = super::build_group_p2p_v2_listener_options(
        P2pRelayMode::Disabled,
        Some(&cfg_opts),
        Some(false),
    );
    assert!(!disabled_listener.port_mapping);
    assert!(disabled_listener.relay_auth.is_none());

    // Unconfigured custom relay from a manifest must never receive operator relay_auth and must
    // mark uri_derived_relays so allow_private_addrs = false blocks private/loopback IPs.
    let foreign_listener = super::build_group_p2p_v2_listener_options(
        P2pRelayMode::Custom("https://foreign.example.test/".to_owned()),
        Some(&cfg_opts),
        None,
    );
    assert!(foreign_listener.relay_auth.is_none());
    assert!(
        foreign_listener.uri_derived_relays,
        "unconfigured manifest relay must enable uri_derived_relays"
    );
    assert!(
        super::build_group_p2p_v2_listener_options(
            P2pRelayMode::Custom("http://127.0.0.1:9/".to_owned()),
            None,
            Some(false),
        )
        .uri_derived_relays,
        "manifest custom relay with cfg_opts=None must enable uri_derived_relays"
    );

    // Matching operator relay receives relay_auth, stays trusted, and honors explicit override.
    let op_listener = super::build_group_p2p_v2_listener_options(
        P2pRelayMode::Custom("https://op.example.test".to_owned()),
        Some(&cfg_opts),
        Some(true),
    );
    assert!(op_listener.port_mapping);
    assert!(op_listener.relay_auth.is_some());
    assert!(
        !op_listener.uri_derived_relays,
        "configured operator relay remains trusted"
    );
}

#[cfg(feature = "p2p-iroh")]
#[test]
fn group_p2p_v2_listener_options_zero_fixed_bind_ports() {
    use std::net::{SocketAddrV4, SocketAddrV6};

    use crate::providers::{P2pBindAddrs, P2pOptions, P2pRelayMode};

    let v4_fixed: SocketAddrV4 = "127.0.0.1:41234".parse().unwrap();
    let v6_fixed: SocketAddrV6 = "[::1]:51234".parse().unwrap();
    let cfg_opts =
        P2pOptions::for_dialer(P2pRelayMode::Disabled).with_bind_addrs(P2pBindAddrs::Only {
            v4: Some(v4_fixed),
            v6: Some(v6_fixed),
        });
    let listener =
        super::build_group_p2p_v2_listener_options(P2pRelayMode::Disabled, Some(&cfg_opts), None);
    assert_eq!(
        listener.bind_addrs,
        P2pBindAddrs::Only {
            v4: Some("127.0.0.1:0".parse().unwrap()),
            v6: Some("[::1]:0".parse().unwrap()),
        }
    );
}

#[cfg(feature = "p2p-iroh")]
#[tokio::test]
async fn group_relay_dialers_omit_p2p_v2_when_p2p_unconfigured() {
    let a = Node::new(74).await;
    let b = Node::new(75).await;
    let (gid, _, _) = seed(&a, &[&b], 2);
    let dialers: Vec<Arc<dyn PathDialer>> = vec![Arc::new(DirectDialer::new())];
    let pool = GroupPool::open(
        a.store.clone(),
        Arc::clone(&a.identity),
        &gid,
        GroupPoolConfig::new(dialers),
        None,
    )
    .unwrap();
    let out = pool
        .inner
        .relay_dialers(None, Some(&[0x55; 32]), "relaypub");
    assert!(
        !out.iter().any(|d| d.provider_id() == ProviderId::P2p),
        "unconfigured P2P must not inject N0Public P2pV2Dialer fallback"
    );
    pool.close();
}

#[tokio::test]
async fn a_revoke_between_look_and_pop_drops_the_waiting_message() {
    let mut host = Node::new(112).await;
    let member = Node::new(113).await;
    let (gid, _, _) = seed(&host, &[&member], 1);
    let pool = host.serve(&gid);
    let sender = open_pool(&member, &gid);
    sender.broadcast(None, b"msg").await.unwrap();
    wait_until(|| pool.inner.events.data_is_next()).await;
    pool.inner.changes.note_view();
    let host_store = host.store.clone();
    let host_id = Arc::clone(&host.identity);
    let member_id = member.id();
    let gid_for_hook = gid.clone();
    arm(&pool.inner.hooks.before_pop, move || {
        super::group_remove_member(&host_store, &host_id, &gid_for_hook, &member_id).unwrap();
    });
    let mut got = Vec::new();
    let mut dropped = Vec::new();
    while let Some(event) = pool.poll_event(Duration::from_millis(200)).await {
        match event {
            GroupEvent::AppData { payload, .. } => got.push(payload),
            GroupEvent::Audit(audit) if audit.reason.contains("waiting messages dropped") => {
                dropped.push(audit.reason);
            }
            _ => {}
        }
    }
    assert!(hook_fired(&pool.inner.hooks.before_pop));
    assert!(got.is_empty(), "{got:?}");
    assert_eq!(dropped.len(), 1, "{dropped:?}");
    assert!(
        dropped[0].starts_with("1 waiting messages dropped"),
        "{dropped:?}"
    );
    pool.close();
    sender.close();
}

/// The side that accepted renews its key; the link of the side that dialed stays up.
async fn a_dialed_link_survives_a_rekey(seeds: (u8, u8), wire: u8) {
    let mut b = Node::new(seeds.0).await;
    let mut c = Node::new(seeds.1).await;
    let (gid, _, _) = seed(&b, &[&c], wire);
    let pool_b = b.serve(&gid);
    let pool_c = c.serve(&gid);
    let report = pool_b.broadcast(None, b"open").await.unwrap();
    assert_eq!(report.delivered, vec![c.id()], "{report:?}");
    wait_until(|| pool_c.connected_peers().contains(&b.id())).await;
    let link = |pool: &GroupPool, peer: &Node| {
        let slots = &pool.inner.lock_state().slots;
        slots.get(&peer.id()).map(Arc::clone).unwrap()
    };
    let dialed = link(&pool_b, &c);
    match &link(&pool_c, &b).io {
        LinkIo::V1(s) => s.send_rekey().await.unwrap(),
        LinkIo::V2(s) => s.send_rekey().await.unwrap(),
    }
    let report = pool_c.broadcast(None, b"after").await.unwrap();
    assert_eq!(report.delivered, vec![b.id()], "{report:?}");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool_b.poll_event(left).await {
            Some(GroupEvent::AppData { payload, .. }) if payload == b"after" => break,
            Some(_) => {}
            None => panic!("the data after the rekey is lost"),
        }
    }
    assert!(!dialed.is_closed());
    pool_b.close();
    pool_c.close();
}

#[tokio::test]
async fn a_dialed_wire_1_link_survives_a_rekey_of_its_peer() {
    a_dialed_link_survives_a_rekey((0x71, 0x72), 1).await;
}

#[tokio::test]
async fn a_dialed_wire_2_link_survives_a_rekey_of_its_peer() {
    a_dialed_link_survives_a_rekey((0x73, 0x74), 2).await;
}

/// A member has sent messages, and the session of the host holds all but the first of them.
struct Waiting {
    host: Node,
    member: Node,
    pool: GroupPool,
    _sender: GroupPool,
    old: Arc<super::Link>,
    read_on: oneshot::Sender<()>,
}

/// Few enough for one read.
const SENT: usize = 8;

async fn messages_wait_in_the_session(n: u8, wire: u8) -> Waiting {
    let mut host = Node::new(n).await;
    let member = Node::new(n + 1).await;
    let (gid, _, _) = seed(&host, &[&member], wire);
    let (pool, sender) = (open_pool(&host, &gid), open_pool(&member, &gid));
    pool.serve(Box::new(host.listener.take().unwrap()));
    let send = async |n: usize| {
        let report = sender.broadcast(None, n.to_string().as_bytes()).await;
        assert_eq!(report.unwrap().delivered.len(), 1);
    };
    let next_is_data = async || {
        while !pool.inner.events.data_is_next() {
            if pool.poll_event(Duration::ZERO).await.is_none() {
                return false;
            }
        }
        true
    };
    let (mut at_gate, mut release) = arm_gate(&pool.inner.hooks.before_read);
    send(0).await;
    reached(at_gate).await;
    // The reader stands still behind the first message, and then one read takes all that has come.
    for later in [false, true] {
        if later {
            assert!(pool.poll_event(Duration::ZERO).await.is_some());
            for n in 1..=SENT {
                send(n).await;
            }
        }
        while !next_is_data().await {
            let read_on = release;
            (at_gate, release) = arm_gate(&pool.inner.hooks.before_read);
            read_on.send(()).unwrap();
            reached(at_gate).await;
        }
    }
    let old = pool.inner.lock_state().slots.values().next().cloned();
    let old = old.unwrap();
    // Wire v2 has opened none of what else the read took.
    let opened = if wire == 1 { SENT - 1 } else { 0 };
    assert_eq!(old.io.waiting_data(), opened);
    Waiting {
        host,
        member,
        pool,
        _sender: sender,
        old,
        read_on: release,
    }
}

/// The messages that come out, and how many the audit events count.
async fn drain(pool: &GroupPool) -> (Vec<String>, usize) {
    let (mut texts, mut lost) = (Vec::new(), 0);
    while let Some(event) = pool.poll_event(Duration::from_millis(300)).await {
        match event {
            GroupEvent::AppData { payload, .. } => texts.push(String::from_utf8(payload).unwrap()),
            GroupEvent::Audit(audit) => {
                if let Some((n, _)) = audit.reason.split_once(" waiting messages dropped") {
                    lost += n.parse::<usize>().unwrap();
                }
            }
            _ => {}
        }
    }
    (texts, lost)
}

fn all_sent() -> Vec<String> {
    (1..=SENT).map(|n| n.to_string()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_of_a_replaced_link_come_out_before_those_of_the_new_ones() {
    let mut failures = Vec::new();
    for wire in [1, 2] {
        let w = messages_wait_in_the_session(100, wire).await;
        let mut pools = Vec::new();
        for n in 0..5 {
            let again = open_pool(&w.member, w.pool.group_id());
            let text = format!("again {n}");
            let report = again.broadcast(None, text.as_bytes()).await.unwrap();
            assert_eq!(report.delivered.len(), 1);
            pools.push(again);
        }
        wait_until(|| w.old.is_closed()).await;
        // The new link has a reader too, which may not overtake the old one.
        tokio::time::sleep(Duration::from_millis(200)).await;
        w.read_on.send(()).unwrap();
        let (texts, lost) = drain(&w.pool).await;
        let expected_head = all_sent();
        let tail_ok = texts.len() > SENT
            && texts[..SENT] == expected_head
            && texts.last().map(String::as_str) == Some("again 4");
        let mid_ok = if tail_ok {
            let mut next_idx = 0usize;
            texts[SENT..texts.len() - 1].iter().all(|item| {
                let Some(idx) = item
                    .strip_prefix("again ")
                    .and_then(|s| s.parse::<usize>().ok())
                else {
                    return false;
                };
                if idx < 4 && idx >= next_idx {
                    next_idx = idx + 1;
                    true
                } else {
                    false
                }
            })
        } else {
            false
        };
        if lost != 0 || !tail_ok || !mid_ok {
            failures.push(format!("wire={wire}: lost={lost} texts={texts:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_that_a_session_holds_come_out_after_a_disconnect() {
    let mut failures = Vec::new();
    for wire in [1, 2] {
        let w = messages_wait_in_the_session(102, wire).await;
        w.pool.disconnect_all();
        w.read_on.send(()).unwrap();
        let got = drain(&w.pool).await;
        if got != (all_sent(), 0) {
            failures.push(format!("wire={wire}: got={got:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_that_a_session_holds_fall_with_the_removal_of_the_member() {
    let mut failures = Vec::new();
    for wire in [1, 2] {
        let w = messages_wait_in_the_session(104, wire).await;
        let member = w.member.identity.device_id();
        super::group_remove_member(&w.host.store, &w.host.identity, w.pool.group_id(), &member)
            .unwrap();
        wait_until(|| w.old.is_closed()).await;
        w.read_on.send(()).unwrap();
        let got = drain(&w.pool).await;
        if got != (Vec::new(), SENT) {
            failures.push(format!("wire={wire}: got={got:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_a_pool_counts_the_messages_that_its_sessions_hold() {
    let mut failures = Vec::new();
    for wire in [1, 2] {
        let w = messages_wait_in_the_session(106, wire).await;
        assert!(
            w.pool.inner.events.data_is_next(),
            "wire={wire}: here must be > 0"
        );
        let warnings = crate::test_log::Warnings::default();
        tracing::subscriber::with_default(warnings.clone(), || {
            w.pool.close();
            w.pool.close();
        });
        let lines = warnings.lines();
        let drained = drain(&w.pool).await;
        if lines.len() != 1
            || !lines[0].contains(&format!("lost={SENT} "))
            || drained != (Vec::new(), SENT)
        {
            failures.push(format!("wire={wire}: lines={lines:?} drained={drained:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_that_a_session_holds_are_counted_when_the_queue_is_full() {
    let mut failures = Vec::new();
    for wire in [1, 2] {
        let w = messages_wait_in_the_session(108, wire).await;
        let events = &w.pool.inner.events;
        let mut filled = 0;
        while events.push_data(
            GroupEvent::AppData {
                sender_device_id: String::new(),
                payload: b"filler".to_vec(),
            },
            Arc::clone(&w.old.source),
        ) {
            filled += 1;
        }
        w.pool.disconnect_all();
        w.read_on.send(()).unwrap();
        // A poll makes room, so not before the session has given them.
        wait_until(|| w.pool.inner.lock_state().readers.links().count() == 0).await;
        let (texts, lost) = drain(&w.pool).await;
        if (texts.len(), lost) != (filled + 1, SENT - 1) {
            failures.push(format!(
                "wire={wire}: len={} lost={lost} expected=({}, {})",
                texts.len(),
                filled + 1,
                SENT - 1
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[derive(Default)]
struct FlagWaker {
    woke: Mutex<bool>,
    cv: std::sync::Condvar,
}

impl std::task::Wake for FlagWaker {
    fn wake(self: Arc<Self>) {
        *self.woke.lock().unwrap() = true;
        self.cv.notify_all();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        *self.woke.lock().unwrap() = true;
        self.cv.notify_all();
    }
}

#[tokio::test]
async fn a_poll_while_close_is_in_flight_hands_out_no_message() {
    let mut failures = Vec::new();
    for (idx, wire) in [1u8, 2u8].into_iter().enumerate() {
        let base = 114 + (idx as u8) * 2;
        let mut host = Node::new(base).await;
        let member = Node::new(base + 1).await;
        let (gid, _, _) = seed(&host, &[&member], wire);
        let pool = host.serve(&gid);
        let sender = open_pool(&member, &gid);
        sender.broadcast(None, b"0").await.unwrap();
        let mut got_zero = false;
        while let Some(ev) = pool.poll_event(Duration::from_secs(2)).await {
            if matches!(ev, GroupEvent::AppData { payload, .. } if payload == b"0") {
                got_zero = true;
                break;
            }
        }
        assert!(got_zero, "wire={wire}: setup message missing");
        let source = Arc::clone(
            &pool
                .inner
                .lock_state()
                .slots
                .values()
                .next()
                .unwrap()
                .source,
        );
        {
            let st = pool.inner.lock_state();
            let store = pool.inner.changes.store();
            pool.inner
                .emit_data_locked(&st, store, Arc::clone(&source), b"1".to_vec());
            pool.inner
                .emit_data_locked(&st, store, Arc::clone(&source), b"2".to_vec());
        }
        assert!(matches!(
            pool.poll_event(Duration::ZERO).await,
            Some(GroupEvent::AppData { payload, .. }) if payload == b"1"
        ));
        assert!(pool.inner.events.data_is_next());

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let pool_hold = pool.clone();
        let holder = std::thread::spawn(move || {
            let _ = pool_hold.inner.store.run(|_| {
                let _ = held_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            });
        });
        held_rx.recv().unwrap();

        let rt = tokio::runtime::Handle::current();
        let pool_close = pool.clone();
        let closer = std::thread::spawn(move || {
            let _guard = rt.enter();
            pool_close.close();
        });
        while !pool.is_closed() {
            std::thread::yield_now();
        }

        let got = pool.poll_event(Duration::from_millis(50)).await;
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        closer.join().unwrap();
        sender.close();
        if matches!(got, Some(GroupEvent::AppData { .. })) {
            failures.push(format!("{wire}: closed pool handed out {got:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_or_new_poll_waits_for_close_audit_and_handles_repeat_or_drop() {
    let mut failures = Vec::new();
    for (idx, wire) in [1u8, 2u8].into_iter().enumerate() {
        let base = 130 + (idx as u8) * 2;
        let mut host = Node::new(base).await;
        let member = Node::new(base + 1).await;
        let (gid, _, _) = seed(&host, &[&member], wire);
        let pool = host.serve(&gid);
        let sender = open_pool(&member, &gid);
        sender.broadcast(None, b"0").await.unwrap();
        while !matches!(
            pool.poll_event(Duration::from_secs(2)).await,
            Some(GroupEvent::AppData { payload, .. }) if payload == b"0"
        ) {}
        let source = Arc::clone(
            &pool
                .inner
                .lock_state()
                .slots
                .values()
                .next()
                .unwrap()
                .source,
        );
        {
            let st = pool.inner.lock_state();
            let store = pool.inner.changes.store();
            pool.inner
                .emit_data_locked(&st, store, Arc::clone(&source), b"1".to_vec());
            pool.inner
                .emit_data_locked(&st, store, Arc::clone(&source), b"2".to_vec());
        }
        assert!(matches!(
            pool.poll_event(Duration::ZERO).await,
            Some(GroupEvent::AppData { payload, .. }) if payload == b"1"
        ));
        assert!(matches!(
            pool.poll_event(Duration::ZERO).await,
            Some(GroupEvent::AppData { payload, .. }) if payload == b"2"
        ));

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let pool_hold = pool.clone();
        let holder = std::thread::spawn(move || {
            let _ = pool_hold.inner.store.run(|_| {
                let _ = held_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            });
        });
        held_rx.recv().unwrap();

        let waiting_poll = tokio::spawn({
            let pool = pool.clone();
            async move { pool.poll_event(Duration::from_secs(5)).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let rt = tokio::runtime::Handle::current();
        let c1 = std::thread::spawn({
            let pool = pool.clone();
            let rt = rt.clone();
            move || {
                let _g = rt.enter();
                pool.close();
            }
        });
        let c2 = std::thread::spawn({
            let pool = pool.clone();
            move || {
                let _g = rt.enter();
                pool.close();
            }
        });
        while !pool.is_closed() {
            std::thread::yield_now();
        }
        {
            let st = pool.inner.lock_state();
            let store = pool.inner.changes.store();
            pool.inner
                .emit_data_locked(&st, store, source, b"3".to_vec());
        }
        let new_poll = tokio::spawn({
            let pool = pool.clone();
            async move { pool.poll_event(Duration::from_secs(5)).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !new_poll.is_finished(),
            "wire={wire}: new poll finished early"
        );

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        c1.join().unwrap();
        c2.join().unwrap();
        pool.close();

        let first = waiting_poll.await.unwrap();
        let second = new_poll.await.unwrap();
        let after = pool.poll_event(Duration::ZERO).await;
        let clone_drop = pool.clone();
        drop(clone_drop);
        let mut audits = 0usize;
        let mut data = 0usize;
        for ev in [first, second, after].into_iter().flatten() {
            match ev {
                GroupEvent::AppData { .. } => data += 1,
                GroupEvent::Audit(a) if a.reason.starts_with("1 waiting messages dropped") => {
                    audits += 1;
                }
                _ => {}
            }
        }
        if data != 0 || audits != 1 {
            failures.push(format!("wire={wire}: data={data} audits={audits}"));
        }
        sender.close();
    }
    let host_open = Node::new(134).await;
    let member_open = Node::new(135).await;
    let (gid_open, _, _) = seed(&host_open, &[&member_open], 1);
    let open = open_pool(&host_open, &gid_open);
    drop(open);
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_poll_gets_the_close_audit_before_none() {
    let mut failures = Vec::new();
    for (idx, wire) in [1u8, 2u8].into_iter().enumerate() {
        let base = 118 + (idx as u8) * 2;
        let w = messages_wait_in_the_session(base, wire).await;
        assert!(matches!(
            w.pool.poll_event(Duration::ZERO).await,
            Some(GroupEvent::AppData { payload, .. }) if payload == b"1"
        ));
        assert!(w.pool.poll_event(Duration::ZERO).await.is_none());

        let mut poll_fut = Box::pin(w.pool.poll_event(Duration::from_secs(5)));
        let flag = Arc::new(FlagWaker::default());
        let waker = std::task::Waker::from(Arc::clone(&flag));
        let mut cx = std::task::Context::from_waker(&waker);
        loop {
            *flag.woke.lock().unwrap() = false;
            if matches!(poll_fut.as_mut().poll(&mut cx), std::task::Poll::Pending)
                && !*flag.woke.lock().unwrap()
            {
                break;
            }
        }

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let pool_hold = w.pool.clone();
        let holder = std::thread::spawn(move || {
            let _ = pool_hold.inner.store.run(|_| {
                let _ = held_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            });
        });
        held_rx.recv().unwrap();

        let rt = tokio::runtime::Handle::current();
        let pool_close = w.pool.clone();
        let closer = std::thread::spawn(move || {
            let _guard = rt.enter();
            pool_close.close();
        });
        let woke = {
            let guard = flag.woke.lock().unwrap();
            let (guard, _) = flag
                .cv
                .wait_timeout_while(guard, Duration::from_millis(200), |woke| !*woke)
                .unwrap();
            *guard
        };
        let early = if woke {
            poll_fut.as_mut().poll(&mut cx)
        } else {
            std::task::Poll::Pending
        };

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        closer.join().unwrap();
        let first = match early {
            std::task::Poll::Ready(ev) => ev,
            std::task::Poll::Pending => poll_fut.await,
        };
        let after = w.pool.poll_event(Duration::ZERO).await;
        w._sender.close();
        let want = format!(
            "{} waiting messages dropped: {}",
            SENT - 1,
            crate::hand_out::POOL_CLOSED
        );
        if !(matches!(&first, Some(GroupEvent::Audit(a)) if a.reason.starts_with(&want))
            && after.is_none())
        {
            failures.push(format!(
                "{wire}: first={first:?} after={after:?} want_prefix={want:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_link_that_ends_before_the_first_keeps_its_messages_in_order() {
    let mut failures = Vec::new();
    for (idx, wire) in [1u8, 2u8].into_iter().enumerate() {
        let w = messages_wait_in_the_session(122 + (idx as u8) * 2, wire).await;
        let again = open_pool(&w.member, w.pool.group_id());
        let report = again.broadcast(None, b"again").await.unwrap();
        assert_eq!(report.delivered.len(), 1);
        wait_until(|| w.old.is_closed()).await;
        let link2 = w
            .pool
            .inner
            .lock_state()
            .slots
            .values()
            .find(|l| l.id != w.old.id)
            .cloned()
            .expect("second link installed");
        // Open any buffered frames (such as Wire v2 data coalesced with the handshake) before
        // deciding whether to seed a synthetic waiting message.
        link2.io.open_rest();
        if link2.io.waiting_data() == 0 {
            match &link2.io {
                LinkIo::V1(s) => s
                    .shared
                    .add_waiting_data(std::iter::once(b"again".to_vec())),
                LinkIo::V2(s) => s
                    .shared
                    .add_waiting_data(std::iter::once(b"again".to_vec())),
            }
        }
        assert!(link2.io.waiting_data() >= 1);
        w.pool.disconnect_all();
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            wait_until(|| w.pool.inner.lock_state().readers.links().count() == 1),
        )
        .await;
        w.read_on.send(()).unwrap();

        let mut events_in_order = Vec::new();
        let mut texts = Vec::new();
        let mut dropped_audits = Vec::new();
        while let Some(event) = w.pool.poll_event(Duration::from_millis(300)).await {
            match event {
                GroupEvent::AppData { payload, .. } => {
                    let text = String::from_utf8(payload).unwrap();
                    events_in_order.push(format!("data:{text}"));
                    texts.push(text);
                }
                GroupEvent::Audit(audit) => {
                    events_in_order.push(format!("audit:{}", audit.reason));
                    if audit.reason.contains("waiting messages dropped") {
                        dropped_audits.push(audit.reason);
                    }
                }
                other => events_in_order.push(format!("other:{other:?}")),
            }
        }
        again.close();
        w._sender.close();
        w.pool.close();
        let mut expected = all_sent();
        expected.push("again".to_owned());
        if texts != expected || !dropped_audits.is_empty() {
            failures.push(format!(
                "wire={wire}: texts={texts:?} dropped={dropped_audits:?} events={events_in_order:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_v1_leftover_message_after_manifest_in_same_read_is_not_handed_out() {
    let mut host = Node::new(124).await;
    let member = Node::new(125).await;
    let (gid, m1, s1) = seed(&host, &[&member], 1);
    let pool = host.serve(&gid);
    let sender = open_pool(&member, &gid);
    let (mut at_gate, mut release) = arm_gate(&pool.inner.hooks.before_read);
    sender.broadcast(None, b"0").await.unwrap();
    reached(at_gate).await;
    while !pool.inner.events.data_is_next() {
        let read_on = release;
        (at_gate, release) = arm_gate(&pool.inner.hooks.before_read);
        read_on.send(()).unwrap();
        reached(at_gate).await;
    }
    assert!(matches!(
        pool.poll_event(Duration::ZERO).await,
        Some(GroupEvent::AppData { payload, .. }) if payload == b"0"
    ));

    let (m2, _s2) = renew_manifest(
        &m1,
        &GroupSigner::root(host.identity.signing_key()),
        &s1,
        GroupBuildParams::new(current_unix_secs()),
    )
    .unwrap();
    let sender_link = sender
        .inner
        .lock_state()
        .slots
        .values()
        .next()
        .cloned()
        .unwrap();
    sender.broadcast(None, b"before").await.unwrap();
    match &sender_link.io {
        LinkIo::V1(s) => s
            .send_group_manifest_authorized(&m2, || Ok(()))
            .await
            .unwrap(),
        LinkIo::V2(_) => panic!("expected wire v1"),
    }
    sender.broadcast(None, b"after").await.unwrap();

    let (mut at2, mut rel2) = arm_gate(&pool.inner.hooks.before_read);
    release.send(()).unwrap();
    reached(at2).await;
    while !pool.inner.events.data_is_next() {
        let read_on = rel2;
        (at2, rel2) = arm_gate(&pool.inner.hooks.before_read);
        read_on.send(()).unwrap();
        reached(at2).await;
    }
    let old = pool
        .inner
        .lock_state()
        .slots
        .values()
        .next()
        .cloned()
        .unwrap();
    assert!(
        old.io.waiting_data() >= 1,
        "waiting={}",
        old.io.waiting_data()
    );
    pool.disconnect_all();
    rel2.send(()).unwrap();

    let mut texts = Vec::new();
    let mut dropped = Vec::new();
    while let Some(event) = pool.poll_event(Duration::from_millis(300)).await {
        match event {
            GroupEvent::AppData { payload, .. } => {
                texts.push(String::from_utf8(payload).unwrap());
            }
            GroupEvent::Audit(audit) if audit.reason.contains("waiting messages dropped") => {
                dropped.push(audit.reason);
            }
            _ => {}
        }
    }
    sender.close();
    pool.close();
    assert!(
        texts == ["before"]
            && dropped.len() == 1
            && dropped[0].starts_with("1 waiting messages dropped"),
        "texts={texts:?} dropped={dropped:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_v2_leftover_message_after_manifest_in_same_read_is_not_handed_out() {
    let mut host = Node::new(126).await;
    let member = Node::new(127).await;
    let (gid, m1, s1) = seed(&host, &[&member], 2);
    let pool = host.serve(&gid);
    let sender = open_pool(&member, &gid);
    let (mut at_gate, mut release) = arm_gate(&pool.inner.hooks.before_read);
    sender.broadcast(None, b"0").await.unwrap();
    reached(at_gate).await;
    while !pool.inner.events.data_is_next() {
        let read_on = release;
        (at_gate, release) = arm_gate(&pool.inner.hooks.before_read);
        read_on.send(()).unwrap();
        reached(at_gate).await;
    }
    assert!(matches!(
        pool.poll_event(Duration::ZERO).await,
        Some(GroupEvent::AppData { payload, .. }) if payload == b"0"
    ));

    let (m2, _s2) = renew_manifest(
        &m1,
        &GroupSigner::root(host.identity.signing_key()),
        &s1,
        GroupBuildParams::new(current_unix_secs()),
    )
    .unwrap();
    let sender_link = sender
        .inner
        .lock_state()
        .slots
        .values()
        .next()
        .cloned()
        .unwrap();
    sender.broadcast(None, b"before").await.unwrap();
    match &sender_link.io {
        LinkIo::V2(s) => s
            .send_group_manifest_authorized(&m2, || Ok(()))
            .await
            .unwrap(),
        LinkIo::V1(_) => panic!("expected wire v2"),
    }
    sender.broadcast(None, b"after").await.unwrap();

    let (mut at2, mut rel2) = arm_gate(&pool.inner.hooks.before_read);
    release.send(()).unwrap();
    reached(at2).await;
    while !pool.inner.events.data_is_next() {
        let read_on = rel2;
        (at2, rel2) = arm_gate(&pool.inner.hooks.before_read);
        read_on.send(()).unwrap();
        reached(at2).await;
    }
    pool.disconnect_all();
    rel2.send(()).unwrap();

    let mut texts = Vec::new();
    let mut dropped = Vec::new();
    while let Some(event) = pool.poll_event(Duration::from_millis(300)).await {
        match event {
            GroupEvent::AppData { payload, .. } => {
                texts.push(String::from_utf8(payload).unwrap());
            }
            GroupEvent::Audit(audit) if audit.reason.contains("waiting messages dropped") => {
                dropped.push(audit.reason);
            }
            _ => {}
        }
    }
    sender.close();
    pool.close();
    assert!(
        texts == ["before"]
            && dropped.len() == 1
            && dropped[0].starts_with("an unknown number of waiting messages dropped"),
        "texts={texts:?} dropped={dropped:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_already_in_work_comes_out_before_those_waiting_in_the_session() {
    let mut failures = Vec::new();
    for (idx, wire) in [1u8, 2u8].into_iter().enumerate() {
        let w = messages_wait_in_the_session(136 + (idx as u8) * 2, wire).await;
        assert!(matches!(
            w.pool.poll_event(Duration::ZERO).await,
            Some(GroupEvent::AppData { payload, .. }) if payload == b"1"
        ));
        *super::lock_unpoisoned(&w.old.in_work) = Some(b"in_work".to_vec());
        w.pool.disconnect_all();
        w.read_on.send(()).unwrap();
        let (texts, lost) = drain(&w.pool).await;
        let mut expected = vec!["in_work".to_owned()];
        expected.extend((2..=SENT).map(|n| n.to_string()));
        if texts != expected || lost != 0 {
            failures.push(format!("wire={wire}: lost={lost} texts={texts:?}"));
        }
        w._sender.close();
        w.pool.close();
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_second_link_does_not_hang_on_abort_close_or_dropped_runtime() {
    let w = messages_wait_in_the_session(142, 1).await;
    w.pool.disconnect_all();
    let _ = w.read_on.send(());
    wait_until(|| w.pool.inner.lock_state().readers.links().count() == 0).await;
    let link = Arc::clone(&w.old);
    let pool = w.pool.clone();

    // (a) Aborted reader task releases the waiter.
    let (r1, mut r2) = {
        let mut st = pool.inner.lock_state();
        let t1 = st.readers.add(link.id, &link.peer_id, Arc::clone(&link));
        let t2 = st
            .readers
            .add(u64::MAX - 1, &link.peer_id, Arc::clone(&link));
        (
            super::Reader {
                pool: Arc::downgrade(&pool.inner),
                link: Arc::clone(&link),
                turn: t1,
                is_its_turn: false,
                is_finished: false,
            },
            super::Reader {
                pool: Arc::downgrade(&pool.inner),
                link: Arc::clone(&link),
                turn: t2,
                is_its_turn: false,
                is_finished: false,
            },
        )
    };
    let h1 = tokio::spawn(async move {
        let _r = r1;
        std::future::pending::<()>().await;
    });
    let waiter = tokio::spawn(async move { r2.wait_for_turn().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter.is_finished());
    h1.abort();
    let _ = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("abort did not release waiter")
        .unwrap();
    pool.inner.lock_state().readers.remove(u64::MAX - 1);

    // (c) Dropped runtime holding link 1 releases waiter on this runtime.
    let rt1 = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (r1, mut r2) = {
        let mut st = pool.inner.lock_state();
        let t1 = st.readers.add(link.id, &link.peer_id, Arc::clone(&link));
        let t2 = st
            .readers
            .add(u64::MAX - 2, &link.peer_id, Arc::clone(&link));
        (
            super::Reader {
                pool: Arc::downgrade(&pool.inner),
                link: Arc::clone(&link),
                turn: t1,
                is_its_turn: false,
                is_finished: false,
            },
            super::Reader {
                pool: Arc::downgrade(&pool.inner),
                link: Arc::clone(&link),
                turn: t2,
                is_its_turn: false,
                is_finished: false,
            },
        )
    };
    rt1.spawn(async move {
        let _r = r1;
        std::future::pending::<()>().await;
    });
    let waiter = tokio::spawn(async move { r2.wait_for_turn().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter.is_finished());
    std::thread::spawn(move || drop(rt1)).join().unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("dropped runtime did not release waiter")
        .unwrap();
    pool.inner.lock_state().readers.remove(u64::MAX - 2);

    // (b) Closing the pool releases the waiter with false.
    let mut r2 = {
        let mut st = pool.inner.lock_state();
        let _t1 = st.readers.add(link.id, &link.peer_id, Arc::clone(&link));
        let t2 = st
            .readers
            .add(u64::MAX - 3, &link.peer_id, Arc::clone(&link));
        super::Reader {
            pool: Arc::downgrade(&pool.inner),
            link: Arc::clone(&link),
            turn: t2,
            is_its_turn: false,
            is_finished: false,
        }
    };
    let waiter = tokio::spawn(async move { r2.wait_for_turn().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter.is_finished());
    pool.close();
    let res = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("close did not release waiter")
        .unwrap();
    assert!(!res);
    w._sender.close();
}

/// An accepted stream of a slow host: what the peer sends after our first message is read in
/// one piece, together with everything else that arrives before the peer goes quiet. With
/// `deaf` the host reads none of it and sees the end of the stream instead.
struct LateReads {
    inner: Box<dyn PathStream>,
    answered: bool,
    deaf: bool,
}

#[async_trait]
impl PathStream for LateReads {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.answered = true;
        self.inner.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        if self.answered && self.deaf {
            return Ok(0);
        }
        let mut len = self.inner.recv_chunk(buf).await?;
        if !std::mem::take(&mut self.answered) {
            return Ok(len);
        }
        let quiet = Duration::from_millis(500);
        while len > 0 && len < buf.len() {
            match tokio::time::timeout(quiet, self.inner.recv_chunk(&mut buf[len..])).await {
                Ok(Ok(n)) if n > 0 => len += n,
                _ => break,
            }
        }
        Ok(len)
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        self.inner.into_split()
    }
}

struct LateListener {
    inner: DirectListener,
    deaf: bool,
}

#[async_trait]
impl PathListener for LateListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        Ok(Box::new(LateReads {
            inner: self.inner.accept().await?,
            answered: false,
            deaf: self.deaf,
        }))
    }

    fn local_endpoint(&self) -> String {
        self.inner.local_endpoint()
    }
}

/// One message to a member that reads late, from a pool that is closed right after, as a
/// one-shot process does it. The member then has no link left.
async fn one_shot_to_a_late_reader(sender_is_root: bool, acknowledged: bool) {
    let mut root = Node::new(0).await;
    let mut member = Node::new(1).await;
    let (gid, ..) = seed(&root, &[&member], 1);
    let (sender, receiver) = if sender_is_root {
        (&root, &mut member)
    } else {
        (&member, &mut root)
    };
    let pool_in = open_pool(receiver, &gid);
    pool_in.serve(Box::new(LateListener {
        inner: receiver.listener.take().unwrap(),
        deaf: false,
    }));
    let pool_out = open_pool(sender, &gid);
    let report = if acknowledged {
        pool_out
            .broadcast_acknowledged(None, b"one shot", Duration::from_secs(5))
            .await
            .unwrap()
    } else {
        pool_out.broadcast(None, b"one shot").await.unwrap()
    };
    assert_eq!(report.delivered.len(), 1, "{report:?}");
    pool_out.close();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool_in.poll_event(left).await {
            Some(GroupEvent::AppData { payload, .. }) => {
                assert_eq!(payload, b"one shot");
                break;
            }
            Some(_) => {}
            None => panic!("the message reported as delivered never arrived"),
        }
    }
    while !pool_in.inner.lock_state().slots.is_empty() {
        assert!(Instant::now() < deadline, "the ended link keeps its slot");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    pool_in.close();
}

#[tokio::test]
async fn a_one_shot_message_reaches_a_member_that_reads_late() {
    one_shot_to_a_late_reader(true, false).await;
}

/// The admin pushes the group key to a new link, here to one that its peer has left.
#[tokio::test(flavor = "multi_thread")]
async fn a_one_shot_message_reaches_an_admin_that_reads_late() {
    for _ in 0..5 {
        one_shot_to_a_late_reader(false, false).await;
    }
}

#[tokio::test]
async fn an_acknowledged_one_shot_reaches_a_member_that_reads_late() {
    one_shot_to_a_late_reader(true, true).await;
}

#[tokio::test]
async fn an_acknowledged_one_shot_reaches_an_admin_that_reads_late() {
    one_shot_to_a_late_reader(false, true).await;
}

#[tokio::test]
async fn a_member_that_never_reads_the_message_is_not_delivered() {
    let root = Node::new(0).await;
    let mut member = Node::new(1).await;
    let (gid, ..) = seed(&root, &[&member], 1);
    let pool_in = open_pool(&member, &gid);
    pool_in.serve(Box::new(LateListener {
        inner: member.listener.take().unwrap(),
        deaf: true,
    }));
    let pool_out = open_pool(&root, &gid);

    let report = pool_out
        .broadcast_acknowledged(None, b"one shot", Duration::from_secs(5))
        .await
        .unwrap();
    assert!(report.delivered.is_empty(), "{report:?}");
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert_eq!(report.failed[0].0, member.id());
    pool_out.close();
    pool_in.close();
}

/// Fails the first post-split write (the admin's `initial_push`), then signals the reader to
/// proceed. Optional `on_fail` runs right before returning the write error.
struct FailPushStream {
    inner: Box<dyn PathStream>,
    push_failed: tokio::sync::watch::Sender<bool>,
    on_fail: Option<Box<dyn FnOnce() + Send + Sync>>,
}

struct FailPushReader {
    inner: Box<dyn PathReader>,
    push_failed: tokio::sync::watch::Receiver<bool>,
    waited: bool,
}

struct FailPushWriter {
    inner: Box<dyn PathWriter>,
    push_failed: tokio::sync::watch::Sender<bool>,
    on_fail: Option<Box<dyn FnOnce() + Send + Sync>>,
    failed_once: bool,
}

#[async_trait]
impl PathReader for FailPushReader {
    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        if !self.waited {
            self.waited = true;
            let _ = self.push_failed.wait_for(|&done| done).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        self.inner.recv_chunk(buf).await
    }
}

#[async_trait]
impl PathWriter for FailPushWriter {
    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        if !self.failed_once {
            self.failed_once = true;
            if let Some(cb) = self.on_fail.take() {
                cb();
            }
            self.push_failed.send_replace(true);
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
        }
        self.inner.send_chunk(bytes).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        // Keep the underlying TCP half-open so the peer can still finish writing its frame.
        Ok(())
    }
}

#[async_trait]
impl PathStream for FailPushStream {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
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

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        let (reader, writer) = self.inner.into_split();
        let rx = self.push_failed.subscribe();
        (
            Box::new(FailPushReader {
                inner: reader,
                push_failed: rx,
                waited: false,
            }),
            Box::new(FailPushWriter {
                inner: writer,
                push_failed: self.push_failed,
                on_fail: self.on_fail,
                failed_once: false,
            }),
        )
    }
}

struct FailPushListener {
    inner: DirectListener,
    push_failed: tokio::sync::watch::Sender<bool>,
    on_fail: Mutex<Option<Box<dyn FnOnce() + Send + Sync>>>,
}

#[async_trait]
impl PathListener for FailPushListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        let on_fail = self.on_fail.lock().unwrap().take();
        Ok(Box::new(FailPushStream {
            inner: self.inner.accept().await?,
            push_failed: self.push_failed.clone(),
            on_fail,
        }))
    }

    fn local_endpoint(&self) -> String {
        self.inner.local_endpoint()
    }
}

/// On a transport error in `initial_push`, an admitted peer's link stays with its reader so it
/// drains what it read and then ends; a removed peer is still cut immediately.
#[tokio::test]
async fn initial_push_transport_error_drains_reader_but_revoke_cuts_immediately() {
    // Part A: admitted peer -> transport error in `initial_push` drains the message, then ends.
    let mut root = Node::new(148).await;
    let member = Node::new(149).await;
    let (gid, ..) = seed(&root, &[&member], 1);
    let (push_tx, push_rx) = tokio::sync::watch::channel(false);
    let pool_in = open_pool(&root, &gid);
    pool_in.serve(Box::new(FailPushListener {
        inner: root.listener.take().unwrap(),
        push_failed: push_tx,
        on_fail: Mutex::new(None),
    }));
    let pool_out = open_pool(&member, &gid);
    let report = pool_out
        .broadcast(None, b"drained-after-push-err")
        .await
        .unwrap();
    assert_eq!(report.delivered, vec![root.id()], "{report:?}");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool_in.poll_event(left).await {
            Some(GroupEvent::AppData { payload, .. }) => {
                assert_eq!(payload, b"drained-after-push-err");
                break;
            }
            Some(_) => {}
            None => panic!("message lost after initial_push transport error"),
        }
    }
    wait_until(|| *push_rx.borrow()).await;
    pool_out.close();
    wait_until(|| pool_in.inner.lock_state().slots.is_empty()).await;
    pool_in.close();

    // Part B: removed peer -> `initial_push` cuts the link immediately and delivers nothing.
    let mut root = Node::new(150).await;
    let member = Node::new(151).await;
    let (gid, ..) = seed(&root, &[&member], 1);
    let (push_tx, push_rx) = tokio::sync::watch::channel(false);
    let pool_in = open_pool(&root, &gid);
    let root_store = root.store.clone();
    let root_id = Arc::clone(&root.identity);
    let member_id = member.id();
    let gid_remove = gid.clone();
    pool_in.serve(Box::new(FailPushListener {
        inner: root.listener.take().unwrap(),
        push_failed: push_tx,
        on_fail: Mutex::new(Some(Box::new(move || {
            super::group_remove_member(&root_store, &root_id, &gid_remove, &member_id).unwrap();
        }))),
    }));
    let pool_out = open_pool(&member, &gid);
    let _ = pool_out.broadcast(None, b"revoked-during-push").await;
    wait_until(|| *push_rx.borrow()).await;
    wait_until(|| pool_in.inner.lock_state().slots.is_empty()).await;
    no_app_data(&pool_in, b"revoked-during-push").await;
    pool_out.close();
    pool_in.close();
}

/// A message left in a link that is not kept (such as a tie-break loser) is not delivered and
/// emits an audit event explaining why it was dropped.
#[tokio::test]
async fn an_unkept_link_drops_its_waiting_message_with_an_audit_event() {
    let mut host = Node::new(152).await;
    let member = Node::new(153).await;
    let (gid, ..) = seed(&host, &[&member], 1);
    let pool = host.serve(&gid);
    let sender = open_pool(&member, &gid);
    sender.broadcast(None, b"warm").await.unwrap();
    wait_until(|| pool.inner.lock_state().slots.contains_key(&member.id())).await;
    let link = pool
        .inner
        .lock_state()
        .slots
        .get(&member.id())
        .cloned()
        .expect("installed link");
    pool.disconnect_all();
    wait_until(|| pool.inner.lock_state().readers.links().count() == 0).await;
    while pool.poll_event(Duration::from_millis(50)).await.is_some() {}

    let _ = link.take_leftovers();
    match &link.io {
        LinkIo::V1(s) => s
            .shared
            .add_waiting_data(std::iter::once(b"unkept".to_vec())),
        LinkIo::V2(s) => s
            .shared
            .add_waiting_data(std::iter::once(b"unkept".to_vec())),
    }
    pool.inner.finish_reader(&link, false);

    let mut data = Vec::new();
    let mut audits = Vec::new();
    while let Some(event) = pool.poll_event(Duration::from_millis(200)).await {
        match event {
            GroupEvent::AppData { payload, .. } => data.push(payload),
            GroupEvent::Audit(audit) => audits.push(audit),
            _ => {}
        }
    }
    assert!(data.is_empty(), "unkept link delivered data: {data:?}");
    assert!(
        audits.iter().any(|a| a.subject == member.id()
            && a.reason
                .contains("1 waiting messages dropped: the link was not kept")),
        "missing drop audit: {audits:?}"
    );
    sender.close();
    pool.close();
}

/// Keeps the connection open after the handshake while swallowing every post-handshake write
/// from the receiver (including `0x06 PONG`), so `broadcast_acknowledged` must hit its timeout
/// on an open link.
struct SilentStream(Box<dyn PathStream>);

struct SilentWriter(Box<dyn PathWriter>);

#[async_trait]
impl PathWriter for SilentWriter {
    async fn send_chunk(&mut self, _bytes: &[u8]) -> Result<(), RuntimeError> {
        Ok(())
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.0.close().await
    }
}

#[async_trait]
impl PathStream for SilentStream {
    fn provider_id(&self) -> ProviderId {
        self.0.provider_id()
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.0.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.0.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.0.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.0.close().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        let (reader, writer) = self.0.into_split();
        (reader, Box::new(SilentWriter(writer)))
    }
}

struct SilentListener(DirectListener);

#[async_trait]
impl PathListener for SilentListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        Ok(Box::new(SilentStream(self.0.accept().await?)))
    }

    fn local_endpoint(&self) -> String {
        self.0.local_endpoint()
    }
}

/// The drop guard removes a waiter cookie from `Link::pongs` both when `ack_timeout` fires and
/// when the caller drops `broadcast_acknowledged` early.
#[tokio::test]
async fn broadcast_acknowledged_clears_pong_waiter_on_timeout_and_drop() {
    let root = Node::new(154).await;
    let mut silent = Node::new(155).await;
    let (gid, ..) = seed(&root, &[&silent], 1);
    let pool_in = open_pool(&silent, &gid);
    pool_in.serve(Box::new(SilentListener(silent.listener.take().unwrap())));
    let pool_out = open_pool(&root, &gid);

    // Timeout case: peer stays open and never answers PING.
    let started = Instant::now();
    let report = pool_out
        .broadcast_acknowledged(None, b"timeout-me", Duration::from_millis(200))
        .await
        .unwrap();
    assert!(report.delivered.is_empty(), "{report:?}");
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert_eq!(report.failed[0].0, silent.id());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "elapsed={:?}",
        started.elapsed()
    );
    let link = pool_out
        .inner
        .lock_state()
        .slots
        .get(&silent.id())
        .cloned()
        .expect("silent link remains open");
    assert!(
        link.waiting_pongs().is_empty(),
        "pong waiter leaked after timeout"
    );

    // Dropped future case: abort while awaiting the PONG.
    let task = tokio::spawn({
        let pool = pool_out.clone();
        async move {
            pool.broadcast_acknowledged(None, b"drop-me", Duration::from_secs(30))
                .await
        }
    });
    wait_until(|| link.waiting_pongs().len() == 1).await;
    task.abort();
    let _ = task.await;
    assert!(
        link.waiting_pongs().is_empty(),
        "pong waiter leaked after dropped call"
    );

    pool_out.close();
    pool_in.close();
}

/// A silent peer that stays open beside a responsive member fails within `ack_timeout` without
/// blocking the good member or leaking waiters, on both Wire v1 and Wire v2.
#[tokio::test]
async fn broadcast_acknowledged_isolates_silent_peer_beside_good_member() {
    for wire in [1u8, 2u8] {
        let base = 156 + wire * 3;
        let root = Node::new(base).await;
        let mut good = Node::new(base + 1).await;
        let mut silent = Node::new(base + 2).await;
        let (gid, ..) = seed(&root, &[&good, &silent], wire);

        let pool_good = good.serve(&gid);
        let pool_silent = open_pool(&silent, &gid);
        pool_silent.serve(Box::new(SilentListener(silent.listener.take().unwrap())));
        let pool_out = open_pool(&root, &gid);

        let ack_timeout = Duration::from_millis(500);
        let started = Instant::now();
        let report = pool_out
            .broadcast_acknowledged(None, b"hi-team", ack_timeout)
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(report.delivered, vec![good.id()], "wire={wire}: {report:?}");
        assert!(report.offline.is_empty(), "wire={wire}: {report:?}");
        assert_eq!(report.failed.len(), 1, "wire={wire}: {report:?}");
        assert_eq!(report.failed[0].0, silent.id(), "wire={wire}: {report:?}");
        assert!(
            elapsed < Duration::from_secs(4),
            "wire={wire}: broadcast took {elapsed:?}"
        );

        let links: Vec<_> = pool_out
            .inner
            .lock_state()
            .slots
            .values()
            .cloned()
            .collect();
        assert_eq!(links.len(), 2, "wire={wire}: expected both links open");
        for link in &links {
            assert!(
                link.waiting_pongs().is_empty(),
                "wire={wire}: pong waiter map not empty for {}",
                link.peer_id
            );
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match pool_good.poll_event(left).await {
                Some(GroupEvent::AppData { payload, .. }) => {
                    assert_eq!(payload, b"hi-team", "wire={wire}");
                    break;
                }
                Some(_) => {}
                None => panic!("wire={wire}: good member never received message"),
            }
        }

        pool_out.close();
        pool_good.close();
        pool_silent.close();
    }
}

/// Revoking a member in the local roster drops queued data in `poll_event` even while the
/// manifest still lists the member.
#[tokio::test]
async fn poll_event_drops_queued_data_after_local_roster_revoke() {
    let mut host = Node::new(146).await;
    let member = Node::new(147).await;
    let (gid, ..) = seed(&host, &[&member], 1);
    let member_static = *member.identity.static_key().public_bytes();
    let member_signing = member.identity.signing_key().public_key().clone();
    host.store
        .update_roster(|r| {
            r.record_pending_pair(
                member_static,
                Some(member_signing),
                "m".into(),
                "cli".into(),
                "1234".into(),
            )?;
            r.confirm_peer(&member.id(), Some("1234"))?;
            Ok(())
        })
        .unwrap();
    let pool = host.serve(&gid);
    let sender = open_pool(&member, &gid);
    sender.broadcast(None, b"queued-1").await.unwrap();
    sender.broadcast(None, b"queued-2").await.unwrap();
    wait_until(|| pool.inner.events.data_is_next()).await;

    host.store
        .update_roster(|r| {
            r.revoke_peer_at(&member.id(), true, current_unix_secs())?;
            Ok(())
        })
        .unwrap();

    let mut data = Vec::new();
    let mut dropped_audits = 0usize;
    while let Some(event) = pool.poll_event(Duration::from_millis(200)).await {
        match event {
            GroupEvent::AppData { payload, .. } => data.push(payload),
            GroupEvent::Audit(audit) if audit.reason.contains("waiting messages dropped") => {
                dropped_audits += 1;
            }
            _ => {}
        }
    }
    assert!(data.is_empty(), "revoked member data leaked: {data:?}");
    assert_eq!(dropped_audits, 1);
    pool.close();
    sender.close();
}
