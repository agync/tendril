//! A groups v2 member whose stored manifest expired while it was off: it fetches the renewal by
//! itself, takes nothing else until the renewal is stored, and a member that is no longer in the
//! group gets nothing.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::group::V2GroupSecrets;
use tendril_core::group_v2::{
    EpochBatch, GenesisAnchor, GenesisRoot, GroupBundleKind, GroupEdgeBootstrapFrame,
    GroupManifestV2, GroupManifestV2Unsigned, GroupMemberMode, GroupMemberV2, GroupRootV2,
    QuorumGrant, QuorumGrantUnsigned, QuorumRevocationListUnsigned, SIG_SCHEME_HYBRID_V1,
    V2EdgeSecrets, assemble_quorum_crl, assemble_quorum_grant, assemble_quorum_manifest,
    derive_edge_bootstrap, derive_genesis_hash, edge_bootstrap_hash_b64url,
    epoch_hash_from_signed_bytes, group_id_from_genesis_hash, manifest_v2_signed_bytes,
    rendezvous_key_hash_b64url, sign_manifest_share_deterministic, sign_quorum_crl_deterministic,
    sign_quorum_grant_deterministic,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::policy::ProviderId;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_runtime::{
    DirectDialer, DirectListener, GroupHub, GroupPoolConfig, GroupPoolV2, GroupV2Event, PathDialer,
    PathListener, PathStream, RuntimeError, StateStore, V2ResponderState, V2SessionDriver,
    group_v2_ingest_crl, group_v2_ingest_epoch_batch, group_v2_ingest_manifest,
    group_v2_install_edge_secrets, group_v2_install_secrets, group_v2_register_pinned_genesis,
};

const DAY: u64 = 86_400;
const RV1: [u8; 32] = [0x42; 32];
const RV2: [u8; 32] = [0x43; 32];

struct Node {
    _dir: TempDir,
    store: StateStore,
    identity: Arc<EndpointIdentity>,
    listener: Option<DirectListener>,
    hint: String,
    dials: Arc<AtomicUsize>,
}

struct CountingDialer {
    inner: DirectDialer,
    dials: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl PathDialer for CountingDialer {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        self.inner.dial(endpoint).await
    }
}

impl Node {
    async fn new(seed: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let mut scalar = [seed; 32];
        scalar[31] = (scalar[31] & 0x7F) | 0x40;
        let identity = Arc::new(EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(scalar),
            SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]),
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
            dials: Arc::default(),
        }
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    fn static_pub(&self) -> [u8; 32] {
        *self.identity.static_key().public_bytes()
    }

    fn cfg(&self) -> GroupPoolConfig {
        GroupPoolConfig::new(vec![Arc::new(CountingDialer {
            inner: DirectDialer::new(),
            dials: Arc::clone(&self.dials),
        })])
    }

    fn open(&self, gid: &str) -> GroupPoolV2 {
        GroupPoolV2::open(
            self.store.clone(),
            Arc::clone(&self.identity),
            gid,
            self.cfg(),
            None,
        )
        .unwrap()
    }

    /// Opens the pool and accepts on this node's listener.
    fn serve(&mut self, gid: &str) -> GroupPoolV2 {
        let pool = self.open(gid);
        pool.serve(Box::new(self.listener.take().unwrap())).unwrap();
        pool
    }

    fn seq(&self, gid: &str) -> u64 {
        let book = self.store.load_group_book().unwrap();
        book.manifest_v2(gid).unwrap().seq
    }

    /// Stores `m` as if it arrived at `at`.
    fn ingest(&self, m: &GroupManifestV2, at: u64) {
        let book = self.store.load_group_book().unwrap();
        if book.manifest_v2(&m.group_id).is_none() {
            group_v2_register_pinned_genesis(&self.store, genesis_of(m), None).unwrap();
        }
        let (id, key) = (self.id(), self.static_pub());
        group_v2_ingest_manifest(&self.store, m, &id, &key, at, None, None).unwrap();
    }

    fn install_rv(&self, m: &GroupManifestV2, rv: [u8; 32], at: u64) {
        let (root, id, key) = (&m.roots[0].device_id, self.id(), self.static_pub());
        let secrets = V2GroupSecrets::new(rv, m.seq);
        group_v2_install_secrets(&self.store, &m.group_id, root, &id, &key, secrets, at).unwrap();
    }

    fn holds_rv(&self, gid: &str, rv: [u8; 32]) -> bool {
        let book = self.store.load_group_book().unwrap();
        book.secrets_v2(gid)
            .is_some_and(|s| s.group_rendezvous_key() == &rv)
    }
}

fn genesis_of(m: &GroupManifestV2) -> [u8; 32] {
    tendril_core::crypto::b64url_decode_array::<32>(&m.genesis_hash).unwrap()
}

fn current_unix_secs() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs()
}

/// RFC 3339 UTC text of `secs`.
fn time(secs: u64) -> String {
    let z = secs / DAY + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    let s = secs % DAY;
    let (hh, mm, ss) = (s / 3600, s / 60 % 60, s % 60);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn members(list: &[(&Node, GroupMemberMode)], gid: &str) -> Vec<GroupMemberV2> {
    let mut out: Vec<GroupMemberV2> = list
        .iter()
        .map(|(n, mode)| {
            GroupMemberV2::new(
                n.identity.static_key().public_bytes(),
                "node",
                *mode,
                n.identity.signing_key().public_key(),
                vec![n.hint.clone()],
                vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
            )
        })
        .collect();
    out.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    out
}

fn sign(body: GroupManifestV2Unsigned, root: &Node) -> GroupManifestV2 {
    let share =
        sign_manifest_share_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    assemble_quorum_manifest(body, vec![share]).unwrap()
}

/// First manifest of a group with the single root `root`, valid from `from` to `until`.
fn genesis(
    root: &Node,
    list: &[(&Node, GroupMemberMode)],
    wire: u8,
    from: u64,
    until: u64,
) -> GroupManifestV2 {
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[7; 16]),
        threshold: 1,
        initial_roots: vec![GenesisRoot {
            device_id: root.id(),
            signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
            votes: 1,
        }],
        recovery_commitment: None,
    };
    let gh = derive_genesis_hash(&anchor).unwrap();
    let gid = group_id_from_genesis_hash(&gh);
    let mut body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: b64url_encode(&gh),
        name: "lapse".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 0,
        min_wire_version: wire,
        ts: time(from),
        expires_at: time(until),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: root.id(),
            votes: 1,
        }],
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(BTreeMap::from([(
            root.id(),
            root.identity.signing_key().public_key().to_b64url(),
        )])),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: None,
        edge_bootstrap_hash: None,
        members: members(list, &gid),
        revoked_members: Vec::new(),
    };
    if wire == 2 {
        set_rv(&mut body, RV1, 1);
    }
    sign(body, root)
}

fn set_rv(body: &mut GroupManifestV2Unsigned, rv: [u8; 32], rv_seq: u64) {
    let gh = tendril_core::crypto::b64url_decode_array::<32>(&body.genesis_hash).unwrap();
    let edge = derive_edge_bootstrap(&rv, &gh, &body.group_id).unwrap();
    body.rv_seq = rv_seq;
    body.rendezvous_key_hash = Some(rendezvous_key_hash_b64url(&body.group_id, &rv).unwrap());
    body.edge_bootstrap_hash = Some(edge_bootstrap_hash_b64url(&body.group_id, &edge).unwrap());
}

/// The unsigned next manifest of the same epoch, valid from now for 30 days.
fn next(prev: &GroupManifestV2) -> GroupManifestV2Unsigned {
    let now = current_unix_secs();
    let mut body = prev.unsigned();
    body.seq += 1;
    body.ts = time(now);
    body.expires_at = time(now + 30 * DAY);
    body.genesis = None;
    body.prev_epoch_hash = None;
    body.root_signing_pubs = None;
    body
}

fn pair(a: &Node, b: &Node, secrets: Option<V2PeerSecrets>) {
    for (host, peer) in [(a, b), (b, a)] {
        host.store
            .update_roster(|r| {
                r.record_pending_pair(
                    peer.static_pub(),
                    Some(peer.identity.signing_key().public_key().clone()),
                    "peer".into(),
                    "peer".into(),
                    "1111".into(),
                )?;
                r.confirm_peer(&peer.id(), Some("1111"))?;
                if let Some(s) = secrets.clone() {
                    r.upgrade_peer_to_v2(&peer.id(), s)?;
                }
                Ok(())
            })
            .unwrap();
    }
}

fn pair_secrets() -> V2PeerSecrets {
    V2PeerSecrets::new([0x51; 32], [0x52; 32])
}

async fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !ok() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits for application data on `pool`.
async fn data(pool: &GroupPoolV2, wait: Duration) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match pool.poll_event(left).await {
            Some(GroupV2Event::AppData { payload, .. }) => return Some(payload),
            Some(_) => {}
            None => return None,
        }
    }
}

/// `root` holds a renewal, `mem` only the first manifest, which expired a minute ago.
async fn lapsed_pair(
    seeds: (u8, u8),
    wire: u8,
    mode: GroupMemberMode,
) -> (Node, Node, GroupManifestV2) {
    let now = current_unix_secs();
    let (root, mem) = (Node::new(seeds.0).await, Node::new(seeds.1).await);
    let list = [(&root, GroupMemberMode::Root), (&mem, mode)];
    let m1 = genesis(&root, &list, wire, now - DAY, now - 60);
    root.ingest(&m1, now - DAY);
    mem.ingest(&m1, now - DAY);
    if wire == 2 {
        root.install_rv(&m1, RV1, now - DAY);
        if mode.is_hub() {
            mem.install_rv(&m1, RV1, now - DAY);
        }
    }
    (root, mem, m1)
}

/// Opens the lapsed member's pool, makes no other call, and expects the renewal and a pool that
/// then works in both directions.
async fn comes_back(mut root: Node, mut mem: Node, gid: &str) {
    let pool_root = root.serve(gid);
    let pool_mem = mem.serve(gid);
    eventually("renewal stored", || mem.seq(gid) == 2).await;
    pool_mem.send_to(&root.id(), None, b"up").await.unwrap();
    assert_eq!(
        data(&pool_root, Duration::from_secs(5)).await.unwrap(),
        b"up"
    );
    pool_root.send_to(&mem.id(), None, b"down").await.unwrap();
    assert_eq!(
        data(&pool_mem, Duration::from_secs(5)).await.unwrap(),
        b"down"
    );
    assert_eq!(pool_mem.verified_member_pins().unwrap().len(), 2);
    pool_mem.close();
    pool_root.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_that_wakes_before_expiry_gets_the_renewal() {
    let now = current_unix_secs();
    let (mut root, mem) = (Node::new(1).await, Node::new(2).await);
    pair(&root, &mem, Some(pair_secrets()));
    let list = [
        (&root, GroupMemberMode::Root),
        (&mem, GroupMemberMode::Mesh),
    ];
    let m1 = genesis(&root, &list, 2, now - DAY, now + DAY);
    let gid = m1.group_id.clone();
    for n in [&root, &mem] {
        n.ingest(&m1, now);
        n.install_rv(&m1, RV1, now);
    }
    root.ingest(&sign(next(&m1), &root), now);
    let pool_root = root.serve(&gid);
    let pool_mem = mem.open(&gid);
    pool_mem.sync().await.unwrap();
    eventually("renewal stored", || mem.seq(&gid) == 2).await;
    pool_mem.close();
    pool_root.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_paired_member_comes_back_on_wire_2() {
    let (root, mem, m1) = lapsed_pair((3, 4), 2, GroupMemberMode::Mesh).await;
    pair(&root, &mem, Some(pair_secrets()));
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    comes_back(root, mem, &m1.group_id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_unpaired_member_that_spoke_to_the_root_comes_back_on_wire_2() {
    let (root, mem, m1) = lapsed_pair((5, 6), 2, GroupMemberMode::Mesh).await;
    for (host, peer) in [(&root, &mem), (&mem, &root)] {
        host.store
            .update_group_book(|b| {
                b.set_pairwise_secrets_v2(&m1.group_id, &peer.id(), pair_secrets())?;
                Ok(())
            })
            .unwrap();
    }
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    comes_back(root, mem, &m1.group_id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_paired_member_comes_back_on_wire_1() {
    let (root, mem, m1) = lapsed_pair((7, 8), 1, GroupMemberMode::Mesh).await;
    pair(&root, &mem, None);
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    comes_back(root, mem, &m1.group_id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_unpaired_member_comes_back_on_wire_1() {
    let (root, mem, m1) = lapsed_pair((9, 10), 1, GroupMemberMode::Mesh).await;
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    comes_back(root, mem, &m1.group_id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_from_a_lapsed_pool_fetches_the_renewal_first() {
    let (mut root, mem, m1) = lapsed_pair((11, 12), 2, GroupMemberMode::Mesh).await;
    pair(&root, &mem, Some(pair_secrets()));
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    let pool_root = root.serve(&m1.group_id);
    let pool_mem = mem.open(&m1.group_id);
    let report = pool_mem.broadcast(None, b"first").await.unwrap();
    assert_eq!(report.delivered, vec![root.id()]);
    assert_eq!(
        data(&pool_root, Duration::from_secs(5)).await.unwrap(),
        b"first"
    );
    pool_mem.close();
    pool_root.close();
}

/// The epoch changes and the group key rotates while the member is away.
#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_member_follows_an_epoch_change_and_gets_the_new_key() {
    let now = current_unix_secs();
    let (mut root, mem, m1) = lapsed_pair((13, 14), 2, GroupMemberMode::Mesh).await;
    pair(&root, &mem, Some(pair_secrets()));
    let gid = m1.group_id.clone();
    let mut body = next(&m1);
    body.root_epoch = 2;
    let opening = manifest_v2_signed_bytes(&m1.unsigned()).unwrap();
    body.prev_epoch_hash = Some(b64url_encode(&epoch_hash_from_signed_bytes(&opening)));
    set_rv(&mut body, RV2, 2);
    let m2 = sign(body, &root);
    root.ingest(&m2, now);
    root.install_rv(&m2, RV2, now);
    let crl = {
        let body = QuorumRevocationListUnsigned {
            v: 2,
            group_id: gid.clone(),
            genesis_hash: m2.genesis_hash.clone(),
            root_epoch: 2,
            seq: 1,
            revoked_devices: vec!["dev_0123456789abcdef".to_owned()],
            revoked_nonces: Vec::new(),
            ts: time(now),
        };
        let share =
            sign_quorum_crl_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
        assemble_quorum_crl(body, vec![share]).unwrap()
    };
    group_v2_ingest_crl(&root.store, &crl, &root.id(), now).unwrap();

    let pool_root = root.serve(&gid);
    let pool_mem = mem.open(&gid);
    eventually("new epoch, list and key stored", || {
        let book = mem.store.load_group_book().unwrap();
        book.manifest_v2(&gid).unwrap().root_epoch == 2
            && book.active_crl_v2(&gid).is_some()
            && mem.holds_rv(&gid, RV2)
    })
    .await;
    pool_mem.close();
    pool_root.close();
}

enum Cut {
    Removed,
    OnList,
    InRoster,
}

/// `mem` was cut off while away. It asks, gets no session, and learns nothing.
async fn a_cut_member_gets_nothing(seeds: (u8, u8), wire: u8, cut: Cut) {
    let now = current_unix_secs();
    let (mut root, mem, m1) = lapsed_pair(seeds, wire, GroupMemberMode::Mesh).await;
    let gid = m1.group_id.clone();
    pair(&root, &mem, (wire == 2).then(pair_secrets));
    let mut body = next(&m1);
    if matches!(cut, Cut::Removed) {
        body.members.retain(|m| m.device_id != mem.id());
        body.revoked_members = vec![mem.id()];
        if wire == 2 {
            set_rv(&mut body, RV2, 2);
        }
    }
    let m2 = sign(body, &root);
    root.ingest(&m2, now);
    match cut {
        Cut::Removed => {}
        Cut::OnList => {
            let body = QuorumRevocationListUnsigned {
                v: 2,
                group_id: gid.clone(),
                genesis_hash: m2.genesis_hash.clone(),
                root_epoch: 1,
                seq: 1,
                revoked_devices: vec![mem.id()],
                revoked_nonces: Vec::new(),
                ts: time(now),
            };
            let share =
                sign_quorum_crl_deterministic(&body, &root.id(), root.identity.signing_key())
                    .unwrap();
            let crl = assemble_quorum_crl(body, vec![share]).unwrap();
            group_v2_ingest_crl(&root.store, &crl, &root.id(), now).unwrap();
        }
        Cut::InRoster => root
            .store
            .update_roster(|r| r.revoke_peer(&mem.id()).map_err(Into::into))
            .unwrap(),
    }
    let pool_root = root.serve(&gid);
    let pool_mem = mem.open(&gid);
    let asked = tokio::time::timeout(Duration::from_secs(5), pool_mem.sync()).await;
    assert!(asked.expect("a refused member does not hang").is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(mem.dials.load(Ordering::SeqCst) > 0, "it did ask");
    let book = mem.store.load_group_book().unwrap();
    assert_eq!(book.manifest_v2(&gid).unwrap().seq, 1);
    assert!(book.active_crl_v2(&gid).is_none());
    assert!(!mem.holds_rv(&gid, RV2));
    assert!(pool_root.connected_peers().is_empty());
    assert!(data(&pool_root, Duration::from_millis(100)).await.is_none());
    pool_mem.close();
    pool_root.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_member_that_was_removed_gets_nothing() {
    a_cut_member_gets_nothing((15, 16), 2, Cut::Removed).await;
    a_cut_member_gets_nothing((17, 18), 1, Cut::Removed).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_member_on_the_revocation_list_gets_nothing() {
    a_cut_member_gets_nothing((19, 20), 2, Cut::OnList).await;
    a_cut_member_gets_nothing((21, 22), 1, Cut::OnList).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_member_revoked_in_the_roster_gets_nothing() {
    a_cut_member_gets_nothing((23, 24), 2, Cut::InRoster).await;
    a_cut_member_gets_nothing((25, 26), 1, Cut::InRoster).await;
}

/// Accepts the member's session as `root` would, without a pool, so that a test controls each
/// frame. Loopback strays that are not a session are skipped.
async fn accept_as_root(
    root: &mut Node,
    mem: &Node,
    gid: &str,
    mode: GroupMemberMode,
) -> (V2SessionDriver, Mutex<Roster>) {
    let mut listener = root.listener.take().unwrap();
    let roster = Mutex::new(root.store.load_roster().unwrap());
    let state = V2ResponderState::default();
    loop {
        let stream = listener.accept().await.unwrap();
        let accepted = V2SessionDriver::accept_locked_with_group_v2(
            stream,
            &root.identity,
            &roster,
            current_unix_secs(),
            &state,
            None,
            None,
            Duration::from_secs(5),
            None,
            Vec::new(),
        )
        .await;
        if let Ok(mut session) = accepted {
            assert_eq!(session.peer_device_id(), mem.id());
            session.set_group_session_binding(
                Some(gid.to_owned()),
                Some(GroupMemberMode::Root),
                Some(mode),
            );
            return (session, roster);
        }
    }
}

/// On a link opened while lapsed, data, secrets and streams are refused both ways. The renewal
/// then makes the same link and pool work.
async fn only_the_renewal_passes(seeds: (u8, u8), mode: GroupMemberMode) {
    let (mut root, mem, m1) = lapsed_pair(seeds, 2, mode).await;
    let gid = m1.group_id.clone();
    pair(&root, &mem, Some(pair_secrets()));
    let mut body = next(&m1);
    set_rv(&mut body, RV2, 2);
    let m2 = sign(body, &root);
    let edge = *derive_edge_bootstrap(&RV2, &genesis_of(&m1), &gid).unwrap();
    let pool = mem.open(&gid);
    let pins = pool.subscribe_member_pins();
    let accept = accept_as_root(&mut root, &mem, &gid, mode);
    let (mut session, roster) = tokio::time::timeout(Duration::from_secs(10), accept)
        .await
        .unwrap();

    async fn send_key(s: &mut V2SessionDriver, gid: &str, mode: GroupMemberMode, edge: [u8; 32]) {
        if mode.is_hub() {
            s.send_group_rendezvous(&V2GroupSecrets::new(RV2, 2), gid)
                .await
                .unwrap();
        } else {
            let frame = GroupEdgeBootstrapFrame::new(gid, 2, edge).unwrap();
            s.send_group_edge_bootstrap_authorized(&frame, || Ok(()))
                .await
                .unwrap();
        }
    }
    let has_key = || {
        let book = mem.store.load_group_book().unwrap();
        mem.holds_rv(&gid, RV2) || book.edge_secrets_v2(&gid).is_some()
    };

    session.send_data(b"early").await.unwrap();
    send_key(&mut session, &gid, mode, edge).await;
    assert!(data(&pool, Duration::from_millis(500)).await.is_none());
    assert!(!has_key());
    assert!(pins.borrow().is_empty());
    assert!(pool.verified_member_pins().is_err());
    let recv = format!("group.recv:{gid}");
    assert!(pool.authorize_peer(&root.id(), &recv).is_err());
    assert!(pool.connected_peers().is_empty());
    let short = Duration::from_millis(300);
    for _ in 0..2 {
        let sent = tokio::time::timeout(short, pool.send_to(&root.id(), None, b"no")).await;
        assert!(!matches!(sent, Ok(Ok(()))));
        let stream = tokio::time::timeout(short, pool.open_stream(&root.id(), None)).await;
        assert!(!matches!(stream, Ok(Ok(_))));
    }
    let heard = tokio::time::timeout(short, session.next_event_locked_now(&roster)).await;
    assert!(heard.is_err(), "the lapsed side stays silent: {heard:?}");
    let dials = mem.dials.load(Ordering::SeqCst);

    let renewal = m2.to_wire_bytes().unwrap();
    session
        .send_group_bundle_authorized(GroupBundleKind::ManifestV2, &renewal, || Ok(()))
        .await
        .unwrap();
    send_key(&mut session, &gid, mode, edge).await;
    session.send_data(b"late").await.unwrap();
    assert_eq!(data(&pool, Duration::from_secs(5)).await.unwrap(), b"late");
    assert_eq!(mem.seq(&gid), 2);
    assert!(has_key());
    assert_eq!(pool.connected_peers(), vec![root.id()]);
    assert_eq!(mem.dials.load(Ordering::SeqCst), dials, "same link");
    pool.send_to(&root.id(), None, b"yes").await.unwrap();
    pool.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_hub_takes_only_the_renewal() {
    only_the_renewal_passes((27, 28), GroupMemberMode::Mesh).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_spoke_takes_only_the_renewal() {
    only_the_renewal_passes((29, 30), GroupMemberMode::Spoke).await;
}

/// A dial to a lapsed member is refused, so the sender does not count its data as delivered.
#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_member_is_offline_to_a_sender() {
    let (mut root, mut mem, m1) = lapsed_pair((31, 32), 2, GroupMemberMode::Mesh).await;
    let gid = m1.group_id.clone();
    pair(&root, &mem, Some(pair_secrets()));
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    // The root listens nowhere, so the member cannot fetch from it.
    drop(root.listener.take());
    let pool_mem = mem.serve(&gid);
    let pool_root = root.open(&gid);
    let report = pool_root.broadcast(None, b"news").await.unwrap();
    assert!(
        root.dials.load(Ordering::SeqCst) > 0,
        "the member was dialed"
    );
    assert!(report.delivered.is_empty(), "{report:?}");
    assert!(data(&pool_mem, Duration::from_millis(300)).await.is_none());
    assert!(pool_mem.connected_peers().is_empty());
    pool_mem.close();
    pool_root.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_lapsed_members_do_not_loop() {
    let (mut root, mut mem, m1) = lapsed_pair((33, 34), 2, GroupMemberMode::Mesh).await;
    let gid = m1.group_id.clone();
    pair(&root, &mem, Some(pair_secrets()));
    let (pool_root, pool_mem) = (root.serve(&gid), mem.serve(&gid));
    let count = || {
        (
            root.dials.load(Ordering::SeqCst),
            mem.dials.load(Ordering::SeqCst),
        )
    };
    eventually("both asked", || count().0 > 0 && count().1 > 0).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let settled = count();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(count(), settled, "no new dial right after a failed round");
    assert!(settled.0 <= 3 && settled.1 <= 3, "{settled:?}");
    assert!(pool_root.connected_peers().is_empty());
    assert!(pool_mem.connected_peers().is_empty());
    // The root's renewal is what helps, and both pools are still the ones opened above.
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    pool_mem.sync().await.unwrap();
    assert_eq!(mem.seq(&gid), 2);
    pool_mem.close();
    pool_root.close();
}

/// A hub that was removed keeps a link and sends only the manifest the member has. A root that
/// comes online later still helps at the next call.
#[tokio::test(flavor = "multi_thread")]
async fn an_unhelpful_hub_does_not_keep_a_root_from_helping() {
    let now = current_unix_secs();
    let (mut root, mut old) = (Node::new(43).await, Node::new(44).await);
    let mem = Node::new(45).await;
    pair(&root, &mem, Some(pair_secrets()));
    pair(&old, &mem, Some(pair_secrets()));
    let list = [
        (&root, GroupMemberMode::Root),
        (&old, GroupMemberMode::Mesh),
        (&mem, GroupMemberMode::Mesh),
    ];
    let m1 = genesis(&root, &list, 2, now - DAY, now - 60);
    let gid = m1.group_id.clone();
    root.ingest(&m1, now - DAY);
    mem.ingest(&m1, now - DAY);
    let mut body = next(&m1);
    body.members.retain(|m| m.device_id != old.id());
    body.revoked_members = vec![old.id()];
    set_rv(&mut body, RV2, 2);
    root.ingest(&sign(body, &root), now);
    let addr = root.listener.take().unwrap().local_addr();

    let pool = mem.open(&gid);
    let pins = pool.subscribe_member_pins();
    let (mut session, _roster) = accept_as_root(&mut old, &mem, &gid, GroupMemberMode::Mesh).await;
    let stale = m1.to_wire_bytes().unwrap();
    let resend = tokio::spawn(async move {
        while session
            .send_group_bundle_authorized(GroupBundleKind::ManifestV2, &stale, || Ok(()))
            .await
            .is_ok()
        {
            // Slow enough for the receiver's bundle rate limit.
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!resend.is_finished(), "the link is up");

    root.listener = Some(DirectListener::bind(addr, None).await.unwrap());
    let pool_root = root.serve(&gid);
    pool.send_to(&root.id(), None, b"back").await.unwrap();
    assert_eq!(
        data(&pool_root, Duration::from_secs(5)).await.unwrap(),
        b"back"
    );
    assert_eq!(mem.seq(&gid), 2);
    assert!(!pins.borrow().iter().any(|p| p.device_id == old.id()));
    resend.abort();
    pool.close();
    pool_root.close();
}

/// An app that calls again and again, and gives up early, leaves at most one attempt per hub.
#[tokio::test(flavor = "multi_thread")]
async fn fast_calls_do_not_pile_up_dials_to_a_hub() {
    let (root, mem, m1) = lapsed_pair((46, 47), 1, GroupMemberMode::Mesh).await;
    // The root's listener is bound and never answers, so each attempt lasts its dial budget.
    let budget = Duration::from_millis(300);
    let started = std::time::Instant::now();
    let pool = GroupPoolV2::open(
        mem.store.clone(),
        Arc::clone(&mem.identity),
        &m1.group_id,
        mem.cfg().with_dial_budget(budget),
        None,
    )
    .unwrap();
    let id = root.id();
    for _ in 0..30 {
        let calls = (0..8).map(|_| pool.send_to(&id, None, b"hi"));
        let calls = futures_util::future::join_all(calls);
        let _ = tokio::time::timeout(Duration::from_millis(50), calls).await;
    }
    let dials = mem.dials.load(Ordering::SeqCst) as u128;
    let most = started.elapsed().as_millis() / budget.as_millis() + 1;
    assert!((1..=most).contains(&dials), "{dials} dials, at most {most}");
    tokio::time::sleep(budget * 2).await;
    let settled = mem.dials.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        mem.dials.load(Ordering::SeqCst),
        settled,
        "nothing is queued"
    );
    pool.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_a_lapsed_pool_ends_a_waiting_call() {
    let (root, mem, m1) = lapsed_pair((50, 51), 1, GroupMemberMode::Mesh).await;
    // The root's listener is bound and never answers, so the call waits.
    let pool = mem.open(&m1.group_id);
    let id = root.id();
    let send = pool.send_to(&id, None, b"hi");
    let close = async {
        eventually("dialed", || mem.dials.load(Ordering::SeqCst) > 0).await;
        pool.close();
        tokio::time::Instant::now()
    };
    let (sent, closed_at) = tokio::join!(send, close);
    assert!(matches!(sent, Err(RuntimeError::Closed)), "{sent:?}");
    let took = closed_at.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
}

/// An app that only receives makes no call that could fail, so an event tells it.
#[tokio::test(flavor = "multi_thread")]
async fn a_pool_reports_once_that_the_group_expired() {
    let (mut root, mem, m1) = lapsed_pair((48, 49), 1, GroupMemberMode::Mesh).await;
    drop(root.listener.take());
    let pool = mem.open(&m1.group_id);
    let mut reasons = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(14);
    // The second dial is refused at once, so its round has failed well within the last second.
    let mut second_round = None;
    while second_round.is_none_or(|at: tokio::time::Instant| at.elapsed().as_secs() < 1) {
        assert!(tokio::time::Instant::now() < deadline, "no second round");
        if second_round.is_none() && mem.dials.load(Ordering::SeqCst) >= 2 {
            second_round = Some(tokio::time::Instant::now());
        }
        let event = pool.poll_event(Duration::from_millis(500)).await;
        if let Some(GroupV2Event::Audit(event)) = event {
            reasons.push(event.reason);
        }
    }
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].contains(&m1.expires_at), "{reasons:?}");
    pool.close();
}

/// The manifest expires under open pools: the links close, and the same pools work again after
/// the root renews.
#[tokio::test(flavor = "multi_thread")]
async fn a_pool_that_was_open_at_expiry_recovers_without_reopening() {
    let now = current_unix_secs();
    let (mut root, mem) = (Node::new(35).await, Node::new(36).await);
    pair(&root, &mem, Some(pair_secrets()));
    let list = [
        (&root, GroupMemberMode::Root),
        (&mem, GroupMemberMode::Mesh),
    ];
    let m1 = genesis(&root, &list, 2, now, now + 8);
    let gid = m1.group_id.clone();
    for n in [&root, &mem] {
        n.ingest(&m1, now);
        n.install_rv(&m1, RV1, now);
    }
    let pool_root = root.serve(&gid);
    let pool_mem = mem.open(&gid);
    pool_mem.send_to(&root.id(), None, b"one").await.unwrap();
    assert_eq!(
        data(&pool_root, Duration::from_secs(5)).await.unwrap(),
        b"one"
    );
    while current_unix_secs() < now + 8 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eventually("links closed at expiry", || {
        pool_mem.connected_peers().is_empty() && pool_root.connected_peers().is_empty()
    })
    .await;
    assert!(pool_mem.send_to(&root.id(), None, b"two").await.is_err());
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    pool_mem.send_to(&root.id(), None, b"three").await.unwrap();
    assert_eq!(
        data(&pool_root, Duration::from_secs(5)).await.unwrap(),
        b"three"
    );
    pool_mem.close();
    pool_root.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_opens_the_pool_of_a_lapsed_group() {
    let (mut root, mem, m1) = lapsed_pair((37, 38), 2, GroupMemberMode::Mesh).await;
    pair(&root, &mem, Some(pair_secrets()));
    root.ingest(&sign(next(&m1), &root), current_unix_secs());
    let pool_root = root.serve(&m1.group_id);
    let hub = GroupHub::new(
        mem.store.clone(),
        Arc::clone(&mem.identity),
        mem.cfg(),
        None,
    );
    assert_eq!(hub.sync_v2().unwrap().len(), 1);
    eventually("renewal stored", || mem.seq(&m1.group_id) == 2).await;
    assert!(hub.sync_v2().unwrap().is_empty(), "the same pool stays");
    assert!(!hub.pool_v2(&m1.group_id).unwrap().is_closed());
    hub.close();
    pool_root.close();
}

fn grant(m: &GroupManifestV2, root: &Node, subject: &Node, from: u64, until: u64) -> QuorumGrant {
    let gid = &m.group_id;
    let body = QuorumGrantUnsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: m.genesis_hash.clone(),
        root_epoch: 1,
        subject: subject.id(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(&subject.static_pub()),
        caps: vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        not_before: time(from),
        not_after: time(until),
        nonce: b64url_encode(&[9; 16]),
    };
    let share =
        sign_quorum_grant_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    assemble_quorum_grant(body, vec![share]).unwrap()
}

/// Stores `m` and a grant of `root` that is valid from `from` to `until` at `edge`.
fn give_grant(root: &Node, edge: &Node, m: &GroupManifestV2, from: u64, until: u64) {
    group_v2_register_pinned_genesis(&edge.store, genesis_of(m), None).unwrap();
    let batch = EpochBatch {
        v: 2,
        group_id: m.group_id.clone(),
        epoch_manifests: Vec::new(),
        checkpoint_signing_pubs: None,
        tip: Some(m.clone()),
        quorum_grant: Some(grant(m, root, edge, from, until)),
    };
    let (id, key) = (edge.id(), edge.static_pub());
    group_v2_ingest_epoch_batch(&edge.store, 1, &batch, &id, &key, from, None, None, None).unwrap();
    let secret = *derive_edge_bootstrap(&RV1, &genesis_of(m), &m.group_id).unwrap();
    group_v2_install_edge_secrets(
        &edge.store,
        &m.group_id,
        &root.id(),
        &id,
        &key,
        V2EdgeSecrets::new(secret, 1),
        from,
    )
    .unwrap();
}

/// A device that holds the group through a grant comes back while the grant itself is valid.
async fn grant_holder(seeds: (u8, u8), until: u64) -> (Node, Node, GroupManifestV2) {
    let now = current_unix_secs();
    let then = now - DAY;
    let (root, edge) = (Node::new(seeds.0).await, Node::new(seeds.1).await);
    let m1 = genesis(&root, &[(&root, GroupMemberMode::Root)], 2, then, now - 60);
    root.ingest(&m1, then);
    root.install_rv(&m1, RV1, then);
    give_grant(&root, &edge, &m1, then, until);
    root.ingest(&sign(next(&m1), &root), now);
    (root, edge, m1)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_holder_comes_back_only_while_its_grant_is_valid() {
    let now = current_unix_secs();
    let (mut root, edge, m1) = grant_holder((39, 40), now + DAY).await;
    let pool_root = root.serve(&m1.group_id);
    let pool_edge = edge.open(&m1.group_id);
    pool_edge.send_to(&root.id(), None, b"up").await.unwrap();
    assert_eq!(
        data(&pool_root, Duration::from_secs(5)).await.unwrap(),
        b"up"
    );
    assert_eq!(edge.seq(&m1.group_id), 2);
    pool_edge.close();
    pool_root.close();

    let (_root, edge, m1) = grant_holder((41, 42), now - 30).await;
    let opened = GroupPoolV2::open(
        edge.store.clone(),
        Arc::clone(&edge.identity),
        &m1.group_id,
        edge.cfg(),
        None,
    );
    assert!(opened.is_err());
}

fn revoke_grant_in_a_list(host: &Node, root: &Node, m: &GroupManifestV2, nonce: [u8; 16]) {
    store_a_list(host, root, m, (Vec::new(), vec![b64url_encode(&nonce)]));
}

/// Stores a list of `root` with these devices and nonces at `host`.
fn store_a_list(
    host: &Node,
    root: &Node,
    m: &GroupManifestV2,
    (revoked_devices, revoked_nonces): (Vec<String>, Vec<String>),
) {
    let body = tendril_core::group_v2::QuorumRevocationListUnsigned {
        v: 2,
        group_id: m.group_id.clone(),
        genesis_hash: m.genesis_hash.clone(),
        root_epoch: m.root_epoch,
        seq: 1,
        revoked_devices,
        revoked_nonces,
        ts: time(current_unix_secs()),
    };
    let share = tendril_core::group_v2::sign_quorum_crl_deterministic(
        &body,
        &root.id(),
        root.identity.signing_key(),
    )
    .unwrap();
    let crl = tendril_core::group_v2::assemble_quorum_crl(body, vec![share]).unwrap();
    let (now, id) = (current_unix_secs(), host.id());
    host.store
        .update_group_book(|book| book.ingest_quorum_crl(&crl, &id, now).map_err(Into::into))
        .unwrap();
}

async fn past(until: u64) {
    while current_unix_secs() <= until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A manifest that only ran out takes nothing back that was accepted in time. A revoke does.
async fn waiting_messages_and_an_expired_manifest(wire: u8) {
    let (mut root, mem) = (Node::new(0xB1).await, Node::new(0xB2).await);
    let now = current_unix_secs();
    let list = [
        (&root, GroupMemberMode::Root),
        (&mem, GroupMemberMode::Mesh),
    ];
    let m1 = genesis(&root, &list, wire, now, now + 4);
    for node in [&root, &mem] {
        node.ingest(&m1, now);
        if wire == 2 {
            node.install_rv(&m1, RV1, now);
        }
    }
    pair(&root, &mem, None);
    let gid = &m1.group_id;
    let (pool, sender) = (root.serve(gid), mem.open(gid));
    for text in ["1", "2", "3"] {
        sender
            .send_to(&root.id(), None, text.as_bytes())
            .await
            .unwrap();
    }
    past(now + 4).await;
    assert_eq!(data(&pool, Duration::from_secs(1)).await.unwrap(), b"1");
    root.store
        .update_roster(|r| r.revoke_peer(&mem.id()).map_err(Into::into))
        .unwrap();
    assert_eq!(data(&pool, Duration::from_secs(1)).await, None);
    pool.close();
    sender.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_outlive_the_manifest_but_no_revoke_on_wire_1() {
    waiting_messages_and_an_expired_manifest(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_outlive_the_manifest_but_no_revoke_on_wire_2() {
    waiting_messages_and_an_expired_manifest(2).await;
}

/// A root and a device that holds the group through a grant, valid until `until`.
async fn live_grant_holder(seeds: (u8, u8), until: u64) -> (Node, Node, GroupManifestV2) {
    let now = current_unix_secs();
    let (root, edge) = (Node::new(seeds.0).await, Node::new(seeds.1).await);
    let m1 = genesis(&root, &[(&root, GroupMemberMode::Root)], 2, now, now + DAY);
    root.ingest(&m1, now);
    root.install_rv(&m1, RV1, now);
    give_grant(&root, &edge, &m1, now, until);
    (root, edge, m1)
}

/// The device sends to the root: its grant runs out, or the root revokes it.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_outlive_the_grant_of_the_sender_but_not_its_revocation() {
    let until = current_unix_secs() + 4;
    let (mut root, edge, m1) = live_grant_holder((0xB3, 0xB4), until).await;
    let gid = &m1.group_id;
    let (pool, sender) = (root.serve(gid), edge.open(gid));
    for text in ["1", "2", "3"] {
        sender
            .send_to(&root.id(), None, text.as_bytes())
            .await
            .unwrap();
    }
    past(until).await;
    assert_eq!(data(&pool, Duration::from_secs(1)).await.unwrap(), b"1");
    revoke_grant_in_a_list(&root, &root, &m1, [9; 16]);
    assert_eq!(data(&pool, Duration::from_secs(1)).await, None);
    pool.close();
    sender.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_fall_when_a_list_names_the_sender() {
    let now = current_unix_secs();
    let (mut root, edge, m1) = live_grant_holder((0xDA, 0xDB), now + DAY).await;
    let gid = &m1.group_id;
    let (pool, sender) = (root.serve(gid), edge.open(gid));
    send_three(&sender, &root).await;
    assert_eq!(data(&pool, Duration::from_secs(1)).await.unwrap(), b"1");
    store_a_list(&root, &root, &m1, (vec![edge.id()], Vec::new()));
    assert_eq!(all_data(&pool).await, Vec::<String>::new());
    pool.close();
    sender.close();
}

/// The device receives from the root: storing a manifest after its own grant ran out clears that
/// grant, which takes nothing back.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_outlive_the_grant_of_the_receiver_but_not_its_revocation() {
    let until = current_unix_secs() + 4;
    let (mut root, edge, m1) = live_grant_holder((0xB5, 0xB6), until).await;
    let gid = &m1.group_id;
    let (sender, pool) = (root.serve(gid), edge.open(gid));
    pool.send_to(&root.id(), None, b"hello").await.unwrap();
    for text in ["1", "2", "3"] {
        sender
            .send_to(&edge.id(), None, text.as_bytes())
            .await
            .unwrap();
    }
    past(until).await;
    edge.ingest(&sign(next(&m1), &root), current_unix_secs());
    assert_eq!(data(&pool, Duration::from_secs(1)).await.unwrap(), b"1");
    revoke_grant_in_a_list(&edge, &root, &m1, [9; 16]);
    assert_eq!(data(&pool, Duration::from_secs(1)).await, None);
    pool.close();
    sender.close();
}

/// A grant like [`grant`] with the nonce `[nonce; 16]`, that may send or only receive.
fn grant_as(
    (m, root, subject): (&GroupManifestV2, &Node, &Node),
    from: u64,
    nonce: u8,
    may_send: bool,
) -> QuorumGrant {
    let mut body = grant(m, root, subject, from, from + DAY).unsigned();
    body.nonce = b64url_encode(&[nonce; 16]);
    if !may_send {
        body.caps.retain(|cap| cap.starts_with("group.recv"));
    }
    let share =
        sign_quorum_grant_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    assemble_quorum_grant(body, vec![share]).unwrap()
}

/// The device stores `grant`, as if its root had sent it, and names it on its open links.
async fn take_grant(pool: &GroupPoolV2, root: &Node, grant: &QuorumGrant) {
    let root = root.id();
    let sender = tendril_runtime::GroupV2GrantSender::GroupBound {
        sender_device_id: &root,
        sender_is_routed_mesh: false,
    };
    pool.ingest_local_grant_v2(grant, sender).await.unwrap();
}

async fn send_three(pool: &GroupPoolV2, to: &Node) {
    for text in ["1", "2", "3"] {
        pool.send_to(&to.id(), None, text.as_bytes()).await.unwrap();
    }
}

/// Opens a link with a grant that may not send. What it carries is refused on arrival.
async fn knock(pool: &GroupPoolV2, to: &Node, gid: &str) {
    let recv = format!("group.recv:{gid}");
    pool.send_to(&to.id(), Some(&recv), b"refused")
        .await
        .unwrap();
}

fn may_send(pool: &GroupPoolV2, peer: &str) -> bool {
    let cap = format!("group.send:{}", pool.group_id());
    pool.authorize_peer(peer, &cap).is_ok()
}

async fn gone(pool: &GroupPoolV2) {
    eventually("the link ends", || pool.connected_peers().is_empty()).await;
}

async fn all_data(pool: &GroupPoolV2) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(text) = data(pool, Duration::from_secs(1)).await {
        out.push(String::from_utf8(text).unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_fall_with_a_narrower_grant_when_the_link_is_gone() {
    let now = current_unix_secs();
    let (mut root, edge, m1) = live_grant_holder((0xC1, 0xC2), now + DAY).await;
    let gid = &m1.group_id;
    let (pool, sender) = (root.serve(gid), edge.open(gid));
    send_three(&sender, &root).await;
    let narrow = grant_as((&m1, &root, &edge), now + 1, 10, false);
    take_grant(&sender, &root, &narrow).await;
    eventually("the root has the new grant", || {
        !may_send(&pool, &edge.id())
    })
    .await;
    sender.close();
    gone(&pool).await;
    assert_eq!(all_data(&pool).await, Vec::<String>::new());
    pool.close();
}

/// The device takes the grant `(from, nonce, may_send)`, opens a new link with it and leaves.
async fn come_back_with(
    pool: &GroupPoolV2,
    root: &Node,
    edge: &Node,
    m: &GroupManifestV2,
    (from, nonce, allowed): (u64, u8, bool),
) {
    let sender = edge.open(&m.group_id);
    let next = grant_as((m, root, edge), from, nonce, allowed);
    take_grant(&sender, root, &next).await;
    knock(&sender, root, &m.group_id).await;
    eventually("the device is back", || !pool.connected_peers().is_empty()).await;
    assert_eq!(may_send(pool, &edge.id()), allowed);
    sender.close();
    gone(pool).await;
}

/// The device comes back on a new link with a narrower grant, then with one that may send again.
async fn a_new_link_with_another_grant(seeds: (u8, u8), widened: bool) -> Vec<String> {
    let now = current_unix_secs();
    let (mut root, edge, m1) = live_grant_holder(seeds, now + DAY).await;
    let (pool, sender) = (root.serve(&m1.group_id), edge.open(&m1.group_id));
    send_three(&sender, &root).await;
    sender.close();
    gone(&pool).await;
    come_back_with(&pool, &root, &edge, &m1, (now + 1, 10, false)).await;
    if widened {
        come_back_with(&pool, &root, &edge, &m1, (now + 2, 11, true)).await;
    }
    let out = all_data(&pool).await;
    pool.close();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_fall_with_a_narrower_grant_on_a_later_link() {
    let out = a_new_link_with_another_grant((0xC5, 0xC6), false).await;
    assert_eq!(out, Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_stay_when_the_newest_grant_may_send_again() {
    let out = a_new_link_with_another_grant((0xC7, 0xC8), true).await;
    assert_eq!(out[..3], ["1", "2", "3"], "{out:?}");
}

/// How the root learns of the narrower grant of a device whose stream has ended.
#[derive(Clone, Copy, PartialEq)]
enum Narrowed {
    OnTheLink,
    OnALaterLink,
    /// As above, and the device then gets a grant that may send again.
    ThenWidened,
}

/// What a read gives for the bytes that wait in a finished stream.
async fn read_of_a_finished_stream(seeds: (u8, u8), narrowed: Narrowed) -> std::io::Result<usize> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let now = current_unix_secs();
    let (mut root, edge, m1) = live_grant_holder(seeds, now + DAY).await;
    let gid = &m1.group_id;
    let (pool, sender) = (root.open(gid), edge.open(gid));
    let mut inbound = pool
        .inbound_streams(tendril_runtime::TendrilStreamConfig::new())
        .unwrap();
    pool.serve(Box::new(root.listener.take().unwrap())).unwrap();
    let mut client = sender.open_stream(&root.id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    client.write_all(&[7; 1000]).await.unwrap();
    client.flush().await.unwrap();
    let mut buf = [0u8; 2000];
    assert_eq!(server.read(&mut buf[..1]).await.unwrap(), 1);
    if narrowed == Narrowed::OnTheLink {
        let narrow = grant_as((&m1, &root, &edge), now + 1, 10, false);
        take_grant(&sender, &root, &narrow).await;
        eventually("the root has the new grant", || {
            !may_send(&pool, &edge.id())
        })
        .await;
    }
    client.shutdown().await.unwrap();
    gone(&pool).await;
    sender.close();
    if narrowed != Narrowed::OnTheLink {
        come_back_with(&pool, &root, &edge, &m1, (now + 1, 10, false)).await;
    }
    if narrowed == Narrowed::ThenWidened {
        come_back_with(&pool, &root, &edge, &m1, (now + 2, 11, true)).await;
    }
    let read = server.read(&mut buf).await;
    pool.close();
    read
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finished_group_stream_is_not_read_after_a_narrower_grant() {
    let read = read_of_a_finished_stream((0xC9, 0xCA), Narrowed::OnTheLink).await;
    assert!(read.is_err(), "{read:?} bytes came out");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finished_group_stream_is_not_read_after_a_narrower_grant_on_a_later_link() {
    let read = read_of_a_finished_stream((0xCF, 0xD0), Narrowed::OnALaterLink).await;
    assert!(read.is_err(), "{read:?} bytes came out");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finished_group_stream_is_read_when_the_newest_grant_may_send_again() {
    let read = read_of_a_finished_stream((0xD3, 0xD4), Narrowed::ThenWidened).await;
    assert_eq!(read.unwrap(), 999);
}

/// The device received under one grant, got a newer one, and a list then revokes the newer one.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_fall_when_the_newest_grant_of_the_receiver_is_revoked() {
    let now = current_unix_secs();
    let (mut root, edge, m1) = live_grant_holder((0xCB, 0xCC), now + DAY).await;
    let gid = &m1.group_id;
    let (sender, pool) = (root.serve(gid), edge.open(gid));
    pool.send_to(&root.id(), None, b"hello").await.unwrap();
    send_three(&sender, &edge).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let newer = grant_as((&m1, &root, &edge), now + 1, 10, true);
    take_grant(&pool, &root, &newer).await;
    revoke_grant_in_a_list(&edge, &root, &m1, [10; 16]);
    assert_eq!(all_data(&pool).await, Vec::<String>::new());
    pool.close();
    sender.close();
}

/// The device opens a new link with the grant it had before the narrower one, which no list
/// revokes. What waited stays dropped, and what comes in now is new data under a valid grant.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_grant_on_a_new_link_counts_for_new_messages_only() {
    let now = current_unix_secs();
    let (mut root, edge, m1) = live_grant_holder((0xCD, 0xCE), now + DAY).await;
    let gid = &m1.group_id;
    let (pool, sender) = (root.serve(gid), edge.open(gid));
    send_three(&sender, &root).await;
    let narrow = grant_as((&m1, &root, &edge), now + 1, 10, false);
    take_grant(&sender, &root, &narrow).await;
    eventually("the root has the new grant", || {
        !may_send(&pool, &edge.id())
    })
    .await;
    sender.close();
    gone(&pool).await;

    let before = Node::new(0xCE).await;
    assert_eq!(before.id(), edge.id());
    give_grant(&root, &before, &m1, now, now + DAY);
    let sender = before.open(gid);
    sender.send_to(&root.id(), None, b"after").await.unwrap();
    assert_eq!(all_data(&pool).await, ["after"]);
    pool.close();
    sender.close();
}

/// A member with a low-power pool that does not listen, so that it has no poll of the stored
/// state, and `roster.json` of another process that has revoked the root.
struct LowPower {
    root: Node,
    mem: Node,
    gid: String,
    pool: GroupPoolV2,
    other: tempfile::TempDir,
}

impl LowPower {
    async fn new(seeds: (u8, u8)) -> Self {
        let now = current_unix_secs();
        let (root, mem) = (Node::new(seeds.0).await, Node::new(seeds.1).await);
        let list = [
            (&root, GroupMemberMode::Root),
            (&mem, GroupMemberMode::Mesh),
        ];
        let m1 = genesis(&root, &list, 2, now, now + DAY);
        for node in [&root, &mem] {
            node.ingest(&m1, now);
            node.install_rv(&m1, RV1, now);
        }
        pair(&root, &mem, None);
        let other = tempfile::tempdir_in(mem._dir.path().parent().unwrap()).unwrap();
        for file in std::fs::read_dir(mem._dir.path()).unwrap() {
            let file = file.unwrap();
            if file.file_type().unwrap().is_file() {
                std::fs::copy(file.path(), other.path().join(file.file_name())).unwrap();
            }
        }
        StateStore::open_or_create(other.path())
            .unwrap()
            .update_roster(|r| r.revoke_peer(&root.id()).map_err(Into::into))
            .unwrap();
        let pool = GroupPoolV2::open(
            mem.store.clone(),
            Arc::clone(&mem.identity),
            &m1.group_id,
            mem.cfg()
                .with_power_profile(tendril_runtime::PowerProfile::LowPower),
            None,
        )
        .unwrap();
        Self {
            root,
            mem,
            gid: m1.group_id,
            pool,
            other,
        }
    }

    /// The file changes, and nothing in this process says so.
    fn revoke_the_root_by_another_process(&self) {
        std::fs::rename(
            self.other.path().join("roster.json"),
            self.mem._dir.path().join("roster.json"),
        )
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_of_a_low_power_pool_fall_with_a_revoke_by_another_process() {
    let mut low = LowPower::new((0xD1, 0xD2)).await;
    let sender = low.root.serve(&low.gid);
    let (pool, root) = (&low.pool, low.root.id());
    pool.send_to(&root, None, b"hello").await.unwrap();
    eventually("the root sees the member link", || {
        sender.connected_peers().contains(&low.mem.id())
    })
    .await;
    send_three(&sender, &low.mem).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(data(pool, Duration::from_secs(5)).await.unwrap(), b"1");
    low.revoke_the_root_by_another_process();
    assert_eq!(all_data(pool).await, Vec::<String>::new());
    pool.close();
    sender.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_stream_of_a_low_power_pool_ends_with_a_revoke_by_another_process() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut low = LowPower::new((0xD5, 0xD6)).await;
    let sender = low.root.open(&low.gid);
    let mut inbound = sender
        .inbound_streams(tendril_runtime::TendrilStreamConfig::new())
        .unwrap();
    sender
        .serve(Box::new(low.root.listener.take().unwrap()))
        .unwrap();
    let mut stream = low.pool.open_stream(&low.root.id(), None).await.unwrap();
    let mut far = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    far.write_all(&[7; 1000]).await.unwrap();
    far.flush().await.unwrap();
    let mut buf = [0u8; 2000];
    assert_eq!(stream.read(&mut buf[..1]).await.unwrap(), 1);
    low.revoke_the_root_by_another_process();
    let read = stream.read(&mut buf).await;
    assert!(read.is_err(), "{read:?} bytes came out");
    low.pool.close();
    sender.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_of_a_low_power_pool_fall_with_a_group_change_by_another_process() {
    let now = current_unix_secs();
    let mut root = Node::new(0xD7).await;
    let mem = Node::new(0xD8).await;
    let list = [
        (&root, GroupMemberMode::Root),
        (&mem, GroupMemberMode::Mesh),
    ];
    let m1 = genesis(&root, &list, 2, now, now + DAY);
    for node in [&root, &mem] {
        node.ingest(&m1, now);
        node.install_rv(&m1, RV1, now);
    }
    pair(&root, &mem, None);
    let other = tempfile::tempdir_in(mem._dir.path().parent().unwrap()).unwrap();
    for file in std::fs::read_dir(mem._dir.path()).unwrap() {
        let file = file.unwrap();
        if file.file_type().unwrap().is_file() {
            std::fs::copy(file.path(), other.path().join(file.file_name())).unwrap();
        }
    }
    let body = QuorumRevocationListUnsigned {
        v: 2,
        group_id: m1.group_id.clone(),
        genesis_hash: m1.genesis_hash.clone(),
        root_epoch: m1.root_epoch,
        seq: 1,
        revoked_devices: vec![root.id()],
        revoked_nonces: Vec::new(),
        ts: time(now),
    };
    let share =
        sign_quorum_crl_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    let crl = assemble_quorum_crl(body, vec![share]).unwrap();
    group_v2_ingest_crl(
        &StateStore::open_or_create(other.path()).unwrap(),
        &crl,
        &root.id(),
        now,
    )
    .unwrap();

    let pool = GroupPoolV2::open(
        mem.store.clone(),
        Arc::clone(&mem.identity),
        &m1.group_id,
        mem.cfg()
            .with_power_profile(tendril_runtime::PowerProfile::LowPower),
        None,
    )
    .unwrap();
    let sender = root.serve(&m1.group_id);
    pool.send_to(&root.id(), None, b"hello").await.unwrap();
    send_three(&sender, &mem).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(data(&pool, Duration::from_secs(1)).await.unwrap(), b"1");
    std::fs::rename(
        other.path().join("groups.json"),
        mem._dir.path().join("groups.json"),
    )
    .unwrap();
    assert_eq!(all_data(&pool).await, Vec::<String>::new());
    pool.close();
    sender.close();
}

/// A root and a mesh member that both admit devices with a grant, each with an open pool.
struct Hubs {
    root: Node,
    mesh: Node,
    m1: GroupManifestV2,
    at_root: GroupPoolV2,
    at_mesh: GroupPoolV2,
}

impl Hubs {
    async fn new(seeds: (u8, u8)) -> Self {
        let now = current_unix_secs();
        let (mut root, mut mesh) = (Node::new(seeds.0).await, Node::new(seeds.1).await);
        let list = [
            (&root, GroupMemberMode::Root),
            (&mesh, GroupMemberMode::Mesh),
        ];
        let m1 = genesis(&root, &list, 2, now, now + DAY);
        for node in [&root, &mesh] {
            node.ingest(&m1, now);
            node.install_rv(&m1, RV1, now);
        }
        pair(&root, &mesh, None);
        let at_root = root.serve(&m1.group_id);
        let at_mesh = GroupPoolV2::open(
            mesh.store.clone(),
            Arc::clone(&mesh.identity),
            &m1.group_id,
            mesh.cfg().with_mesh_routes_edges(true),
            None,
        )
        .unwrap();
        at_mesh
            .serve(Box::new(mesh.listener.take().unwrap()))
            .unwrap();
        Self {
            root,
            mesh,
            m1,
            at_root,
            at_mesh,
        }
    }

    /// The device with this seed and its first grant, whose nonce is `[9; 16]`.
    async fn device(&self, seed: u8) -> Node {
        let (edge, now) = (Node::new(seed).await, current_unix_secs());
        give_grant(&self.root, &edge, &self.m1, now, now + DAY);
        edge
    }

    /// The device opens a link to each hub and sends `text`. Returns what comes out at the root
    /// and at the mesh member.
    async fn send(&self, sender: &GroupPoolV2, text: &str) -> (Vec<String>, Vec<String>) {
        for hub in [&self.root, &self.mesh] {
            // A refusal can show here or only in what comes out.
            let _ = sender.send_to(&hub.id(), None, text.as_bytes()).await;
        }
        (all_data(&self.at_root).await, all_data(&self.at_mesh).await)
    }

    fn close(&self) {
        self.at_root.close();
        self.at_mesh.close();
    }
}

/// A revocation list that names the earlier grant of a device keeps that grant out wherever the
/// list is stored, and only there. The newer grant goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_ends_the_earlier_grant_on_every_member_that_has_it() {
    let hubs = Hubs::new((0xD7, 0xD8)).await;
    let (root, mesh, m1) = (&hubs.root, &hubs.mesh, &hubs.m1);
    let (earlier, newer) = (hubs.device(0xD9).await, hubs.device(0xD9).await);
    revoke_grant_in_a_list(root, root, m1, [9; 16]);

    let sender = earlier.open(&m1.group_id);
    let out = hubs.send(&sender, "earlier").await;
    assert_eq!(out, (vec![], vec!["earlier".to_owned()]));
    assert!(hubs.at_root.connected_peers().is_empty());

    let report = hubs.at_root.sync().await.unwrap();
    assert_eq!(report.delivered, [mesh.id()], "{report:?}");
    eventually("the link with the earlier grant ends", || {
        !hubs.at_mesh.connected_peers().contains(&earlier.id())
    })
    .await;
    assert_eq!(hubs.send(&sender, "again").await, (vec![], vec![]));
    sender.close();

    let sender = newer.open(&m1.group_id);
    let next = grant_as((m1, root, &newer), current_unix_secs() + 1, 10, true);
    take_grant(&sender, root, &next).await;
    let newer = || vec!["newer".to_owned()];
    assert_eq!(hubs.send(&sender, "newer").await, (newer(), newer()));
    sender.close();
    hubs.close();
}

/// A list that names the device itself ends every grant of it where the list is stored, also one
/// that is signed later.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_with_the_device_ends_all_its_grants_on_every_member_that_has_it() {
    let hubs = Hubs::new((0xDC, 0xDD)).await;
    let (root, m1) = (&hubs.root, &hubs.m1);
    let edge = hubs.device(0xDE).await;
    store_a_list(root, root, m1, (vec![edge.id()], Vec::new()));

    let sender = edge.open(&m1.group_id);
    let out = hubs.send(&sender, "first").await;
    assert_eq!(out, (vec![], vec!["first".to_owned()]));
    let next = grant_as((m1, root, &edge), current_unix_secs() + 1, 10, true);
    take_grant(&sender, root, &next).await;
    let out = hubs.send(&sender, "second").await;
    assert_eq!(out, (vec![], vec!["second".to_owned()]));

    hubs.at_root.sync().await.unwrap();
    eventually("the link to the mesh member ends", || {
        !hubs.at_mesh.connected_peers().contains(&edge.id())
    })
    .await;
    assert_eq!(hubs.send(&sender, "third").await, (vec![], vec![]));
    sender.close();
    hubs.close();
}

/// A revoke in the roster of one member does not bind the others.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_one_member_revoked_is_still_accepted_by_another() {
    let hubs = Hubs::new((0xDF, 0xE0)).await;
    let edge = hubs.device(0xE1).await;
    pair(&hubs.root, &edge, None);
    let sender = edge.open(&hubs.m1.group_id);
    let both = || vec!["before".to_owned()];
    assert_eq!(hubs.send(&sender, "before").await, (both(), both()));
    hubs.root
        .store
        .update_roster(|r| r.revoke_peer(&edge.id()).map_err(Into::into))
        .unwrap();
    let out = hubs.send(&sender, "after").await;
    assert_eq!(out, (vec![], vec!["after".to_owned()]));
    sender.close();
    hubs.close();
}
