//! Hermetic integration tests for `GroupPoolV2` dual `/v2/relay` & `iroh://v2` listeners,
//! `TendrilStream`, member pins watch channel, `Roster.mailbox_secret` fallback, and expiry.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::group::{V2GroupSecrets, derive_group_mailbox_secret, derive_pair_bootstrap};
use tendril_core::group_v2::{
    EpochBatch, GenesisAnchor, GenesisRoot, GroupBundleArtifact, GroupBundleKind, GroupManifestV2,
    GroupManifestV2Unsigned, GroupMemberMode, GroupMemberV2, GroupRootV2, GroupSeqV2,
    GroupSyncSummary, QuorumGrant, QuorumGrantUnsigned, QuorumRevocationList,
    QuorumRevocationListUnsigned, SIG_SCHEME_HYBRID_V1, V2EdgeSecrets, assemble_quorum_crl,
    assemble_quorum_grant, assemble_quorum_manifest, derive_edge_bootstrap, derive_genesis_hash,
    derive_group_edge_mailbox_secret, edge_bootstrap_hash_b64url, epoch_hash_from_signed_bytes,
    group_id_from_genesis_hash, manifest_v2_signed_bytes, rendezvous_key_hash_b64url,
    sign_manifest_share_deterministic, sign_quorum_crl_deterministic,
    sign_quorum_grant_deterministic,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::relay_auth::RelayAuthScope;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::v2::{PaddingPolicy, V2GroupMsg1Candidate, epoch_for_unix};
use tendril_relay::RelayConfig;
use tendril_runtime::{
    DirectDialer, DirectListener, EmbeddedRelay, GroupHub, GroupPoolConfig, GroupPoolV2,
    GroupV2Event, InboundSession, PathDialer, PathListener, PowerProfile, RelayClientAuth,
    RelayV2Dialer, RelayV2Listener, RuntimeError, SessionEvent, StateStore, TendrilStream,
    TendrilStreamConfig, V2GroupV2Init, V2ResponderConfig, V2ResponderState, V2SessionDriver,
    group_v2_ingest_epoch_batch, group_v2_ingest_manifest, group_v2_install_edge_secrets,
    group_v2_install_secrets, group_v2_register_pinned_genesis,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

struct Node {
    _dir: TempDir,
    store: StateStore,
    identity: Arc<EndpointIdentity>,
}

impl Node {
    fn new(seed: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let mut scalar = [seed; 32];
        scalar[31] = (scalar[31] & 0x7F) | 0x40;
        let identity = Arc::new(EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(scalar),
            SigningKeypair::from_seed([seed.wrapping_add(0x41); 32]),
        ));
        Self {
            _dir: dir,
            store,
            identity,
        }
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    fn static_pub(&self) -> &[u8; 32] {
        self.identity.static_key().public_bytes()
    }

    fn member(&self, gid: &str, mode: GroupMemberMode, hints: Vec<String>) -> GroupMemberV2 {
        self.member_with_caps(
            mode,
            hints,
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        )
    }

    fn member_with_caps(
        &self,
        mode: GroupMemberMode,
        hints: Vec<String>,
        caps: Vec<String>,
    ) -> GroupMemberV2 {
        GroupMemberV2::new(
            self.static_pub(),
            "node",
            mode,
            self.identity.signing_key().public_key(),
            hints,
            caps,
        )
    }
}

fn build_genesis(
    root: &Node,
    members: Vec<GroupMemberV2>,
    rv: [u8; 32],
    expires_at: u64,
) -> ([u8; 32], String, GroupManifestV2) {
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[0xC3; 16]),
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
    let ek = derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    let mut list = members;
    list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: b64url_encode(&gh),
        name: "relay-v2".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(now()),
        expires_at: rfc3339(expires_at),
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
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &ek).unwrap()),
        members: list,
        revoked_members: Vec::new(),
    };
    let share =
        sign_manifest_share_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    (
        gh,
        gid,
        assemble_quorum_manifest(body, vec![share]).unwrap(),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_next(
    prev: &GroupManifestV2,
    root: &Node,
    gh: &[u8; 32],
    rv_seq: u64,
    rv: [u8; 32],
    mut members: Vec<GroupMemberV2>,
    revoked_members: Vec<String>,
    expires_at: u64,
) -> GroupManifestV2 {
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let ek = derive_edge_bootstrap(&rv, gh, &prev.group_id).unwrap();
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: prev.group_id.clone(),
        genesis_hash: prev.genesis_hash.clone(),
        name: prev.name.clone(),
        seq: prev.seq + 1,
        root_epoch: prev.root_epoch,
        rv_seq,
        min_wire_version: prev.min_wire_version,
        ts: rfc3339(now()),
        expires_at: rfc3339(expires_at),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: prev.roots.clone(),
        genesis: None,
        prev_epoch_hash: None,
        root_signing_pubs: None,
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&prev.group_id, &rv).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&prev.group_id, &ek).unwrap()),
        members,
        revoked_members,
    };
    let share =
        sign_manifest_share_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    assemble_quorum_manifest(body, vec![share]).unwrap()
}

fn build_grant(
    m: &GroupManifestV2,
    root: &Node,
    subject: &Node,
    mode: GroupMemberMode,
    nonce: [u8; 16],
    not_after: u64,
) -> QuorumGrant {
    let caps = ["recv", "send"].map(|cap| format!("group.{cap}:{}", m.group_id));
    let from = now().saturating_sub(10);
    sign_grant(
        m,
        root,
        subject,
        mode,
        nonce,
        (from, not_after),
        caps.into(),
    )
}

fn sign_grant(
    m: &GroupManifestV2,
    root: &Node,
    subject: &Node,
    mode: GroupMemberMode,
    nonce: [u8; 16],
    (not_before, not_after): (u64, u64),
    caps: Vec<String>,
) -> QuorumGrant {
    let body = QuorumGrantUnsigned {
        v: 2,
        group_id: m.group_id.clone(),
        genesis_hash: m.genesis_hash.clone(),
        root_epoch: m.root_epoch,
        subject: subject.id(),
        mode,
        subject_static_pub: b64url_encode(subject.static_pub()),
        caps,
        not_before: rfc3339(not_before),
        not_after: rfc3339(not_after),
        nonce: b64url_encode(&nonce),
    };
    let share =
        sign_quorum_grant_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    assemble_quorum_grant(body, vec![share]).unwrap()
}

fn build_crl(
    m: &GroupManifestV2,
    root: &Node,
    seq: u64,
    revoked_devices: Vec<String>,
) -> QuorumRevocationList {
    let body = QuorumRevocationListUnsigned {
        v: 2,
        group_id: m.group_id.clone(),
        genesis_hash: m.genesis_hash.clone(),
        root_epoch: m.root_epoch,
        seq,
        ts: rfc3339(now()),
        revoked_devices,
        revoked_nonces: Vec::new(),
    };
    let share =
        sign_quorum_crl_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    assemble_quorum_crl(body, vec![share]).unwrap()
}

fn seed_member(
    node: &Node,
    gh: &[u8; 32],
    m: &GroupManifestV2,
    rv: Option<([u8; 32], u64)>,
    edge: Option<(&Node, [u8; 32], u64)>,
) {
    group_v2_register_pinned_genesis(&node.store, *gh, None).unwrap();
    group_v2_ingest_manifest(
        &node.store,
        m,
        &node.id(),
        node.static_pub(),
        now(),
        None,
        None,
    )
    .unwrap();
    if let Some((key, seq)) = rv {
        if node.id() == m.roots[0].device_id {
            node.store
                .update_group_book(|book| {
                    book.install_secrets_v2(
                        &m.group_id,
                        &node.id(),
                        &node.id(),
                        node.static_pub(),
                        V2GroupSecrets::new(key, seq),
                        now(),
                    )?;
                    Ok(())
                })
                .unwrap();
        } else {
            group_v2_install_secrets(
                &node.store,
                &m.group_id,
                &m.roots[0].device_id,
                &node.id(),
                node.static_pub(),
                V2GroupSecrets::new(key, seq),
                now(),
            )
            .unwrap();
        }
    }
    if let Some((sender, ek, rv_seq)) = edge {
        group_v2_install_edge_secrets(
            &node.store,
            &m.group_id,
            &sender.id(),
            &node.id(),
            node.static_pub(),
            V2EdgeSecrets::new(ek, rv_seq),
            now(),
        )
        .unwrap();
    }
}

fn seed_grant_peer(
    node: &Node,
    gh: &[u8; 32],
    m: &GroupManifestV2,
    root: &Node,
    grant: &QuorumGrant,
    edge: Option<([u8; 32], u64)>,
) {
    group_v2_register_pinned_genesis(&node.store, *gh, None).unwrap();
    let batch = tendril_core::group_v2::EpochBatch {
        v: 2,
        group_id: m.group_id.clone(),
        epoch_manifests: Vec::new(),
        checkpoint_signing_pubs: None,
        tip: Some(m.clone()),
        quorum_grant: Some(grant.clone()),
    };
    group_v2_ingest_epoch_batch(
        &node.store,
        1,
        &batch,
        &node.id(),
        node.static_pub(),
        now(),
        None,
        None,
        None,
    )
    .unwrap();
    if let Some((ek, rv_seq)) = edge {
        group_v2_install_edge_secrets(
            &node.store,
            &m.group_id,
            &root.id(),
            &node.id(),
            node.static_pub(),
            V2EdgeSecrets::new(ek, rv_seq),
            now(),
        )
        .unwrap();
    }
}

fn open(node: &Node, gid: &str, cfg: GroupPoolConfig) -> GroupPoolV2 {
    GroupPoolV2::open(
        node.store.clone(),
        Arc::clone(&node.identity),
        gid,
        cfg,
        None,
    )
    .unwrap()
}

fn relay_only() -> GroupPoolConfig {
    GroupPoolConfig::new(vec![]).with_relay_listen(true)
}

async fn start_relay() -> EmbeddedRelay {
    EmbeddedRelay::start(RelayConfig {
        host: "127.0.0.1".to_owned(),
        auth_scope: RelayAuthScope::All,
        ..RelayConfig::default()
    })
    .await
    .unwrap()
}

fn hub_mb(rv: &[u8; 32], seq: u64, device: &str) -> [u8; 32] {
    *derive_group_mailbox_secret(rv, seq, device)
}

fn edge_mb(rv: &[u8; 32], gh: &[u8; 32], gid: &str, rv_seq: u64, device: &str) -> [u8; 32] {
    let ek = derive_edge_bootstrap(rv, gh, gid).unwrap();
    *derive_group_edge_mailbox_secret(&ek, rv_seq, device).unwrap()
}

struct Prober {
    url: String,
    epoch: u64,
}

impl Prober {
    fn new(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            epoch: epoch_for_unix(now()),
        }
    }

    async fn probe_once(&self, secret: [u8; 32]) -> Result<(), RuntimeError> {
        RelayV2Dialer::new(secret)
            .with_auth(RelayClientAuth::None)
            .connect_for_epoch(&self.url, self.epoch)
            .await
            .map(drop)
    }

    async fn probe(&self, secret: [u8; 32]) -> Result<(), RuntimeError> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let res = match tokio::time::timeout(remaining, self.probe_once(secret)).await {
                Ok(res) => res,
                Err(_) => return Err(RuntimeError::Timeout("probe deadline")),
            };
            if !matches!(res, Err(RuntimeError::Timeout(_))) || Instant::now() >= deadline {
                return res;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn wait_registered(&self, secret: [u8; 32]) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.probe(secret).await.is_err() {
            assert!(Instant::now() < deadline, "mailbox never registered");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn wait_offline(&self, secret: [u8; 32]) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let res = self.probe(secret).await;
            if is_offline(&res) {
                return;
            }
            assert!(res.is_ok(), "unexpected probe error: {res:?}");
            assert!(Instant::now() < deadline, "mailbox never released");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stays_offline(&self, secret: [u8; 32], dur: Duration) {
        let deadline = Instant::now() + dur;
        while Instant::now() < deadline {
            let res = self.probe(secret).await;
            assert!(is_offline(&res), "mailbox unexpectedly online: {res:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn is_offline(res: &Result<(), RuntimeError>) -> bool {
    matches!(res, Err(e @ RuntimeError::RelayOffline(_)) if e.to_string() == "v2 relay dial rejected: offline")
}

async fn wait_until(mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "condition not reached");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn expect_data(pool: &GroupPoolV2, payload: &[u8]) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match pool.poll_event(left).await {
            Some(GroupV2Event::AppData { payload: p, .. }) if p == payload => return,
            Some(_) => {}
            None => panic!("app data {payload:?} did not arrive"),
        }
    }
}

async fn send_retry(pool: &GroupPoolV2, peer: &str, payload: &[u8]) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match pool.send_to(peer, None, payload).await {
            Ok(()) => return,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(err) => panic!("send_to failed: {err}"),
        }
    }
}

fn pair_v2_roster(a: &Node, b: &Node, secrets: &V2PeerSecrets) {
    a.store
        .update_roster(|r| {
            r.record_pending_pair(
                *b.static_pub(),
                Some(b.identity.signing_key().public_key().clone()),
                "peer".into(),
                "peer".into(),
                "1234".into(),
            )?;
            r.confirm_peer(&b.id(), Some("1234"))?;
            r.upgrade_peer_to_v2(&b.id(), secrets.clone())?;
            Ok(())
        })
        .unwrap();
    b.store
        .update_roster(|r| {
            r.insert_pinned_host(
                a.id(),
                "root".into(),
                *a.static_pub(),
                Some(a.identity.signing_key().public_key().clone()),
                0,
                vec![],
            )?;
            r.upgrade_peer_to_v2(&a.id(), secrets.clone())?;
            Ok(())
        })
        .unwrap();
}

// Group 1: Dual independent /v2/relay control WebSockets (Root & routed Mesh) + Plan (1) reconnect.
#[tokio::test]
async fn root_and_routed_mesh_register_dual_mailboxes_and_reconnect_via_plan_1() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(1);
    let mesh = Node::new(2);
    let edge = Node::new(3);
    let rv = [0x11; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    let ek = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    let grant = build_grant(
        &m1,
        &root,
        &edge,
        GroupMemberMode::Operator,
        [0xA1; 16],
        now() + 600,
    );

    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);
    seed_grant_peer(&edge, &gh, &m1, &root, &grant, Some((ek, 1)));

    let pool_root = open(&root, &gid, relay_only());
    let pool_mesh = open(&mesh, &gid, relay_only().with_mesh_routes_edges(true));
    let pool_edge = open(&edge, &gid, GroupPoolConfig::new(vec![]));

    prober.wait_registered(hub_mb(&rv, 1, &root.id())).await;
    prober
        .wait_registered(edge_mb(&rv, &gh, &gid, 1, &root.id()))
        .await;
    prober.wait_registered(hub_mb(&rv, 1, &mesh.id())).await;
    prober
        .wait_registered(edge_mb(&rv, &gh, &gid, 1, &mesh.id()))
        .await;

    send_retry(&pool_mesh, &root.id(), b"mesh-to-root").await;
    expect_data(&pool_root, b"mesh-to-root").await;

    send_retry(&pool_edge, &root.id(), b"edge-to-root").await;
    expect_data(&pool_root, b"edge-to-root").await;

    // Wait for pairwise secret persistence on both sides, then disconnect and reconnect via Plan (1).
    let mut pw_mesh = None;
    wait_until(|| {
        pw_mesh = mesh
            .store
            .load_group_book()
            .unwrap()
            .pairwise_secrets_v2(&gid, &root.id())
            .cloned();
        pw_mesh.is_some()
            && root
                .store
                .load_group_book()
                .unwrap()
                .pairwise_secrets_v2(&gid, &mesh.id())
                .is_some()
    })
    .await;
    let pw_before = pw_mesh.unwrap();
    pool_mesh.disconnect_all();
    wait_until(|| pool_mesh.connected_peers().is_empty()).await;
    wait_until(|| {
        pool_root.connected_peers().is_empty() || !pool_root.connected_peers().contains(&mesh.id())
    })
    .await;

    send_retry(&pool_mesh, &root.id(), b"after-plan1-reconnect").await;
    expect_data(&pool_root, b"after-plan1-reconnect").await;
    let pw_after = mesh
        .store
        .load_group_book()
        .unwrap()
        .pairwise_secrets_v2(&gid, &root.id())
        .cloned()
        .unwrap();
    assert_eq!(pw_before.reconnect_secret(), pw_after.reconnect_secret());

    // Edge reconnects over group_edge_mailbox using cached edge secret.
    pool_edge.disconnect_all();
    wait_until(|| pool_edge.connected_peers().is_empty()).await;
    send_retry(&pool_edge, &root.id(), b"edge-reconnect").await;
    expect_data(&pool_root, b"edge-reconnect").await;

    pool_edge.close();
    pool_mesh.close();
    pool_root.close();
}

// Group 2: unrouted Mesh & live set_mesh_routes_edges toggling.
#[tokio::test]
async fn unrouted_mesh_registers_hub_only_and_toggles_edge_mailbox_live() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(10);
    let mesh = Node::new(11);
    let edge = Node::new(12);
    let rv = [0x22; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, vec![]),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints),
        ],
        rv,
        now() + 3600,
    );
    let ek = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    let grant = build_grant(
        &m1,
        &root,
        &edge,
        GroupMemberMode::Operator,
        [0xA2; 16],
        now() + 600,
    );

    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);
    seed_grant_peer(&edge, &gh, &m1, &root, &grant, Some((ek, 1)));

    let pool_mesh = open(&mesh, &gid, relay_only());
    let pool_edge = open(&edge, &gid, GroupPoolConfig::new(vec![]));
    let mesh_hub = hub_mb(&rv, 1, &mesh.id());
    let mesh_edge = edge_mb(&rv, &gh, &gid, 1, &mesh.id());

    prober.wait_registered(mesh_hub).await;
    prober
        .stays_offline(mesh_edge, Duration::from_millis(300))
        .await;

    pool_mesh.set_mesh_routes_edges(true).unwrap();
    prober.wait_registered(mesh_edge).await;
    send_retry(&pool_edge, &mesh.id(), b"edge-to-routed-mesh").await;
    expect_data(&pool_mesh, b"edge-to-routed-mesh").await;

    pool_mesh.set_mesh_routes_edges(false).unwrap();
    prober.wait_offline(mesh_edge).await;
    wait_until(|| !pool_mesh.connected_peers().contains(&edge.id())).await;
    prober.probe(mesh_hub).await.unwrap();

    pool_edge.close();
    pool_mesh.close();
}

// Group 3: Non-revoking seq advance (rv_seq unchanged) vs rv_seq rotation.
#[tokio::test]
async fn seq_advance_rotates_hub_only_and_rv_seq_rotates_both() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(20);
    let extra = Node::new(21);
    let rv1 = [0x31; 32];
    let rv2 = [0x32; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![root.member(&tmp_gid, GroupMemberMode::Root, hints.clone())],
        rv1,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv1, 1)), None);
    let pool_root = open(&root, &gid, relay_only());

    let hub1 = hub_mb(&rv1, 1, &root.id());
    let edge1 = edge_mb(&rv1, &gh, &gid, 1, &root.id());
    prober.wait_registered(hub1).await;
    prober.wait_registered(edge1).await;

    // Non-revoking seq 1 -> 2 with rv_seq unchanged.
    let m2 = build_next(
        &m1,
        &root,
        &gh,
        1,
        rv1,
        vec![
            root.member(&gid, GroupMemberMode::Root, hints.clone()),
            extra.member(&gid, GroupMemberMode::Observer, vec![]),
        ],
        vec![],
        now() + 3600,
    );
    pool_root.ingest_manifest_v2(&m2).await.unwrap();
    root.store
        .update_group_book(|book| {
            book.install_secrets_v2(
                &gid,
                &root.id(),
                &root.id(),
                root.static_pub(),
                V2GroupSecrets::new(rv1, 2),
                now(),
            )?;
            Ok(())
        })
        .unwrap();
    let hub2 = hub_mb(&rv1, 2, &root.id());
    prober.wait_offline(hub1).await;
    prober.wait_registered(hub2).await;
    prober.probe(edge1).await.unwrap();

    // rv_seq 1 -> 2 rotates both hub and edge mailboxes.
    let m3 = build_next(
        &m2,
        &root,
        &gh,
        2,
        rv2,
        vec![root.member(&gid, GroupMemberMode::Root, hints)],
        vec![extra.id()],
        now() + 3600,
    );
    pool_root.ingest_manifest_v2(&m3).await.unwrap();
    root.store
        .update_group_book(|book| {
            book.install_secrets_v2(
                &gid,
                &root.id(),
                &root.id(),
                root.static_pub(),
                V2GroupSecrets::new(rv2, 3),
                now(),
            )?;
            Ok(())
        })
        .unwrap();
    let hub3 = hub_mb(&rv2, 3, &root.id());
    let edge2 = edge_mb(&rv2, &gh, &gid, 2, &root.id());
    prober.wait_offline(hub2).await;
    prober.wait_offline(edge1).await;
    prober.wait_registered(hub3).await;
    prober.wait_registered(edge2).await;

    pool_root.close();
}

// Group 4: Inline Spoke, Observer, QuorumGrant no-listener, & promoted Mesh awaiting 0x0B.
#[tokio::test]
async fn spoke_observer_grant_and_promoted_mesh_listener_rules() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(30);
    let spoke = Node::new(31);
    let obs = Node::new(32);
    let grant_spoke = Node::new(33);
    let rv = [0x41; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            spoke.member(&tmp_gid, GroupMemberMode::Spoke, hints.clone()),
            obs.member(&tmp_gid, GroupMemberMode::Observer, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    let ek = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    let g_spoke = build_grant(
        &m1,
        &root,
        &grant_spoke,
        GroupMemberMode::Spoke,
        [0xA3; 16],
        now() + 600,
    );

    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&spoke, &gh, &m1, None, Some((&root, ek, 1)));
    seed_member(&obs, &gh, &m1, None, Some((&root, ek, 1)));
    seed_grant_peer(&grant_spoke, &gh, &m1, &root, &g_spoke, Some((ek, 1)));

    let pool_root = open(&root, &gid, relay_only());
    let pool_spoke = open(&spoke, &gid, relay_only());
    let pool_obs = open(&obs, &gid, relay_only());
    let pool_gspoke = open(&grant_spoke, &gid, relay_only());

    let spoke_edge = edge_mb(&rv, &gh, &gid, 1, &spoke.id());
    let spoke_hub = hub_mb(&rv, 1, &spoke.id());
    prober.wait_registered(spoke_edge).await;
    prober
        .stays_offline(spoke_hub, Duration::from_millis(250))
        .await;
    prober
        .stays_offline(
            edge_mb(&rv, &gh, &gid, 1, &obs.id()),
            Duration::from_millis(250),
        )
        .await;
    prober
        .stays_offline(
            edge_mb(&rv, &gh, &gid, 1, &grant_spoke.id()),
            Duration::from_millis(250),
        )
        .await;

    // Root dials inline spoke over /v2/relay edge mailbox.
    send_retry(&pool_root, &spoke.id(), b"root-to-spoke").await;
    expect_data(&pool_spoke, b"root-to-spoke").await;

    // Promote spoke -> mesh (rv_seq unchanged, awaiting 0x0B).
    let m2 = build_next(
        &m1,
        &root,
        &gh,
        1,
        rv,
        vec![
            root.member(&gid, GroupMemberMode::Root, hints.clone()),
            spoke.member(&gid, GroupMemberMode::Mesh, hints.clone()),
            obs.member(&gid, GroupMemberMode::Observer, hints.clone()),
        ],
        vec![],
        now() + 3600,
    );
    pool_root.ingest_manifest_v2(&m2).await.unwrap();
    root.store
        .update_group_book(|book| {
            book.install_secrets_v2(
                &gid,
                &root.id(),
                &root.id(),
                root.static_pub(),
                V2GroupSecrets::new(rv, 2),
                now(),
            )?;
            Ok(())
        })
        .unwrap();
    pool_spoke.ingest_manifest_v2(&m2).await.unwrap();

    // Prior spoke edge mailbox goes offline and neither hub mailbox registers while awaiting 0x0B.
    prober.wait_offline(spoke_edge).await;
    let promoted_hub = hub_mb(&rv, 2, &spoke.id());
    prober
        .stays_offline(promoted_hub, Duration::from_millis(300))
        .await;

    // Promoted mesh dials root outbound via 0x0F, receives 0x0B, then registers hub mailbox.
    send_retry(&pool_spoke, &root.id(), b"promoted-hello").await;
    expect_data(&pool_root, b"promoted-hello").await;
    pool_root.sync().await.unwrap();
    wait_until(|| {
        spoke
            .store
            .load_group_book()
            .unwrap()
            .secrets_v2(&gid)
            .is_some_and(|s| s.seq() == 2)
    })
    .await;
    prober.wait_registered(promoted_hub).await;

    // Demote observer check: spoke -> observer closes live links and stops listeners (rv_seq rotated).
    let rv2 = [0x42; 32];
    let m3 = build_next(
        &m2,
        &root,
        &gh,
        2,
        rv2,
        vec![
            root.member(&gid, GroupMemberMode::Root, hints.clone()),
            spoke.member(&gid, GroupMemberMode::Observer, hints.clone()),
            obs.member(&gid, GroupMemberMode::Observer, hints),
        ],
        vec![],
        now() + 3600,
    );
    pool_spoke.ingest_manifest_v2(&m3).await.unwrap();
    prober.wait_offline(promoted_hub).await;
    wait_until(|| pool_spoke.connected_peers().is_empty()).await;

    pool_gspoke.close();
    pool_obs.close();
    pool_spoke.close();
    pool_root.close();
}

// Group 5: Wall-clock manifest expiry teardown (zero disk writes, LowPower).
#[tokio::test]
async fn manifest_wall_clock_expiry_tears_down_mailboxes_sessions_and_pins() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(40);
    let mesh = Node::new(41);
    let rv = [0x51; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let exp = now() + 2;
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        exp,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);

    let cfg = relay_only().with_power_profile(PowerProfile::LowPower);
    let pool_root = open(&root, &gid, cfg.clone());
    let pool_mesh = open(&mesh, &gid, cfg);
    let mut pins_rx = pool_root.subscribe_member_pins();
    assert_eq!(pins_rx.borrow().len(), 2);

    let root_hub = hub_mb(&rv, 1, &root.id());
    let root_edge = edge_mb(&rv, &gh, &gid, 1, &root.id());
    prober.wait_registered(root_hub).await;
    prober.wait_registered(root_edge).await;
    send_retry(&pool_mesh, &root.id(), b"before-expiry").await;
    expect_data(&pool_root, b"before-expiry").await;

    // Zero disk writes after open: wall-clock expiry tears everything down.
    tokio::time::timeout(Duration::from_secs(6), async {
        while !pins_rx.borrow_and_update().is_empty() {
            pins_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("pins_rx did not empty on expiry");
    prober.wait_offline(root_hub).await;
    prober.wait_offline(root_edge).await;
    wait_until(|| pool_root.connected_peers().is_empty()).await;

    pool_mesh.close();
    pool_root.close();
}

// Group 6: Roster.mailbox_secret fallback via GroupHub over /v2/relay.
#[tokio::test]
async fn roster_mailbox_fallback_routes_operator_via_grouphub_and_raises_floor() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(50);
    let op = Node::new(51);
    let rv = [0x61; 32];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![root.member(&tmp_gid, GroupMemberMode::Root, vec![url.clone()])],
        rv,
        now() + 3600,
    );
    let grant = build_grant(
        &m1,
        &root,
        &op,
        GroupMemberMode::Operator,
        [0xA4; 16],
        now() + 600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    // 0x0F withheld per R11.
    seed_grant_peer(&op, &gh, &m1, &root, &grant, None);

    let ordinary = V2PeerSecrets::new([0x7A; 32], [0x7B; 32]);
    pair_v2_roster(&root, &op, &ordinary);

    let hub = Arc::new(GroupHub::new(
        root.store.clone(),
        Arc::clone(&root.identity),
        relay_only(),
        None,
    ));
    let root_pools = hub.sync_v2().unwrap();
    assert_eq!(root_pools.len(), 1);
    let pool_root = root_pools[0].clone();

    let mut listener = RelayV2Listener::bind(
        url.clone(),
        None,
        *ordinary.mailbox_secret(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    prober.wait_registered(*ordinary.mailbox_secret()).await;

    let accept_task = tokio::spawn({
        let hub = Arc::clone(&hub);
        async move {
            let state = V2ResponderState::new();
            while let Ok(stream) = listener.accept().await {
                if let Ok(inbound) = hub.accept(stream, &state, None, None).await {
                    return inbound;
                }
            }
            panic!("ordinary relay listener ended before admitting operator");
        }
    });

    let pool_op = open(&op, &gid, GroupPoolConfig::new(vec![]));
    send_retry(&pool_op, &root.id(), b"via-roster-mailbox").await;
    let inbound = accept_task.await.unwrap();
    match inbound {
        InboundSession::Group {
            group_id,
            peer_device_id,
        } => {
            assert_eq!(group_id, gid);
            assert_eq!(peer_device_id, op.id());
        }
        _ => panic!("expected routed InboundSession::Group"),
    }
    expect_data(&pool_root, b"via-roster-mailbox").await;

    wait_until(|| {
        let rr = root.store.load_roster().unwrap();
        let ro = op.store.load_roster().unwrap();
        rr.get(&op.id())
            .is_some_and(|e| e.min_wire_version == 2 && e.v2_secrets.as_ref() == Some(&ordinary))
            && ro.get(&root.id()).is_some_and(|e| {
                e.min_wire_version == 2 && e.v2_secrets.as_ref() == Some(&ordinary)
            })
    })
    .await;

    pool_op.close();
    hub.close();
}

// Group 7: TendrilStream (multi-frame, full-duplex split, backpressure, revocation, cap).
#[tokio::test]
async fn tendril_stream_multiframe_duplex_backpressure_revocation_and_cap() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let root = Node::new(60);
    let mesh = Node::new(61);
    let rv = [0x81; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);

    let pool_root = open(&root, &gid, relay_only());
    let pool_mesh = open(&mesh, &gid, relay_only());
    let mut root_in = pool_root
        .inbound_streams(TendrilStreamConfig::new().with_max_read_queue_bytes(70_000))
        .unwrap();

    // Unauthorized capability fails open_stream immediately.
    assert!(
        pool_mesh
            .open_stream(&root.id(), Some("group.admin:wrong"))
            .await
            .is_err()
    );

    // Wait for root mailbox before opening stream.
    Prober::new(&url)
        .wait_registered(hub_mb(&rv, 1, &root.id()))
        .await;

    let mut client = pool_mesh.open_stream(&root.id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), root_in.recv())
        .await
        .unwrap()
        .unwrap();

    // 220 KiB (> 3 * 65_499) exact round-trip.
    let big: Vec<u8> = (0..220 * 1024).map(|i| (i % 251) as u8).collect();
    let big_c = big.clone();
    let writer = tokio::spawn(async move {
        client.write_all(&big_c).await.unwrap();
        client.flush().await.unwrap();
        client
    });
    let mut received = vec![0u8; big.len()];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(received, big);
    let client = writer.await.unwrap();

    // Full-duplex concurrent tokio::io::split echo without flush() between request & response.
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(server);
    let echo = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        sr.read_exact(&mut buf).await.unwrap();
        sw.write_all(&buf).await.unwrap();
        sw.flush().await.unwrap();
        (sr, sw)
    });
    let req = [0x5Au8; 64];
    cw.write_all(&req).await.unwrap();
    let mut resp = [0u8; 64];
    cr.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, req);
    let (sr, sw) = echo.await.unwrap();
    let mut client = cr.unsplit(cw);
    let mut server = sr.unsplit(sw);

    // Bounded read queue backpressure holds while sender pushes > 200 KiB and resumes on drain.
    let bp_data = vec![0x33u8; 210 * 1024];
    let bp_c = bp_data.clone();
    let bp_write = tokio::spawn(async move {
        client.write_all(&bp_c).await.unwrap();
        client.flush().await.unwrap();
        client
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut bp_got = vec![0u8; bp_data.len()];
    server.read_exact(&mut bp_got).await.unwrap();
    assert_eq!(bp_got, bp_data);
    let mut client = bp_write.await.unwrap();

    // Push another > 200 KiB burst without reading, then revoke mid-backpressure.
    let bp2 = vec![0x44u8; 210 * 1024];
    let bp2_write = tokio::spawn({
        let bp2_c = bp2.clone();
        async move {
            let res = client.write_all(&bp2_c).await;
            let flush = if res.is_ok() {
                client.flush().await
            } else {
                res
            };
            (client, flush)
        }
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Mid-stream revocation breaks backpressured reader/writer promptly without hanging.
    let crl = build_crl(&m1, &root, 1, vec![mesh.id()]);
    pool_root.ingest_crl_v2(&crl).await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = [0u8; 16];
        server.read(&mut buf).await
    })
    .await
    .expect("revoked stream read hung")
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);

    let (mut client, _first_res) = tokio::time::timeout(Duration::from_secs(3), bp2_write)
        .await
        .expect("revoked backpressured write hung")
        .unwrap();
    assert!(server.write_all(b"after-revoke-server").await.is_err());
    wait_until(|| pool_mesh.connected_peers().is_empty()).await;
    let write_res = tokio::time::timeout(Duration::from_secs(3), async {
        client.write_all(b"after-revoke").await?;
        client.flush().await
    })
    .await
    .expect("revoked stream write hung");
    assert!(write_res.is_err());

    pool_mesh.close();
    pool_root.close();
}

#[tokio::test]
async fn tendril_stream_shutdown_delivers_clean_eof_after_drain() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let root = Node::new(65);
    let mesh = Node::new(66);
    let rv = [0x85; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);

    let pool_root = open(&root, &gid, relay_only());
    let pool_mesh = open(&mesh, &gid, relay_only());
    let mut root_in = pool_root
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    Prober::new(&url)
        .wait_registered(hub_mb(&rv, 1, &root.id()))
        .await;

    let mut client = pool_mesh.open_stream(&root.id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), root_in.recv())
        .await
        .unwrap()
        .unwrap();
    client.write_all(b"goodbye-bytes").await.unwrap();
    client.shutdown().await.unwrap();

    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"goodbye-bytes");

    pool_mesh.close();
    pool_root.close();
}

// Group 8: verified_member_pins() & subscribe_member_pins() watch channel.
#[tokio::test]
async fn verified_member_pins_and_watch_track_lifecycle() {
    let root = Node::new(70);
    let m_a = Node::new(71);
    let m_b = Node::new(72);
    let rv1 = [0x91; 32];
    let rv2 = [0x92; 32];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, vec![]),
            m_a.member(&tmp_gid, GroupMemberMode::Mesh, vec![]),
        ],
        rv1,
        now() + 2,
    );
    seed_member(&root, &gh, &m1, Some((rv1, 1)), None);
    let pool = open(&root, &gid, GroupPoolConfig::new(vec![]));
    let mut rx = pool.subscribe_member_pins();
    assert_eq!(pool.verified_member_pins().unwrap().len(), 2);
    assert_eq!(rx.borrow().len(), 2);

    // Join m_b.
    let m2 = build_next(
        &m1,
        &root,
        &gh,
        1,
        rv1,
        vec![
            root.member(&gid, GroupMemberMode::Root, vec![]),
            m_a.member(&gid, GroupMemberMode::Mesh, vec![]),
            m_b.member(&gid, GroupMemberMode::Mesh, vec![]),
        ],
        vec![],
        now() + 10,
    );
    pool.ingest_manifest_v2(&m2).await.unwrap();
    assert_eq!(rx.borrow_and_update().len(), 3);

    // Demote m_a mesh -> spoke (rv_seq rotation).
    let m3 = build_next(
        &m2,
        &root,
        &gh,
        2,
        rv2,
        vec![
            root.member(&gid, GroupMemberMode::Root, vec![]),
            m_a.member(&gid, GroupMemberMode::Spoke, vec![]),
            m_b.member(&gid, GroupMemberMode::Mesh, vec![]),
        ],
        vec![],
        now() + 10,
    );
    pool.ingest_manifest_v2(&m3).await.unwrap();
    {
        let pins = rx.borrow_and_update();
        assert_eq!(
            pins.iter().find(|p| p.device_id == m_a.id()).unwrap().mode,
            GroupMemberMode::Spoke
        );
    }

    // CRL revoke m_b.
    let crl = build_crl(&m3, &root, 1, vec![m_b.id()]);
    pool.ingest_crl_v2(&crl).await.unwrap();
    assert_eq!(rx.borrow_and_update().len(), 2);

    // Close empties pins.
    pool.close();
    assert!(rx.borrow_and_update().is_empty());

    // Local CRL self-revocation empties pins_rx.
    let root2 = Node::new(73);
    let peer2 = Node::new(74);
    let rv3 = [0x93; 32];
    let tmp_gid2 = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root2.id(),
                signing_pub_hash: b64url_encode(&root2.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh2, gid2, m_self) = build_genesis(
        &root2,
        vec![
            root2.member(&tmp_gid2, GroupMemberMode::Root, vec![]),
            peer2.member(&tmp_gid2, GroupMemberMode::Mesh, vec![]),
        ],
        rv3,
        now() + 60,
    );
    seed_member(&root2, &gh2, &m_self, Some((rv3, 1)), None);
    seed_member(&peer2, &gh2, &m_self, Some((rv3, 1)), None);
    let pool_self = open(&peer2, &gid2, GroupPoolConfig::new(vec![]));
    let mut rx_self = pool_self.subscribe_member_pins();
    assert_eq!(rx_self.borrow().len(), 2);
    let self_crl = build_crl(&m_self, &root2, 1, vec![peer2.id()]);
    pool_self.ingest_crl_v2(&self_crl).await.unwrap();
    assert!(rx_self.borrow_and_update().is_empty());
    pool_self.close();
}

#[tokio::test]
async fn inline_spoke_demotion_to_observer_unregisters_edge_mailbox() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(100);
    let spoke = Node::new(101);
    let rv1 = [0xB4; 32];
    let rv2 = [0xB5; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            spoke.member(&tmp_gid, GroupMemberMode::Spoke, hints.clone()),
        ],
        rv1,
        now() + 3600,
    );
    let ek1 = *derive_edge_bootstrap(&rv1, &gh, &gid).unwrap();
    seed_member(&root, &gh, &m1, Some((rv1, 1)), None);
    seed_member(&spoke, &gh, &m1, None, Some((&root, ek1, 1)));
    let pool_root = open(&root, &gid, relay_only());
    let pool_spoke = open(&spoke, &gid, relay_only());
    let spoke_edge = edge_mb(&rv1, &gh, &gid, 1, &spoke.id());
    prober.wait_registered(spoke_edge).await;
    send_retry(&pool_root, &spoke.id(), b"before-demote").await;
    expect_data(&pool_spoke, b"before-demote").await;

    let m2 = build_next(
        &m1,
        &root,
        &gh,
        2,
        rv2,
        vec![
            root.member(&gid, GroupMemberMode::Root, hints.clone()),
            spoke.member(&gid, GroupMemberMode::Observer, hints),
        ],
        vec![],
        now() + 3600,
    );
    pool_spoke.ingest_manifest_v2(&m2).await.unwrap();
    prober.wait_offline(spoke_edge).await;
    wait_until(|| pool_spoke.connected_peers().is_empty()).await;
    pool_spoke.close();
    pool_root.close();
}

#[tokio::test]
async fn promoted_root_awaiting_0x0b_registers_no_hub_mailboxes() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(102);
    let promoted = Node::new(103);
    let rv = [0xB6; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            promoted.member(&tmp_gid, GroupMemberMode::Spoke, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    let ek = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&promoted, &gh, &m1, None, Some((&root, ek, 1)));
    let pool_root = open(&root, &gid, relay_only());
    let pool_promoted = open(&promoted, &gid, relay_only());
    let prior_edge = edge_mb(&rv, &gh, &gid, 1, &promoted.id());
    prober.wait_registered(prior_edge).await;

    let prev_hash = b64url_encode(&epoch_hash_from_signed_bytes(
        &manifest_v2_signed_bytes(&m1.unsigned()).unwrap(),
    ));
    let mut members = vec![
        root.member(&gid, GroupMemberMode::Root, hints.clone()),
        promoted.member(&gid, GroupMemberMode::Root, hints),
    ];
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut roots = vec![
        GroupRootV2 {
            device_id: root.id(),
            votes: 1,
        },
        GroupRootV2 {
            device_id: promoted.id(),
            votes: 1,
        },
    ];
    roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: m1.genesis_hash.clone(),
        name: m1.name.clone(),
        seq: 2,
        root_epoch: 2,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(now()),
        expires_at: rfc3339(now() + 3600),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 2,
        roots,
        genesis: None,
        prev_epoch_hash: Some(prev_hash),
        root_signing_pubs: Some(BTreeMap::from([(
            promoted.id(),
            promoted.identity.signing_key().public_key().to_b64url(),
        )])),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &ek).unwrap()),
        members,
        revoked_members: Vec::new(),
    };
    let mut shares = vec![
        sign_manifest_share_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap(),
        sign_manifest_share_deterministic(&body, &promoted.id(), promoted.identity.signing_key())
            .unwrap(),
    ];
    shares.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let m2 = assemble_quorum_manifest(body, shares).unwrap();
    let batch = EpochBatch {
        v: 2,
        group_id: gid.clone(),
        epoch_manifests: vec![m2.clone()],
        checkpoint_signing_pubs: None,
        tip: Some(m2),
        quorum_grant: None,
    };
    pool_root.ingest_epoch_batch_v2(&batch).await.unwrap();
    root.store
        .update_group_book(|book| {
            book.install_secrets_v2(
                &gid,
                &root.id(),
                &root.id(),
                root.static_pub(),
                V2GroupSecrets::new(rv, 2),
                now(),
            )?;
            Ok(())
        })
        .unwrap();
    pool_promoted.ingest_epoch_batch_v2(&batch).await.unwrap();

    prober.wait_offline(prior_edge).await;
    let new_hub = hub_mb(&rv, 2, &promoted.id());
    let new_edge = edge_mb(&rv, &gh, &gid, 1, &promoted.id());
    prober
        .stays_offline(new_hub, Duration::from_millis(250))
        .await;
    prober
        .stays_offline(new_edge, Duration::from_millis(250))
        .await;

    send_retry(&pool_promoted, &root.id(), b"promoted-root-hello").await;
    expect_data(&pool_root, b"promoted-root-hello").await;
    pool_root.sync().await.unwrap();
    prober.wait_registered(new_hub).await;
    prober.wait_registered(new_edge).await;

    pool_promoted.close();
    pool_root.close();
}

#[tokio::test]
async fn quorum_grant_local_expiry_under_low_power_closes_slot_and_clears_pins() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let root = Node::new(104);
    let op = Node::new(105);
    let rv = [0xB7; 32];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![root.member(&tmp_gid, GroupMemberMode::Root, vec![url.clone()])],
        rv,
        now() + 3600,
    );
    let ek = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    let grant = build_grant(
        &m1,
        &root,
        &op,
        GroupMemberMode::Operator,
        [0xB8; 16],
        now() + 2,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_grant_peer(&op, &gh, &m1, &root, &grant, Some((ek, 1)));

    let pool_root = open(&root, &gid, relay_only());
    let pool_op = open(
        &op,
        &gid,
        GroupPoolConfig::new(vec![]).with_power_profile(PowerProfile::LowPower),
    );
    let mut pins_rx = pool_op.subscribe_member_pins();
    assert_eq!(pins_rx.borrow().len(), 1);
    send_retry(&pool_op, &root.id(), b"before-grant-expiry").await;
    expect_data(&pool_root, b"before-grant-expiry").await;

    tokio::time::timeout(Duration::from_secs(6), async {
        while !pins_rx.borrow_and_update().is_empty() {
            pins_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("grant pins_rx did not empty on local grant expiry");
    wait_until(|| pool_op.connected_peers().is_empty()).await;
    pool_op.close();
    pool_root.close();
}

#[tokio::test]
async fn tendril_stream_unclean_drop_and_non_1000_close_return_reset() {
    let root = Node::new(106);
    let mesh = Node::new(107);
    let rv = [0xB9; 32];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, vec![]),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, vec![]),
        ],
        rv,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let addr = listener.local_addr().to_string();
    let pool_root = open(&root, &gid, GroupPoolConfig::new(vec![]));
    let mut inbound = pool_root
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    pool_root.serve(Box::new(listener)).unwrap();

    let pair_secret = *derive_pair_bootstrap(&rv, 1, &mesh.id(), &root.id());
    let mb = *derive_group_mailbox_secret(&rv, 1, &root.id());
    let make_roster = || {
        let mut r = Roster::new();
        r.insert_pinned_host(
            root.id(),
            "root".to_owned(),
            *root.static_pub(),
            None,
            0,
            vec![],
        )
        .unwrap();
        r.pin_signing_hash(&root.id(), root.identity.signing_key().signing_pub_hash())
            .unwrap();
        r.upgrade_peer_to_v2(&root.id(), V2PeerSecrets::new(pair_secret, mb))
            .unwrap();
        std::sync::Mutex::new(r)
    };
    let seq = GroupSeqV2 {
        group_id: gid.clone(),
        root_epoch: 1,
        seq: 1,
        crl_epoch: None,
        crl_seq: None,
    };

    // Case 1: abrupt TCP drop without 0x07 CLOSE(1000).
    let s1 = DirectDialer::new().dial(&addr).await.unwrap();
    let mut d1 = V2SessionDriver::connect_with_group_v2(
        s1,
        &mesh.identity,
        &root.id(),
        pair_secret,
        PaddingPolicy::v2_default(),
        &make_roster(),
        V2GroupV2Init::group(seq.clone(), None),
        now(),
    )
    .await
    .unwrap();
    d1.send_commit_cover().await.unwrap();
    d1.send_data(b"partial").await.unwrap();
    let mut srv1 = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    drop(d1);
    let mut buf = Vec::new();
    let err1 = tokio::time::timeout(Duration::from_secs(3), srv1.read_to_end(&mut buf))
        .await
        .expect("abrupt drop read hung")
        .unwrap_err();
    assert_eq!(err1.kind(), ErrorKind::ConnectionReset);
    wait_until(|| pool_root.connected_peers().is_empty()).await;

    // Case 2: non-1000 CLOSE (1001).
    let s2 = DirectDialer::new().dial(&addr).await.unwrap();
    let mut d2 = V2SessionDriver::connect_with_group_v2(
        s2,
        &mesh.identity,
        &root.id(),
        pair_secret,
        PaddingPolicy::v2_default(),
        &make_roster(),
        V2GroupV2Init::group(seq, None),
        now(),
    )
    .await
    .unwrap();
    d2.send_commit_cover().await.unwrap();
    let mut srv2 = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    d2.send_close(1001, "going away").await.unwrap();
    let mut buf2 = Vec::new();
    let err2 = tokio::time::timeout(Duration::from_secs(3), srv2.read_to_end(&mut buf2))
        .await
        .expect("non-1000 close read hung")
        .unwrap_err();
    assert_eq!(err2.kind(), ErrorKind::ConnectionReset);

    pool_root.close();
}

#[tokio::test]
async fn tendril_stream_mutual_dial_and_send_to_skip_inbound_streams() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(108);
    let mesh = Node::new(109);
    let rv = [0xBA; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);
    let pool_root = open(&root, &gid, relay_only());
    let pool_mesh = open(&mesh, &gid, relay_only());
    let mut root_in = pool_root
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    let mut mesh_in = pool_mesh
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    prober.wait_registered(hub_mb(&rv, 1, &root.id())).await;
    prober.wait_registered(hub_mb(&rv, 1, &mesh.id())).await;

    // Outbound send_to does not emit on caller's inbound_streams.
    send_retry(&pool_mesh, &root.id(), b"plain-send").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(250), mesh_in.recv())
            .await
            .is_err()
    );
    let mut srv = tokio::time::timeout(Duration::from_secs(5), root_in.recv())
        .await
        .unwrap()
        .unwrap();
    let mut got = [0u8; 10];
    srv.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"plain-send");
    drop(srv);

    // Concurrent mutual open_stream tie-break succeeds without already-attached error.
    pool_root.disconnect_all();
    pool_mesh.disconnect_all();
    wait_until(|| pool_root.connected_peers().is_empty() && pool_mesh.connected_peers().is_empty())
        .await;
    let root_id = root.id();
    let mesh_id = mesh.id();
    let (r1, r2) = tokio::join!(
        pool_root.open_stream(&mesh_id, None),
        pool_mesh.open_stream(&root_id, None)
    );
    let s1 = r1.expect("root open_stream failed under mutual dial");
    let s2 = r2.expect("mesh open_stream failed under mutual dial");
    drop(s1);
    drop(s2);

    pool_mesh.close();
    pool_root.close();
}

#[tokio::test]
async fn tendril_stream_manifest_expiry_and_repeated_shutdown() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let root = Node::new(110);
    let mesh = Node::new(111);
    let rv = [0xBB; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 2,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);
    let cfg = relay_only().with_power_profile(PowerProfile::LowPower);
    let pool_root = open(&root, &gid, cfg.clone());
    let pool_mesh = open(&mesh, &gid, cfg);
    let mut root_in = pool_root
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    Prober::new(&url)
        .wait_registered(hub_mb(&rv, 1, &root.id()))
        .await;

    let mut client = pool_mesh.open_stream(&root.id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), root_in.recv())
        .await
        .unwrap()
        .unwrap();
    client.write_all(b"hi").await.unwrap();
    let mut buf = [0u8; 2];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hi");

    // Wall-clock expiry mid-stream fails reads/writes and subsequent shutdown promptly.
    let err = tokio::time::timeout(Duration::from_secs(6), async {
        let mut b = [0u8; 8];
        server.read(&mut b).await
    })
    .await
    .expect("expired stream read hung")
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    assert!(
        tokio::time::timeout(Duration::from_secs(3), async {
            client.write_all(b"late").await?;
            client.flush().await
        })
        .await
        .expect("expired stream write hung")
        .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), client.shutdown())
            .await
            .expect("shutdown after write error hung")
            .is_err()
    );
    pool_mesh.close();
    pool_root.close();

    // Repeated shutdown on a clean stream succeeds without hanging or panicking.
    let root2 = Node::new(112);
    let mesh2 = Node::new(113);
    let rv2 = [0xBC; 32];
    let tmp_gid2 = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root2.id(),
                signing_pub_hash: b64url_encode(&root2.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh2, gid2, m2) = build_genesis(
        &root2,
        vec![
            root2.member(&tmp_gid2, GroupMemberMode::Root, vec![url.clone()]),
            mesh2.member(&tmp_gid2, GroupMemberMode::Mesh, vec![url.clone()]),
        ],
        rv2,
        now() + 60,
    );
    seed_member(&root2, &gh2, &m2, Some((rv2, 1)), None);
    seed_member(&mesh2, &gh2, &m2, Some((rv2, 1)), None);
    let p_r = open(&root2, &gid2, relay_only());
    let p_m = open(&mesh2, &gid2, relay_only());
    let mut r_in = p_r.inbound_streams(TendrilStreamConfig::new()).unwrap();
    Prober::new(&url)
        .wait_registered(hub_mb(&rv2, 1, &root2.id()))
        .await;
    let mut c = p_m.open_stream(&root2.id(), None).await.unwrap();
    let _s = tokio::time::timeout(Duration::from_secs(5), r_in.recv())
        .await
        .unwrap()
        .unwrap();
    c.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), c.shutdown())
        .await
        .expect("second shutdown hung")
        .unwrap();
    p_m.close();
    p_r.close();
}

// Group 9: hermetic iroh://v2 dual P2pV2Listener tests.
#[cfg(feature = "p2p-iroh")]
#[tokio::test(flavor = "multi_thread")]
async fn p2p_v2_dual_listeners_seq_advance_and_teardown() {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use tendril_runtime::{P2pBindAddrs, P2pOptions, parse_p2p_relay_modes};

    let mut relay_cfg =
        iroh_relay::server::RelayConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    relay_cfg.key_cache_capacity = Some(1024);
    let mut server_cfg = iroh_relay::server::ServerConfig::default();
    server_cfg.relay = Some(relay_cfg);
    let iroh_srv = iroh_relay::server::Server::spawn(server_cfg)
        .await
        .expect("spawn iroh-relay");
    let relay_url = format!("http://{}", iroh_srv.http_addr().expect("http addr"));
    let mode = parse_p2p_relay_modes(std::slice::from_ref(&relay_url)).expect("mode");
    let loopback = P2pBindAddrs::Only {
        v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        v6: None,
    };
    let make_cfg = |routes_edges: bool| {
        let p2p_opts = P2pOptions::for_dialer(mode.clone())
            .with_allow_private_addrs(true)
            .with_port_mapping(false)
            .with_bind_addrs(loopback.clone());
        GroupPoolConfig::new(vec![])
            .with_relay_listen(true)
            .with_p2p_options(p2p_opts)
            .with_mesh_routes_edges(routes_edges)
    };

    let root = Node::new(80);
    let mesh = Node::new(81);
    let edge = Node::new(82);
    let rv1 = [0xA1; 32];
    let rv2 = [0xA2; 32];
    let hints = vec![format!("iroh://v2?relay={relay_url}")];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv1,
        now() + 3600,
    );
    let ek1 = *derive_edge_bootstrap(&rv1, &gh, &gid).unwrap();
    let grant = build_grant(
        &m1,
        &root,
        &edge,
        GroupMemberMode::Operator,
        [0xB1; 16],
        now() + 600,
    );

    seed_member(&root, &gh, &m1, Some((rv1, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv1, 1)), None);
    seed_grant_peer(&edge, &gh, &m1, &root, &grant, Some((ek1, 1)));

    let pool_root = open(&root, &gid, make_cfg(false));
    let pool_mesh = open(&mesh, &gid, make_cfg(true));
    let pool_edge = open(&edge, &gid, make_cfg(false));

    // Sibling connects on group_mailbox, edge connects on group_edge_mailbox.
    send_retry(&pool_mesh, &root.id(), b"p2p-mesh-to-root").await;
    expect_data(&pool_root, b"p2p-mesh-to-root").await;
    send_retry(&pool_edge, &root.id(), b"p2p-edge-to-root").await;
    expect_data(&pool_root, b"p2p-edge-to-root").await;

    // Plan (1) reconnect succeeds for inline sibling over P2P v2.
    let mut pw_mesh = None;
    wait_until(|| {
        pw_mesh = mesh
            .store
            .load_group_book()
            .unwrap()
            .pairwise_secrets_v2(&gid, &root.id())
            .cloned();
        pw_mesh.is_some()
    })
    .await;
    let pw_before = pw_mesh.unwrap();
    pool_mesh.disconnect_all();
    wait_until(|| pool_mesh.connected_peers().is_empty()).await;
    send_retry(&pool_mesh, &root.id(), b"p2p-mesh-plan1-reconnect").await;
    expect_data(&pool_root, b"p2p-mesh-plan1-reconnect").await;
    let pw_after = mesh
        .store
        .load_group_book()
        .unwrap()
        .pairwise_secrets_v2(&gid, &root.id())
        .cloned()
        .unwrap();
    assert_eq!(pw_before.reconnect_secret(), pw_after.reconnect_secret());

    // Non-revoking seq advance rotates hub listener while leaving edge listener bound.
    let p2p_probe = |opts: &tendril_runtime::P2pOptions, hint: &str, secret: [u8; 32]| {
        let opts = opts.clone();
        let hint = hint.to_owned();
        async move {
            let src = Arc::new(move || Some(zeroize::Zeroizing::new(secret)));
            tendril_runtime::P2pV2Dialer::new(opts, src)
                .with_attempt_timeout(Duration::from_secs(2))
                .dial(&hint)
                .await
                .map(drop)
        }
    };
    let probe_opts = P2pOptions::for_dialer(mode.clone())
        .with_allow_private_addrs(true)
        .with_port_mapping(false)
        .with_bind_addrs(loopback.clone());

    let m2 = build_next(
        &m1,
        &root,
        &gh,
        1,
        rv1,
        vec![
            root.member(&gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        vec![],
        now() + 3600,
    );
    pool_root.ingest_manifest_v2(&m2).await.unwrap();
    root.store
        .update_group_book(|book| {
            book.install_secrets_v2(
                &gid,
                &root.id(),
                &root.id(),
                root.static_pub(),
                V2GroupSecrets::new(rv1, 2),
                now(),
            )?;
            Ok(())
        })
        .unwrap();
    pool_edge.ingest_manifest_v2(&m2).await.unwrap();
    // Old seq=1 hub listener closes while new seq=2 hub listener accepts and edge stays alive.
    let deadline = Instant::now() + Duration::from_secs(6);
    while p2p_probe(&probe_opts, &hints[0], hub_mb(&rv1, 1, &root.id()))
        .await
        .is_ok()
    {
        assert!(
            Instant::now() < deadline,
            "old seq=1 hub p2p listener stayed open"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    while p2p_probe(&probe_opts, &hints[0], hub_mb(&rv1, 2, &root.id()))
        .await
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "new seq=2 hub p2p listener never opened"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    pool_edge.disconnect_all();
    wait_until(|| pool_edge.connected_peers().is_empty()).await;
    send_retry(&pool_edge, &root.id(), b"p2p-edge-unchanged-rv").await;
    expect_data(&pool_root, b"p2p-edge-unchanged-rv").await;

    // set_mesh_routes_edges(false) tears down mesh edge listener while keeping mesh hub listener alive.
    pool_mesh.set_mesh_routes_edges(false).unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    while p2p_probe(
        &probe_opts,
        &hints[0],
        edge_mb(&rv1, &gh, &gid, 1, &mesh.id()),
    )
    .await
    .is_ok()
    {
        assert!(
            Instant::now() < deadline,
            "mesh edge p2p listener stayed open"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        p2p_probe(&probe_opts, &hints[0], hub_mb(&rv1, 1, &mesh.id()))
            .await
            .is_ok()
    );

    // rv_seq rotation with rv2 installed rotates root edge listener from rv1 to rv2.
    let m3 = build_next(
        &m2,
        &root,
        &gh,
        2,
        rv2,
        vec![
            root.member(&gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        vec![],
        now() + 3600,
    );
    pool_root.ingest_manifest_v2(&m3).await.unwrap();
    root.store
        .update_group_book(|book| {
            book.install_secrets_v2(
                &gid,
                &root.id(),
                &root.id(),
                root.static_pub(),
                V2GroupSecrets::new(rv2, 3),
                now(),
            )?;
            Ok(())
        })
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    while p2p_probe(
        &probe_opts,
        &hints[0],
        edge_mb(&rv1, &gh, &gid, 1, &root.id()),
    )
    .await
    .is_ok()
    {
        assert!(
            Instant::now() < deadline,
            "old rv1 edge p2p listener stayed open"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    while p2p_probe(
        &probe_opts,
        &hints[0],
        edge_mb(&rv2, &gh, &gid, 2, &root.id()),
    )
    .await
    .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "new rv2 edge p2p listener never opened"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Revocation tears down active session and blocks redial.
    let crl = build_crl(&m3, &root, 1, vec![mesh.id()]);
    pool_root.ingest_crl_v2(&crl).await.unwrap();
    wait_until(|| !pool_root.connected_peers().contains(&mesh.id())).await;
    wait_until(|| !pool_mesh.connected_peers().contains(&root.id())).await;
    assert!(
        pool_mesh
            .send_to(&root.id(), None, b"revoked-p2p")
            .await
            .is_err()
    );

    pool_edge.close();
    pool_mesh.close();
    pool_root.close();
}

#[cfg(feature = "p2p-iroh")]
#[tokio::test(flavor = "multi_thread")]
async fn p2p_v2_manifest_expiry_tears_down_listeners() {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use tendril_runtime::{P2pBindAddrs, P2pOptions, parse_p2p_relay_modes};

    let mut relay_cfg =
        iroh_relay::server::RelayConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    relay_cfg.key_cache_capacity = Some(1024);
    let mut server_cfg = iroh_relay::server::ServerConfig::default();
    server_cfg.relay = Some(relay_cfg);
    let iroh_srv = iroh_relay::server::Server::spawn(server_cfg)
        .await
        .expect("spawn iroh-relay");
    let relay_url = format!("http://{}", iroh_srv.http_addr().expect("http addr"));
    let mode = parse_p2p_relay_modes(std::slice::from_ref(&relay_url)).expect("mode");
    let loopback = P2pBindAddrs::Only {
        v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        v6: None,
    };
    let make_cfg = || {
        let p2p_opts = P2pOptions::for_dialer(mode.clone())
            .with_allow_private_addrs(true)
            .with_port_mapping(false)
            .with_bind_addrs(loopback.clone());
        GroupPoolConfig::new(vec![])
            .with_relay_listen(true)
            .with_p2p_options(p2p_opts)
            .with_power_profile(PowerProfile::LowPower)
    };

    let root = Node::new(90);
    let mesh = Node::new(91);
    let rv = [0xD1; 32];
    let hints = vec![format!("iroh://v2?relay={relay_url}")];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 4,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);

    let pool_root = open(&root, &gid, make_cfg());
    let pool_mesh = open(&mesh, &gid, make_cfg());
    let mut pins_rx = pool_root.subscribe_member_pins();
    send_retry(&pool_mesh, &root.id(), b"before-p2p-expiry").await;
    expect_data(&pool_root, b"before-p2p-expiry").await;

    tokio::time::timeout(Duration::from_secs(10), async {
        while !pins_rx.borrow_and_update().is_empty() {
            pins_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("p2p pins_rx did not empty on expiry");
    wait_until(|| pool_root.connected_peers().is_empty()).await;
    let probe_opts = P2pOptions::for_dialer(mode)
        .with_allow_private_addrs(true)
        .with_port_mapping(false)
        .with_bind_addrs(loopback);
    let root_hub = hub_mb(&rv, 1, &root.id());
    let deadline = Instant::now() + Duration::from_secs(6);
    while tendril_runtime::P2pV2Dialer::new(
        probe_opts.clone(),
        Arc::new(move || Some(zeroize::Zeroizing::new(root_hub))),
    )
    .with_attempt_timeout(Duration::from_secs(2))
    .dial(&hints[0])
    .await
    .is_ok()
    {
        assert!(
            Instant::now() < deadline,
            "expired root p2p listener stayed open"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    pool_mesh.close();
    pool_root.close();
}

#[tokio::test]
async fn tendril_stream_drop_sends_reset_and_leaks_no_app_data() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let root = Node::new(120);
    let mesh = Node::new(121);
    let rv = [0xD1; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);
    let pool_root = open(&root, &gid, relay_only());
    let pool_mesh = open(&mesh, &gid, relay_only());
    let mut root_in = pool_root
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    Prober::new(&url)
        .wait_registered(hub_mb(&rv, 1, &root.id()))
        .await;

    let mut client = pool_mesh.open_stream(&root.id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), root_in.recv())
        .await
        .unwrap()
        .unwrap();

    client.write_all(b"seed").await.unwrap();
    client.flush().await.unwrap();
    let mut seed_buf = [0u8; 4];
    server.read_exact(&mut seed_buf).await.unwrap();
    assert_eq!(&seed_buf, b"seed");

    let spam = tokio::spawn(async move {
        let chunk = vec![0xEE; 1024];
        loop {
            if server.write_all(&chunk).await.is_err() {
                break;
            }
            if server.flush().await.is_err() {
                break;
            }
            let mut b = [0u8; 16];
            match server.read(&mut b).await {
                Ok(0) => return Ok(()),
                Ok(_) => continue,
                Err(err) => return Err(err),
            }
        }
        let mut b = [0u8; 16];
        match server.read(&mut b).await {
            Ok(0) => Ok(()),
            Ok(_) => Err(std::io::Error::other("unexpected bytes after drop")),
            Err(err) => Err(err),
        }
    });

    drop(client);

    let peer_res = tokio::time::timeout(Duration::from_secs(5), spam)
        .await
        .expect("peer did not observe stream drop")
        .unwrap();
    let err = peer_res.expect_err("drop without shutdown must send reset, not clean EOF");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);

    let deadline = Instant::now() + Duration::from_millis(400);
    while Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now());
        if let Some(ev) = pool_mesh.poll_event(left).await {
            assert!(
                !matches!(ev, GroupV2Event::AppData { .. }),
                "dropped stream leaked peer bytes into GroupV2Event::AppData"
            );
        }
    }

    pool_mesh.close();
    pool_root.close();
}

#[tokio::test]
async fn tendril_stream_drop_after_poll_shutdown_still_delivers_clean_eof() {
    use std::future::poll_fn;
    use tokio::io::AsyncWrite;

    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let root = Node::new(122);
    let mesh = Node::new(123);
    let rv = [0xD2; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);
    let pool_root = open(&root, &gid, relay_only());
    let pool_mesh = open(&mesh, &gid, relay_only());
    let mut root_in = pool_root
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    Prober::new(&url)
        .wait_registered(hub_mb(&rv, 1, &root.id()))
        .await;

    let mut client = pool_mesh.open_stream(&root.id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), root_in.recv())
        .await
        .unwrap()
        .unwrap();

    client.write_all(b"hi").await.unwrap();
    client.flush().await.unwrap();
    let mut buf = [0u8; 2];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hi");

    // Poll shutdown once so WriteCmd::Shutdown is queued (shutdown_sent = true), then drop immediately.
    poll_fn(|cx| {
        let _ = std::pin::Pin::new(&mut client).poll_shutdown(cx);
        std::task::Poll::Ready(())
    })
    .await;
    drop(client);

    let mut eof_buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(5), server.read(&mut eof_buf))
        .await
        .expect("peer did not observe CLOSE(1000) after drop-post-poll_shutdown")
        .expect("expected clean EOF, not ConnectionReset");
    assert_eq!(n, 0);

    pool_mesh.close();
    pool_root.close();
}

#[tokio::test]
async fn tendril_stream_drop_outside_tokio_does_not_panic_and_resets_peer() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let root = Node::new(122);
    let mesh = Node::new(123);
    let rv = [0xD2; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);
    let pool_root = open(&root, &gid, relay_only());
    let pool_mesh = open(&mesh, &gid, relay_only());
    let mut root_in = pool_root
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    Prober::new(&url)
        .wait_registered(hub_mb(&rv, 1, &root.id()))
        .await;

    let client = pool_mesh.open_stream(&root.id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), root_in.recv())
        .await
        .unwrap()
        .unwrap();

    std::thread::spawn(move || drop(client))
        .join()
        .expect("dropping TendrilStream outside Tokio panicked");

    let mut buf = Vec::new();
    let err = tokio::time::timeout(Duration::from_secs(5), server.read_to_end(&mut buf))
        .await
        .expect("peer did not observe out-of-runtime drop")
        .expect_err("drop without shutdown must send ConnectionReset");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);

    pool_mesh.close();
    pool_root.close();
}

#[tokio::test]
async fn dropped_inbound_streams_receiver_leaves_link_in_event_mode() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let root = Node::new(124);
    let mesh = Node::new(125);
    let rv = [0xD3; 32];
    let hints = vec![url.clone()];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![
            root.member(&tmp_gid, GroupMemberMode::Root, hints.clone()),
            mesh.member(&tmp_gid, GroupMemberMode::Mesh, hints.clone()),
        ],
        rv,
        now() + 3600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_member(&mesh, &gh, &m1, Some((rv, 1)), None);
    let pool_root = open(&root, &gid, relay_only());
    let pool_mesh = open(&mesh, &gid, relay_only());
    let rx = pool_root
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    drop(rx);
    Prober::new(&url)
        .wait_registered(hub_mb(&rv, 1, &root.id()))
        .await;

    send_retry(&pool_mesh, &root.id(), b"event-mode-1").await;
    expect_data(&pool_root, b"event-mode-1").await;
    assert_eq!(pool_root.connected_peers(), vec![mesh.id()]);
    pool_mesh
        .send_to(&root.id(), None, b"event-mode-2")
        .await
        .unwrap();
    expect_data(&pool_root, b"event-mode-2").await;

    pool_mesh.close();
    pool_root.close();
}

#[tokio::test]
async fn tendril_stream_uses_session_padding_when_hub_responder_has_smaller_bucket() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let prober = Prober::new(&url);
    let root = Node::new(126);
    let op = Node::new(127);
    let rv = [0xD4; 32];
    let tmp_gid = group_id_from_genesis_hash(
        &derive_genesis_hash(&GenesisAnchor {
            v: 2,
            salt: b64url_encode(&[0xC3; 16]),
            threshold: 1,
            initial_roots: vec![GenesisRoot {
                device_id: root.id(),
                signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
                votes: 1,
            }],
            recovery_commitment: None,
        })
        .unwrap(),
    );
    let (gh, gid, m1) = build_genesis(
        &root,
        vec![root.member(&tmp_gid, GroupMemberMode::Root, vec![url.clone()])],
        rv,
        now() + 3600,
    );
    let grant = build_grant(
        &m1,
        &root,
        &op,
        GroupMemberMode::Operator,
        [0xD5; 16],
        now() + 600,
    );
    seed_member(&root, &gh, &m1, Some((rv, 1)), None);
    seed_grant_peer(&op, &gh, &m1, &root, &grant, None);
    let ordinary = V2PeerSecrets::new([0xD6; 32], [0xD7; 32]);
    pair_v2_roster(&root, &op, &ordinary);

    let hub = Arc::new(GroupHub::new(
        root.store.clone(),
        Arc::clone(&root.identity),
        relay_only(),
        None,
    ));
    let pool_root = hub.sync_v2().unwrap().pop().unwrap();

    let mut listener = RelayV2Listener::bind(
        url.clone(),
        None,
        *ordinary.mailbox_secret(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    prober.wait_registered(*ordinary.mailbox_secret()).await;

    let small_padding = PaddingPolicy::with_buckets(vec![256, 1024], false).unwrap();
    let accept_task = tokio::spawn({
        let hub = Arc::clone(&hub);
        let state = V2ResponderState::with_config(V2ResponderConfig {
            padding: small_padding,
            ..V2ResponderConfig::default()
        });
        async move {
            while let Ok(stream) = listener.accept().await {
                if let Ok(inbound) = hub.accept(stream, &state, None, None).await {
                    return inbound;
                }
            }
            panic!("ordinary relay listener ended before admitting operator");
        }
    });

    let pool_op = open(&op, &gid, GroupPoolConfig::new(vec![]));
    let mut op_stream = pool_op.open_stream(&root.id(), None).await.unwrap();
    let _ = accept_task.await.unwrap();
    assert_eq!(pool_root.connected_peers(), vec![op.id()]);

    let mut root_stream = pool_root.open_stream(&op.id(), None).await.unwrap();
    assert_eq!(root_stream.max_chunk_len(), 1020);

    let payload = vec![0xABu8; 4096];
    let payload_c = payload.clone();
    let writer = tokio::spawn(async move {
        root_stream.write_all(&payload_c).await.unwrap();
        root_stream.flush().await.unwrap();
        root_stream
    });
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), op_stream.read_exact(&mut got))
        .await
        .expect("operator stream read timed out")
        .unwrap();
    assert_eq!(got, payload);
    let _root_stream = writer.await.unwrap();

    drop(op_stream);
    pool_op.close();
    hub.close();
}

/// A stream from `root` to `mesh` in which `mesh` has read [`FIRST`] and nothing has ended.
struct OpenStream {
    _relay: EmbeddedRelay,
    root: Node,
    mesh: Node,
    gid: String,
    manifest: GroupManifestV2,
    pool_root: GroupPoolV2,
    pool_mesh: GroupPoolV2,
    sender: TendrilStream,
    reader: TendrilStream,
}

const FIRST: &[u8] = b"first part";
const RV: [u8; 32] = [0xD8; 32];

impl OpenStream {
    /// Each side holds the same manifest version. The one of `mesh` ends late, and nobody can
    /// dial `mesh`, so only what `root` does can end the stream.
    async fn new(root_expires_at: u64) -> Self {
        let relay = start_relay().await;
        let url = relay.ws_v2_url();
        let (root, mesh) = (Node::new(130), Node::new(131));
        let (_, gid, _) = build_genesis(&root, vec![], RV, now() + 3600);
        let manifest = |expires_at| {
            let members = vec![
                root.member(&gid, GroupMemberMode::Root, vec![url.clone()]),
                mesh.member(&gid, GroupMemberMode::Mesh, vec![]),
            ];
            build_genesis(&root, members, RV, expires_at)
        };
        let (gh, _, of_root) = manifest(root_expires_at);
        let (_, _, of_mesh) = manifest(now() + 3600);
        seed_member(&root, &gh, &of_root, Some((RV, 1)), None);
        seed_member(&mesh, &gh, &of_mesh, Some((RV, 1)), None);

        let pool_root = open(&root, &gid, relay_only());
        let pool_mesh = open(&mesh, &gid, GroupPoolConfig::new(vec![]));
        let mut inbound = pool_root
            .inbound_streams(TendrilStreamConfig::new())
            .unwrap();
        Prober::new(&url)
            .wait_registered(hub_mb(&RV, 1, &root.id()))
            .await;
        let mut reader = pool_mesh.open_stream(&root.id(), None).await.unwrap();
        let mut sender = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
            .await
            .unwrap()
            .unwrap();
        sender.write_all(FIRST).await.unwrap();
        sender.flush().await.unwrap();
        let mut got = [0u8; FIRST.len()];
        reader.read_exact(&mut got).await.unwrap();
        assert_eq!(got, FIRST);
        Self {
            _relay: relay,
            root,
            mesh,
            gid,
            manifest: of_root,
            pool_root,
            pool_mesh,
            sender,
            reader,
        }
    }

    /// Reads to the end. The own pool of the reader must have seen no reason to end the stream.
    async fn read_rest(&mut self) -> std::io::Result<Vec<u8>> {
        let mut rest = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_secs(12), self.reader.read_to_end(&mut rest))
                .await
                .expect("the reader did not see the end");
        let pins = self.pool_mesh.verified_member_pins().unwrap();
        assert!(pins.iter().any(|pin| pin.device_id == self.root.id()));
        read.map(|_| rest)
    }

    async fn assert_reads_reset(mut self) {
        let err = self
            .read_rest()
            .await
            .expect_err("a cut-off stream looked complete");
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
        self.pool_mesh.close();
        self.pool_root.close();
    }
}

#[tokio::test]
async fn tendril_stream_reads_reset_when_the_manifest_of_the_peer_expires() {
    let stream = OpenStream::new(now() + 6).await;
    stream.assert_reads_reset().await;
}

#[tokio::test]
async fn tendril_stream_reads_reset_when_the_peer_revokes_the_reader() {
    let stream = OpenStream::new(now() + 3600).await;
    let crl = build_crl(&stream.manifest, &stream.root, 1, vec![stream.mesh.id()]);
    stream.pool_root.ingest_crl_v2(&crl).await.unwrap();
    stream.assert_reads_reset().await;
}

#[tokio::test]
async fn tendril_stream_reads_reset_when_the_peer_closes_its_pool() {
    let stream = OpenStream::new(now() + 3600).await;
    stream.pool_root.close();
    stream.assert_reads_reset().await;
}

#[tokio::test]
async fn tendril_stream_reads_reset_when_the_peer_replaces_the_link() {
    let stream = OpenStream::new(now() + 3600).await;
    // The same device dials again, so the root drops the link it had.
    let again = open(&stream.mesh, &stream.gid, GroupPoolConfig::new(vec![]));
    send_retry(&again, &stream.root.id(), b"second link").await;
    stream.assert_reads_reset().await;
    again.close();
}

#[tokio::test]
async fn tendril_stream_reads_reset_when_the_peer_closes_before_all_data_is_sent() {
    use tokio::io::AsyncWrite;

    let mut stream = OpenStream::new(now() + 3600).await;
    // Nothing here yields to the writer task, so the link closes with the data still queued.
    stream.sender.write_all(b"second part").await.unwrap();
    std::future::poll_fn(|cx| {
        let polled = std::pin::Pin::new(&mut stream.sender).poll_shutdown(cx);
        assert!(polled.is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    stream.pool_root.disconnect_all();
    stream.assert_reads_reset().await;
}

#[tokio::test]
async fn tendril_stream_is_reset_on_both_sides_at_the_first_refused_chunk() {
    let mut stream = OpenStream::new(now() + 3600).await;
    // The reader takes `group.send` from the sender, which has not heard of it.
    let m1 = &stream.manifest;
    let members = |sender_caps: Vec<String>| {
        let mut members = m1.members.clone();
        let sender = members.iter_mut().find(|m| m.device_id == stream.root.id());
        sender.unwrap().caps = sender_caps;
        members
    };
    let gid = &stream.gid;
    let gh = derive_genesis_hash(m1.genesis.as_ref().unwrap()).unwrap();
    let next = |prev: &GroupManifestV2, caps| {
        let until = now() + 3600;
        build_next(prev, &stream.root, &gh, 1, RV, members(caps), vec![], until)
    };
    let taken = next(m1, vec![format!("group.recv:{gid}")]);
    let given_back = next(
        &taken,
        vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
    );
    stream.pool_mesh.ingest_manifest_v2(&taken).await.unwrap();

    stream.sender.write_all(b"refused").await.unwrap();
    let _ = stream.sender.flush().await;
    let started = Instant::now();
    let mut end = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.sender.read(&mut end)).await;
    let err = read.expect("the sender did not see the end").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    assert!(started.elapsed() < Duration::from_secs(3));

    // The right comes back too late for this stream.
    stream
        .pool_mesh
        .ingest_manifest_v2(&given_back)
        .await
        .unwrap();
    assert!(stream.sender.write_all(b"more").await.is_err());
    stream.assert_reads_reset().await;
}

/// The host does not serve the group any more, but still knows the device as an ordinary peer.
#[tokio::test]
async fn tendril_stream_reads_reset_when_the_hub_refuses_the_session() {
    let relay = start_relay().await;
    let url = relay.ws_v2_url();
    let (root, op) = (Node::new(132), Node::new(133));
    let (_, gid, _) = build_genesis(&root, vec![], RV, now() + 3600);
    let members = vec![root.member(&gid, GroupMemberMode::Root, vec![url.clone()])];
    let (gh, _, m1) = build_genesis(&root, members, RV, now() + 3600);
    let grant = build_grant(
        &m1,
        &root,
        &op,
        GroupMemberMode::Operator,
        [0xA5; 16],
        now() + 600,
    );
    seed_grant_peer(&op, &gh, &m1, &root, &grant, None);
    let ordinary = V2PeerSecrets::new([0x7C; 32], [0x7D; 32]);
    pair_v2_roster(&root, &op, &ordinary);

    let hub = GroupHub::new(
        root.store.clone(),
        Arc::clone(&root.identity),
        relay_only(),
        None,
    );
    let mailbox = *ordinary.mailbox_secret();
    let mut listener = RelayV2Listener::bind(url.clone(), None, mailbox, Duration::from_secs(5))
        .await
        .unwrap();
    Prober::new(&url).wait_registered(mailbox).await;
    let refused = tokio::spawn(async move {
        let state = V2ResponderState::new();
        while let Ok(stream) = listener.accept().await {
            if let Err(RuntimeError::Core(err)) = hub.accept(stream, &state, None, None).await {
                return err;
            }
        }
        panic!("the listener ended before the session came");
    });

    let pool_op = open(&op, &gid, GroupPoolConfig::new(vec![]));
    let mut stream = pool_op.open_stream(&root.id(), None).await.unwrap();
    let mut got = Vec::new();
    let err = tokio::time::timeout(Duration::from_secs(12), stream.read_to_end(&mut got))
        .await
        .expect("the reader did not see the end")
        .expect_err("a refused stream looked complete");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    assert!(matches!(refused.await.unwrap(), CoreError::GroupNotFound(g) if g == gid));
    pool_op.close();
}

#[tokio::test]
async fn finished_tendril_stream_reads_clean_eof_when_the_peer_then_closes_its_pool() {
    let mut stream = OpenStream::new(now() + 3600).await;
    let rest = vec![0x5A; 200 * 1024];
    stream.sender.write_all(&rest).await.unwrap();
    stream.sender.shutdown().await.unwrap();
    stream.pool_root.close();
    assert_eq!(stream.read_rest().await.unwrap(), rest);
    stream.pool_mesh.close();
}

/// `mesh` dials `root`. Manifest `m2` gives one of them `group.send`, which `m1` does not, and
/// only that one holds `m2`.
struct Behind {
    root: Node,
    mesh: Node,
    gid: String,
    m1: GroupManifestV2,
    m2: GroupManifestV2,
    secrets: V2PeerSecrets,
    listener: Option<DirectListener>,
    addr: String,
}

impl Behind {
    async fn new(seed: u8, right_for_root: bool) -> Self {
        let this = Self::level(seed, right_for_root, GroupMemberMode::Mesh).await;
        let ahead = if right_for_root {
            &this.root
        } else {
            &this.mesh
        };
        ingest(ahead, &this.m2);
        this
    }

    /// Both hold `m1`, in which `mesh` has `mesh_mode`.
    async fn level(seed: u8, right_for_root: bool, mesh_mode: GroupMemberMode) -> Self {
        let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let addr = listener.local_addr().to_string();
        let (root, mesh) = (Node::new(seed), Node::new(seed + 1));
        let (_, gid, _) = build_genesis(&root, vec![], RV, now() + 3600);
        let member = |node: &Node, mode, may_send: bool| {
            let hints = match mode {
                GroupMemberMode::Root => vec![format!("direct:{addr}")],
                _ => vec![],
            };
            let mut caps = vec![format!("group.recv:{gid}")];
            if may_send {
                caps.push(format!("group.send:{gid}"));
            }
            node.member_with_caps(mode, hints, caps)
        };
        let before = vec![
            member(&root, GroupMemberMode::Root, !right_for_root),
            member(&mesh, mesh_mode, right_for_root),
        ];
        let after = vec![
            member(&root, GroupMemberMode::Root, true),
            member(&mesh, GroupMemberMode::Mesh, true),
        ];
        let (gh, _, m1) = build_genesis(&root, before, RV, now() + 3600);
        let m2 = build_next(&m1, &root, &gh, 1, RV, after, vec![], now() + 3600);
        let secrets = V2PeerSecrets::new([seed; 32], [0x5E; 32]);
        for (node, peer) in [(&root, &mesh), (&mesh, &root)] {
            let hub = node.id() == root.id() || mesh_mode == GroupMemberMode::Mesh;
            seed_member(node, &gh, &m1, hub.then_some((RV, 1)), None);
            node.store
                .update_group_book(|book| {
                    book.set_pairwise_secrets_v2(&gid, &peer.id(), secrets.clone())?;
                    Ok(())
                })
                .unwrap();
        }
        Self {
            root,
            mesh,
            gid,
            m1,
            m2,
            secrets,
            listener: Some(listener),
            addr,
        }
    }

    fn open(&self, node: &Node) -> GroupPoolV2 {
        let cfg = GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())]);
        open(node, &self.gid, cfg)
    }

    /// The pool of `root`, which accepts, and its streams.
    fn serve_root(
        &mut self,
        cfg: TendrilStreamConfig,
    ) -> (GroupPoolV2, tokio::sync::mpsc::Receiver<TendrilStream>) {
        let pool = self.open(&self.root);
        let inbound = pool.inbound_streams(cfg).unwrap();
        let listener = self.listener.take().unwrap();
        pool.serve(Box::new(listener)).unwrap();
        (pool, inbound)
    }

    /// `root` as a device that accepts one session and then does only what the test tells it to.
    fn accept_raw(&mut self) -> tokio::task::JoinHandle<Raw> {
        let mut listener = self.listener.take().unwrap();
        let identity = Arc::clone(&self.root.identity);
        let secret = *self.secrets.reconnect_secret();
        let gid = self.gid.clone();
        tokio::spawn(async move {
            let state = V2ResponderState::new();
            let roster = std::sync::Mutex::new(Roster::new());
            loop {
                let accepted = V2SessionDriver::accept_locked_with_group_v2(
                    listener.accept().await.unwrap(),
                    &identity,
                    &roster,
                    now(),
                    &state,
                    None,
                    None,
                    Duration::from_secs(5),
                    None,
                    vec![V2GroupMsg1Candidate::from_secret(secret, None)],
                );
                // Not every connection to a loopback port is a session.
                if let Ok(session) = accepted.await {
                    let modes = (GroupMemberMode::Root, GroupMemberMode::Mesh);
                    return Raw::new(session, roster, &gid, modes);
                }
            }
        })
    }

    /// `mesh` as a device that holds `m2` and does only what the test tells it to.
    async fn dial_raw(&self) -> Raw {
        let hello = V2GroupV2Init::group(group_seq(&self.m2), None);
        let secret = *self.secrets.reconnect_secret();
        let bound = (self.gid.as_str(), GroupMemberMode::Mesh);
        dial_raw(&self.mesh, &self.root, &self.addr, secret, hello, bound).await
    }
}

fn ingest(node: &Node, m: &GroupManifestV2) {
    let (id, key) = (node.id(), node.static_pub());
    group_v2_ingest_manifest(&node.store, m, &id, key, now(), None, None).unwrap();
}

fn group_seq(m: &GroupManifestV2) -> GroupSeqV2 {
    GroupSeqV2 {
        group_id: m.group_id.clone(),
        seq: m.seq,
        root_epoch: m.root_epoch,
        crl_epoch: None,
        crl_seq: None,
    }
}

/// One end of a link without a pool. It does only what the test tells it to.
struct Raw {
    session: V2SessionDriver,
    roster: std::sync::Mutex<Roster>,
}

impl Raw {
    fn new(
        mut session: V2SessionDriver,
        roster: std::sync::Mutex<Roster>,
        gid: &str,
        modes: (GroupMemberMode, GroupMemberMode),
    ) -> Self {
        session.set_group_session_binding(Some(gid.to_owned()), Some(modes.0), Some(modes.1));
        Self { session, roster }
    }

    /// Reads events until `wanted` accepts one.
    async fn event(&mut self, wanted: impl Fn(&SessionEvent) -> bool) {
        let found = async {
            loop {
                let event = self.session.next_event_locked_now(&self.roster).await;
                if wanted(&event.unwrap().expect("the session ended first")) {
                    return;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(14), found)
            .await
            .expect("the event did not come");
    }

    /// Returns once the peer has handled everything sent so far.
    async fn settle(&mut self) {
        self.session.send_ping(7).await.unwrap();
        self.event(|e| matches!(e, SessionEvent::PongReceived(7)))
            .await;
    }

    async fn data(&mut self, data: &[u8]) {
        self.session.send_data(data).await.unwrap();
    }

    async fn bundle(&mut self, kind: GroupBundleKind, bytes: &[u8]) {
        let sent = self
            .session
            .send_group_bundle_authorized(kind, bytes, || Ok(()));
        sent.await.unwrap();
    }

    async fn manifest(&mut self, m: &GroupManifestV2) {
        self.bundle(GroupBundleKind::ManifestV2, &m.to_wire_bytes().unwrap())
            .await;
    }

    async fn finish(&mut self) {
        self.session
            .send_close(1000, "stream shutdown")
            .await
            .unwrap();
    }
}

async fn dial_raw(
    from: &Node,
    to: &Node,
    addr: &str,
    secret: [u8; 32],
    hello: V2GroupV2Init,
    (gid, mode): (&str, GroupMemberMode),
) -> Raw {
    let mut roster = Roster::new();
    roster
        .insert_pinned_host(
            to.id(),
            "host".to_owned(),
            *to.static_pub(),
            Some(to.identity.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
    let roster = std::sync::Mutex::new(roster);
    let session = V2SessionDriver::connect_with_group_v2(
        DirectDialer::new().dial(addr).await.unwrap(),
        &from.identity,
        &to.id(),
        secret,
        PaddingPolicy::v2_default(),
        &roster,
        hello,
        now(),
    )
    .await
    .unwrap();
    Raw::new(session, roster, gid, (mode, GroupMemberMode::Root))
}

fn is_summary(event: &SessionEvent) -> bool {
    matches!(event, SessionEvent::GroupBundleReceived(b)
        if matches!(**b, GroupBundleArtifact::GroupSyncSummary(_)))
}

async fn next_stream(inbound: &mut tokio::sync::mpsc::Receiver<TendrilStream>) -> TendrilStream {
    tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .expect("no stream came")
        .unwrap()
}

async fn read_all(stream: &mut TendrilStream) -> (Vec<u8>, std::io::Result<usize>) {
    let mut got = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(14), stream.read_to_end(&mut got))
        .await
        .expect("the reader did not see the end");
    (got, read)
}

fn assert_reset(read: std::io::Result<usize>) {
    let err = read.expect_err("a stream with a hole looked complete");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);
}

/// More than the reader buffers, and no two parts alike.
fn long_payload() -> Vec<u8> {
    (0..500_000u32).flat_map(u32::to_be_bytes).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn first_stream_works_when_the_accepting_reader_has_not_heard_of_the_right() {
    for payload in [b"short".to_vec(), long_payload()] {
        let mut pair = Behind::new(140, false).await;
        let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
        let pool_mesh = pair.open(&pair.mesh);

        let mut writer = pool_mesh.open_stream(&pair.root.id(), None).await.unwrap();
        let write = async {
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let read = async { read_all(&mut next_stream(&mut inbound).await).await };
        let ((), (got, read)) = tokio::join!(write, read);
        read.expect("the first stream was cut");
        assert!(got == payload);
        pool_mesh.close();
        pool_root.close();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn first_stream_works_when_the_dialing_reader_has_not_heard_of_the_right() {
    for payload in [b"short".to_vec(), long_payload()] {
        let mut pair = Behind::new(142, true).await;
        let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
        let pool_mesh = pair.open(&pair.mesh);

        // The reader has no `group.send` in its own manifest, and needs none to read.
        let recv = format!("group.recv:{}", pair.gid);
        let root = pair.root.id();
        let mut reader = pool_mesh.open_stream(&root, Some(&recv)).await.unwrap();
        let mut writer = next_stream(&mut inbound).await;
        let write = async {
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let ((), (got, read)) = tokio::join!(write, read_all(&mut reader));
        read.expect("the first stream was cut");
        assert!(got == payload);
        pool_mesh.close();
        pool_root.close();
    }
}

/// A manifest of a new root epoch only verifies with the opening of that epoch.
#[tokio::test(flavor = "multi_thread")]
async fn first_stream_works_when_the_right_comes_with_a_new_root_epoch() {
    let mut pair = Behind::level(168, true, GroupMemberMode::Mesh).await;
    let mut body = pair.m2.unsigned();
    body.root_epoch += 1;
    body.recovery_commitment = Some(b64url_encode(&[0x3C; 32]));
    body.prev_epoch_hash = Some(b64url_encode(&epoch_hash_from_signed_bytes(
        &manifest_v2_signed_bytes(&pair.m1.unsigned()).unwrap(),
    )));
    let key = pair.root.identity.signing_key();
    let share = sign_manifest_share_deterministic(&body, &pair.root.id(), key).unwrap();
    ingest(
        &pair.root,
        &assemble_quorum_manifest(body, vec![share]).unwrap(),
    );
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let pool_mesh = pair.open(&pair.mesh);
    let recv = format!("group.recv:{}", pair.gid);
    let root = pair.root.id();
    let mut reader = pool_mesh.open_stream(&root, Some(&recv)).await.unwrap();
    let mut writer = next_stream(&mut inbound).await;
    writer.write_all(b"new epoch").await.unwrap();
    writer.shutdown().await.unwrap();
    let (got, read) = read_all(&mut reader).await;
    read.expect("the first stream was cut");
    assert_eq!(got, b"new epoch");
    pool_mesh.close();
    pool_root.close();
}

#[tokio::test]
async fn first_stream_works_when_the_right_comes_on_a_live_link() {
    let mut pair = Behind::level(144, false, GroupMemberMode::Mesh).await;
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let pool_mesh = pair.open(&pair.mesh);
    let recv = format!("group.recv:{}", pair.gid);
    let root = pair.root.id();
    let mut mesh_side = pool_mesh.open_stream(&root, Some(&recv)).await.unwrap();
    let mut root_side = next_stream(&mut inbound).await;
    root_side.write_all(FIRST).await.unwrap();
    let mut got = [0u8; FIRST.len()];
    mesh_side.read_exact(&mut got).await.unwrap();

    pool_mesh.ingest_manifest_v2(&pair.m2).await.unwrap();
    mesh_side.write_all(b"answer").await.unwrap();
    mesh_side.shutdown().await.unwrap();
    let (got, read) = read_all(&mut root_side).await;
    read.expect("the stream was cut");
    assert_eq!(got, b"answer");
    pool_mesh.close();
    pool_root.close();
}

/// The dialer was a spoke in the manifest its host still has, and may not send it a newer one.
#[tokio::test]
async fn first_stream_works_for_a_new_mesh_member_whose_host_has_not_heard_of_it() {
    let mut pair = Behind::level(146, true, GroupMemberMode::Spoke).await;
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let pool_mesh = pair.open(&pair.mesh);
    let outcome = pool_mesh.ingest_manifest_v2(&pair.m2).await.unwrap();
    assert!(outcome.promoted_to_hub);

    let mut writer = pool_mesh.open_stream(&pair.root.id(), None).await.unwrap();
    writer.write_all(b"from the new mesh").await.unwrap();
    writer.shutdown().await.unwrap();
    let mut reader = next_stream(&mut inbound).await;
    let (got, read) = read_all(&mut reader).await;
    read.expect("the first stream was cut");
    assert_eq!(got, b"from the new mesh");
    pool_mesh.close();
    pool_root.close();
}

/// A spoke that may send becomes a mesh member and restarts. Its host has not heard of that and
/// takes the data by its own older manifest. Returns which of six streams came through.
async fn streams_after_promotion_and_restart(seed: u8, keeps_bootstrap: bool) -> Vec<bool> {
    let mut pair = Behind::level(seed, true, GroupMemberMode::Spoke).await;
    if keeps_bootstrap {
        let gh = derive_genesis_hash(pair.m1.genesis.as_ref().unwrap()).unwrap();
        let edge = derive_edge_bootstrap(&RV, &gh, &pair.gid).unwrap();
        group_v2_install_edge_secrets(
            &pair.mesh.store,
            &pair.gid,
            &pair.root.id(),
            &pair.mesh.id(),
            pair.mesh.static_pub(),
            V2EdgeSecrets::new(*edge, 1),
            now(),
        )
        .unwrap();
    }
    ingest(&pair.mesh, &pair.m2);
    let book = pair.mesh.store.load_group_book().unwrap();
    assert_eq!(book.edge_secrets_outbound_only(&pair.gid), keeps_bootstrap);
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let pool_mesh = pair.open(&pair.mesh);
    let mut complete = Vec::new();
    for _ in 0..6 {
        let mut writer = pool_mesh.open_stream(&pair.root.id(), None).await.unwrap();
        let mut reader = next_stream(&mut inbound).await;
        let write = async {
            let _ = writer.write_all(b"data").await;
            let _ = writer.flush().await;
            let _ = writer.shutdown().await;
        };
        let ((), (got, read)) = tokio::join!(write, read_all(&mut reader));
        complete.push(read.is_ok() && got == b"data");
        wait_until(|| {
            pool_mesh.connected_peers().is_empty() && pool_root.connected_peers().is_empty()
        })
        .await;
    }
    let book = pair.root.store.load_group_book().unwrap();
    assert_eq!(book.manifest_v2(&pair.gid), Some(&pair.m1));
    pool_mesh.close();
    pool_root.close();
    complete
}

#[tokio::test]
async fn streams_of_a_restarted_new_mesh_member_work_with_a_host_that_is_behind() {
    let complete = streams_after_promotion_and_restart(170, true).await;
    assert_eq!(complete, [true; 6]);
}

/// Nothing on disk tells this device that it was an edge.
#[tokio::test]
async fn host_that_is_behind_refuses_at_most_the_first_stream_of_a_new_mesh_member() {
    let complete = streams_after_promotion_and_restart(172, false).await;
    assert_eq!(complete[1..], [true; 5]);
}

#[tokio::test]
async fn sender_tells_its_manifest_before_the_first_stream_data() {
    let mut pair = Behind::new(148, false).await;
    let host = pair.accept_raw();
    let pool_mesh = pair.open(&pair.mesh);
    let mut writer = pool_mesh.open_stream(&pair.root.id(), None).await.unwrap();
    writer.write_all(b"data").await.unwrap();
    writer.flush().await.unwrap();

    let told = AtomicBool::new(false);
    let mut raw = host.await.unwrap();
    raw.event(|event| match event {
        SessionEvent::GroupBundleReceived(b) => {
            assert!(matches!(&**b, GroupBundleArtifact::ManifestV2(m) if **m == pair.m2));
            told.store(true, Ordering::Relaxed);
            false
        }
        SessionEvent::AppData(data) => {
            assert_eq!(data, b"data");
            true
        }
        _ => false,
    })
    .await;
    assert!(told.into_inner(), "the data came before the manifest");
    pool_mesh.close();
}

#[tokio::test]
async fn dialing_reader_holds_data_of_a_host_that_sends_its_manifest_late() {
    let mut pair = Behind::new(166, true).await;
    let host = pair.accept_raw();
    let pool_mesh = pair.open(&pair.mesh);
    let recv = format!("group.recv:{}", pair.gid);
    let root = pair.root.id();
    let mut reader = pool_mesh.open_stream(&root, Some(&recv)).await.unwrap();
    let mut raw = host.await.unwrap();
    raw.data(b"early, ").await;
    raw.settle().await;
    raw.manifest(&pair.m2).await;
    raw.data(b"late").await;
    raw.finish().await;
    let (got, read) = read_all(&mut reader).await;
    read.expect("the stream was cut");
    assert_eq!(got, b"early, late");
    pool_mesh.close();
}

fn summary(m: &GroupManifestV2) -> Vec<u8> {
    let summary = GroupSyncSummary {
        v: 2,
        group_id: m.group_id.clone(),
        root_epoch: m.root_epoch,
        seq: m.seq,
        crl_epoch: None,
        crl_seq: None,
    };
    summary.to_wire_bytes().unwrap()
}

#[tokio::test]
async fn sender_keeps_its_manifest_from_a_host_that_named_a_newer_one() {
    let mut pair = Behind::level(174, true, GroupMemberMode::Mesh).await;
    let host = pair.accept_raw();
    let pool_mesh = pair.open(&pair.mesh);
    let mut writer = pool_mesh.open_stream(&pair.root.id(), None).await.unwrap();
    let mut raw = host.await.unwrap();
    raw.bundle(GroupBundleKind::GroupSyncSummary, &summary(&pair.m2))
        .await;
    raw.settle().await;
    writer.write_all(b"data").await.unwrap();
    raw.event(|event| match event {
        SessionEvent::GroupBundleReceived(b) => panic!("the host was sent {b:?}"),
        SessionEvent::AppData(data) => {
            assert_eq!(data, b"data");
            true
        }
        _ => false,
    })
    .await;
    pool_mesh.close();
}

/// The right is taken away after the first data, and the host names the manifest that gives it
/// back in a summary only.
#[tokio::test]
async fn reader_holds_data_for_a_manifest_that_only_a_summary_named() {
    let mut pair = Behind::level(176, false, GroupMemberMode::Mesh).await;
    let gh = derive_genesis_hash(pair.m1.genesis.as_ref().unwrap()).unwrap();
    let next = |prev: &GroupManifestV2, caps: &[&str]| {
        let mut members = pair.m1.members.clone();
        let host = members.iter_mut().find(|m| m.device_id == pair.root.id());
        let caps = caps.iter().map(|cap| format!("group.{cap}:{}", pair.gid));
        host.unwrap().caps = caps.collect();
        let until = now() + 3600;
        build_next(prev, &pair.root, &gh, 1, RV, members, vec![], until)
    };
    let taken = next(&pair.m1, &["recv"]);
    let given_back = next(&taken, &["recv", "send"]);

    let host = pair.accept_raw();
    let pool_mesh = pair.open(&pair.mesh);
    let recv = format!("group.recv:{}", pair.gid);
    let root = pair.root.id();
    let mut reader = pool_mesh.open_stream(&root, Some(&recv)).await.unwrap();
    let mut raw = host.await.unwrap();
    raw.data(FIRST).await;
    let mut got = [0u8; FIRST.len()];
    reader.read_exact(&mut got).await.unwrap();

    pool_mesh.ingest_manifest_v2(&taken).await.unwrap();
    raw.bundle(GroupBundleKind::GroupSyncSummary, &summary(&given_back))
        .await;
    raw.data(b"held, ").await;
    raw.settle().await;
    raw.manifest(&given_back).await;
    raw.data(b"then allowed").await;
    raw.finish().await;
    let (got, read) = read_all(&mut reader).await;
    read.expect("the stream was cut");
    assert_eq!(got, b"held, then allowed");
    pool_mesh.close();
}

#[tokio::test]
async fn held_stream_data_of_a_replaced_link_is_never_delivered() {
    let mut pair = Behind::new(178, false).await;
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let mut old = pair.dial_raw().await;
    old.data(b"held").await;
    old.event(is_summary).await;
    old.settle().await;
    let mut old_reader = next_stream(&mut inbound).await;
    let mut new = pair.dial_raw().await;
    let mut new_reader = next_stream(&mut inbound).await;
    pool_root.ingest_manifest_v2(&pair.m2).await.unwrap();
    let (got, read) = read_all(&mut old_reader).await;
    assert_reset(read);
    assert!(got.is_empty());

    new.data(b"second link").await;
    new.finish().await;
    let (got, read) = read_all(&mut new_reader).await;
    read.expect("the stream of the new link was cut");
    assert_eq!(got, b"second link");
    pool_root.close();
}

#[tokio::test]
async fn stream_data_ahead_of_the_manifest_waits_for_it_in_order() {
    let mut pair = Behind::new(150, false).await;
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let mut raw = pair.dial_raw().await;
    raw.data(b"one ").await;
    raw.data(b"two ").await;
    raw.event(is_summary).await;
    let mut reader = next_stream(&mut inbound).await;
    // The answer to a ping comes from the same reader that holds the data.
    raw.settle().await;
    let mut byte = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(100), reader.read(&mut byte)).await;
    assert!(
        early.is_err(),
        "data came through before the right was known"
    );

    raw.manifest(&pair.m2).await;
    raw.data(b"three").await;
    raw.finish().await;
    let (got, read) = read_all(&mut reader).await;
    read.expect("the stream was cut");
    assert_eq!(got, b"one two three");
    pool_root.close();
}

#[tokio::test]
async fn stream_is_reset_in_time_when_the_right_never_comes() {
    let mut pair = Behind::new(152, false).await;
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let mut raw = pair.dial_raw().await;
    raw.data(b"never allowed").await;
    let mut reader = next_stream(&mut inbound).await;
    let ended = raw.event(|event| match event {
        SessionEvent::Closed { code, .. } => {
            assert_ne!(*code, 1000);
            true
        }
        _ => false,
    });
    let ((got, read), ()) = tokio::join!(read_all(&mut reader), ended);
    assert_reset(read);
    assert!(got.is_empty());
    assert!(pool_root.connected_peers().is_empty());
    pool_root.close();
}

#[tokio::test]
async fn stream_that_outgrows_the_read_budget_is_reset_and_the_next_one_works() {
    let mut pair = Behind::new(154, false).await;
    let small = TendrilStreamConfig::new().with_max_read_queue_bytes(1);
    let (pool_root, mut inbound) = pair.serve_root(small);
    let mut raw = pair.dial_raw().await;
    let mut reader = next_stream(&mut inbound).await;
    for _ in 0..8 {
        raw.data(&[0x11; 16 * 1024]).await;
    }
    raw.manifest(&pair.m2).await;
    let started = Instant::now();
    let (got, read) = read_all(&mut reader).await;
    assert_reset(read);
    assert!(got.is_empty(), "a part of the data came through");
    assert!(started.elapsed() < Duration::from_secs(5));

    let mut raw = pair.dial_raw().await;
    raw.data(b"second stream").await;
    raw.finish().await;
    let mut reader = next_stream(&mut inbound).await;
    let (got, read) = read_all(&mut reader).await;
    read.expect("the second stream was cut");
    assert_eq!(got, b"second stream");
    pool_root.close();
}

#[tokio::test]
async fn stream_finished_before_its_right_is_known_reads_reset() {
    let mut pair = Behind::new(156, false).await;
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let mut raw = pair.dial_raw().await;
    raw.data(b"all of it").await;
    raw.finish().await;
    let mut reader = next_stream(&mut inbound).await;
    let (got, read) = read_all(&mut reader).await;
    assert_reset(read);
    assert!(got.is_empty());
    pool_root.close();
}

#[tokio::test]
async fn held_stream_data_of_a_revoked_member_is_never_delivered() {
    let mut pair = Behind::new(158, false).await;
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let mut raw = pair.dial_raw().await;
    raw.data(b"held").await;
    raw.event(is_summary).await;
    raw.settle().await;
    let mut reader = next_stream(&mut inbound).await;
    let crl = build_crl(&pair.m1, &pair.root, 1, vec![pair.mesh.id()]);
    pool_root.ingest_crl_v2(&crl).await.unwrap();
    let started = Instant::now();
    let (got, read) = read_all(&mut reader).await;
    assert_reset(read);
    assert!(got.is_empty());
    assert!(started.elapsed() < Duration::from_secs(3));
    pool_root.close();
}

#[tokio::test]
async fn stream_data_of_an_operator_waits_for_the_new_grant_behind_it() {
    let mut pair = Behind::level(160, true, GroupMemberMode::Mesh).await;
    let (pool_root, mut inbound) = pair.serve_root(TendrilStreamConfig::new());
    let op = Node::new(162);
    let grant = |nonce, from, caps: &[&str]| {
        let caps = caps.iter().map(|cap| format!("group.{cap}:{}", pair.gid));
        let valid = (from, now() + 600);
        let mode = GroupMemberMode::Operator;
        let (m1, root) = (&pair.m1, &pair.root);
        sign_grant(m1, root, &op, mode, nonce, valid, caps.collect())
    };
    let first = grant([1; 16], now() - 20, &["recv"]);
    let second = grant([2; 16], now() - 10, &["recv", "send"]);
    let gh = derive_genesis_hash(pair.m1.genesis.as_ref().unwrap()).unwrap();
    let edge = derive_edge_bootstrap(&RV, &gh, &pair.gid).unwrap();
    let hello = V2GroupV2Init::group(group_seq(&pair.m1), Some(first));
    let bound = (pair.gid.as_str(), GroupMemberMode::Operator);
    let mut raw = dial_raw(&op, &pair.root, &pair.addr, *edge, hello, bound).await;
    raw.session.send_commit_cover().await.unwrap();
    raw.data(b"sent too early, ").await;
    let newer = second.to_wire_bytes().unwrap();
    raw.bundle(GroupBundleKind::QuorumGrant, &newer).await;
    raw.data(b"then allowed").await;
    raw.finish().await;
    let mut reader = next_stream(&mut inbound).await;
    let (got, read) = read_all(&mut reader).await;
    read.expect("the stream was cut");
    assert_eq!(got, b"sent too early, then allowed");
    pool_root.close();
}

#[tokio::test]
async fn refused_message_outside_a_stream_is_dropped_and_the_link_stays() {
    let mut pair = Behind::new(164, false).await;
    let pool_root = pair.open(&pair.root);
    pool_root
        .serve(Box::new(pair.listener.take().unwrap()))
        .unwrap();
    let mut raw = pair.dial_raw().await;
    raw.data(b"refused").await;
    raw.event(is_summary).await;
    raw.manifest(&pair.m2).await;
    raw.data(b"allowed").await;
    let mut refused = 0;
    loop {
        match pool_root.poll_event(Duration::from_secs(5)).await {
            Some(GroupV2Event::Audit(_)) => refused += 1,
            Some(GroupV2Event::AppData { payload, .. }) => {
                assert_eq!(payload, b"allowed");
                break;
            }
            Some(_) => {}
            None => panic!("the allowed message did not arrive"),
        }
    }
    assert_eq!(refused, 1);
    assert_eq!(pool_root.connected_peers(), vec![pair.mesh.id()]);
    pool_root.close();
}
