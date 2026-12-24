//! Hermetic integration tests for groups v2 `QuorumGrant` edge admission, R11 operator
//! rules, `min_wire_version == 1` continuous `Roster` checks, mid-session `0x0E kind = 0x04`
//! refresh, live & offline inline promotion, push holds, and `0x0F -> 0x0B` bridge.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::group::V2GroupSecrets;
use tendril_core::group_v2::{
    GenesisAnchor, GenesisRoot, GroupBundleKind, GroupManifestV2, GroupManifestV2Unsigned,
    GroupMemberMode, GroupMemberV2, GroupRootV2, GroupSeqV2, QuorumGrant, QuorumGrantUnsigned,
    SIG_SCHEME_HYBRID_V1, V2EdgeSecrets, assemble_quorum_grant, assemble_quorum_manifest,
    derive_edge_bootstrap, derive_genesis_hash, edge_bootstrap_hash_b64url,
    group_id_from_genesis_hash, rendezvous_key_hash_b64url, sign_manifest_share_deterministic,
    sign_quorum_grant_deterministic,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::V2PeerSecrets;
use tendril_core::v2::PaddingPolicy;
use tendril_runtime::{
    DirectDialer, DirectListener, EdgePeerSecretCache, GroupHub, GroupPoolConfig, GroupPoolV2,
    GroupV2Event, GroupV2GrantSender, PathDialer, PathListener, RuntimeError, SessionEvent,
    StateStore, V2GroupV2Init, V2ResponderState, V2SessionDriver, group_v2_ingest_local_grant,
    group_v2_ingest_manifest, group_v2_install_edge_secrets, group_v2_install_secrets,
    handle_session_group_v2_frame,
};

fn now_secs() -> u64 {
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
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

struct Node {
    _dir: TempDir,
    store: StateStore,
    identity: Arc<EndpointIdentity>,
    listener: Option<DirectListener>,
    addr: SocketAddr,
    hint: String,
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
        let addr = listener.local_addr();
        Self {
            _dir: dir,
            store,
            identity,
            listener: Some(listener),
            addr,
            hint: format!("direct:{addr}"),
        }
    }

    fn id(&self) -> String {
        self.identity.device_id()
    }

    fn static_pub(&self) -> [u8; 32] {
        *self.identity.static_key().public_bytes()
    }

    fn member(&self, mode: GroupMemberMode, gid: &str) -> GroupMemberV2 {
        GroupMemberV2::new(
            self.identity.static_key().public_bytes(),
            "node",
            mode,
            self.identity.signing_key().public_key(),
            vec![self.hint.clone()],
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        )
    }

    fn cfg(&self) -> GroupPoolConfig {
        GroupPoolConfig::new(vec![Arc::new(DirectDialer::new())])
    }
}

fn pair_ordinary(a: &Node, b: &Node, secrets: Option<V2PeerSecrets>) {
    let apply = |host: &Node, peer: &Node, s: Option<V2PeerSecrets>| {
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
                if let Some(sec) = s {
                    r.upgrade_peer_to_v2(&peer.id(), sec)?;
                }
                Ok(())
            })
            .unwrap();
    };
    apply(a, b, secrets.clone());
    apply(b, a, secrets);
}

fn pair_ordinary_v1(a: &Node, b: &Node) {
    pair_ordinary(a, b, None);
}

fn build_genesis(
    roots: &[(&Node, u16)],
    threshold: u16,
    members: &[(&Node, GroupMemberMode)],
    salt: [u8; 16],
    rv_key: [u8; 32],
    min_wire_version: u8,
    now: u64,
) -> ([u8; 32], String, GroupManifestV2) {
    let mut initial_roots: Vec<GenesisRoot> = roots
        .iter()
        .map(|(n, votes)| GenesisRoot {
            device_id: n.id(),
            signing_pub_hash: b64url_encode(&n.identity.signing_key().signing_pub_hash()),
            votes: *votes,
        })
        .collect();
    initial_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&salt),
        threshold,
        initial_roots,
        recovery_commitment: None,
    };
    let gh = derive_genesis_hash(&anchor).unwrap();
    let gid = group_id_from_genesis_hash(&gh);
    let mut manifest_roots: Vec<GroupRootV2> = roots
        .iter()
        .map(|(n, votes)| GroupRootV2 {
            device_id: n.id(),
            votes: *votes,
        })
        .collect();
    manifest_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let root_signing_pubs: BTreeMap<String, String> = roots
        .iter()
        .map(|(n, _)| (n.id(), n.identity.signing_key().public_key().to_b64url()))
        .collect();
    let mut member_list: Vec<GroupMemberV2> = members
        .iter()
        .map(|(n, mode)| n.member(*mode, &gid))
        .collect();
    member_list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let (rv_seq, rv_hash, edge_hash) = if min_wire_version == 2 {
        let edge_key = *derive_edge_bootstrap(&rv_key, &gh, &gid).unwrap();
        (
            1,
            Some(rendezvous_key_hash_b64url(&gid, &rv_key).unwrap()),
            Some(edge_bootstrap_hash_b64url(&gid, &edge_key).unwrap()),
        )
    } else {
        (0, None, None)
    };
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: b64url_encode(&gh),
        name: "edge-v2".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq,
        min_wire_version,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400 * 30),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold,
        roots: manifest_roots,
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(root_signing_pubs),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: rv_hash,
        edge_bootstrap_hash: edge_hash,
        members: member_list,
        revoked_members: Vec::new(),
    };
    let shares = roots
        .iter()
        .map(|(n, _)| {
            sign_manifest_share_deterministic(&body, &n.id(), n.identity.signing_key()).unwrap()
        })
        .collect();
    (gh, gid, assemble_quorum_manifest(body, shares).unwrap())
}

#[allow(clippy::too_many_arguments)]
fn build_same_epoch_update(
    prev: &GroupManifestV2,
    signers: &[&Node],
    seq: u64,
    rv_seq: u64,
    rv_key: [u8; 32],
    gh: &[u8; 32],
    members: &[(&Node, GroupMemberMode)],
    now: u64,
) -> GroupManifestV2 {
    let mut member_list: Vec<GroupMemberV2> = members
        .iter()
        .map(|(n, mode)| n.member(*mode, &prev.group_id))
        .collect();
    member_list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let (rv_hash, edge_hash) = if prev.min_wire_version == 2 {
        let edge_key = *derive_edge_bootstrap(&rv_key, gh, &prev.group_id).unwrap();
        (
            Some(rendezvous_key_hash_b64url(&prev.group_id, &rv_key).unwrap()),
            Some(edge_bootstrap_hash_b64url(&prev.group_id, &edge_key).unwrap()),
        )
    } else {
        (None, None)
    };
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: prev.group_id.clone(),
        genesis_hash: prev.genesis_hash.clone(),
        name: prev.name.clone(),
        seq,
        root_epoch: prev.root_epoch,
        rv_seq,
        min_wire_version: prev.min_wire_version,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400 * 30),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: prev.threshold,
        roots: prev.roots.clone(),
        genesis: None,
        prev_epoch_hash: None,
        root_signing_pubs: None,
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: rv_hash,
        edge_bootstrap_hash: edge_hash,
        members: member_list,
        revoked_members: prev.revoked_members.clone(),
    };
    let shares = signers
        .iter()
        .map(|n| {
            sign_manifest_share_deterministic(&body, &n.id(), n.identity.signing_key()).unwrap()
        })
        .collect();
    assemble_quorum_manifest(body, shares).unwrap()
}

fn build_grant(
    manifest: &GroupManifestV2,
    signers: &[&Node],
    subject: &Node,
    mode: GroupMemberMode,
    nonce: [u8; 16],
    not_before: u64,
    not_after: u64,
) -> QuorumGrant {
    let body = QuorumGrantUnsigned {
        v: 2,
        group_id: manifest.group_id.clone(),
        genesis_hash: manifest.genesis_hash.clone(),
        root_epoch: manifest.root_epoch,
        subject: subject.id(),
        mode,
        subject_static_pub: b64url_encode(&subject.static_pub()),
        caps: if mode == GroupMemberMode::Observer {
            vec![format!("group.recv:{}", manifest.group_id)]
        } else {
            vec![
                format!("group.recv:{}", manifest.group_id),
                format!("group.send:{}", manifest.group_id),
            ]
        },
        not_before: rfc3339(not_before),
        not_after: rfc3339(not_after),
        nonce: b64url_encode(&nonce),
    };
    let shares = signers
        .iter()
        .map(|n| sign_quorum_grant_deterministic(&body, &n.id(), n.identity.signing_key()).unwrap())
        .collect();
    assemble_quorum_grant(body, shares).unwrap()
}

fn install_hub(node: &Node, m: &GroupManifestV2, rv_key: [u8; 32], now: u64) {
    if node
        .store
        .load_group_book()
        .unwrap()
        .manifest_v2(&m.group_id)
        .is_none()
    {
        tendril_runtime::group_v2_register_pinned_genesis(
            &node.store,
            tendril_core::crypto::b64url_decode_array::<32>(&m.genesis_hash).unwrap(),
            None,
        )
        .unwrap();
    }
    group_v2_ingest_manifest(
        &node.store,
        m,
        &node.id(),
        &node.static_pub(),
        now,
        None,
        None,
    )
    .unwrap();
    if m.min_wire_version == 2 {
        group_v2_install_secrets(
            &node.store,
            &m.group_id,
            &m.roots[0].device_id,
            &node.id(),
            &node.static_pub(),
            V2GroupSecrets::new(rv_key, m.seq),
            now,
        )
        .unwrap();
    }
}

fn install_edge(
    edge: &Node,
    root: &Node,
    m: &GroupManifestV2,
    grant: &QuorumGrant,
    edge_key: Option<[u8; 32]>,
    now: u64,
) {
    tendril_runtime::group_v2_register_pinned_genesis(
        &edge.store,
        tendril_core::crypto::b64url_decode_array::<32>(&m.genesis_hash).unwrap(),
        None,
    )
    .unwrap();
    let batch = tendril_core::group_v2::EpochBatch {
        v: 2,
        group_id: m.group_id.clone(),
        epoch_manifests: Vec::new(),
        checkpoint_signing_pubs: None,
        tip: Some(m.clone()),
        quorum_grant: Some(grant.clone()),
    };
    tendril_runtime::group_v2_ingest_epoch_batch(
        &edge.store,
        1,
        &batch,
        &edge.id(),
        &edge.static_pub(),
        now,
        None,
        None,
        None,
    )
    .unwrap();
    if let Some(key) = edge_key {
        group_v2_install_edge_secrets(
            &edge.store,
            &m.group_id,
            &root.id(),
            &edge.id(),
            &edge.static_pub(),
            V2EdgeSecrets::new(key, m.rv_seq),
            now,
        )
        .unwrap();
    }
}

async fn wait_app_data(pool: &GroupPoolV2, wait: Duration) -> (String, Vec<u8>) {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!left.is_zero(), "timed out waiting for AppData");
        if let Some(GroupV2Event::AppData {
            sender_device_id,
            payload,
        }) = pool.poll_event(left).await
        {
            return (sender_device_id, payload);
        }
    }
}

#[tokio::test]
async fn quorum_grant_edge_admission_and_listener_refusals() {
    let now = now_secs();
    let mut root = Node::new(101).await;
    let mut mesh = Node::new(102).await;
    let spoke = Node::new(103).await;
    let obs = Node::new(104).await;
    let op = Node::new(105).await;
    let rv = [0x15; 32];

    let (gh, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh, GroupMemberMode::Mesh),
        ],
        [0x11; 16],
        rv,
        2,
        now,
    );
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    install_hub(&root, &m1, rv, now);
    install_hub(&mesh, &m1, rv, now);

    let g_spoke = build_grant(
        &m1,
        &[&root],
        &spoke,
        GroupMemberMode::Spoke,
        [1; 16],
        now,
        now + 3600,
    );
    let g_obs = build_grant(
        &m1,
        &[&root],
        &obs,
        GroupMemberMode::Observer,
        [2; 16],
        now,
        now + 3600,
    );
    let g_op = build_grant(
        &m1,
        &[&root],
        &op,
        GroupMemberMode::Operator,
        [3; 16],
        now,
        now + 3600,
    );

    install_edge(&spoke, &root, &m1, &g_spoke, Some(edge_key), now);
    install_edge(&obs, &root, &m1, &g_obs, Some(edge_key), now);
    install_edge(&op, &root, &m1, &g_op, Some(edge_key), now);

    let pool_root = GroupPoolV2::open(
        root.store.clone(),
        Arc::clone(&root.identity),
        &gid,
        root.cfg(),
        None,
    )
    .unwrap();
    let pool_mesh = GroupPoolV2::open(
        mesh.store.clone(),
        Arc::clone(&mesh.identity),
        &gid,
        mesh.cfg(),
        None,
    )
    .unwrap();
    let pool_spoke = GroupPoolV2::open(
        spoke.store.clone(),
        Arc::clone(&spoke.identity),
        &gid,
        spoke.cfg(),
        None,
    )
    .unwrap();
    let pool_obs = GroupPoolV2::open(
        obs.store.clone(),
        Arc::clone(&obs.identity),
        &gid,
        obs.cfg(),
        None,
    )
    .unwrap();
    let pool_op = GroupPoolV2::open(
        op.store.clone(),
        Arc::clone(&op.identity),
        &gid,
        op.cfg(),
        None,
    )
    .unwrap();

    // Observer, Operator, and un-membered QuorumGrant Spoke MUST refuse serve/accept with GroupModeDenied.
    for (p, l) in [
        (&pool_spoke, spoke.listener.as_ref()),
        (&pool_obs, obs.listener.as_ref()),
        (&pool_op, op.listener.as_ref()),
    ] {
        let _ = l;
        let tmp = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let err = p.serve(Box::new(tmp)).unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::Core(CoreError::GroupModeDenied(_))
        ));
    }

    pool_root
        .serve(Box::new(root.listener.take().unwrap()))
        .unwrap();
    pool_mesh
        .serve(Box::new(mesh.listener.take().unwrap()))
        .unwrap();

    // QuorumGrant Spoke connects to Root cleanly.
    pool_spoke
        .send_to(&root.id(), None, b"from grant spoke")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(5)).await.1,
        b"from grant spoke"
    );

    // Unrouted Mesh omits edge_key from msg1 candidates (silent refusal -> HostKeyUnverified),
    // and rejects a QuorumGrant peer arriving over an ordinary Roster secret with GroupModeDenied.
    let err = pool_spoke.send_to(&mesh.id(), None, b"should fail").await;
    assert!(err.is_err());
    let mut r_sp = tendril_core::roster::Roster::new();
    r_sp.insert_pinned_host(
        mesh.id(),
        "mesh".into(),
        mesh.static_pub(),
        Some(mesh.identity.signing_key().public_key().clone()),
        0,
        vec![],
    )
    .unwrap();
    let r_sp_m = Mutex::new(r_sp);
    let m_listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let m_addr = m_listener.local_addr();
    let pool_mesh_acc = pool_mesh.clone();
    let mut ml = m_listener;
    let acc_task = tokio::spawn(async move {
        let s = ml.accept().await.unwrap();
        pool_mesh_acc.accept(s).await
    });
    let s_sp = DirectDialer::new().dial(&m_addr.to_string()).await.unwrap();
    let edge_conn = V2SessionDriver::connect_with_group_v2(
        s_sp,
        &spoke.identity,
        &mesh.id(),
        edge_key,
        PaddingPolicy::v2_default(),
        &r_sp_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            Some(g_spoke.clone()),
        ),
        now,
    )
    .await;
    assert!(matches!(
        edge_conn,
        Err(RuntimeError::Core(CoreError::HostKeyUnverified))
    ));
    let edge_acc_res = acc_task.await.unwrap();
    assert!(edge_acc_res.is_err());
    if let Err(ref e) = edge_acc_res {
        assert!(e.refusal().is_none());
    }

    let sec_ms = V2PeerSecrets::new([0x33; 32], [0x44; 32]);
    mesh.store
        .update_roster(|r| {
            r.insert_pinned_host(
                spoke.id(),
                "spoke".into(),
                spoke.static_pub(),
                Some(spoke.identity.signing_key().public_key().clone()),
                0,
                vec![],
            )?;
            r.upgrade_peer_to_v2(&spoke.id(), sec_ms.clone())?;
            Ok(())
        })
        .unwrap();
    r_sp_m
        .lock()
        .unwrap()
        .upgrade_peer_to_v2(&mesh.id(), sec_ms.clone())
        .unwrap();
    let mut ml2 = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let m2_addr = ml2.local_addr();
    let pool_mesh_acc2 = pool_mesh.clone();
    let acc_task2 = tokio::spawn(async move {
        let s = ml2.accept().await.unwrap();
        pool_mesh_acc2.accept(s).await
    });
    let s_sp2 = DirectDialer::new()
        .dial(&m2_addr.to_string())
        .await
        .unwrap();
    let mut sp_drv = V2SessionDriver::connect_with_group_v2(
        s_sp2,
        &spoke.identity,
        &mesh.id(),
        *sec_ms.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &r_sp_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            Some(g_spoke),
        ),
        now,
    )
    .await
    .unwrap();
    let _ = sp_drv.send_commit_cover().await;
    let acc_res = acc_task2.await.unwrap();
    assert!(matches!(
        acc_res,
        Err(RuntimeError::Core(CoreError::GroupModeDenied(_)))
    ));

    pool_root.close();
    pool_mesh.close();
    pool_spoke.close();
    pool_obs.close();
    pool_op.close();
}

#[tokio::test]
async fn withhold_edge_bootstrap_from_roster_paired_operator() {
    let now = now_secs();
    let mut root = Node::new(111).await;
    let paired_op = Node::new(112).await;
    let unrostered_op = Node::new(113).await;
    let rv = [0x25; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[(&root, GroupMemberMode::Root)],
        [0x22; 16],
        rv,
        2,
        now,
    );
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    install_hub(&root, &m1, rv, now);

    let op_sec = V2PeerSecrets::new([0x31; 32], [0x32; 32]);
    pair_ordinary(&root, &paired_op, Some(op_sec));

    let g_paired = build_grant(
        &m1,
        &[&root],
        &paired_op,
        GroupMemberMode::Operator,
        [4; 16],
        now,
        now + 3600,
    );
    let g_unrost = build_grant(
        &m1,
        &[&root],
        &unrostered_op,
        GroupMemberMode::Operator,
        [5; 16],
        now,
        now + 3600,
    );

    // Paired operator has NO 0x0F initially, dials via Roster fallback.
    install_edge(&paired_op, &root, &m1, &g_paired, None, now);
    // Un-rostered operator holds 0x0F.
    install_edge(&unrostered_op, &root, &m1, &g_unrost, Some(edge_key), now);

    let pool_root = GroupPoolV2::open(
        root.store.clone(),
        Arc::clone(&root.identity),
        &gid,
        root.cfg(),
        None,
    )
    .unwrap();
    let pool_paired = GroupPoolV2::open(
        paired_op.store.clone(),
        Arc::clone(&paired_op.identity),
        &gid,
        paired_op.cfg(),
        None,
    )
    .unwrap();
    let pool_unrost = GroupPoolV2::open(
        unrostered_op.store.clone(),
        Arc::clone(&unrostered_op.identity),
        &gid,
        unrostered_op.cfg(),
        None,
    )
    .unwrap();
    pool_root
        .serve(Box::new(root.listener.take().unwrap()))
        .unwrap();

    pool_paired
        .send_to(&root.id(), None, b"paired op hello")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(5)).await.1,
        b"paired op hello"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    // R11: root MUST withhold 0x0F from Roster-paired operator.
    assert!(
        paired_op
            .store
            .load_group_book()
            .unwrap()
            .edge_secrets_v2(&gid)
            .is_none(),
        "0x0F must be withheld from Roster-paired operator per R11"
    );

    pool_unrost
        .send_to(&root.id(), None, b"unrostered op hello")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(5)).await.1,
        b"unrostered op hello"
    );
    let _ = pool_root.sync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        unrostered_op
            .store
            .load_group_book()
            .unwrap()
            .edge_secrets_v2(&gid)
            .is_some()
    );

    pool_root.close();
    pool_paired.close();
    pool_unrost.close();
}

#[tokio::test]
async fn min_wire_version_1_quorum_grant_continuous_roster_check() {
    let now = now_secs();
    let mut root = Node::new(121).await;
    let edge = Node::new(122).await;
    let unrostered = Node::new(123).await;
    pair_ordinary_v1(&root, &edge);

    let (_, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[(&root, GroupMemberMode::Root)],
        [0x33; 16],
        [0; 32],
        1,
        now,
    );
    install_hub(&root, &m1, [0; 32], now);
    let g_edge = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Spoke,
        [6; 16],
        now,
        now + 3600,
    );
    let g_unrost = build_grant(
        &m1,
        &[&root],
        &unrostered,
        GroupMemberMode::Spoke,
        [7; 16],
        now,
        now + 3600,
    );
    install_edge(&edge, &root, &m1, &g_edge, None, now);
    install_edge(&unrostered, &root, &m1, &g_unrost, None, now);

    let pool_root = GroupPoolV2::open(
        root.store.clone(),
        Arc::clone(&root.identity),
        &gid,
        root.cfg(),
        None,
    )
    .unwrap();
    let pool_edge = GroupPoolV2::open(
        edge.store.clone(),
        Arc::clone(&edge.identity),
        &gid,
        edge.cfg(),
        None,
    )
    .unwrap();
    let pool_unrost = GroupPoolV2::open(
        unrostered.store.clone(),
        Arc::clone(&unrostered.identity),
        &gid,
        unrostered.cfg(),
        None,
    )
    .unwrap();
    pool_root
        .serve(Box::new(root.listener.take().unwrap()))
        .unwrap();

    // Roster-backed QuorumGrant succeeds on min_wire_version == 1.
    pool_edge
        .send_to(&root.id(), None, b"rostered v1 edge")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(5)).await.1,
        b"rostered v1 edge"
    );

    // Un-rostered QuorumGrant fails on min_wire_version == 1.
    assert!(
        pool_unrost
            .send_to(&root.id(), None, b"nope")
            .await
            .is_err()
    );

    // Revoking ordinary Roster entry immediately cuts off the live grant-backed session.
    root.store
        .update_roster(|r| {
            r.revoke_peer_at(&edge.id(), true, now)?;
            Ok(())
        })
        .unwrap();
    assert!(
        pool_root
            .send_to(&edge.id(), None, b"after roster revoke")
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(pool_root.connected_peers().is_empty());

    pool_root.close();
    pool_edge.close();
    pool_unrost.close();
}

#[tokio::test]
async fn mid_session_grant_refresh_and_unbound_stays_open() {
    let now = now_secs();
    let mut root = Node::new(131).await;
    let edge = Node::new(132).await;
    let mut mesh = Node::new(133).await;
    let sec = V2PeerSecrets::new([0x41; 32], [0x42; 32]);
    pair_ordinary(&root, &edge, Some(sec.clone()));

    let rv = [0x45; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh, GroupMemberMode::Mesh),
        ],
        [0x44; 16],
        rv,
        2,
        now,
    );
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    install_hub(&root, &m1, rv, now);
    install_hub(&mesh, &m1, rv, now);
    let g1 = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Spoke,
        [8; 16],
        now,
        now + 3600,
    );
    let g2 = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Observer,
        [9; 16],
        now + 2,
        now + 7200,
    );
    install_edge(&edge, &root, &m1, &g1, Some(edge_key), now);

    // 1. Bound hub -> edge 0x0E kind = 0x04 refresh updates both sides.
    let pool_root = GroupPoolV2::open(
        root.store.clone(),
        Arc::clone(&root.identity),
        &gid,
        root.cfg(),
        None,
    )
    .unwrap();
    let pool_edge = GroupPoolV2::open(
        edge.store.clone(),
        Arc::clone(&edge.identity),
        &gid,
        edge.cfg(),
        None,
    )
    .unwrap();
    let mesh_cfg = mesh.cfg().with_mesh_routes_edges(true);
    let pool_mesh = GroupPoolV2::open(
        mesh.store.clone(),
        Arc::clone(&mesh.identity),
        &gid,
        mesh_cfg,
        None,
    )
    .unwrap();
    pool_root
        .serve(Box::new(root.listener.take().unwrap()))
        .unwrap();
    pool_mesh
        .serve(Box::new(mesh.listener.take().unwrap()))
        .unwrap();

    // Connect edge to both Root and routed Mesh for multi-session 0x04 sync.
    pool_edge.send_to(&root.id(), None, b"hi").await.unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(5)).await.1,
        b"hi"
    );
    pool_edge
        .send_to(&mesh.id(), None, b"hi mesh")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_mesh, Duration::from_secs(5)).await.1,
        b"hi mesh"
    );

    pool_root.push_quorum_grant(&edge.id(), &g2).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        edge.store
            .load_group_book()
            .unwrap()
            .local_grant_v2(&gid)
            .unwrap()
            .mode,
        GroupMemberMode::Observer
    );
    // Multi-session sync: edge forwarded g2 to routed Mesh so Observer cannot send app data on Mesh.
    assert!(
        pool_edge
            .send_to(&mesh.id(), None, b"observer cannot send")
            .await
            .is_err()
    );

    // Edge -> hub 0x04 refresh using a direct V2SessionDriver with a newer valid grant.
    let g_edge_hub = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Spoke,
        [12; 16],
        now + 20,
        now + 9500,
    );
    let mut r_e_tmp = tendril_core::roster::Roster::new();
    r_e_tmp
        .insert_pinned_host(
            root.id(),
            "root".into(),
            root.static_pub(),
            Some(root.identity.signing_key().public_key().clone()),
            0,
            vec![],
        )
        .unwrap();
    let r_e_tmp_m = Mutex::new(r_e_tmp);
    let s_eh = DirectDialer::new()
        .dial(&root.addr.to_string())
        .await
        .unwrap();
    let mut eh_drv = V2SessionDriver::connect_with_group_v2(
        s_eh,
        &edge.identity,
        &root.id(),
        edge_key,
        PaddingPolicy::v2_default(),
        &r_e_tmp_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            Some(g2.clone()),
        ),
        now + 20,
    )
    .await
    .unwrap();
    eh_drv.send_commit_cover().await.unwrap();
    eh_drv.set_group_session_binding(
        Some(gid.clone()),
        Some(GroupMemberMode::Observer),
        Some(GroupMemberMode::Root),
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    eh_drv
        .send_group_bundle_authorized(
            GroupBundleKind::QuorumGrant,
            &g_edge_hub.to_wire_bytes().unwrap(),
            || Ok(()),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Hub upgraded edge's session_grant to Spoke and accepts app data again.
    eh_drv.send_data(b"after edge refresh").await.unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(5)).await.1,
        b"after edge refresh"
    );
    pool_mesh.close();

    // Stale rollback (g1 <= g2) rejected with GroupSeqRollback.
    let rollback = group_v2_ingest_local_grant(
        &edge.store,
        &g1,
        &edge.id(),
        &edge.static_pub(),
        GroupV2GrantSender::GroupBound {
            sender_device_id: &root.id(),
            sender_is_routed_mesh: false,
        },
        now + 3,
    );
    assert!(matches!(
        rollback,
        Err(RuntimeError::Core(CoreError::GroupSeqRollback { .. }))
    ));

    // 2. Unbound ordinary 1:1 session delivering 0x04 stays open and unbound.
    let mut r_edge = Mutex::new(edge.store.load_roster().unwrap());
    let mut r_root = Mutex::new(root.store.load_roster().unwrap());
    let mut l = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let addr = l.local_addr();
    let hub_e = Arc::new(GroupHub::new(
        edge.store.clone(),
        Arc::clone(&edge.identity),
        edge.cfg(),
        None,
    ));
    let v2_state = V2ResponderState::new();
    let acc = tokio::spawn(async move {
        let s = l.accept().await.unwrap();
        hub_e.accept(s, &v2_state, None, None).await.unwrap()
    });
    let s = DirectDialer::new().dial(&addr.to_string()).await.unwrap();
    let mut init = V2SessionDriver::connect_with_group_v2(
        s,
        &root.identity,
        &edge.id(),
        *sec.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &r_root,
        V2GroupV2Init::opt_in(),
        now + 3,
    )
    .await
    .unwrap();
    let tendril_runtime::InboundSession::OrdinaryV2 { mut session } = acc.await.unwrap() else {
        panic!("expected unbound OrdinaryV2");
    };
    let g3 = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Operator,
        [10; 16],
        now + 5,
        now + 9000,
    );
    init.send_group_bundle_authorized(
        GroupBundleKind::QuorumGrant,
        &g3.to_wire_bytes().unwrap(),
        || Ok(()),
    )
    .await
    .unwrap();
    let ev = session
        .next_event_locked_now(&r_edge)
        .await
        .unwrap()
        .unwrap();
    let out =
        handle_session_group_v2_frame(&edge.store, &edge.id(), &edge.static_pub(), &root.id(), &ev)
            .unwrap();
    assert!(out.ingested, "unbound grant update failed: {:?}", out.error);
    assert_eq!(
        edge.store
            .load_group_book()
            .unwrap()
            .local_grant_v2(&gid)
            .unwrap()
            .mode,
        GroupMemberMode::Operator
    );
    // Still open and unbound.
    init.send_data(b"still unbound").await.unwrap();
    let ev2 = session
        .next_event_locked_now(&r_edge)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev2, SessionEvent::AppData(ref d) if d == b"still unbound"));
    let _ = (&mut r_root, &mut r_edge);

    pool_root.close();
    pool_edge.close();
}

#[tokio::test]
async fn live_and_offline_promotion_and_mesh_0x0f_to_0x0b_bridge() {
    let now = now_secs();
    let mut root = Node::new(141).await;
    let promoted = Node::new(142).await;
    let offline_p = Node::new(143).await;
    let mid_p = Node::new(144).await;
    let rv = [0x55; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[(&root, GroupMemberMode::Root)],
        [0x55; 16],
        rv,
        2,
        now,
    );
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    install_hub(&root, &m1, rv, now);
    let g_p = build_grant(
        &m1,
        &[&root],
        &promoted,
        GroupMemberMode::Spoke,
        [11; 16],
        now,
        now + 3600,
    );
    let g_off = build_grant(
        &m1,
        &[&root],
        &offline_p,
        GroupMemberMode::Spoke,
        [12; 16],
        now,
        now + 3600,
    );
    let g_mid = build_grant(
        &m1,
        &[&root],
        &mid_p,
        GroupMemberMode::Spoke,
        [13; 16],
        now,
        now + 3600,
    );
    install_edge(&promoted, &root, &m1, &g_p, Some(edge_key), now);
    install_edge(&offline_p, &root, &m1, &g_off, Some(edge_key), now);
    install_edge(&mid_p, &root, &m1, &g_mid, Some(edge_key), now);

    let cache = Arc::new(Mutex::new(EdgePeerSecretCache::new()));
    let pool_root = GroupPoolV2::open_with_edge_cache(
        root.store.clone(),
        Arc::clone(&root.identity),
        &gid,
        root.cfg(),
        None,
        Arc::clone(&cache),
    )
    .unwrap();
    let pool_p = GroupPoolV2::open(
        promoted.store.clone(),
        Arc::clone(&promoted.identity),
        &gid,
        promoted.cfg(),
        None,
    )
    .unwrap();
    let pool_off = GroupPoolV2::open(
        offline_p.store.clone(),
        Arc::clone(&offline_p.identity),
        &gid,
        offline_p.cfg(),
        None,
    )
    .unwrap();
    pool_root
        .serve(Box::new(root.listener.take().unwrap()))
        .unwrap();

    // Connect offline_p once to populate EdgePeerSecretCache, then disconnect before promotion.
    pool_off
        .send_to(&root.id(), None, b"seed cache")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(5)).await.1,
        b"seed cache"
    );
    assert!(cache.lock().unwrap().peek(&gid, &offline_p.id()).is_some());
    pool_off.disconnect_all();
    pool_off.close();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(pool_root.connected_peers().is_empty());

    // Connect promoted as QuorumGrant Spoke so root caches edge secrets in EdgePeerSecretCache.
    pool_p
        .send_to(&root.id(), None, b"pre promo")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(5)).await.1,
        b"pre promo"
    );
    assert!(cache.lock().unwrap().peek(&gid, &promoted.id()).is_some());

    // Promote both live (promoted) and offline (offline_p) Spoke -> inline Mesh with rv_seq unchanged.
    let m_prom = build_same_epoch_update(
        &m1,
        &[&root],
        2,
        1,
        rv,
        &gh,
        &[
            (&root, GroupMemberMode::Root),
            (&promoted, GroupMemberMode::Mesh),
            (&offline_p, GroupMemberMode::Mesh),
        ],
        now + 1,
    );
    pool_root.ingest_manifest_v2(&m_prom).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Live session survived; BOTH live and offline EdgePeerSecretCache entries migrated into inline slots.
    assert_eq!(pool_root.connected_peers(), vec![promoted.id()]);
    assert!(cache.lock().unwrap().peek(&gid, &promoted.id()).is_none());
    assert!(cache.lock().unwrap().peek(&gid, &offline_p.id()).is_none());
    assert!(
        root.store
            .load_group_book()
            .unwrap()
            .pairwise_secrets_v2(&gid, &promoted.id())
            .is_some()
    );
    assert!(
        root.store
            .load_group_book()
            .unwrap()
            .pairwise_secrets_v2(&gid, &offline_p.id())
            .is_some()
    );

    // On promoted node: ingest M_prom locally (simulating mesh-relayed promotion before 0x0B).
    let out = pool_p.ingest_manifest_v2(&m_prom).await.unwrap();
    assert!(out.promoted_to_hub);
    assert!(
        promoted
            .store
            .load_group_book()
            .unwrap()
            .edge_secrets_outbound_only(&gid)
    );
    assert!(
        promoted
            .store
            .load_group_book()
            .unwrap()
            .local_grant_v2(&gid)
            .is_none()
    );

    // Promotion push hold: promoted node MUST withhold unsolicited 0x0E pushes to root until root evidences >= M_prom.
    let _ = pool_p.sync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Root syncs 0x0B over surviving link; promoted installs 0x0B and clears standalone 0x0F.
    let _ = pool_root.sync().await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let book = promoted.store.load_group_book().unwrap();
        if book.secrets_v2(&gid).is_some() {
            assert!(book.edge_secrets_v2(&gid).is_none());
            assert!(!book.edge_secrets_outbound_only(&gid));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "promoted node did not receive 0x0B"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // M_prom landing BETWEEN msg3 and commit supersedes Some(g_mid) on mid_p.
    let mut r_mid = tendril_core::roster::Roster::new();
    r_mid
        .insert_pinned_host(
            root.id(),
            "root".into(),
            root.static_pub(),
            Some(root.identity.signing_key().public_key().clone()),
            0,
            vec![],
        )
        .unwrap();
    let r_mid_m = Mutex::new(r_mid);
    let s_mid = DirectDialer::new()
        .dial(&root.addr.to_string())
        .await
        .unwrap();
    let mut drv_mid = V2SessionDriver::connect_with_group_v2(
        s_mid,
        &mid_p.identity,
        &root.id(),
        edge_key,
        PaddingPolicy::v2_default(),
        &r_mid_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            Some(g_mid),
        ),
        now + 1,
    )
    .await
    .unwrap();
    let m_prom2 = build_same_epoch_update(
        &m_prom,
        &[&root],
        3,
        1,
        rv,
        &gh,
        &[
            (&root, GroupMemberMode::Root),
            (&promoted, GroupMemberMode::Mesh),
            (&offline_p, GroupMemberMode::Mesh),
            (&mid_p, GroupMemberMode::Mesh),
        ],
        now + 2,
    );
    pool_root.ingest_manifest_v2(&m_prom2).await.unwrap();
    drv_mid.send_commit_cover().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(pool_root.connected_peers().contains(&mid_p.id()));
    assert!(
        root.store
            .load_group_book()
            .unwrap()
            .pairwise_secrets_v2(&gid, &mid_p.id())
            .is_some()
    );

    // Superseded pre-promotion QuorumGrant at lagging (epoch=1, seq=1) accepted and upgraded at msg3.
    let mut r_p = tendril_core::roster::Roster::new();
    r_p.insert_pinned_host(
        root.id(),
        "root".into(),
        root.static_pub(),
        Some(root.identity.signing_key().public_key().clone()),
        0,
        vec![],
    )
    .unwrap();
    let r_p_m = Mutex::new(r_p);
    pool_p.disconnect_all();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let s = DirectDialer::new()
        .dial(&root.addr.to_string())
        .await
        .unwrap();
    let mut drv = V2SessionDriver::connect_with_group_v2(
        s,
        &promoted.identity,
        &root.id(),
        edge_key,
        PaddingPolicy::v2_default(),
        &r_p_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            Some(g_p.clone()),
        ),
        now + 2,
    )
    .await
    .unwrap();
    drv.send_commit_cover().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(pool_root.connected_peers().contains(&promoted.id()));

    // Presenting QuorumGrant at (epoch=1, seq=3) == local_manifest is rejected with GroupModeDenied on responder.
    pool_p.disconnect_all();
    let l_deny = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let l_deny_addr = l_deny.local_addr();
    let pool_root_deny = pool_root.clone();
    let mut ld = l_deny;
    let deny_task = tokio::spawn(async move {
        let s = ld.accept().await.unwrap();
        pool_root_deny.accept(s).await
    });
    let s2 = DirectDialer::new()
        .dial(&l_deny_addr.to_string())
        .await
        .unwrap();
    let mut drv2 = V2SessionDriver::connect_with_group_v2(
        s2,
        &promoted.identity,
        &root.id(),
        edge_key,
        PaddingPolicy::v2_default(),
        &r_p_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 3,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            Some(g_p),
        ),
        now + 2,
    )
    .await
    .unwrap();
    let _ = drv2.send_commit_cover().await;
    let deny_res = deny_task.await.unwrap();
    assert!(matches!(
        deny_res,
        Err(RuntimeError::Core(CoreError::GroupModeDenied(_)))
    ));

    pool_root.close();
    pool_p.close();
}

#[tokio::test]
async fn routed_mesh_grant_and_epoch_batch_with_default_edge_config() {
    let now = now_secs();
    let root = Node::new(151).await;
    let mut mesh = Node::new(152).await;
    let edge = Node::new(153).await;
    let rv = [0x61; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh, GroupMemberMode::Mesh),
        ],
        [0x62; 16],
        rv,
        2,
        now,
    );
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    install_hub(&root, &m1, rv, now);
    install_hub(&mesh, &m1, rv, now);
    let g1 = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Spoke,
        [21; 16],
        now,
        now + 3600,
    );
    let g2 = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Observer,
        [22; 16],
        now + 2,
        now + 7200,
    );
    let g3 = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Spoke,
        [23; 16],
        now + 5,
        now + 9000,
    );
    install_edge(&edge, &root, &m1, &g1, Some(edge_key), now);

    // 1. Routed Mesh pushes 0x0E kind = 0x04 while edge keeps default mesh_routes_edges = false.
    let mesh_cfg = mesh.cfg().with_mesh_routes_edges(true);
    let pool_mesh = GroupPoolV2::open(
        mesh.store.clone(),
        Arc::clone(&mesh.identity),
        &gid,
        mesh_cfg,
        None,
    )
    .unwrap();
    let pool_edge = GroupPoolV2::open(
        edge.store.clone(),
        Arc::clone(&edge.identity),
        &gid,
        edge.cfg(),
        None,
    )
    .unwrap();
    assert!(!edge.cfg().mesh_routes_edges);
    pool_mesh
        .serve(Box::new(mesh.listener.take().unwrap()))
        .unwrap();

    pool_edge
        .send_to(&mesh.id(), None, b"to routed mesh")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_mesh, Duration::from_secs(5)).await.1,
        b"to routed mesh"
    );
    pool_mesh.push_quorum_grant(&edge.id(), &g2).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if edge
            .store
            .load_group_book()
            .unwrap()
            .local_grant_v2(&gid)
            .unwrap()
            .mode
            == GroupMemberMode::Observer
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "edge did not apply routed mesh 0x04 grant"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    pool_mesh.close();
    pool_edge.close();

    // 2. Routed Mesh sends EpochBatch { tip, quorum_grant } to edge with default mesh_routes_edges = false.
    let edge2 = Node::new(154).await;
    let mut mesh2 = Node::new(155).await;
    let (gh2, gid2, n1) = build_genesis(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh2, GroupMemberMode::Mesh),
        ],
        [0x63; 16],
        rv,
        2,
        now,
    );
    let edge_key2 = *derive_edge_bootstrap(&rv, &gh2, &gid2).unwrap();
    let mut m2_member = mesh2.member(GroupMemberMode::Mesh, &gid2);
    let raw_l = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let raw_addr = raw_l.local_addr();
    m2_member.endpoints = vec![format!("direct:{raw_addr}")];
    let n1_patched = build_genesis(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh2, GroupMemberMode::Mesh),
        ],
        [0x63; 16],
        rv,
        2,
        now,
    );
    let _ = (gh2, n1, n1_patched, g3);
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[0x64; 16]),
        threshold: 1,
        initial_roots: vec![GenesisRoot {
            device_id: root.id(),
            signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
            votes: 1,
        }],
        recovery_commitment: None,
    };
    let ghh = derive_genesis_hash(&anchor).unwrap();
    let gidd = group_id_from_genesis_hash(&ghh);
    let ekk = *derive_edge_bootstrap(&rv, &ghh, &gidd).unwrap();
    let mut members = vec![
        root.member(GroupMemberMode::Root, &gidd),
        mesh2.member(GroupMemberMode::Mesh, &gidd),
    ];
    members[1].endpoints = vec![format!("direct:{raw_addr}")];
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gidd.clone(),
        genesis_hash: b64url_encode(&ghh),
        name: "mesh-batch".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400),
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
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gidd, &rv).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gidd, &ekk).unwrap()),
        members,
        revoked_members: Vec::new(),
    };
    let sh =
        sign_manifest_share_deterministic(&body, &root.id(), root.identity.signing_key()).unwrap();
    let mm1 = assemble_quorum_manifest(body, vec![sh]).unwrap();
    let gg1 = build_grant(
        &mm1,
        &[&root],
        &edge2,
        GroupMemberMode::Spoke,
        [31; 16],
        now,
        now + 3600,
    );
    let gg2 = build_grant(
        &mm1,
        &[&root],
        &edge2,
        GroupMemberMode::Operator,
        [32; 16],
        now + 3,
        now + 7200,
    );
    install_edge(&edge2, &root, &mm1, &gg1, Some(ekk), now);

    let batch = tendril_core::group_v2::EpochBatch {
        v: 2,
        group_id: gidd.clone(),
        epoch_manifests: Vec::new(),
        checkpoint_signing_pubs: None,
        tip: Some(mm1),
        quorum_grant: Some(gg2),
    };
    let batch_bytes = batch.to_wire_bytes().unwrap();
    let v2_state = V2ResponderState::new();
    let m2_id = Arc::clone(&mesh2.identity);
    let gidd_c = gidd.clone();
    let srv = tokio::spawn(async move {
        let mut l = raw_l;
        let s = l.accept().await.unwrap();
        let rb = Mutex::new(tendril_core::roster::Roster::new());
        let mut drv = V2SessionDriver::accept_locked_with_group_v2(
            s,
            &m2_id,
            &rb,
            now,
            &v2_state,
            None,
            None,
            Duration::from_secs(5),
            None,
            vec![tendril_core::v2::V2GroupMsg1Candidate::from_secret(
                ekk, None,
            )],
        )
        .await
        .unwrap();
        drv.set_group_session_binding(
            Some(gidd_c),
            Some(GroupMemberMode::Mesh),
            Some(GroupMemberMode::Spoke),
        );
        let _ = drv.next_event_locked_now(&rb).await.unwrap();
        drv.send_group_bundle_authorized(GroupBundleKind::EpochBatch, &batch_bytes, || Ok(()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    let pool_edge2 = GroupPoolV2::open(
        edge2.store.clone(),
        Arc::clone(&edge2.identity),
        &gidd,
        edge2.cfg(),
        None,
    )
    .unwrap();
    pool_edge2
        .send_to(&mesh2.id(), None, b"hi mesh2")
        .await
        .unwrap();
    let dl2 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if edge2
            .store
            .load_group_book()
            .unwrap()
            .local_grant_v2(&gidd)
            .unwrap()
            .mode
            == GroupMemberMode::Operator
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < dl2,
            "edge did not accept routed mesh EpochBatch.quorum_grant"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let _ = srv.await;
    pool_edge2.close();
    let _ = (edge_key2, &mut mesh2);
}

#[tokio::test]
async fn promotion_push_hold_ignores_sync_summary_until_verified_manifest() {
    let now = now_secs();
    let mut raw_root_l = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let raw_addr = raw_root_l.local_addr();
    let root = Node::new(161).await;
    let promoted = Node::new(162).await;
    let rv = [0x71; 32];
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[0x72; 16]),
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
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    let mut root_member = root.member(GroupMemberMode::Root, &gid);
    root_member.endpoints = vec![format!("direct:{raw_addr}")];
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: b64url_encode(&gh),
        name: "push-hold".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400),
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
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key).unwrap()),
        members: vec![root_member.clone()],
        revoked_members: Vec::new(),
    };
    let m1 = assemble_quorum_manifest(
        body.clone(),
        vec![
            sign_manifest_share_deterministic(&body, &root.id(), root.identity.signing_key())
                .unwrap(),
        ],
    )
    .unwrap();
    let g_p = build_grant(
        &m1,
        &[&root],
        &promoted,
        GroupMemberMode::Spoke,
        [41; 16],
        now,
        now + 3600,
    );
    install_edge(&promoted, &root, &m1, &g_p, Some(edge_key), now);
    let m_prom = build_same_epoch_update(
        &m1,
        &[&root],
        2,
        1,
        rv,
        &gh,
        &[
            (&root, GroupMemberMode::Root),
            (&promoted, GroupMemberMode::Mesh),
        ],
        now + 1,
    );
    let m_prom_bytes = m_prom.to_wire_bytes().unwrap();

    let v2_state = V2ResponderState::new();
    let root_id = Arc::clone(&root.identity);
    let gid_srv = gid.clone();
    let srv_ready = Arc::new(tokio::sync::Notify::new());
    let srv_ready_rx = Arc::clone(&srv_ready);
    let lift_tx = Arc::new(tokio::sync::Notify::new());
    let lift_rx = Arc::clone(&lift_tx);
    let srv = tokio::spawn(async move {
        let s = raw_root_l.accept().await.unwrap();
        let rb = Mutex::new(tendril_core::roster::Roster::new());
        let mut drv = V2SessionDriver::accept_locked_with_group_v2(
            s,
            &root_id,
            &rb,
            now,
            &v2_state,
            None,
            None,
            Duration::from_secs(5),
            None,
            vec![tendril_core::v2::V2GroupMsg1Candidate::from_secret(
                edge_key, None,
            )],
        )
        .await
        .unwrap();
        drv.set_group_session_binding(
            Some(gid_srv.clone()),
            Some(GroupMemberMode::Root),
            Some(GroupMemberMode::Mesh),
        );
        let r_none = Mutex::new(tendril_core::roster::Roster::new());
        // Drain the initial AppData(b"pre") before verifying zero 0x0E leaks while held.
        let init_ev =
            tokio::time::timeout(Duration::from_secs(3), drv.next_event_locked_now(&r_none))
                .await
                .expect("expected initial AppData(b\"pre\")")
                .unwrap()
                .unwrap();
        assert!(matches!(init_ev, SessionEvent::AppData(ref d) if d == b"pre"));
        srv_ready.notify_one();
        // Wait until promoted node attempts sync while held; assert zero 0x0E arrives.
        let pre = tokio::time::timeout(
            Duration::from_millis(300),
            drv.next_event_locked_now(&r_none),
        )
        .await;
        assert!(
            pre.is_err(),
            "promoted node leaked 0x0E while push-held before M_prom"
        );
        // Send unsigned GroupSyncSummary claiming (1, 2); hold MUST NOT lift.
        let fake_sum = tendril_core::group_v2::GroupSyncSummary {
            v: 2,
            group_id: gid_srv,
            root_epoch: 1,
            seq: 2,
            crl_epoch: None,
            crl_seq: None,
        };
        drv.send_group_bundle_authorized(
            GroupBundleKind::GroupSyncSummary,
            &fake_sum.to_wire_bytes().unwrap(),
            || Ok(()),
        )
        .await
        .unwrap();
        let after_sum = tokio::time::timeout(
            Duration::from_millis(300),
            drv.next_event_locked_now(&r_none),
        )
        .await;
        assert!(
            after_sum.is_err(),
            "unsigned GroupSyncSummary lifted promotion_push_hold"
        );
        // Now echo verified ManifestV2 m_prom; hold lifts and subsequent sync delivers 0x0E.
        drv.send_group_bundle_authorized(GroupBundleKind::ManifestV2, &m_prom_bytes, || Ok(()))
            .await
            .unwrap();
        lift_rx.notified().await;
        let ev = tokio::time::timeout(Duration::from_secs(3), drv.next_event_locked_now(&r_none))
            .await
            .expect("expected 0x0E after hold lifted")
            .unwrap()
            .unwrap();
        assert!(matches!(ev, SessionEvent::GroupBundleReceived(_)));
    });

    let pool_p = GroupPoolV2::open(
        promoted.store.clone(),
        Arc::clone(&promoted.identity),
        &gid,
        promoted.cfg(),
        None,
    )
    .unwrap();
    pool_p.send_to(&root.id(), None, b"pre").await.unwrap();
    srv_ready_rx.notified().await;
    let out = pool_p.ingest_manifest_v2(&m_prom).await.unwrap();
    assert!(out.promoted_to_hub);
    let _ = pool_p.sync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    lift_tx.notify_one();
    let _ = pool_p.sync().await.unwrap();
    srv.await.unwrap();
    pool_p.close();
}

#[tokio::test]
async fn handle_grant_bundle_refreshes_and_idempotent_batch_syncs_and_expiry_closes() {
    let now = now_secs();
    let mut root = Node::new(171).await;
    let mut mesh = Node::new(172).await;
    let edge = Node::new(173).await;
    let rv = [0x81; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh, GroupMemberMode::Mesh),
        ],
        [0x82; 16],
        rv,
        2,
        now,
    );
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    install_hub(&root, &m1, rv, now);
    install_hub(&mesh, &m1, rv, now);
    let g1 = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Spoke,
        [51; 16],
        now,
        now + 3600,
    );
    install_edge(&edge, &root, &m1, &g1, Some(edge_key), now);

    // 1. Major 7: idempotent EpochBatch.quorum_grant (o.grant_updated == false) still syncs second session.
    let mut raw_root_l = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let raw_addr = raw_root_l.local_addr();
    let anchor7 = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[0x83; 16]),
        threshold: 1,
        initial_roots: vec![GenesisRoot {
            device_id: root.id(),
            signing_pub_hash: b64url_encode(&root.identity.signing_key().signing_pub_hash()),
            votes: 1,
        }],
        recovery_commitment: None,
    };
    let gh7 = derive_genesis_hash(&anchor7).unwrap();
    let gid7 = group_id_from_genesis_hash(&gh7);
    let ek7 = *derive_edge_bootstrap(&rv, &gh7, &gid7).unwrap();
    let mut m7_members = vec![
        root.member(GroupMemberMode::Root, &gid7),
        mesh.member(GroupMemberMode::Mesh, &gid7),
    ];
    m7_members[0].endpoints = vec![format!("direct:{raw_addr}")];
    m7_members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let m7_body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid7.clone(),
        genesis_hash: b64url_encode(&gh7),
        name: "idem-batch".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: root.id(),
            votes: 1,
        }],
        genesis: Some(anchor7),
        prev_epoch_hash: None,
        root_signing_pubs: Some(BTreeMap::from([(
            root.id(),
            root.identity.signing_key().public_key().to_b64url(),
        )])),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid7, &rv).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid7, &ek7).unwrap()),
        members: m7_members,
        revoked_members: Vec::new(),
    };
    let m7 = assemble_quorum_manifest(
        m7_body.clone(),
        vec![
            sign_manifest_share_deterministic(&m7_body, &root.id(), root.identity.signing_key())
                .unwrap(),
        ],
    )
    .unwrap();
    install_hub(&mesh, &m7, rv, now);
    let g7_1 = build_grant(
        &m7,
        &[&root],
        &edge,
        GroupMemberMode::Spoke,
        [54; 16],
        now,
        now + 3600,
    );
    let g7_2 = build_grant(
        &m7,
        &[&root],
        &edge,
        GroupMemberMode::Observer,
        [55; 16],
        now + 2,
        now + 7200,
    );
    install_edge(&edge, &root, &m7, &g7_1, Some(ek7), now);

    let batch7_bytes = tendril_core::group_v2::EpochBatch {
        v: 2,
        group_id: gid7.clone(),
        epoch_manifests: Vec::new(),
        checkpoint_signing_pubs: None,
        tip: Some(m7.clone()),
        quorum_grant: Some(g7_2.clone()),
    }
    .to_wire_bytes()
    .unwrap();
    let send_batch_tx = Arc::new(tokio::sync::Notify::new());
    let send_batch_rx = Arc::clone(&send_batch_tx);
    let r_id7 = Arc::clone(&root.identity);
    let v2_s7 = V2ResponderState::new();
    let srv7 = tokio::spawn(async move {
        let s = raw_root_l.accept().await.unwrap();
        let rb = Mutex::new(tendril_core::roster::Roster::new());
        let mut drv = V2SessionDriver::accept_locked_with_group_v2(
            s,
            &r_id7,
            &rb,
            now,
            &v2_s7,
            None,
            None,
            Duration::from_secs(5),
            None,
            vec![tendril_core::v2::V2GroupMsg1Candidate::from_secret(
                ek7, None,
            )],
        )
        .await
        .unwrap();
        let _ = drv.next_event_locked_now(&rb).await.unwrap();
        send_batch_rx.notified().await;
        drv.send_group_bundle_authorized(GroupBundleKind::EpochBatch, &batch7_bytes, || Ok(()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    let pool_mesh7 = GroupPoolV2::open(
        mesh.store.clone(),
        Arc::clone(&mesh.identity),
        &gid7,
        mesh.cfg().with_mesh_routes_edges(true),
        None,
    )
    .unwrap();
    let pool_edge7 = GroupPoolV2::open(
        edge.store.clone(),
        Arc::clone(&edge.identity),
        &gid7,
        edge.cfg(),
        None,
    )
    .unwrap();
    pool_mesh7
        .serve(Box::new(mesh.listener.take().unwrap()))
        .unwrap();
    pool_edge7.send_to(&root.id(), None, b"r7").await.unwrap();
    pool_edge7.send_to(&mesh.id(), None, b"m7").await.unwrap();
    assert_eq!(
        wait_app_data(&pool_mesh7, Duration::from_secs(3)).await.1,
        b"m7"
    );
    // Persist g7_2 directly into edge store so EpochBatch.quorum_grant is idempotent (grant_updated == false).
    group_v2_ingest_local_grant(
        &edge.store,
        &g7_2,
        &edge.id(),
        &edge.static_pub(),
        GroupV2GrantSender::GroupBound {
            sender_device_id: &root.id(),
            sender_is_routed_mesh: false,
        },
        now + 2,
    )
    .unwrap();
    // Notify raw root to send EpochBatch carrying idempotent g7_2; pool_edge7 must still sync pool_mesh7!
    send_batch_tx.notify_one();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        pool_edge7
            .send_to(&mesh.id(), None, b"blocked by idem batch")
            .await
            .is_err()
    );
    let _ = srv7.await;
    pool_edge7.close();
    pool_mesh7.close();

    // 2. Major 6: promote edge in store directly (bypassing pool_edge), then send 0x0E kind = 0x04 -> rejected GroupModeDenied.
    let pool_root = GroupPoolV2::open(
        root.store.clone(),
        Arc::clone(&root.identity),
        &gid,
        root.cfg(),
        None,
    )
    .unwrap();
    let pool_edge = GroupPoolV2::open(
        edge.store.clone(),
        Arc::clone(&edge.identity),
        &gid,
        edge.cfg(),
        None,
    )
    .unwrap();
    pool_root
        .serve(Box::new(root.listener.take().unwrap()))
        .unwrap();
    pool_edge.send_to(&root.id(), None, b"r1").await.unwrap();
    assert_eq!(
        wait_app_data(&pool_root, Duration::from_secs(3)).await.1,
        b"r1"
    );
    let m_prom = build_same_epoch_update(
        &m1,
        &[&root],
        2,
        1,
        rv,
        &gh,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh, GroupMemberMode::Mesh),
            (&edge, GroupMemberMode::Mesh),
        ],
        now + 3,
    );
    group_v2_ingest_manifest(
        &edge.store,
        &m_prom,
        &edge.id(),
        &edge.static_pub(),
        now + 3,
        None,
        None,
    )
    .unwrap();
    let g3 = build_grant(
        &m1,
        &[&root],
        &edge,
        GroupMemberMode::Spoke,
        [53; 16],
        now + 10,
        now + 9000,
    );
    pool_root.push_quorum_grant(&edge.id(), &g3).await.unwrap();
    let dl_audit = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut saw_denied = false;
    while tokio::time::Instant::now() < dl_audit {
        if let Some(GroupV2Event::Audit(aev)) =
            pool_edge.poll_event(Duration::from_millis(100)).await
            && aev.cap == "group.quorum_grant"
        {
            saw_denied = true;
            break;
        }
        if pool_edge.connected_peers().is_empty() {
            break;
        }
    }
    let stored_grant_nonce = edge
        .store
        .load_group_book()
        .unwrap()
        .local_grant_v2(&gid)
        .map(|g| g.nonce.clone());
    assert!(
        saw_denied || pool_edge.connected_peers().is_empty(),
        "promoted edge must reject 0x04 via handle_grant_bundle audit or transport GroupModeDenied close (peers={:?}, stored_grant={stored_grant_nonce:?})",
        pool_edge.connected_peers(),
    );
    assert_ne!(
        stored_grant_nonce.as_deref(),
        Some(g3.nonce.as_str()),
        "promoted edge must never persist incoming 0x04 grant"
    );

    pool_root.close();
    pool_edge.close();

    // 3. Major 4: offline cache promotion persists when authorize_peer races watcher.
    let r2 = Node::new(174).await;
    let off = Node::new(175).await;
    let (gh4, gid4, mm1) = build_genesis(
        &[(&r2, 1)],
        1,
        &[(&r2, GroupMemberMode::Root)],
        [0x84; 16],
        rv,
        2,
        now,
    );
    install_hub(&r2, &mm1, rv, now);
    let cache = Arc::new(Mutex::new(EdgePeerSecretCache::new()));
    let cached_sec = V2PeerSecrets::new([0xE1; 32], [0xE2; 32]);
    cache
        .lock()
        .unwrap()
        .insert(
            &gid4,
            &off.id(),
            off.static_pub(),
            GroupMemberMode::Spoke,
            cached_sec.clone(),
            &b64url_encode(&[99; 16]),
            now + 3600,
            now,
        )
        .unwrap();
    let pool_r2 = GroupPoolV2::open_with_edge_cache(
        r2.store.clone(),
        Arc::clone(&r2.identity),
        &gid4,
        r2.cfg(),
        None,
        cache,
    )
    .unwrap();
    let mm2 = build_same_epoch_update(
        &mm1,
        &[&r2],
        2,
        1,
        rv,
        &gh4,
        &[(&r2, GroupMemberMode::Root), (&off, GroupMemberMode::Mesh)],
        now + 1,
    );
    group_v2_ingest_manifest(
        &r2.store,
        &mm2,
        &r2.id(),
        &r2.static_pub(),
        now + 1,
        None,
        None,
    )
    .unwrap();
    // Immediately invoke authorize_peer (not watcher); migrated pairwise secret MUST persist.
    pool_r2
        .authorize_peer(&off.id(), &format!("group.recv:{gid4}"))
        .unwrap();
    assert_eq!(
        r2.store
            .load_group_book()
            .unwrap()
            .pairwise_secrets_v2(&gid4, &off.id()),
        Some(&cached_sec)
    );
    pool_r2.close();

    // 4. Major 8: expired manifest with empty caps closes live link even with unchanged store stamp.
    let mut r3 = Node::new(176).await;
    let e3 = Node::new(177).await;
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[0x85; 16]),
        threshold: 1,
        initial_roots: vec![GenesisRoot {
            device_id: r3.id(),
            signing_pub_hash: b64url_encode(&r3.identity.signing_key().signing_pub_hash()),
            votes: 1,
        }],
        recovery_commitment: None,
    };
    let gh5 = derive_genesis_hash(&anchor).unwrap();
    let gid5 = group_id_from_genesis_hash(&gh5);
    let ek5 = *derive_edge_bootstrap(&rv, &gh5, &gid5).unwrap();
    let mut rm = GroupMemberV2::new(
        r3.identity.static_key().public_bytes(),
        "r3",
        GroupMemberMode::Root,
        r3.identity.signing_key().public_key(),
        vec![r3.hint.clone()],
        Vec::new(),
    );
    let mut em = GroupMemberV2::new(
        e3.identity.static_key().public_bytes(),
        "e3",
        GroupMemberMode::Mesh,
        e3.identity.signing_key().public_key(),
        vec![e3.hint.clone()],
        Vec::new(),
    );
    if rm.device_id > em.device_id {
        std::mem::swap(&mut rm, &mut em);
    }
    let exp_now = now_secs();
    let exp_body = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid5.clone(),
        genesis_hash: b64url_encode(&gh5),
        name: "exp".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: rfc3339(exp_now),
        expires_at: rfc3339(exp_now + 2),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: r3.id(),
            votes: 1,
        }],
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(BTreeMap::from([(
            r3.id(),
            r3.identity.signing_key().public_key().to_b64url(),
        )])),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid5, &rv).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid5, &ek5).unwrap()),
        members: vec![rm, em],
        revoked_members: Vec::new(),
    };
    let exp_m = assemble_quorum_manifest(
        exp_body.clone(),
        vec![
            sign_manifest_share_deterministic(&exp_body, &r3.id(), r3.identity.signing_key())
                .unwrap(),
        ],
    )
    .unwrap();
    install_hub(&r3, &exp_m, rv, exp_now);
    install_hub(&e3, &exp_m, rv, exp_now);
    let pool_r3 = GroupPoolV2::open(
        r3.store.clone(),
        Arc::clone(&r3.identity),
        &gid5,
        r3.cfg(),
        None,
    )
    .unwrap();
    let pool_e3 = GroupPoolV2::open(
        e3.store.clone(),
        Arc::clone(&e3.identity),
        &gid5,
        e3.cfg(),
        None,
    )
    .unwrap();
    pool_r3
        .serve(Box::new(r3.listener.take().unwrap()))
        .unwrap();
    // Connect while unexpired (sync succeeds even with empty caps!).
    let _ = pool_e3.sync().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(pool_r3.connected_peers(), vec![e3.id()]);
    // Wait past expires_at (no store writes, stamp unchanged).
    tokio::time::sleep(Duration::from_millis(2600)).await;
    assert!(
        pool_r3
            .authorize_peer(&e3.id(), &format!("group.recv:{gid5}"))
            .is_err()
    );
    assert!(
        pool_r3.connected_peers().is_empty(),
        "expired manifest must sweep live links with unchanged stamp"
    );
    let mut tmp_l = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let tmp_addr = tmp_l.local_addr();
    let _dialed = tokio::net::TcpStream::connect(tmp_addr).await.unwrap();
    let inbound = tmp_l.accept().await.unwrap();
    let accept_err = pool_r3.accept(inbound).await.unwrap_err();
    assert!(matches!(
        accept_err,
        RuntimeError::Core(CoreError::GroupUnauthorized(_))
    ));
    // The listener may open for the time after a renewal; `accept` still admits no one.
    pool_r3.serve(Box::new(tmp_l)).unwrap();
    pool_r3.close();
    pool_e3.close();
}
