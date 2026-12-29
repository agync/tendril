//! Hermetic integration tests for groups v2 mesh orchestration, `GroupHub` routing,
//! fallback ordering, bootstrap commit cover, gossip/sync, and unbound admin push.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::error::{CoreError, RefusalReason};
use tendril_core::grants::{RevocationListUnsigned, sign_crl};
use tendril_core::group::V2GroupSecrets;
use tendril_core::group_v2::{
    EpochBatch, EpochBatchOutcome, GenesisAnchor, GenesisRoot, GroupBundleKind, GroupManifestV2,
    GroupManifestV2Unsigned, GroupMemberMode, GroupMemberV2, GroupRootV2, GroupSeqV2,
    QuorumRevocationList, QuorumRevocationListUnsigned, SIG_SCHEME_HYBRID_V1, assemble_quorum_crl,
    assemble_quorum_manifest, derive_edge_bootstrap, derive_genesis_hash,
    edge_bootstrap_hash_b64url, epoch_hash_from_signed_bytes, group_id_from_genesis_hash,
    manifest_v2_signed_bytes, rendezvous_key_hash_b64url, sign_manifest_share_deterministic,
    sign_quorum_crl_deterministic,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::v2::PaddingPolicy;
use tendril_runtime::{
    DirectDialer, DirectListener, GroupHub, GroupPoolConfig, GroupPoolV2, GroupV2Event,
    GroupV2FrameKind, InboundSession, PathDialer, PathListener, RuntimeError, SessionDriver,
    SessionEvent, StateStore, TendrilStreamConfig, V1GroupV2Init, V2GroupV2Init, V2ResponderState,
    V2SessionDriver, group_v2_ingest_manifest, group_v2_install_secrets,
    handle_session_group_v2_frame,
};

mod common;

use common::Authenticated;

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

    fn member(&self, mode: GroupMemberMode, gid: &str, caps: Vec<String>) -> GroupMemberV2 {
        let caps = if caps.is_empty() {
            vec![format!("group.recv:{gid}"), format!("group.send:{gid}")]
        } else {
            caps
        };
        GroupMemberV2::new(
            self.identity.static_key().public_bytes(),
            "node",
            mode,
            self.identity.signing_key().public_key(),
            vec![self.hint.clone()],
            caps,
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

fn pair_ordinary_floor1_with_v2_secrets(a: &Node, b: &Node, sec: V2PeerSecrets) {
    let apply = |host: &Node, peer: &Node| {
        host.store
            .update_roster(|r| {
                r.insert_pinned_host(
                    peer.id(),
                    "peer".into(),
                    peer.static_pub(),
                    Some(peer.identity.signing_key().public_key().clone()),
                    0,
                    vec![peer.hint.clone()],
                )?;
                r.add_rendezvous_alternate(&peer.id(), sec.clone())?;
                Ok(())
            })
            .unwrap();
        // Store v2_secrets while keeping min_wire_version == 1 via direct JSON edit.
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(host.store.dir().join("roster.json")).unwrap())
                .unwrap();
        let entry = &mut raw["entries"][peer.id()];
        entry["min_wire_version"] = serde_json::json!(1);
        entry["v2_secrets"] = serde_json::json!({
            "reconnect_secret": b64url_encode(sec.reconnect_secret()),
            "mailbox_secret": b64url_encode(sec.mailbox_secret()),
        });
        std::fs::write(
            host.store.dir().join("roster.json"),
            serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();
    };
    apply(a, b);
    apply(b, a);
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
        .map(|(n, mode)| n.member(*mode, &gid, Vec::new()))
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
        name: "mesh-v2".to_owned(),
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
    members: Vec<GroupMemberV2>,
    revoked_members: Vec<String>,
    now: u64,
) -> GroupManifestV2 {
    let mut members = members;
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut revoked_members = revoked_members;
    revoked_members.sort();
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
        recovery_commitment: prev.recovery_commitment.clone(),
        recovery: None,
        rendezvous_key_hash: rv_hash,
        edge_bootstrap_hash: edge_hash,
        members,
        revoked_members,
    };
    let shares = signers
        .iter()
        .map(|n| {
            sign_manifest_share_deterministic(&body, &n.id(), n.identity.signing_key()).unwrap()
        })
        .collect();
    assemble_quorum_manifest(body, shares).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn build_epoch_transition(
    prev_opening: &GroupManifestV2,
    new_roots: &[(&Node, u16)],
    new_threshold: u16,
    members: &[(&Node, GroupMemberMode)],
    signers: &[&Node],
    seq: u64,
    rv_seq: u64,
    rv_key: [u8; 32],
    gh: &[u8; 32],
    revoked_members: Vec<String>,
    now: u64,
) -> GroupManifestV2 {
    let prev_signed = manifest_v2_signed_bytes(&prev_opening.unsigned()).unwrap();
    let prev_epoch_hash = b64url_encode(&epoch_hash_from_signed_bytes(&prev_signed));
    let old_root_ids: BTreeSet<String> = prev_opening
        .roots
        .iter()
        .map(|r| r.device_id.clone())
        .collect();
    let mut manifest_roots: Vec<GroupRootV2> = new_roots
        .iter()
        .map(|(n, votes)| GroupRootV2 {
            device_id: n.id(),
            votes: *votes,
        })
        .collect();
    manifest_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let new_pubs: BTreeMap<String, String> = new_roots
        .iter()
        .filter(|(n, _)| !old_root_ids.contains(&n.id()))
        .map(|(n, _)| (n.id(), n.identity.signing_key().public_key().to_b64url()))
        .collect();
    let mut member_list: Vec<GroupMemberV2> = members
        .iter()
        .map(|(n, mode)| n.member(*mode, &prev_opening.group_id, Vec::new()))
        .collect();
    member_list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut revoked_members = revoked_members;
    revoked_members.sort();
    let edge_key = *derive_edge_bootstrap(&rv_key, gh, &prev_opening.group_id).unwrap();
    let body = GroupManifestV2Unsigned {
        v: 2,
        group_id: prev_opening.group_id.clone(),
        genesis_hash: prev_opening.genesis_hash.clone(),
        name: prev_opening.name.clone(),
        seq,
        root_epoch: prev_opening.root_epoch + 1,
        rv_seq,
        min_wire_version: prev_opening.min_wire_version,
        ts: rfc3339(now),
        expires_at: rfc3339(now + 86_400 * 30),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold: new_threshold,
        roots: manifest_roots,
        genesis: None,
        prev_epoch_hash: Some(prev_epoch_hash),
        root_signing_pubs: (!new_pubs.is_empty()).then_some(new_pubs),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(
            rendezvous_key_hash_b64url(&prev_opening.group_id, &rv_key).unwrap(),
        ),
        edge_bootstrap_hash: Some(
            edge_bootstrap_hash_b64url(&prev_opening.group_id, &edge_key).unwrap(),
        ),
        members: member_list,
        revoked_members,
    };
    let shares = signers
        .iter()
        .map(|n| {
            sign_manifest_share_deterministic(&body, &n.id(), n.identity.signing_key()).unwrap()
        })
        .collect();
    assemble_quorum_manifest(body, shares).unwrap()
}

fn build_crl(
    manifest: &GroupManifestV2,
    signers: &[&Node],
    seq: u64,
    revoked_devices: Vec<String>,
    now: u64,
) -> QuorumRevocationList {
    let mut revoked_devices = revoked_devices;
    revoked_devices.sort();
    let body = QuorumRevocationListUnsigned {
        v: 2,
        group_id: manifest.group_id.clone(),
        genesis_hash: manifest.genesis_hash.clone(),
        root_epoch: manifest.root_epoch,
        seq,
        revoked_devices,
        revoked_nonces: Vec::new(),
        ts: rfc3339(now),
    };
    let shares = signers
        .iter()
        .map(|n| sign_quorum_crl_deterministic(&body, &n.id(), n.identity.signing_key()).unwrap())
        .collect();
    assemble_quorum_crl(body, shares).unwrap()
}

fn install_m_and_rv(node: &Node, m: &GroupManifestV2, rv_key: [u8; 32], now: u64) {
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
        let sender = m.roots[0].device_id.clone();
        group_v2_install_secrets(
            &node.store,
            &m.group_id,
            &sender,
            &node.id(),
            &node.static_pub(),
            V2GroupSecrets::new(rv_key, m.seq),
            now,
        )
        .unwrap();
    }
}

fn spawn_hub_accept_loop(
    hub: Arc<GroupHub>,
    mut listener: impl PathListener + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let v2_state = V2ResponderState::new();
        while let Ok(stream) = listener.accept().await {
            let hub = Arc::clone(&hub);
            let v2_state = v2_state.clone();
            tokio::spawn(async move {
                let _ = hub.accept(stream, &v2_state, None, None).await;
            });
        }
    })
}

async fn wait_app_data(pool: &GroupPoolV2, wait: Duration) -> (String, Vec<u8>) {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !left.is_zero(),
            "timed out waiting for GroupV2Event::AppData"
        );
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
async fn two_of_three_mesh_hub_routing_and_silent_refusal() {
    let now = now_secs();
    let mut a = Node::new(1).await;
    let mut b = Node::new(2).await;
    let mut c = Node::new(3).await;
    let outsider = Node::new(4).await;
    let rv_key = [0x12u8; 32];

    let (_, gid, m1) = build_genesis(
        &[(&a, 1), (&b, 1), (&c, 1)],
        2,
        &[
            (&a, GroupMemberMode::Root),
            (&b, GroupMemberMode::Root),
            (&c, GroupMemberMode::Root),
        ],
        [0xAA; 16],
        rv_key,
        2,
        now,
    );
    for n in [&a, &b, &c] {
        install_m_and_rv(n, &m1, rv_key, now);
    }

    let hub_a = Arc::new(GroupHub::new(
        a.store.clone(),
        Arc::clone(&a.identity),
        a.cfg(),
        None,
    ));
    let hub_b = Arc::new(GroupHub::new(
        b.store.clone(),
        Arc::clone(&b.identity),
        b.cfg(),
        None,
    ));
    let hub_c = Arc::new(GroupHub::new(
        c.store.clone(),
        Arc::clone(&c.identity),
        c.cfg(),
        None,
    ));
    let pool_a = hub_a.sync_v2().unwrap().pop().unwrap();
    let pool_b = hub_b.sync_v2().unwrap().pop().unwrap();
    let pool_c = hub_c.sync_v2().unwrap().pop().unwrap();

    let la = spawn_hub_accept_loop(Arc::clone(&hub_a), a.listener.take().unwrap());
    let authenticated = Arc::new(AtomicUsize::new(0));
    let lb = spawn_hub_accept_loop(
        Arc::clone(&hub_b),
        Authenticated {
            inner: b.listener.take().unwrap(),
            count: Arc::clone(&authenticated),
        },
    );
    let lc = spawn_hub_accept_loop(Arc::clone(&hub_c), c.listener.take().unwrap());

    let report = pool_a.broadcast(None, b"hello mesh v2").await.unwrap();
    assert_eq!(report.delivered.len(), 2);
    assert_eq!(
        wait_app_data(&pool_b, Duration::from_secs(5)).await.1,
        b"hello mesh v2"
    );
    assert_eq!(
        wait_app_data(&pool_c, Duration::from_secs(5)).await.1,
        b"hello mesh v2"
    );

    assert_eq!(
        authenticated.load(Ordering::SeqCst),
        1,
        "the hub's group pool reports the accepted peer to its stream"
    );

    // Unknown groups_v2 fails closed on GroupHub without falling through to admit_ordinary.
    let sec = V2PeerSecrets::new([0x55; 32], [0x66; 32]);
    pair_ordinary(&a, &outsider, Some(sec.clone()));
    let stream = DirectDialer::new().dial(&a.addr.to_string()).await.unwrap();
    let mut r = Roster::new();
    r.insert_pinned_host(
        a.id(),
        "hub".into(),
        a.static_pub(),
        Some(a.identity.signing_key().public_key().clone()),
        0,
        vec![],
    )
    .unwrap();
    r.upgrade_peer_to_v2(&a.id(), sec.clone()).unwrap();
    let r_m = Mutex::new(r);
    let unknown_gid = format!("grp_{}", "ff".repeat(8));
    let mut out_drv = V2SessionDriver::connect_with_group_v2(
        stream,
        &outsider.identity,
        &a.id(),
        *sec.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &r_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: unknown_gid,
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            None,
        ),
        now,
    )
    .await
    .unwrap();
    // Hub closes the unknown groups_v2 session instead of treating it as ordinary.
    let closed = tokio::time::timeout(Duration::from_secs(3), out_drv.next_event_locked_now(&r_m))
        .await
        .unwrap();
    assert!(matches!(
        closed,
        Ok(None) | Ok(Some(SessionEvent::Closed { .. })) | Err(_)
    ));

    // Mixed GroupHub still emits msg2 sealed_refusal for a tombstoned ordinary Roster secret
    // (SessionHello.groups_v2 is not yet known at msg1; spec/groups-v2.md line 545).
    a.store
        .update_roster(|r| {
            r.revoke_peer_at(&outsider.id(), true, now)?;
            Ok(())
        })
        .unwrap();
    let stream = DirectDialer::new().dial(&a.addr.to_string()).await.unwrap();
    let err = V2SessionDriver::connect_with_group_v2(
        stream,
        &outsider.identity,
        &a.id(),
        *sec.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &r_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            None,
        ),
        now,
    )
    .await;
    let Err(err) = err else {
        panic!("tombstoned ordinary secret on mixed GroupHub must refuse at msg2");
    };
    assert!(
        matches!(
            err,
            RuntimeError::Core(CoreError::PeerRefused {
                reason: RefusalReason::Revoked
            })
        ),
        "expected msg2 PeerRefused(Revoked) on mixed GroupHub ordinary secret: {err:?}"
    );

    // Direct GroupPoolV2 listener never emits authenticated refusals even with a tombstone.
    let pool_l = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let pool_l_addr = pool_l.local_addr();
    pool_a.serve(Box::new(pool_l)).unwrap();
    let stream = DirectDialer::new()
        .dial(&pool_l_addr.to_string())
        .await
        .unwrap();
    let pool_err = V2SessionDriver::connect_with_group_v2(
        stream,
        &outsider.identity,
        &a.id(),
        *sec.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &r_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            None,
        ),
        now,
    )
    .await;
    let Err(pool_err) = pool_err else {
        panic!("GroupPoolV2 listener must silently refuse tombstoned ordinary secret");
    };
    assert!(
        pool_err.refusal().is_none(),
        "GroupPoolV2 listener must never emit authenticated refusal: {pool_err:?}"
    );

    hub_a.close();
    hub_b.close();
    hub_c.close();
    la.abort();
    lb.abort();
    lc.abort();
}

#[tokio::test]
async fn min_wire_version_1_allows_v1_and_v2_while_floor_2_refuses_v1() {
    let now = now_secs();
    let mut a = Node::new(11).await;
    let b = Node::new(12).await;
    let e = Node::new(15).await;
    pair_ordinary(&a, &e, Some(V2PeerSecrets::new([0x19; 32], [0x29; 32])));
    let (_, gid1, m1_v1) = build_genesis(
        &[(&a, 1)],
        1,
        &[
            (&a, GroupMemberMode::Root),
            (&b, GroupMemberMode::Mesh),
            (&e, GroupMemberMode::Mesh),
        ],
        [0x11; 16],
        [0x22; 32],
        1,
        now,
    );
    install_m_and_rv(&a, &m1_v1, [0; 32], now);
    install_m_and_rv(&b, &m1_v1, [0; 32], now);
    install_m_and_rv(&e, &m1_v1, [0; 32], now);

    let pool_a = GroupPoolV2::open(
        a.store.clone(),
        Arc::clone(&a.identity),
        &gid1,
        a.cfg(),
        None,
    )
    .unwrap();
    let pool_b = GroupPoolV2::open(
        b.store.clone(),
        Arc::clone(&b.identity),
        &gid1,
        b.cfg(),
        None,
    )
    .unwrap();
    let pool_e = GroupPoolV2::open(
        e.store.clone(),
        Arc::clone(&e.identity),
        &gid1,
        e.cfg(),
        None,
    )
    .unwrap();
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();

    // Wire v1 works on min_wire_version == 1.
    pool_b.send_to(&a.id(), None, b"v1 frame").await.unwrap();
    assert_eq!(
        wait_app_data(&pool_a, Duration::from_secs(5)).await.1,
        b"v1 frame"
    );

    // Wire v2 also works on min_wire_version == 1 when peer holds v2 secrets.
    pool_e
        .send_to(&a.id(), None, b"v2 on floor 1")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_a, Duration::from_secs(5)).await.1,
        b"v2 on floor 1"
    );
    pool_e.close();

    // min_wire_version == 2 refuses Wire v1 with GroupWireDowngrade.
    let c = Node::new(13).await;
    let d = Node::new(14).await;
    let rv2 = [0x33; 32];
    let (_, gid2, m1_v2) = build_genesis(
        &[(&c, 1)],
        1,
        &[(&c, GroupMemberMode::Root), (&d, GroupMemberMode::Mesh)],
        [0x44; 16],
        rv2,
        2,
        now,
    );
    install_m_and_rv(&c, &m1_v2, rv2, now);
    install_m_and_rv(&d, &m1_v2, rv2, now);
    let pool_c = GroupPoolV2::open(
        c.store.clone(),
        Arc::clone(&c.identity),
        &gid2,
        c.cfg(),
        None,
    )
    .unwrap();
    let stream = DirectDialer::new().dial(&c.addr.to_string()).await.unwrap();
    let err = pool_c.accept(stream).await;
    assert!(err.is_err());
    // Feed a genuine Wire v1 preamble to verify explicit GroupWireDowngrade error.
    let mut l2 = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let l2_addr = l2.local_addr();
    let pool_c_acc = pool_c.clone();
    let acc_task = tokio::spawn(async move {
        let s = l2.accept().await.unwrap();
        pool_c_acc.accept(s).await
    });
    let mut r_d = Roster::new();
    r_d.insert_pinned_host(
        c.id(),
        "c".into(),
        c.static_pub(),
        Some(c.identity.signing_key().public_key().clone()),
        0,
        vec![],
    )
    .unwrap();
    let r_d_m = Mutex::new(r_d);
    let d_stream = DirectDialer::new()
        .dial(&l2_addr.to_string())
        .await
        .unwrap();
    let _ = SessionDriver::connect_with_group_v2(
        d_stream,
        &d.identity,
        &c.id(),
        &r_d_m,
        V1GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid2,
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            None,
        ),
        now,
    )
    .await;
    let res = acc_task.await.unwrap();
    assert!(matches!(
        res,
        Err(RuntimeError::Core(CoreError::GroupWireDowngrade {
            current: 2,
            got: 1
        }))
    ));

    pool_a.close();
    pool_b.close();
    pool_c.close();
}

#[tokio::test]
async fn ordered_fallback_preserves_roster_secrets_and_upgrades_floor_post_commit() {
    let now = now_secs();
    let mut a = Node::new(21).await;
    let b = Node::new(22).await;
    let orig_secrets = V2PeerSecrets::new([0xA1; 32], [0xB2; 32]);
    pair_ordinary_floor1_with_v2_secrets(&a, &b, orig_secrets.clone());

    let rv = [0xC3; 32];
    let (_, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&b, GroupMemberMode::Mesh)],
        [0x55; 16],
        rv,
        2,
        now,
    );
    // Intentionally install only the manifest on both (no 0x0B) so dial falls back to Roster!
    for n in [&a, &b] {
        tendril_runtime::group_v2_register_pinned_genesis(
            &n.store,
            tendril_core::crypto::b64url_decode_array::<32>(&m1.genesis_hash).unwrap(),
            None,
        )
        .unwrap();
    }
    group_v2_ingest_manifest(&a.store, &m1, &a.id(), &a.static_pub(), now, None, None).unwrap();
    group_v2_ingest_manifest(&b.store, &m1, &b.id(), &b.static_pub(), now, None, None).unwrap();

    let hub_a = Arc::new(GroupHub::new(
        a.store.clone(),
        Arc::clone(&a.identity),
        a.cfg(),
        None,
    ));
    let pool_a = hub_a.sync_v2().unwrap().pop().unwrap();
    let pool_b = GroupPoolV2::open(
        b.store.clone(),
        Arc::clone(&b.identity),
        &gid,
        b.cfg(),
        None,
    )
    .unwrap();

    let la = spawn_hub_accept_loop(Arc::clone(&hub_a), a.listener.take().unwrap());

    // An uncommitted Roster-fallback dial dropped before commit MUST leave min_wire_version == 1.
    {
        let r_tmp = Mutex::new(b.store.load_roster().unwrap());
        let s_tmp = DirectDialer::new().dial(&a.addr.to_string()).await.unwrap();
        let drv_tmp = V2SessionDriver::connect_with_group_v2(
            s_tmp,
            &b.identity,
            &a.id(),
            *orig_secrets.reconnect_secret(),
            PaddingPolicy::v2_default(),
            &r_tmp,
            V2GroupV2Init::group(
                GroupSeqV2 {
                    group_id: gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                None,
            ),
            now,
        )
        .await
        .unwrap();
        drop(drv_tmp);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            a.store
                .load_roster()
                .unwrap()
                .get(&b.id())
                .unwrap()
                .min_wire_version,
            1
        );
    }

    pool_b
        .send_to(&a.id(), None, b"via roster fallback")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_a, Duration::from_secs(5)).await.1,
        b"via roster fallback"
    );

    // Allow post-commit Roster floor update to finish.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let ra = a.store.load_roster().unwrap();
    let rb = b.store.load_roster().unwrap();
    let ea = ra.get(&b.id()).unwrap();
    let eb = rb.get(&a.id()).unwrap();
    assert_eq!(ea.v2_secrets.as_ref(), Some(&orig_secrets));
    assert_eq!(eb.v2_secrets.as_ref(), Some(&orig_secrets));
    assert_eq!(ea.min_wire_version, 2);
    assert_eq!(eb.min_wire_version, 2);

    let ba = a.store.load_group_book().unwrap();
    let bb = b.store.load_group_book().unwrap();
    assert!(ba.pairwise_secrets_v2(&gid, &b.id()).is_some());
    assert!(bb.pairwise_secrets_v2(&gid, &a.id()).is_some());

    hub_a.close();
    pool_b.close();
    la.abort();
}

#[tokio::test]
async fn initiator_commit_cover_unblocks_observer_and_post_commit_push() {
    let now = now_secs();
    let mut a = Node::new(31).await;
    let obs = Node::new(32).await;
    let rv = [0xD4; 32];
    let (_, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[
            (&a, GroupMemberMode::Root),
            (&obs, GroupMemberMode::Observer),
        ],
        [0x66; 16],
        rv,
        2,
        now,
    );
    install_m_and_rv(&a, &m1, rv, now);
    tendril_runtime::group_v2_register_pinned_genesis(
        &obs.store,
        tendril_core::crypto::b64url_decode_array::<32>(&m1.genesis_hash).unwrap(),
        None,
    )
    .unwrap();
    group_v2_ingest_manifest(
        &obs.store,
        &m1,
        &obs.id(),
        &obs.static_pub(),
        now,
        None,
        None,
    )
    .unwrap();
    let edge_key = *derive_edge_bootstrap(
        &rv,
        &derive_genesis_hash(&m1.genesis.clone().unwrap()).unwrap(),
        &gid,
    )
    .unwrap();
    tendril_runtime::group_v2_install_edge_secrets(
        &obs.store,
        &gid,
        &a.id(),
        &obs.id(),
        &obs.static_pub(),
        tendril_core::group_v2::V2EdgeSecrets::new(edge_key, 1),
        now,
    )
    .unwrap();

    // Advance root manifest to seq = 2 so responder pushes manifest seq = 2 post-commit.
    let m2 = build_same_epoch_update(
        &m1,
        &[&a],
        2,
        1,
        rv,
        &derive_genesis_hash(&m1.genesis.clone().unwrap()).unwrap(),
        m1.members.clone(),
        Vec::new(),
        now + 1,
    );
    install_m_and_rv(&a, &m2, rv, now + 1);

    let pool_a = GroupPoolV2::open(
        a.store.clone(),
        Arc::clone(&a.identity),
        &gid,
        a.cfg(),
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
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();

    // Observer triggers dial via sync? No, observer sends no app data; dial directly via connect path
    // by sending a dummy authorized check or calling a direct handshake with send_commit_cover.
    let mut r = Roster::new();
    r.insert_pinned_host(
        a.id(),
        "root".into(),
        a.static_pub(),
        Some(a.identity.signing_key().public_key().clone()),
        0,
        vec![],
    )
    .unwrap();
    let r_m = Mutex::new(r);
    let stream = DirectDialer::new().dial(&a.addr.to_string()).await.unwrap();
    let mut obs_drv = V2SessionDriver::connect_with_group_v2(
        stream,
        &obs.identity,
        &a.id(),
        edge_key,
        PaddingPolicy::v2_default(),
        &r_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            None,
        ),
        now + 1,
    )
    .await
    .unwrap();
    obs_drv.set_group_session_binding(
        Some(gid.clone()),
        Some(GroupMemberMode::Observer),
        Some(GroupMemberMode::Root),
    );
    // Before commit frame arrives, responder MUST NOT push 0x0E manifest seq = 2.
    let pre = tokio::time::timeout(
        Duration::from_millis(250),
        obs_drv.next_event_locked_now(&r_m),
    )
    .await;
    assert!(
        pre.is_err(),
        "responder must withhold pushes before commit frame"
    );

    // Emit authenticated 0x08 PADDING commit frame (no 0x01 DATA!).
    obs_drv.send_commit_cover().await.unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(5), obs_drv.next_event_locked_now(&r_m))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(ev, SessionEvent::GroupBundleReceived(_)));

    pool_a.close();
    pool_obs.close();
}

#[tokio::test]
async fn sync_summary_multipage_epoch_batch_stale_crl_and_checkpoint_non_serving() {
    let now = now_secs();
    let mut a = Node::new(41).await;
    let mut b = Node::new(42).await;
    let rv1 = [0x11; 32];
    let rv2 = [0x22; 32];
    let rv3 = [0x33; 32];

    let (gh, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&b, GroupMemberMode::Mesh)],
        [0x77; 16],
        rv1,
        2,
        now,
    );
    // Build 19-epoch chain (m1..=m19) so openings (m2..=m18, 17 items) span 2 EpochBatch pages.
    let mut manifests = vec![m1.clone()];
    for ep in 2..=19u64 {
        let prev = manifests.last().unwrap();
        let rv_ep = [ep as u8; 32];
        let next = build_epoch_transition(
            prev,
            &[(&a, 1)],
            1,
            &[(&a, GroupMemberMode::Root), (&b, GroupMemberMode::Mesh)],
            &[&a],
            ep,
            ep,
            rv_ep,
            &gh,
            Vec::new(),
            now + ep,
        );
        manifests.push(next);
    }
    let m2 = manifests[1].clone();
    let m3 = manifests[2].clone();
    let crl_e2 = build_crl(&m2, &[&a], 1, Vec::new(), now + 2);

    // Node A has full history (m1..=m19) and carried-over stale crl_e2.
    install_m_and_rv(&a, &m1, rv1, now);
    install_m_and_rv(&a, &m2, [2; 32], now + 2);
    tendril_runtime::group_v2_ingest_crl(&a.store, &crl_e2, &a.id(), now + 2).unwrap();
    for (idx, m) in manifests.iter().enumerate().skip(2) {
        let ep = (idx + 1) as u64;
        install_m_and_rv(&a, m, [ep as u8; 32], now + ep);
    }
    assert!(
        a.store
            .load_group_book()
            .unwrap()
            .gossipable_crl_v2(&gid)
            .is_none()
    );
    assert_eq!(
        a.store
            .load_group_book()
            .unwrap()
            .serve_epoch_openings_since(&gid, 1)
            .len(),
        18
    );

    // Node B starts at m1, receives 2-page EpochBatch catch-up from A (responder).
    install_m_and_rv(&b, &m1, rv1, now);
    pair_ordinary(&a, &b, Some(V2PeerSecrets::new([0x71; 32], [0x72; 32])));

    let hub_a = Arc::new(GroupHub::new(
        a.store.clone(),
        Arc::clone(&a.identity),
        a.cfg(),
        None,
    ));
    let hub_b = Arc::new(GroupHub::new(
        b.store.clone(),
        Arc::clone(&b.identity),
        b.cfg(),
        None,
    ));
    let pool_a = hub_a.sync_v2().unwrap().pop().unwrap();
    let pool_b = hub_b.sync_v2().unwrap().pop().unwrap();
    let la = spawn_hub_accept_loop(Arc::clone(&hub_a), a.listener.take().unwrap());
    let lb = spawn_hub_accept_loop(Arc::clone(&hub_b), b.listener.take().unwrap());

    // B dials A at epoch 1; A (responder) sends 2-page EpochBatch advancing B to epoch 19, NOT stale crl_e2.
    pool_b.send_to(&a.id(), None, b"catchup").await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if pool_b.manifest_v2().unwrap().root_epoch == 19 {
            break;
        }
        while let Some(ev) = pool_b.poll_event(Duration::from_millis(20)).await {
            if let GroupV2Event::Audit(aev) = ev {
                panic!("unexpected audit on B: {aev:?}");
            }
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "B did not catch up to epoch 19 (at epoch {})",
                pool_b.manifest_v2().unwrap().root_epoch
            );
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        b.store
            .load_group_book()
            .unwrap()
            .active_crl_v2(&gid)
            .is_none()
    );

    // GroupSyncSummary (kind = 0x05) reverse direction: responder behind initiator triggers catch-up.
    let mut d = Node::new(44).await;
    let (gh2, gid2, n1) = build_genesis(
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&d, GroupMemberMode::Mesh)],
        [0x78; 16],
        rv2,
        2,
        now,
    );
    let n2 = build_epoch_transition(
        &n1,
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&d, GroupMemberMode::Mesh)],
        &[&a],
        2,
        2,
        rv3,
        &gh2,
        Vec::new(),
        now + 1,
    );
    install_m_and_rv(&a, &n1, rv2, now);
    install_m_and_rv(&a, &n2, rv3, now + 1);
    install_m_and_rv(&d, &n1, rv2, now);
    pair_ordinary(&a, &d, Some(V2PeerSecrets::new([0x73; 32], [0x74; 32])));
    let pool_a2 = GroupPoolV2::open(
        a.store.clone(),
        Arc::clone(&a.identity),
        &gid2,
        a.cfg(),
        None,
    )
    .unwrap();
    let pool_d2 = GroupPoolV2::open(
        d.store.clone(),
        Arc::clone(&d.identity),
        &gid2,
        d.cfg(),
        None,
    )
    .unwrap();
    pool_d2.serve(Box::new(d.listener.take().unwrap())).unwrap();
    pool_a2
        .send_to(&d.id(), None, b"initiator ahead")
        .await
        .unwrap();
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if pool_d2.manifest_v2().unwrap().root_epoch == 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "D did not catch up via GroupSyncSummary"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    pool_a2.close();
    pool_d2.close();

    // Now test checkpoint-seeded fresh store for B never serves M_cp (epoch 2) to peer_epoch = 1.
    let c_dir = tempfile::tempdir().unwrap();
    let c_store = StateStore::open_or_create(c_dir.path()).unwrap();
    let m2_signed = manifest_v2_signed_bytes(&m2.unsigned()).unwrap();
    let m2_hash = epoch_hash_from_signed_bytes(&m2_signed);
    tendril_runtime::group_v2_register_pinned_genesis(&c_store, gh, Some((2, m2_hash))).unwrap();
    let cp_batch = EpochBatch {
        v: 2,
        group_id: gid.clone(),
        epoch_manifests: vec![m2.clone()],
        checkpoint_signing_pubs: Some(BTreeMap::from([(
            a.id(),
            a.identity.signing_key().public_key().to_b64url(),
        )])),
        tip: Some(m3.clone()),
        quorum_grant: None,
    };
    let res = tendril_runtime::group_v2_ingest_epoch_batch(
        &c_store,
        1,
        &cp_batch,
        &b.id(),
        &b.static_pub(),
        now + 2,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(matches!(res, EpochBatchOutcome::Committed(_)));
    assert!(
        c_store
            .load_group_book()
            .unwrap()
            .serve_epoch_openings_since(&gid, 1)
            .is_empty()
    );

    // Live GroupPoolV2 on checkpoint-seeded store must NOT serve M_cp (epoch 2) to peer_epoch = 1.
    let mut cp_listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let cp_addr = cp_listener.local_addr();
    let cp_pool_init = tendril_runtime::group_v2_install_secrets(
        &c_store,
        &gid,
        &a.id(),
        &b.id(),
        &b.static_pub(),
        V2GroupSecrets::new([3u8; 32], 3),
        now + 2,
    );
    cp_pool_init.unwrap();
    let pool_cp = GroupPoolV2::open(
        c_store.clone(),
        Arc::clone(&b.identity),
        &gid,
        b.cfg(),
        None,
    )
    .unwrap();
    let pool_cp_acc = pool_cp.clone();
    let cp_acc = tokio::spawn(async move {
        let s = cp_listener.accept().await.unwrap();
        pool_cp_acc.accept(s).await
    });
    let mut cp_r = Roster::new();
    cp_r.insert_pinned_host(
        b.id(),
        "b".into(),
        b.static_pub(),
        Some(b.identity.signing_key().public_key().clone()),
        0,
        vec![],
    )
    .unwrap();
    let cp_r_m = Mutex::new(cp_r);
    let rv3_key = [3u8; 32];
    let pair_cp = tendril_core::group::derive_pair_bootstrap(&rv3_key, 3, &a.id(), &b.id());
    let s_cp = DirectDialer::new()
        .dial(&cp_addr.to_string())
        .await
        .unwrap();
    let mut drv_cp = V2SessionDriver::connect_with_group_v2(
        s_cp,
        &a.identity,
        &b.id(),
        *pair_cp,
        PaddingPolicy::v2_default(),
        &cp_r_m,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            None,
        ),
        now + 2,
    )
    .await
    .unwrap();
    drv_cp.send_commit_cover().await.unwrap();
    let _ = cp_acc.await.unwrap();
    let cp_ev = tokio::time::timeout(
        Duration::from_millis(300),
        drv_cp.next_event_locked_now(&cp_r_m),
    )
    .await;
    if let Ok(Ok(Some(SessionEvent::GroupBundleReceived(art)))) = cp_ev {
        assert!(
            !matches!(
                art.as_ref(),
                tendril_core::group_v2::GroupBundleArtifact::EpochBatch(_)
            ),
            "checkpoint-seeded pool must not serve M_cp EpochBatch to peer_epoch = 1"
        );
    }
    pool_cp.close();

    hub_a.close();
    hub_b.close();
    let _ = (pool_a, pool_b);
    la.abort();
    lb.abort();
}

#[tokio::test]
async fn concurrent_mutual_sibling_dial_tie_break() {
    let now = now_secs();
    let mut a = Node::new(51).await;
    let mut b = Node::new(52).await;
    let rv = [0x81; 32];
    let (_, gid, m1) = build_genesis(
        &[(&a, 1), (&b, 1)],
        2,
        &[(&a, GroupMemberMode::Root), (&b, GroupMemberMode::Root)],
        [0x88; 16],
        rv,
        2,
        now,
    );
    install_m_and_rv(&a, &m1, rv, now);
    install_m_and_rv(&b, &m1, rv, now);

    let pool_a = GroupPoolV2::open(
        a.store.clone(),
        Arc::clone(&a.identity),
        &gid,
        a.cfg(),
        None,
    )
    .unwrap();
    let pool_b = GroupPoolV2::open(
        b.store.clone(),
        Arc::clone(&b.identity),
        &gid,
        b.cfg(),
        None,
    )
    .unwrap();
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();
    pool_b.serve(Box::new(b.listener.take().unwrap())).unwrap();

    let bid = b.id();
    let aid = a.id();
    let (r1, r2) = tokio::join!(
        pool_a.send_to(&bid, None, b"from a"),
        pool_b.send_to(&aid, None, b"from b"),
    );
    assert!(r1.is_ok() || r2.is_ok());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(pool_a.connected_peers(), vec![b.id()]);
    assert_eq!(pool_b.connected_peers(), vec![a.id()]);

    let pw_a = a
        .store
        .load_group_book()
        .unwrap()
        .pairwise_secrets_v2(&gid, &b.id())
        .cloned();
    let pw_b = b
        .store
        .load_group_book()
        .unwrap()
        .pairwise_secrets_v2(&gid, &a.id())
        .cloned();
    assert!(pw_a.is_some());
    assert_eq!(
        pw_a, pw_b,
        "surviving tie-break link must persist identical pairwise secrets on both ends"
    );

    pool_a.close();
    pool_b.close();
}

#[tokio::test]
async fn demotion_revocation_and_rekey_sweep() {
    let now = now_secs();
    let mut a = Node::new(61).await;
    let b = Node::new(62).await;
    let rv1 = [0x91; 32];
    let rv2 = [0x92; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&b, GroupMemberMode::Mesh)],
        [0x99; 16],
        rv1,
        2,
        now,
    );
    install_m_and_rv(&a, &m1, rv1, now);
    install_m_and_rv(&b, &m1, rv1, now);

    let pool_a = GroupPoolV2::open(
        a.store.clone(),
        Arc::clone(&a.identity),
        &gid,
        a.cfg(),
        None,
    )
    .unwrap();
    let pool_b = GroupPoolV2::open(
        b.store.clone(),
        Arc::clone(&b.identity),
        &gid,
        b.cfg(),
        None,
    )
    .unwrap();
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();

    pool_b
        .send_to(&a.id(), None, b"before revoke")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_a, Duration::from_secs(5)).await.1,
        b"before revoke"
    );

    // Rotate rv_seq and revoke B.
    let m2 = build_same_epoch_update(
        &m1,
        &[&a],
        2,
        2,
        rv2,
        &gh,
        vec![a.member(GroupMemberMode::Root, &gid, Vec::new())],
        vec![b.id()],
        now + 1,
    );
    pool_a.ingest_manifest_v2(&m2).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(pool_a.connected_peers().is_empty());
    assert!(
        pool_a
            .send_to(&b.id(), None, b"after revoke")
            .await
            .is_err()
    );

    pool_a.close();
    pool_b.close();
}

#[tokio::test]
async fn unbound_ordinary_group_v2_admin_push_via_handle_session_group_v2_frame() {
    let now = now_secs();
    let a = Node::new(71).await;
    let mut b = Node::new(72).await;
    let sec = V2PeerSecrets::new([0xE1; 32], [0xE2; 32]);
    pair_ordinary(&a, &b, Some(sec.clone()));

    let rv = [0xF1; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&b, GroupMemberMode::Observer)],
        [0xAB; 16],
        rv,
        2,
        now,
    );
    install_m_and_rv(&a, &m1, rv, now);

    let hub_b = Arc::new(GroupHub::new(
        b.store.clone(),
        Arc::clone(&b.identity),
        b.cfg(),
        None,
    ));
    let v2_state = V2ResponderState::new();
    let mut listener = b.listener.take().unwrap();
    let acc = tokio::spawn(async move {
        let s = listener.accept().await.unwrap();
        hub_b.accept(s, &v2_state, None, None).await.unwrap()
    });

    let stream = DirectDialer::new().dial(&b.addr.to_string()).await.unwrap();
    let mut r_a = Roster::new();
    r_a.insert_pinned_host(
        b.id(),
        "b".into(),
        b.static_pub(),
        Some(b.identity.signing_key().public_key().clone()),
        0,
        vec![],
    )
    .unwrap();
    r_a.upgrade_peer_to_v2(&b.id(), sec.clone()).unwrap();
    let r_a_m = Mutex::new(r_a);
    let mut init = V2SessionDriver::connect_with_group_v2(
        stream,
        &a.identity,
        &b.id(),
        *sec.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &r_a_m,
        V2GroupV2Init::opt_in(),
        now,
    )
    .await
    .unwrap();

    let InboundSession::OrdinaryV2 { mut session } = acc.await.unwrap() else {
        panic!("expected OrdinaryV2 session for unbound group_v2 opt-in");
    };
    assert_eq!(session.peer_group_v2(), Some(true));
    assert!(session.peer_groups_v2().is_none());

    init.send_group_bundle_authorized(
        GroupBundleKind::ManifestV2,
        &m1.to_wire_bytes().unwrap(),
        || Ok(()),
    )
    .await
    .unwrap();
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    let edge_frame =
        tendril_core::group_v2::GroupEdgeBootstrapFrame::new(&gid, 1, edge_key).unwrap();
    init.send_group_edge_bootstrap_authorized(&edge_frame, || Ok(()))
        .await
        .unwrap();

    let r_b_m = Mutex::new(b.store.load_roster().unwrap());
    let ev1 = session
        .next_event_locked_now(&r_b_m)
        .await
        .unwrap()
        .unwrap();
    let out1 =
        handle_session_group_v2_frame(&b.store, &b.id(), &b.static_pub(), &a.id(), &ev1).unwrap();
    assert_eq!(out1.kind, GroupV2FrameKind::ManifestV2);
    assert!(out1.ingested, "manifest push failed: {:?}", out1.error);

    let ev2 = session
        .next_event_locked_now(&r_b_m)
        .await
        .unwrap()
        .unwrap();
    let out2 =
        handle_session_group_v2_frame(&b.store, &b.id(), &b.static_pub(), &a.id(), &ev2).unwrap();
    assert_eq!(out2.kind, GroupV2FrameKind::EdgeBootstrap);
    assert!(
        out2.ingested,
        "edge bootstrap push failed: {:?}",
        out2.error
    );
    assert!(
        b.store
            .load_group_book()
            .unwrap()
            .edge_secrets_v2(&gid)
            .is_some()
    );

    // Unbound session rejects GroupSyncSummary (kind = 0x05) on both TX and RX without closing.
    let summary = tendril_core::group_v2::GroupSyncSummary {
        v: 2,
        group_id: gid.clone(),
        root_epoch: 1,
        seq: 1,
        crl_epoch: None,
        crl_seq: None,
    };
    let tx_err = init
        .send_group_bundle_authorized(
            GroupBundleKind::GroupSyncSummary,
            &summary.to_wire_bytes().unwrap(),
            || Ok(()),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        tx_err,
        RuntimeError::Core(CoreError::GroupModeDenied(_))
    ));
    let syn_ev = SessionEvent::GroupBundleReceived(Box::new(
        tendril_core::group_v2::GroupBundleArtifact::GroupSyncSummary(summary),
    ));
    let out_sum =
        handle_session_group_v2_frame(&b.store, &b.id(), &b.static_pub(), &a.id(), &syn_ev)
            .unwrap();
    assert_eq!(out_sum.kind, GroupV2FrameKind::GroupSyncSummary);
    assert!(!out_sum.ingested);

    // Unbound session remains open and still accepts ordinary app data.
    init.send_data(b"still open").await.unwrap();
    let ev3 = session
        .next_event_locked_now(&r_b_m)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev3, SessionEvent::AppData(ref d) if d == b"still open"));
}

#[tokio::test]
async fn non_revoking_demotion_and_rekey_sweep() {
    let now = now_secs();
    let a = Node::new(81).await;
    let mut b = Node::new(82).await;
    let c = Node::new(83).await;
    let rv = [0xA5; 32];

    // 1. Non-revoking demotion Mesh -> Spoke closes unrouted Mesh link without revoking C.
    let (gh, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[
            (&a, GroupMemberMode::Root),
            (&b, GroupMemberMode::Mesh),
            (&c, GroupMemberMode::Mesh),
        ],
        [0xA6; 16],
        rv,
        2,
        now,
    );
    install_m_and_rv(&a, &m1, rv, now);
    install_m_and_rv(&b, &m1, rv, now);
    install_m_and_rv(&c, &m1, rv, now);

    let pool_b = GroupPoolV2::open(
        b.store.clone(),
        Arc::clone(&b.identity),
        &gid,
        b.cfg(),
        None,
    )
    .unwrap();
    let pool_c = GroupPoolV2::open(
        c.store.clone(),
        Arc::clone(&c.identity),
        &gid,
        c.cfg(),
        None,
    )
    .unwrap();
    pool_b.serve(Box::new(b.listener.take().unwrap())).unwrap();

    pool_c
        .send_to(&b.id(), None, b"mesh link up")
        .await
        .unwrap();
    assert_eq!(
        wait_app_data(&pool_b, Duration::from_secs(5)).await.1,
        b"mesh link up"
    );
    assert_eq!(pool_b.connected_peers(), vec![c.id()]);

    let rv2 = [0xA9; 32];
    let m2_demote = build_same_epoch_update(
        &m1,
        &[&a],
        2,
        2,
        rv2,
        &gh,
        vec![
            a.member(GroupMemberMode::Root, &gid, Vec::new()),
            b.member(GroupMemberMode::Mesh, &gid, Vec::new()),
            c.member(GroupMemberMode::Spoke, &gid, Vec::new()),
        ],
        Vec::new(),
        now + 1,
    );
    pool_b.ingest_manifest_v2(&m2_demote).await.unwrap();
    assert!(
        pool_b.connected_peers().is_empty(),
        "unrouted mesh must drop demoted Spoke without revocation"
    );
    pool_b.close();
    pool_c.close();

    // 2. 0x04 REKEY sweep closes a min_wire_version == 1 QuorumGrant session whose Roster entry is revoked.
    let mut root_v1 = Node::new(84).await;
    let edge_v1 = Node::new(85).await;
    let sec = V2PeerSecrets::new([0xB5; 32], [0xB6; 32]);
    pair_ordinary(&root_v1, &edge_v1, Some(sec.clone()));
    let (_, gid_v1, mv1) = build_genesis(
        &[(&root_v1, 1)],
        1,
        &[(&root_v1, GroupMemberMode::Root)],
        [0xA7; 16],
        [0; 32],
        1,
        now,
    );
    install_m_and_rv(&root_v1, &mv1, [0; 32], now);
    let g_body = tendril_core::group_v2::QuorumGrantUnsigned {
        v: 2,
        group_id: gid_v1.clone(),
        genesis_hash: mv1.genesis_hash.clone(),
        root_epoch: 1,
        subject: edge_v1.id(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(&edge_v1.static_pub()),
        caps: vec![
            format!("group.recv:{gid_v1}"),
            format!("group.send:{gid_v1}"),
        ],
        not_before: rfc3339(now),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&[77; 16]),
    };
    let g_sh = tendril_core::group_v2::sign_quorum_grant_deterministic(
        &g_body,
        &root_v1.id(),
        root_v1.identity.signing_key(),
    )
    .unwrap();
    let grant = tendril_core::group_v2::assemble_quorum_grant(g_body, vec![g_sh]).unwrap();
    let pool_r1 = GroupPoolV2::open(
        root_v1.store.clone(),
        Arc::clone(&root_v1.identity),
        &gid_v1,
        root_v1.cfg(),
        None,
    )
    .unwrap();
    pool_r1
        .serve(Box::new(root_v1.listener.take().unwrap()))
        .unwrap();
    let r_e = Mutex::new(edge_v1.store.load_roster().unwrap());
    let s = DirectDialer::new()
        .dial(&root_v1.addr.to_string())
        .await
        .unwrap();
    let mut drv = V2SessionDriver::connect_with_group_v2(
        s,
        &edge_v1.identity,
        &root_v1.id(),
        *sec.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &r_e,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid_v1.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            Some(grant),
        ),
        now,
    )
    .await
    .unwrap();
    drv.send_commit_cover().await.unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while pool_r1.connected_peers() != vec![edge_v1.id()] {
        assert!(tokio::time::Instant::now() < dl, "edge_v1 did not connect");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    root_v1
        .store
        .update_roster(|r| {
            r.revoke_peer_at(&edge_v1.id(), true, now)?;
            Ok(())
        })
        .unwrap();
    drv.send_rekey().await.unwrap();
    let dl2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while !pool_r1.connected_peers().is_empty() {
        assert!(
            tokio::time::Instant::now() < dl2,
            "REKEY sweep did not close Roster-revoked v1 grant peer"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    pool_r1.close();
}

#[tokio::test]
async fn per_peer_uncommitted_bootstrap_commit_cap() {
    let now = now_secs();
    let mut root = Node::new(91).await;
    let edge = Node::new(92).await;
    let rv = [0xC5; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[(&root, GroupMemberMode::Root)],
        [0xC6; 16],
        rv,
        2,
        now,
    );
    let edge_key = *derive_edge_bootstrap(&rv, &gh, &gid).unwrap();
    install_m_and_rv(&root, &m1, rv, now);
    let g_body = tendril_core::group_v2::QuorumGrantUnsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: m1.genesis_hash.clone(),
        root_epoch: 1,
        subject: edge.id(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(&edge.static_pub()),
        caps: vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        not_before: rfc3339(now),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&[88; 16]),
    };
    let g_sh = tendril_core::group_v2::sign_quorum_grant_deterministic(
        &g_body,
        &root.id(),
        root.identity.signing_key(),
    )
    .unwrap();
    let grant = tendril_core::group_v2::assemble_quorum_grant(g_body, vec![g_sh]).unwrap();
    let pool_root = GroupPoolV2::open(
        root.store.clone(),
        Arc::clone(&root.identity),
        &gid,
        root.cfg(),
        None,
    )
    .unwrap();
    let mut listener = root.listener.take().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok(s) = listener.accept().await {
            let p = pool_root.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(p.accept(s).await);
            });
        }
    });
    let mut r_e = Roster::new();
    r_e.insert_pinned_host(
        root.id(),
        "root".into(),
        root.static_pub(),
        Some(root.identity.signing_key().public_key().clone()),
        0,
        vec![],
    )
    .unwrap();
    let r_e_m = Mutex::new(r_e);
    let mut held = Vec::new();
    for _ in 0..3 {
        let s = DirectDialer::new()
            .dial(&root.addr.to_string())
            .await
            .unwrap();
        let drv = V2SessionDriver::connect_with_group_v2(
            s,
            &edge.identity,
            &root.id(),
            edge_key,
            PaddingPolicy::v2_default(),
            &r_e_m,
            V2GroupV2Init::group(
                GroupSeqV2 {
                    group_id: gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                Some(grant.clone()),
            ),
            now,
        )
        .await
        .unwrap();
        held.push(drv);
    }
    let third = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match rx.recv().await.unwrap() {
                // A stray connection on the loopback listener sends no preamble and is skipped.
                Err(RuntimeError::Core(CoreError::BadPreambleMagic)) => {}
                accepted => break accepted,
            }
        }
    })
    .await
    .expect("3rd uncommitted bootstrap session must be rejected immediately");
    assert!(matches!(third, Err(RuntimeError::RateLimited(_))));
    drop(held);
}

// A valid manifest or grant may list first a capability that no request may name.
fn odd_first_cap(gid: &str, path: &str) -> Vec<String> {
    vec![
        format!("app.sync:{gid}/{path}"),
        format!("group.recv:{gid}"),
        format!("group.send:{gid}"),
    ]
}

#[tokio::test]
async fn a_member_link_outlives_a_held_cap_no_request_may_name() {
    let now = now_secs();
    let mut a = Node::new(101).await;
    let b = Node::new(102).await;
    let rv = [0xC1; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&b, GroupMemberMode::Mesh)],
        [0xC2; 16],
        rv,
        2,
        now,
    );
    let members = vec![
        a.member(GroupMemberMode::Root, &gid, odd_first_cap(&gid, "a?b")),
        b.member(GroupMemberMode::Mesh, &gid, odd_first_cap(&gid, "a?b")),
    ];
    let m2 = build_same_epoch_update(
        &m1,
        &[&a],
        2,
        1,
        rv,
        &gh,
        members.clone(),
        Vec::new(),
        now + 1,
    );
    for n in [&a, &b] {
        install_m_and_rv(n, &m1, rv, now);
        install_m_and_rv(n, &m2, rv, now + 1);
    }

    let open = |n: &Node| {
        GroupPoolV2::open(
            n.store.clone(),
            Arc::clone(&n.identity),
            &gid,
            n.cfg(),
            None,
        )
        .unwrap()
    };
    let (pool_a, pool_b) = (open(&a), open(&b));
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();
    pool_b.send_to(&a.id(), None, b"up").await.unwrap();
    assert_eq!(
        wait_app_data(&pool_a, Duration::from_secs(5)).await.1,
        b"up"
    );

    let m3 = build_same_epoch_update(&m2, &[&a], 3, 1, rv, &gh, members, Vec::new(), now + 2);
    pool_a.ingest_manifest_v2(&m3).await.unwrap();
    pool_a.sync().await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while b
        .store
        .load_group_book()
        .unwrap()
        .manifest_v2(&gid)
        .unwrap()
        .seq
        != 3
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "B never got the new manifest"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(pool_a.connected_peers(), vec![b.id()]);
    pool_a.close();
    pool_b.close();
}

#[tokio::test]
async fn a_grant_link_survives_rekey_with_a_held_cap_no_request_may_name() {
    let now = now_secs();
    let mut root = Node::new(103).await;
    let edge = Node::new(104).await;
    let sec = V2PeerSecrets::new([0xC5; 32], [0xC6; 32]);
    pair_ordinary(&root, &edge, Some(sec.clone()));
    let (_, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[(&root, GroupMemberMode::Root)],
        [0xC7; 16],
        [0; 32],
        1,
        now,
    );
    install_m_and_rv(&root, &m1, [0; 32], now);
    let body = tendril_core::group_v2::QuorumGrantUnsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: m1.genesis_hash.clone(),
        root_epoch: 1,
        subject: edge.id(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(&edge.static_pub()),
        caps: odd_first_cap(&gid, "..."),
        not_before: rfc3339(now),
        not_after: rfc3339(now + 3600),
        nonce: b64url_encode(&[78; 16]),
    };
    let share = tendril_core::group_v2::sign_quorum_grant_deterministic(
        &body,
        &root.id(),
        root.identity.signing_key(),
    )
    .unwrap();
    let grant = tendril_core::group_v2::assemble_quorum_grant(body, vec![share]).unwrap();
    let pool = GroupPoolV2::open(
        root.store.clone(),
        Arc::clone(&root.identity),
        &gid,
        root.cfg(),
        None,
    )
    .unwrap();
    pool.serve(Box::new(root.listener.take().unwrap())).unwrap();
    let roster = Mutex::new(edge.store.load_roster().unwrap());
    let stream = DirectDialer::new()
        .dial(&root.addr.to_string())
        .await
        .unwrap();
    let mut drv = V2SessionDriver::connect_with_group_v2(
        stream,
        &edge.identity,
        &root.id(),
        *sec.reconnect_secret(),
        PaddingPolicy::v2_default(),
        &roster,
        V2GroupV2Init::group(
            GroupSeqV2 {
                group_id: gid.clone(),
                seq: 1,
                root_epoch: 1,
                crl_epoch: None,
                crl_seq: None,
            },
            Some(grant),
        ),
        now,
    )
    .await
    .unwrap();
    drv.send_commit_cover().await.unwrap();
    drv.send_data(b"before").await.unwrap();
    assert_eq!(
        wait_app_data(&pool, Duration::from_secs(5)).await.1,
        b"before"
    );
    drv.send_rekey().await.unwrap();
    drv.send_data(b"after").await.unwrap();
    assert_eq!(
        wait_app_data(&pool, Duration::from_secs(5)).await.1,
        b"after"
    );
    assert_eq!(pool.connected_peers(), vec![edge.id()]);
    pool.close();
}

/// Revokes `peer` in the roster of `host` as an owner does, through a store of its own.
fn revoke_in_roster(host: &Node, peer: &Node) {
    StateStore::open_or_create(host.store.dir())
        .unwrap()
        .update_roster(|r| r.revoke_peer(&peer.id()).map_err(Into::into))
        .unwrap();
}

fn open_pool(node: &Node, gid: &str) -> GroupPoolV2 {
    GroupPoolV2::open(
        node.store.clone(),
        Arc::clone(&node.identity),
        gid,
        node.cfg(),
        None,
    )
    .unwrap()
}

async fn wait_disconnected(pool: &GroupPoolV2, peer: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while pool.connected_peers().iter().any(|p| p == peer) {
        assert!(tokio::time::Instant::now() < deadline, "link still open");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn no_app_data_from(pool: &GroupPoolV2, sender: &str, wait: Duration) {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match pool.poll_event(left).await {
            Some(GroupV2Event::AppData {
                sender_device_id, ..
            }) => assert_ne!(sender_device_id, sender, "data from a blocked member"),
            Some(_) => {}
            None => return,
        }
    }
}

/// A device the owner revoked in the roster is still listed by the manifest. The host drops the
/// open link, never dials or admits the device again and sends it nothing, while another member
/// keeps talking to it.
async fn roster_revocation_cuts_a_group_v2_member(wire: u8) {
    let now = now_secs();
    let mut a = Node::new(0x21).await;
    let mut b = Node::new(0x22).await;
    let mut c = Node::new(0x23).await;
    let rv = [0x9A; 32];
    let (_, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[
            (&a, GroupMemberMode::Root),
            (&b, GroupMemberMode::Mesh),
            (&c, GroupMemberMode::Mesh),
        ],
        [0x9B; 16],
        rv,
        wire,
        now,
    );
    for n in [&a, &b, &c] {
        install_m_and_rv(n, &m1, rv, now);
    }
    pair_ordinary(&a, &c, None);
    let pools = [
        open_pool(&a, &gid),
        open_pool(&b, &gid),
        open_pool(&c, &gid),
    ];
    let [pool_a, pool_b, pool_c] = &pools;
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();
    pool_b.serve(Box::new(b.listener.take().unwrap())).unwrap();
    pool_c.serve(Box::new(c.listener.take().unwrap())).unwrap();

    pool_c.send_to(&a.id(), None, b"before").await.unwrap();
    assert_eq!(
        wait_app_data(pool_a, Duration::from_secs(5)).await,
        (c.id(), b"before".to_vec())
    );
    assert!(pool_a.connected_peers().contains(&c.id()));

    revoke_in_roster(&a, &c);
    wait_disconnected(pool_a, &c.id()).await;

    let recv = format!("group.recv:{gid}");
    assert!(pool_a.authorize_peer(&c.id(), &recv).is_err());
    assert!(pool_a.authorize_peer(&b.id(), &recv).is_ok());
    let pins = pool_a.verified_member_pins().unwrap();
    assert!(pins.iter().all(|p| p.device_id != c.id()));
    assert!(pins.iter().any(|p| p.device_id == b.id()));
    let report = pool_a.broadcast(None, b"private").await.unwrap();
    assert_eq!(report.delivered, vec![b.id()], "{report:?}");
    assert!(report.offline.is_empty() && report.failed.is_empty());
    let report = pool_a.sync().await.unwrap();
    assert_eq!(report.delivered, vec![b.id()], "{report:?}");
    assert!(report.offline.is_empty() && report.failed.is_empty());
    assert!(pool_a.send_to(&c.id(), None, b"private").await.is_err());
    assert!(pool_a.open_stream(&c.id(), None).await.is_err());

    // On Wire v1 the sender writes before it learns of the refusal, so its own result says
    // nothing: what counts is that nothing arrives.
    let _ = pool_c.send_to(&a.id(), None, b"after").await;
    no_app_data_from(pool_a, &c.id(), Duration::from_millis(300)).await;
    no_app_data_from(pool_c, &a.id(), Duration::from_millis(300)).await;
    assert!(!pool_a.connected_peers().contains(&c.id()));

    pool_c.send_to(&b.id(), None, b"sibling").await.unwrap();
    loop {
        let (from, data) = wait_app_data(pool_b, Duration::from_secs(5)).await;
        if from == c.id() {
            assert_eq!(data, b"sibling");
            break;
        }
    }
    for pool in &pools {
        pool.close();
    }
}

#[tokio::test]
async fn roster_revocation_cuts_a_group_v2_member_on_wire_1() {
    roster_revocation_cuts_a_group_v2_member(1).await;
}

#[tokio::test]
async fn roster_revocation_cuts_a_group_v2_member_on_wire_2() {
    roster_revocation_cuts_a_group_v2_member(2).await;
}

/// The hub that serves ordinary sessions and groups on one listener refuses the group session
/// of a device the roster revokes.
#[tokio::test]
async fn hub_refuses_the_group_v2_session_of_a_revoked_device() {
    for wire in [1, 2] {
        let now = now_secs();
        let mut a = Node::new(0x24).await;
        let c = Node::new(0x25).await;
        let rv = [0x9C; 32];
        let (_, gid, m1) = build_genesis(
            &[(&a, 1)],
            1,
            &[(&a, GroupMemberMode::Root), (&c, GroupMemberMode::Mesh)],
            [0x9D; 16],
            rv,
            wire,
            now,
        );
        install_m_and_rv(&a, &m1, rv, now);
        install_m_and_rv(&c, &m1, rv, now);
        pair_ordinary(&a, &c, None);
        revoke_in_roster(&a, &c);
        let hub = Arc::new(GroupHub::new(
            a.store.clone(),
            Arc::clone(&a.identity),
            a.cfg(),
            None,
        ));
        hub.sync_v2().unwrap();
        let accept = spawn_hub_accept_loop(Arc::clone(&hub), a.listener.take().unwrap());
        let pool_c = open_pool(&c, &gid);
        let _ = pool_c.send_to(&a.id(), None, b"x").await;
        let pool_a = hub.pool_v2(&gid).unwrap();
        no_app_data_from(&pool_a, &c.id(), Duration::from_millis(200)).await;
        assert!(pool_a.connected_peers().is_empty(), "wire {wire}");
        pool_c.close();
        accept.abort();
        hub.close();
    }
}

/// A list some other paired host sent names a group member: it says nothing about this host's
/// groups, so the member stays connected.
#[tokio::test]
async fn a_list_from_another_host_does_not_cut_a_group_v2_member() {
    let now = now_secs();
    let mut a = Node::new(0x26).await;
    let c = Node::new(0x27).await;
    let other = Node::new(0x28).await;
    let rv = [0x9E; 32];
    let (_, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&c, GroupMemberMode::Mesh)],
        [0x9F; 16],
        rv,
        2,
        now,
    );
    install_m_and_rv(&a, &m1, rv, now);
    install_m_and_rv(&c, &m1, rv, now);
    pair_ordinary(&a, &c, None);
    pair_ordinary(&a, &other, None);
    let pool_a = open_pool(&a, &gid);
    let pool_c = open_pool(&c, &gid);
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();
    pool_c.send_to(&a.id(), None, b"one").await.unwrap();
    wait_app_data(&pool_a, Duration::from_secs(5)).await;

    let crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: other.id(),
            seq: 1,
            revoked_devices: vec![c.id()],
            revoked_nonces: vec![],
            ts: rfc3339(now),
        },
        other.identity.signing_key(),
    )
    .unwrap();
    let other_pub = other.identity.signing_key().public_key().clone();
    a.store
        .update_roster(|r| {
            r.ingest_received_crl(crl, &other.id(), &other_pub)
                .map_err(Into::into)
        })
        .unwrap();
    pool_c.send_to(&a.id(), None, b"two").await.unwrap();
    assert_eq!(
        wait_app_data(&pool_a, Duration::from_secs(5)).await,
        (c.id(), b"two".to_vec())
    );
    assert!(pool_a.connected_peers().contains(&c.id()));
    pool_a.close();
    pool_c.close();
}

/// Ingests `m1` at `host` as a push from the paired root `peer`, the first contact with the group.
fn plant(host: &Node, peer: &Node, m1: &GroupManifestV2, now: u64) {
    pair_ordinary(host, peer, None);
    group_v2_ingest_manifest(
        &host.store,
        m1,
        &host.id(),
        &host.static_pub(),
        now,
        None,
        Some(&peer.id()),
    )
    .unwrap();
}

/// A host leaves a group planted by a peer it later revoked, even though that peer made it a root
/// with enough votes of its own. The guard against signing twice outlives the group, so after
/// joining again the host cannot sign another body at a `seq` it signed before.
#[tokio::test]
async fn a_listed_root_can_forget_a_group_from_a_revoked_peer() {
    let now = now_secs();
    let host = Node::new(0x29).await;
    let peer = Node::new(0x2A).await;
    let rv = [0xA1; 32];
    let (gh, gid, m1) = build_genesis(
        &[(&host, 3), (&peer, 2)],
        3,
        &[
            (&host, GroupMemberMode::Root),
            (&peer, GroupMemberMode::Root),
        ],
        [0xA2; 16],
        rv,
        2,
        now,
    );
    plant(&host, &peer, &m1, now);
    let forget = || tendril_runtime::group_v2_forget(&host.store, &host.id(), &gid);
    assert!(forget().is_err(), "a healthy group keeps its roots");

    let sign = |ts: u64| {
        let draft = build_same_epoch_update(
            &m1,
            &[&host],
            2,
            1,
            rv,
            &gh,
            m1.members.clone(),
            Vec::new(),
            ts,
        )
        .unsigned();
        host.store.update_group_book(|b| {
            b.prepare_manifest_share(&draft, &host.id(), &[], now + 2)
                .map(|_| ())
                .map_err(Into::into)
        })
    };
    sign(now + 1).unwrap();

    revoke_in_roster(&host, &peer);
    forget().unwrap();
    let book = host.store.load_group_book().unwrap();
    assert!(book.manifest_v2(&gid).is_none());

    install_m_and_rv(&host, &m1, rv, now);
    assert!(sign(now + 2).is_err(), "a second body at the same seq");
    sign(now + 1).unwrap();
}

/// A co-root of a healthy group cannot leave it, but it can once the roots it has not revoked no
/// longer reach the threshold.
#[tokio::test]
async fn a_root_can_forget_a_group_whose_other_roots_cannot_sign() {
    let now = now_secs();
    let host = Node::new(0x2B).await;
    let peer = Node::new(0x2C).await;
    let rv = [0xA3; 32];
    let (_, gid, m1) = build_genesis(
        &[(&host, 1), (&peer, 3)],
        3,
        &[
            (&host, GroupMemberMode::Root),
            (&peer, GroupMemberMode::Root),
        ],
        [0xA4; 16],
        rv,
        2,
        now,
    );
    install_m_and_rv(&host, &m1, rv, now);
    pair_ordinary(&host, &peer, None);
    let forget = || tendril_runtime::group_v2_forget(&host.store, &host.id(), &gid);
    assert!(forget().is_err(), "a healthy group keeps its roots");
    revoke_in_roster(&host, &peer);
    forget().unwrap();
}

/// A root revoked here cannot install the group's rendezvous secrets over an ordinary session.
#[tokio::test]
async fn a_revoked_root_cannot_install_group_secrets() {
    let now = now_secs();
    let host = Node::new(0x2D).await;
    let peer = Node::new(0x2E).await;
    let rv = [0xA5; 32];
    let (_, gid, m1) = build_genesis(
        &[(&host, 1), (&peer, 2)],
        2,
        &[
            (&host, GroupMemberMode::Root),
            (&peer, GroupMemberMode::Root),
        ],
        [0xA6; 16],
        rv,
        2,
        now,
    );
    install_m_and_rv(&host, &m1, rv, now);
    pair_ordinary(&host, &peer, None);
    let install = |sender: &str| {
        group_v2_install_secrets(
            &host.store,
            &gid,
            sender,
            &host.id(),
            &host.static_pub(),
            V2GroupSecrets::new(rv, 1),
            now,
        )
    };
    install(&peer.id()).unwrap();
    revoke_in_roster(&host, &peer);
    assert!(matches!(
        install(&peer.id()),
        Err(RuntimeError::Core(CoreError::PeerRevoked(_)))
    ));

    // A revoked host that took this device's id as its label does not stop a local call.
    let namesake = Node::new(0x2F).await;
    host.store
        .update_roster(|r| {
            r.insert_pinned_host(
                host.id(),
                "namesake".into(),
                namesake.static_pub(),
                Some(namesake.identity.signing_key().public_key().clone()),
                0,
                vec![],
            )?;
            r.revoke_peer(&host.id())?;
            Ok(())
        })
        .unwrap();
    install(&host.id()).unwrap();
}

/// The bytes of `host`'s roster after revoking `peer`, without touching the live state.
fn roster_revoking(host: &Node, peer: &Node) -> Vec<u8> {
    let copy = tempfile::tempdir().unwrap();
    for file in std::fs::read_dir(host.store.dir()).unwrap() {
        let file = file.unwrap();
        if file.file_type().unwrap().is_file() {
            std::fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
        }
    }
    let store = StateStore::open_or_create(copy.path()).unwrap();
    store
        .update_roster(|r| r.revoke_peer(&peer.id()).map_err(Into::into))
        .unwrap();
    std::fs::read(store.roster_path()).unwrap()
}

/// While the roster file cannot be read, nothing a member sends is delivered and no link closes.
/// Once it reads again, a member revoked meanwhile is cut and the others go on.
#[tokio::test]
async fn an_unreadable_roster_holds_back_group_data_and_keeps_the_links() {
    let now = now_secs();
    let mut a = Node::new(0x30).await;
    let b = Node::new(0x31).await;
    let c = Node::new(0x32).await;
    let rv = [0xA7; 32];
    let (_, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[
            (&a, GroupMemberMode::Root),
            (&b, GroupMemberMode::Mesh),
            (&c, GroupMemberMode::Mesh),
        ],
        [0xA8; 16],
        rv,
        2,
        now,
    );
    for n in [&a, &b, &c] {
        install_m_and_rv(n, &m1, rv, now);
    }
    pair_ordinary(&a, &c, None);
    let (pool_a, pool_b, pool_c) = (
        open_pool(&a, &gid),
        open_pool(&b, &gid),
        open_pool(&c, &gid),
    );
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();
    for (pool, node) in [(&pool_b, &b), (&pool_c, &c)] {
        pool.send_to(&a.id(), None, b"before").await.unwrap();
        assert_eq!(
            wait_app_data(&pool_a, Duration::from_secs(5)).await,
            (node.id(), b"before".to_vec())
        );
    }

    let revoked = roster_revoking(&a, &c);
    std::fs::write(a.store.roster_path(), b"unreadable").unwrap();
    pool_c.send_to(&a.id(), None, b"held").await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match pool_a.poll_event(left).await {
            Some(GroupV2Event::AppData { payload, .. }) => panic!("delivered {payload:?}"),
            Some(GroupV2Event::Audit(ev)) if ev.subject == c.id() => {
                assert!(!ev.allow);
                break;
            }
            Some(_) => {}
            None => panic!("no audit event"),
        }
    }
    let linked = pool_a.connected_peers();
    assert!(linked.contains(&b.id()) && linked.contains(&c.id()));

    std::fs::write(a.store.roster_path(), revoked).unwrap();
    pool_b.send_to(&a.id(), None, b"after").await.unwrap();
    assert_eq!(
        wait_app_data(&pool_a, Duration::from_secs(5)).await,
        (b.id(), b"after".to_vec())
    );
    wait_disconnected(&pool_a, &c.id()).await;
    for pool in [&pool_a, &pool_b, &pool_c] {
        pool.close();
    }
}

/// A stream must not lose a chunk in silence: when the roster file cannot be read, the reader gets
/// an error and the link ends.
#[tokio::test]
async fn an_unreadable_roster_ends_a_group_stream_with_an_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let now = now_secs();
    let mut a = Node::new(0x33).await;
    let c = Node::new(0x34).await;
    let rv = [0xA9; 32];
    let (_, gid, m1) = build_genesis(
        &[(&a, 1)],
        1,
        &[(&a, GroupMemberMode::Root), (&c, GroupMemberMode::Mesh)],
        [0xAA; 16],
        rv,
        2,
        now,
    );
    install_m_and_rv(&a, &m1, rv, now);
    install_m_and_rv(&c, &m1, rv, now);
    pair_ordinary(&a, &c, None);
    let (pool_a, pool_c) = (open_pool(&a, &gid), open_pool(&c, &gid));
    let mut inbound = pool_a.inbound_streams(TendrilStreamConfig::new()).unwrap();
    pool_a.serve(Box::new(a.listener.take().unwrap())).unwrap();
    let mut client = pool_c.open_stream(&a.id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0u8; 3];
    client.write_all(b"one").await.unwrap();
    server.read_exact(&mut buf).await.unwrap();

    std::fs::write(a.store.roster_path(), b"unreadable").unwrap();
    let _ = client.write_all(b"two").await;
    let read = tokio::time::timeout(Duration::from_secs(5), server.read(&mut buf))
        .await
        .unwrap();
    assert!(read.is_err(), "{read:?}");
    wait_disconnected(&pool_a, &c.id()).await;
    pool_a.close();
    pool_c.close();
}

/// A pool dials a root that is driven by hand. The link stays up when that root renews its key.
async fn a_dialed_link_survives_a_rekey(seeds: (u8, u8), wire: u8) {
    let now = now_secs();
    let mut root = Node::new(seeds.0).await;
    let member = Node::new(seeds.1).await;
    let rv = [0x5A; 32];
    let (_, gid, m1) = build_genesis(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&member, GroupMemberMode::Mesh),
        ],
        [seeds.0; 16],
        rv,
        wire,
        now,
    );
    for n in [&root, &member] {
        install_m_and_rv(n, &m1, rv, now);
    }
    let secrets = (wire == 2).then(|| V2PeerSecrets::new([0x5B; 32], [0x5C; 32]));
    pair_ordinary(&root, &member, secrets);
    let pool = open_pool(&member, &gid);
    let id = root.id();
    let mut listener = root.listener.take().unwrap();
    let roster = Mutex::new(root.store.load_roster().unwrap());
    let state = V2ResponderState::new();
    let accept = async {
        // A stray connection on the loopback listener is skipped.
        loop {
            let stream = listener.accept().await.unwrap();
            let me = &root.identity;
            let wait = Duration::from_secs(5);
            if wire == 1 {
                let accepted =
                    SessionDriver::accept_locked(stream, me, &roster, now, None, None, wait);
                if let Ok(session) = accepted.await {
                    return HandDriven::V1(Box::new(session));
                }
            } else {
                let accepted = V2SessionDriver::accept_locked(
                    stream, me, &roster, now, &state, None, None, wait,
                );
                if let Ok(session) = accepted.await {
                    return HandDriven::V2(Box::new(session));
                }
            }
        }
    };
    let (mut session, sent) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(accept, pool.send_to(&id, None, b"open"))
    })
    .await
    .unwrap();
    sent.unwrap();

    session.send(b"before").await;
    let wait = Duration::from_secs(5);
    assert_eq!(wait_app_data(&pool, wait).await.1, b"before");
    session.rekey().await;
    session.send(b"after").await;
    assert_eq!(wait_app_data(&pool, wait).await.1, b"after");
    assert_eq!(pool.connected_peers(), vec![id]);
    pool.close();
}

enum HandDriven {
    V1(Box<SessionDriver>),
    V2(Box<V2SessionDriver>),
}

impl HandDriven {
    async fn send(&mut self, data: &[u8]) {
        match self {
            Self::V1(s) => s.send_data(data).await.unwrap(),
            Self::V2(s) => s.send_data(data).await.unwrap(),
        }
    }

    async fn rekey(&mut self) {
        match self {
            Self::V1(s) => s.send_rekey().await.unwrap(),
            Self::V2(s) => s.send_rekey().await.unwrap(),
        }
    }
}

#[tokio::test]
async fn a_dialed_wire_1_link_survives_a_rekey_of_its_peer() {
    a_dialed_link_survives_a_rekey((0x61, 0x62), 1).await;
}

#[tokio::test]
async fn a_dialed_wire_2_link_survives_a_rekey_of_its_peer() {
    a_dialed_link_survives_a_rekey((0x63, 0x64), 2).await;
}

/// What takes from a member the right to send, or leaves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Nothing,
    Revoke,
    Remove,
    SendTaken,
    UnrelatedPeer,
}

/// Root A, mesh members B and C, each with an open pool that accepts.
struct Trio {
    nodes: [Node; 3],
    pools: [GroupPoolV2; 3],
    gid: String,
    manifest: GroupManifestV2,
    rv: [u8; 32],
}

impl Trio {
    async fn new(wire: u8) -> Self {
        let now = now_secs();
        let nodes = [
            Node::new(0x21).await,
            Node::new(0x22).await,
            Node::new(0x23).await,
        ];
        let [a, b, c] = &nodes;
        let rv = [0x9A; 32];
        let (_, gid, manifest) = build_genesis(
            &[(a, 1)],
            1,
            &[
                (a, GroupMemberMode::Root),
                (b, GroupMemberMode::Mesh),
                (c, GroupMemberMode::Mesh),
            ],
            [0x9B; 16],
            rv,
            wire,
            now,
        );
        for node in &nodes {
            install_m_and_rv(node, &manifest, rv, now);
        }
        pair_ordinary(a, c, None);
        let pools = [open_pool(a, &gid), open_pool(b, &gid), open_pool(c, &gid)];
        Self {
            nodes,
            pools,
            gid,
            manifest,
            rv,
        }
    }

    fn serve(&mut self) {
        for (node, pool) in self.nodes.iter_mut().zip(&self.pools) {
            pool.serve(Box::new(node.listener.take().unwrap())).unwrap();
        }
    }

    /// Makes `change` in the store of A, about C.
    fn make(&self, change: Change) {
        let [a, _, c] = &self.nodes;
        let mut members = self.manifest.members.clone();
        match change {
            Change::Nothing => return,
            Change::Revoke => return revoke_in_roster(a, c),
            Change::UnrelatedPeer => {
                let key = StaticKeypair::from_scalar([0x55; 32]);
                let key = *key.public_bytes();
                return a
                    .store
                    .update_roster(|r| {
                        r.insert_pinned_host("x".into(), "x".into(), key, None, 0, vec![])?;
                        Ok(())
                    })
                    .unwrap();
            }
            Change::Remove => members.retain(|m| m.device_id != c.id()),
            Change::SendTaken => {
                let member = members.iter_mut().find(|m| m.device_id == c.id()).unwrap();
                member.caps.retain(|cap| !cap.starts_with("group.send"));
            }
        }
        let removed = change == Change::Remove;
        let (rv, rv_seq) = match (self.manifest.min_wire_version, removed) {
            (2, true) => ([0x9C; 32], 2),
            _ => (self.rv, self.manifest.rv_seq),
        };
        let now = now_secs();
        let next = build_same_epoch_update(
            &self.manifest,
            &[a],
            2,
            rv_seq,
            rv,
            &tendril_core::crypto::b64url_decode_array(&self.manifest.genesis_hash).unwrap(),
            members,
            removed.then(|| c.id()).into_iter().collect(),
            now,
        );
        let (id, key) = (a.id(), a.static_pub());
        group_v2_ingest_manifest(&a.store, &next, &id, &key, now, None, None).unwrap();
    }

    /// Stores the next manifest at A, with the same members.
    fn renew(&mut self) {
        let a = &self.nodes[0];
        let now = now_secs();
        let next = build_same_epoch_update(
            &self.manifest,
            &[a],
            self.manifest.seq + 1,
            self.manifest.rv_seq,
            self.rv,
            &tendril_core::crypto::b64url_decode_array(&self.manifest.genesis_hash).unwrap(),
            self.manifest.members.clone(),
            Vec::new(),
            now,
        );
        let (id, key) = (a.id(), a.static_pub());
        group_v2_ingest_manifest(&a.store, &next, &id, &key, now, None, None).unwrap();
        self.manifest = next;
    }

    async fn send_to_a(&self, texts: &[&str]) {
        let [_, pool_b, pool_c] = &self.pools;
        for text in texts {
            let pool = if text.starts_with('b') {
                pool_b
            } else {
                pool_c
            };
            let a = self.nodes[0].id();
            pool.send_to(&a, None, text.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    fn close(&self) {
        for pool in &self.pools {
            pool.close();
        }
    }
}

/// Three messages of C and two of B wait in the pool of A when `change` is made.
async fn change_while_messages_wait(wire: u8, change: Change) {
    let mut trio = Trio::new(wire).await;
    trio.serve();
    let pool_a = &trio.pools[0];
    let c = trio.nodes[2].id();
    trio.send_to_a(&["c1", "b1", "c2", "b2", "c3"]).await;
    trio.make(change);

    let (mut texts, mut dropped) = (Vec::new(), Vec::new());
    while let Some(event) = pool_a.poll_event(Duration::from_millis(400)).await {
        match event {
            GroupV2Event::AppData { payload, .. } => {
                texts.push(String::from_utf8(payload).unwrap());
            }
            GroupV2Event::Audit(audit) if audit.reason.contains("waiting messages dropped") => {
                assert_eq!(audit.cap, format!("group.send:{}", trio.gid));
                dropped.push((audit.subject, audit.reason));
            }
            _ => {}
        }
    }
    if change == Change::UnrelatedPeer {
        assert_eq!(texts, ["c1", "b1", "c2", "b2", "c3"]);
        assert!(dropped.is_empty(), "{dropped:?}");
    } else {
        assert_eq!(texts, ["b1", "b2"]);
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert_eq!(dropped[0].0, c);
        assert!(dropped[0].1.starts_with("3 waiting"), "{dropped:?}");
    }
    trio.close();
}

macro_rules! while_messages_wait {
    ($($name:ident: $wire:literal, $change:ident;)*) => {$(
        #[tokio::test]
        async fn $name() {
            change_while_messages_wait($wire, Change::$change).await;
        }
    )*};
}

while_messages_wait! {
    waiting_messages_fall_with_a_revoke_on_wire_1: 1, Revoke;
    waiting_messages_fall_with_a_revoke_on_wire_2: 2, Revoke;
    waiting_messages_fall_with_a_removal_on_wire_1: 1, Remove;
    waiting_messages_fall_with_a_removal_on_wire_2: 2, Remove;
    waiting_messages_fall_with_a_lost_send_right_on_wire_1: 1, SendTaken;
    waiting_messages_fall_with_a_lost_send_right_on_wire_2: 2, SendTaken;
    waiting_messages_outlive_an_unrelated_change: 2, UnrelatedPeer;
}

/// C has written 1000 bytes to a stream and A has read one of them when `change` is made. With
/// `ended`, C has ended the stream before that.
async fn change_while_stream_bytes_wait(wire: u8, ended: bool, change: Change) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut trio = Trio::new(wire).await;
    let [pool_a, _, pool_c] = trio.pools.clone();
    let mut inbound = pool_a.inbound_streams(TendrilStreamConfig::new()).unwrap();
    trio.serve();
    let mut client = pool_c.open_stream(&trio.nodes[0].id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    client.write_all(&[7; 1000]).await.unwrap();
    client.flush().await.unwrap();
    if ended {
        client.shutdown().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut buf = [0u8; 2000];
    assert_eq!(server.read(&mut buf[..1]).await.unwrap(), 1);

    trio.make(change);
    let read = tokio::time::timeout(Duration::from_secs(5), server.read(&mut buf))
        .await
        .unwrap();
    if matches!(change, Change::Nothing | Change::UnrelatedPeer) {
        assert_eq!(read.unwrap(), 999);
    } else {
        let err = read.expect_err("bytes came out");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(server.read(&mut buf).await.is_err());
        wait_disconnected(&pool_a, &trio.nodes[2].id()).await;
    }
    trio.close();
}

macro_rules! while_stream_bytes_wait {
    ($($name:ident: $wire:literal, $ended:literal, $change:ident;)*) => {$(
        #[tokio::test]
        async fn $name() {
            change_while_stream_bytes_wait($wire, $ended, Change::$change).await;
        }
    )*};
}

while_stream_bytes_wait! {
    a_group_stream_ends_at_the_first_read_after_a_revoke_on_wire_1: 1, false, Revoke;
    a_group_stream_ends_at_the_first_read_after_a_revoke_on_wire_2: 2, false, Revoke;
    a_group_stream_ends_at_the_first_read_after_a_removal: 2, false, Remove;
    a_group_stream_ends_at_the_first_read_after_a_lost_send_right_on_wire_1: 1, false, SendTaken;
    a_group_stream_ends_at_the_first_read_after_a_lost_send_right_on_wire_2: 2, false, SendTaken;
    a_finished_group_stream_is_not_read_after_a_revoke_on_wire_1: 1, true, Revoke;
    a_finished_group_stream_is_not_read_after_a_revoke_on_wire_2: 2, true, Revoke;
    a_finished_group_stream_is_read_to_the_end: 2, true, Nothing;
    a_group_stream_goes_on_after_an_unrelated_change: 2, false, UnrelatedPeer;
}

/// C wrote 1000 bytes to a stream, A read 1, and a revoke closes the link while the pool stays
/// open. The next read returns ConnectionReset and one audit event counts the 999 unread bytes.
#[tokio::test]
async fn a_stream_aborted_by_a_revoke_while_the_pool_stays_open_counts_its_lost_bytes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut trio = Trio::new(2).await;
    let [pool_a, _, pool_c] = trio.pools.clone();
    let mut inbound = pool_a.inbound_streams(TendrilStreamConfig::new()).unwrap();
    trio.serve();
    let mut client = pool_c.open_stream(&trio.nodes[0].id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    client.write_all(&[7; 1000]).await.unwrap();
    client.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut buf = [0u8; 2000];
    assert_eq!(server.read(&mut buf[..1]).await.unwrap(), 1);

    trio.make(Change::Revoke);
    wait_disconnected(&pool_a, &trio.nodes[2].id()).await;
    let first = tokio::time::timeout(Duration::from_secs(5), server.read(&mut buf))
        .await
        .unwrap();
    assert_eq!(
        first.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
    let second = tokio::time::timeout(Duration::from_secs(5), server.read(&mut buf))
        .await
        .unwrap();
    assert_eq!(
        second.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
    let (texts, dropped) = messages(&pool_a).await;
    assert!(texts.is_empty(), "{texts:?}");
    assert_eq!(dropped.len(), 1, "{dropped:?}");
    assert!(
        dropped[0].starts_with("999 waiting bytes dropped: "),
        "{dropped:?}"
    );
    trio.close();
}

/// C has written 1000 bytes to a stream, and A has read `read` of them when its pool is closed or,
/// without `close`, dropped. With `ended`, C has ended the stream before that.
async fn a_stream_without_its_pool(close: bool, ended: bool, read: usize) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut trio = Trio::new(2).await;
    let mut inbound = trio.pools[0]
        .inbound_streams(TendrilStreamConfig::new())
        .unwrap();
    trio.serve();
    let mut client = trio.pools[2]
        .open_stream(&trio.nodes[0].id(), None)
        .await
        .unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    for _ in 0..4 {
        client.write_all(&[7; 250]).await.unwrap();
        client.flush().await.unwrap();
    }
    if ended {
        client.shutdown().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut got = vec![0; read];
    server.read_exact(&mut got).await.unwrap();
    if close {
        trio.pools[0].close();
    } else {
        let [b, c] = [trio.pools[1].clone(), trio.pools[2].clone()];
        trio.pools = [b.clone(), b, c];
        drop(inbound);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let end = tokio::time::timeout(Duration::from_secs(5), server.read_to_end(&mut got))
        .await
        .unwrap();
    assert_eq!(got.len(), read, "{end:?}");
    if ended && read == 1000 {
        assert_eq!(end.unwrap(), 0);
    } else {
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        let again = server.read(&mut [0; 4]).await.unwrap_err();
        assert_eq!(again.kind(), std::io::ErrorKind::ConnectionReset);
    }
    if close {
        let lost = match 1000 - read {
            0 => Vec::new(),
            n => vec![format!("{n} waiting bytes dropped: the pool is closed")],
        };
        assert_eq!(messages(&trio.pools[0]).await, (Vec::new(), lost));
    }
    trio.close();
}

macro_rules! a_stream_without_its_pool {
    ($($name:ident: $close:literal, $ended:literal, $read:literal;)*) => {$(
        #[tokio::test]
        async fn $name() {
            a_stream_without_its_pool($close, $ended, $read).await;
        }
    )*};
}

a_stream_without_its_pool! {
    a_finished_group_stream_is_reset_if_its_pool_is_closed_first: true, true, 0;
    a_finished_group_stream_is_reset_if_its_pool_is_dropped_first: false, true, 0;
    a_partly_read_group_stream_is_reset_if_its_pool_is_closed_first: true, true, 300;
    a_partly_read_group_stream_is_reset_if_its_pool_is_dropped_first: false, true, 300;
    a_group_stream_that_was_read_to_the_end_ends_cleanly_in_a_closed_pool: true, true, 1000;
    a_group_stream_that_was_read_to_the_end_ends_cleanly_without_its_pool: false, true, 1000;
    an_open_group_stream_tells_its_closed_pool_how_much_it_lost: true, false, 300;
    an_open_group_stream_is_reset_if_its_pool_is_dropped: false, false, 300;
}

/// Puts `bytes` in place of the roster, as another process does, and waits until the pool has come
/// across it by its timer.
async fn replace_roster(host: &Node, bytes: &[u8]) {
    std::fs::write(host.store.roster_path(), bytes).unwrap();
    tokio::time::sleep(tendril_runtime::HOST_BOOK_WATCH_FALLBACK + Duration::from_secs(1)).await;
}

/// The messages that `pool` hands out, and the reasons of the audit events about dropped ones.
async fn messages(pool: &GroupPoolV2) -> (Vec<String>, Vec<String>) {
    let (mut texts, mut dropped) = (Vec::new(), Vec::new());
    while let Some(event) = pool.poll_event(Duration::from_millis(400)).await {
        match event {
            GroupV2Event::AppData { payload, .. } => {
                texts.push(String::from_utf8(payload).unwrap());
            }
            GroupV2Event::Audit(audit) if audit.reason.contains("dropped") => {
                dropped.push(audit.reason);
            }
            _ => {}
        }
    }
    (texts, dropped)
}

/// Another process stores a roster that this one cannot load. What waits stays until it can, and
/// what that roster still allows then comes out in order.
#[tokio::test]
async fn waiting_messages_stay_while_a_roster_of_another_process_is_unreadable() {
    let mut trio = Trio::new(2).await;
    trio.serve();
    let pool_a = &trio.pools[0];
    let [a, _, c] = &trio.nodes;
    trio.send_to_a(&["c1", "b1", "c2", "b2", "c3", "b3"]).await;
    let first = wait_app_data(pool_a, Duration::from_secs(5)).await;
    assert_eq!(first, (c.id(), b"c1".to_vec()));

    let revoked = roster_revoking(a, c);
    replace_roster(a, b"unreadable").await;
    assert_eq!(messages(pool_a).await, (Vec::new(), Vec::new()));

    replace_roster(a, &revoked).await;
    let (texts, dropped) = messages(pool_a).await;
    assert_eq!(texts, ["b1", "b2", "b3"]);
    assert!(
        dropped.len() == 1 && dropped[0].starts_with("2 waiting"),
        "{dropped:?}"
    );
    trio.close();
}

/// Bytes wait in a stream while the roster cannot be read. The read waits with them, and then the
/// roster decides whether they come out.
async fn a_group_stream_while_the_roster_is_unreadable(revoked: bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut trio = Trio::new(2).await;
    let [pool_a, _, pool_c] = trio.pools.clone();
    let mut inbound = pool_a.inbound_streams(TendrilStreamConfig::new()).unwrap();
    trio.serve();
    let mut client = pool_c.open_stream(&trio.nodes[0].id(), None).await.unwrap();
    let mut server = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    let sent: Vec<u8> = (0..1000u32).map(|n| n as u8).collect();
    for part in sent.chunks(250) {
        client.write_all(part).await.unwrap();
        client.flush().await.unwrap();
    }
    client.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut got = vec![0u8; 1];
    server.read_exact(&mut got).await.unwrap();

    let [a, _, c] = &trio.nodes;
    let next = if revoked {
        roster_revoking(a, c)
    } else {
        std::fs::read(a.store.roster_path()).unwrap()
    };
    replace_roster(a, b"unreadable").await;
    let mut buf = [0u8; 2000];
    let held = tokio::time::timeout(Duration::from_secs(2), server.read(&mut buf)).await;
    assert!(held.is_err(), "{held:?}");

    std::fs::write(a.store.roster_path(), next).unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), server.read_to_end(&mut got))
        .await
        .unwrap();
    if revoked {
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(got.len(), 1);
    } else {
        assert_eq!(end.unwrap(), 999);
        assert_eq!(got, sent);
    }
    trio.close();
}

#[tokio::test]
async fn a_group_stream_waits_for_an_unreadable_roster_and_goes_on() {
    a_group_stream_while_the_roster_is_unreadable(false).await;
}

#[tokio::test]
async fn a_group_stream_waits_for_an_unreadable_roster_and_ends_with_a_revoke_in_it() {
    a_group_stream_while_the_roster_is_unreadable(true).await;
}

/// The bounds of the queue hold while the roster cannot be read, and what waits stays whole.
#[tokio::test]
async fn a_full_queue_stays_bounded_while_the_roster_is_unreadable() {
    const DATA: usize = 960;
    const ALL: usize = 1024;

    let mut trio = Trio::new(2).await;
    trio.serve();
    let [pool_a, _, pool_c] = &trio.pools;
    let a = &trio.nodes[0];
    let send = async |from: usize, to: usize| {
        for n in from..to {
            let text = format!("{n:04}");
            pool_c
                .send_to(&a.id(), None, text.as_bytes())
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    send(0, DATA + 10).await;
    let good = std::fs::read(a.store.roster_path()).unwrap();
    replace_roster(a, b"unreadable").await;
    send(DATA + 10, ALL + 100).await;
    let held = tokio::time::timeout(
        Duration::from_millis(300),
        wait_app_data(pool_a, Duration::from_secs(5)),
    );
    assert!(held.await.is_err());

    std::fs::write(a.store.roster_path(), good).unwrap();
    let (mut texts, mut others) = (Vec::new(), 0);
    while let Some(event) = pool_a.poll_event(Duration::from_secs(2)).await {
        match event {
            GroupV2Event::AppData { payload, .. } => {
                texts.push(String::from_utf8(payload).unwrap());
            }
            _ => others += 1,
        }
    }
    let sent: Vec<String> = (0..DATA).map(|n| format!("{n:04}")).collect();
    assert_eq!(texts, sent);
    assert!(DATA + others <= ALL, "{others} other events");
    trio.close();
}

/// A revoke by another process that this one can read, on a pool with a poll of the stored state.
#[tokio::test]
async fn waiting_messages_fall_with_a_revoke_by_another_process() {
    let mut trio = Trio::new(2).await;
    trio.serve();
    let pool_a = &trio.pools[0];
    let [a, _, c] = &trio.nodes;
    trio.send_to_a(&["c1", "b1", "c2", "b2"]).await;
    let first = wait_app_data(pool_a, Duration::from_secs(5)).await;
    assert_eq!(first, (c.id(), b"c1".to_vec()));
    replace_roster(a, &roster_revoking(a, c)).await;
    let (texts, dropped) = messages(pool_a).await;
    assert_eq!(texts, ["b1", "b2"]);
    assert!(
        dropped.len() == 1 && dropped[0].starts_with("1 waiting"),
        "{dropped:?}"
    );
    trio.close();
}

/// What another process does with the roster of a pool that is closed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Meanwhile {
    Nothing,
    UnreadableBefore,
    RevokeAfter,
}

/// Four messages and two news of the manifest wait when the pool is closed. No message comes out,
/// one event gives their number, and the news keep their order.
async fn close_while_messages_wait(meanwhile: Meanwhile) {
    let mut trio = Trio::new(2).await;
    trio.serve();
    trio.send_to_a(&["c1", "b1"]).await;
    trio.renew();
    tokio::time::sleep(Duration::from_millis(150)).await;
    trio.send_to_a(&["c2", "b2"]).await;
    trio.renew();
    tokio::time::sleep(Duration::from_millis(150)).await;
    trio.send_to_a(&["c3"]).await;
    let pool_a = &trio.pools[0];
    let [a, _, c] = &trio.nodes;
    // The pool has looked at its state for this one.
    let first = wait_app_data(pool_a, Duration::from_secs(5)).await;
    assert_eq!(first, (c.id(), b"c1".to_vec()));
    let revoked = roster_revoking(a, c);
    if meanwhile == Meanwhile::UnreadableBefore {
        std::fs::write(a.store.roster_path(), b"unreadable").unwrap();
    }
    pool_a.close();
    if meanwhile == Meanwhile::RevokeAfter {
        std::fs::write(a.store.roster_path(), &revoked).unwrap();
    }

    let mut got = Vec::new();
    while let Some(event) = pool_a.poll_event(Duration::from_millis(400)).await {
        match event {
            GroupV2Event::AppData { payload, .. } => got.push(String::from_utf8(payload).unwrap()),
            GroupV2Event::ManifestUpdated { seq, .. } => got.push(format!("manifest {seq}")),
            GroupV2Event::Audit(audit) if audit.reason.contains("waiting") => {
                assert_eq!(audit.subject, a.id());
                got.push(audit.reason);
            }
            _ => {}
        }
    }
    let lost = "4 waiting messages dropped: the pool is closed";
    assert_eq!(got, [lost, "manifest 2", "manifest 3"]);
    trio.close();
}

#[tokio::test]
async fn a_closed_pool_drops_what_waits_and_gives_the_number() {
    close_while_messages_wait(Meanwhile::Nothing).await;
}

#[tokio::test]
async fn a_pool_closed_with_an_unreadable_roster_hands_out_no_message() {
    close_while_messages_wait(Meanwhile::UnreadableBefore).await;
}

#[tokio::test]
async fn a_closed_pool_hands_out_no_message_after_a_revoke_by_another_process() {
    close_while_messages_wait(Meanwhile::RevokeAfter).await;
}

/// The runtime on which the pool was opened ends, and the pool is used on another one. A revoke by
/// another process counts there as before, also one that was stored `between` the two.
fn a_pool_that_outlives_its_runtime(between: bool) {
    let first = tokio::runtime::Runtime::new().unwrap();
    let (trio, revoked) = first.block_on(async {
        let mut trio = Trio::new(2).await;
        trio.serve();
        trio.send_to_a(&["c1", "c2", "c3"]).await;
        wait_app_data(&trio.pools[0], Duration::from_secs(5)).await;
        let revoked = roster_revoking(&trio.nodes[0], &trio.nodes[2]);
        (trio, revoked)
    });
    drop(first);
    let (a, pool_a) = (&trio.nodes[0], &trio.pools[0]);
    if between {
        std::fs::write(a.store.roster_path(), &revoked).unwrap();
    }
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        if !between {
            wait_app_data(pool_a, Duration::from_secs(5)).await;
            replace_roster(a, &revoked).await;
        }
        let (texts, dropped) = messages(pool_a).await;
        assert!(texts.is_empty(), "{texts:?}");
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        let number = if between { "2 waiting" } else { "1 waiting" };
        assert!(dropped[0].starts_with(number), "{dropped:?}");
        trio.close();
    });
}

#[test]
fn a_pool_on_a_second_runtime_sees_a_revoke_by_another_process() {
    a_pool_that_outlives_its_runtime(false);
}

#[test]
fn a_pool_on_a_second_runtime_sees_a_revoke_that_was_stored_before() {
    a_pool_that_outlives_its_runtime(true);
}

/// A finished stream is read on a second runtime, where nothing else is done with the pool.
/// With `between`, another process revokes the sender between the two runtimes; otherwise the
/// read on the second runtime must start the watcher again so a later revoke ends it.
fn a_group_stream_that_outlives_its_runtime(between: bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let first = tokio::runtime::Runtime::new().unwrap();
    let (trio, mut server, revoked) = first.block_on(async {
        let mut trio = Trio::new(2).await;
        let mut inbound = trio.pools[0]
            .inbound_streams(TendrilStreamConfig::new())
            .unwrap();
        trio.serve();
        let a = trio.nodes[0].id();
        let mut client = trio.pools[2].open_stream(&a, None).await.unwrap();
        let mut server = inbound.recv().await.unwrap();
        client.write_all(&[7; 1000]).await.unwrap();
        client.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        server.read_exact(&mut [0; 1]).await.unwrap();
        let revoked = roster_revoking(&trio.nodes[0], &trio.nodes[2]);
        (trio, server, revoked)
    });
    drop(first);
    let [a, _, _] = &trio.nodes;
    if between {
        std::fs::write(a.store.roster_path(), &revoked).unwrap();
    }
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        if !between {
            server.read_exact(&mut [0; 1]).await.unwrap();
            replace_roster(a, &revoked).await;
        }
        let mut got = Vec::new();
        let end = server.read_to_end(&mut got).await;
        assert!(got.is_empty(), "{} bytes came out", got.len());
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        trio.close();
    });
}

#[test]
fn a_group_stream_on_a_second_runtime_ends_with_a_revoke_by_another_process() {
    a_group_stream_that_outlives_its_runtime(true);
}

#[test]
fn a_group_stream_on_a_second_runtime_starts_the_watcher_again() {
    a_group_stream_that_outlives_its_runtime(false);
}
