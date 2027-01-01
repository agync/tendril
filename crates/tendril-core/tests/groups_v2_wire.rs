use std::collections::BTreeMap;

use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::group::{GroupSeq, encode_group_rendezvous_frame};
use tendril_core::group_v2::{
    BUNDLE_CHUNK_HEADER_LEN, BUNDLE_RATE_WINDOW_MS, BUNDLE_REASSEMBLY_TIMEOUT_MS, EpochBatch,
    GROUP_V2_VERSION, GenesisAnchor, GenesisRoot, GroupBundleArtifact, GroupBundleKind,
    GroupEdgeBootstrapFrame, GroupManifestV2, GroupManifestV2Unsigned, GroupMemberMode,
    GroupMemberV2, GroupRootV2, GroupSeqV2, GroupSyncSummary, GroupV2SessionState,
    MAX_BUNDLE_CHUNK_PAYLOAD, MAX_BUNDLE_CHUNKS, MAX_GROUP_SYNC_SUMMARY_LEN,
    MAX_GROUP_V2_BUNDLE_LEN, MAX_GROUP_V2_SEQ, MIN_NON_FINAL_CHUNK_LEN, QuorumGrant,
    QuorumGrantUnsigned, QuorumRevocationList, QuorumRevocationListUnsigned, SIG_SCHEME_HYBRID_V1,
    assemble_quorum_crl, assemble_quorum_grant, assemble_quorum_manifest, chunk_group_bundle,
    decode_group_edge_bootstrap_frame, derive_genesis_hash, edge_bootstrap_hash_b64url,
    encode_group_edge_bootstrap_frame, group_id_from_genesis_hash, rendezvous_key_hash_b64url,
    sign_manifest_share_deterministic, sign_quorum_crl_deterministic,
    sign_quorum_grant_deterministic,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::noise::NoiseHfsHandshakeBuilder;
use tendril_core::roster::Roster;
use tendril_core::session::{SessionAction, SessionMachine};
use tendril_core::v2::{
    PaddingPolicy, RekeyThresholds, RendezvousReplayCache, SealedSession, V2InnerFrame,
    V2SessionAction, V2SessionInitiator, V2SessionResponder, compute_rendezvous_mac,
    decode_v2_inner_frame, pad_inner_frame, pad_msg3_payload, seal_v2_hello_envelope,
    unseal_v2_hello_envelope,
};
use tendril_core::wire::{
    HostHello, InnerFrameType, Intent, PREAMBLE_FLAG_NONE, Preamble, SessionHello,
    UPGRADE_CAP_WEBRTC_V1, decode_frame, encode_frame, encode_inner_frame,
};

const NOW_UNIX: u64 = 1_795_564_800;
const NOW_MS: u64 = 1_000;
const OTHER_GID: &str = "grp_1111111111111111";

struct Fixture {
    manifest: GroupManifestV2,
    batch: EpochBatch,
    crl: QuorumRevocationList,
    grant: QuorumGrant,
    summary: GroupSyncSummary,
    gid: String,
    genesis_hash_b64: String,
    rv_key: [u8; 32],
    edge_key: [u8; 32],
    root_id: EndpointIdentity,
    edge_id: EndpointIdentity,
}

fn fixture(salt_byte: u8) -> Fixture {
    let root_id = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x21; 32]),
        SigningKeypair::from_seed([0x22; 32]),
    );
    let edge_id = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x31; 32]),
        SigningKeypair::from_seed([0x32; 32]),
    );
    let root_pub = root_id.signing_key().public_key().clone();
    let root_dev = root_id.device_id();
    let anchor = GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&[salt_byte; 16]),
        threshold: 1,
        initial_roots: vec![GenesisRoot {
            device_id: root_dev.clone(),
            signing_pub_hash: b64url_encode(&root_pub.sha256_hash()),
            votes: 1,
        }],
        recovery_commitment: None,
    };
    let genesis_hash = derive_genesis_hash(&anchor).unwrap();
    let gid = group_id_from_genesis_hash(&genesis_hash);
    let genesis_hash_b64 = b64url_encode(&genesis_hash);
    let rv_key = [0x44; 32];
    let edge_key = [0x55; 32];
    let mut root_signing_pubs = BTreeMap::new();
    root_signing_pubs.insert(root_dev.clone(), root_pub.to_b64url());

    let unsigned = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: genesis_hash_b64.clone(),
        name: "alpha".into(),
        seq: 1,
        root_epoch: 1,
        rv_seq: 1,
        min_wire_version: 2,
        ts: "2026-11-25T00:00:00Z".into(),
        expires_at: "2026-12-25T00:00:00Z".into(),
        sig_scheme: SIG_SCHEME_HYBRID_V1.into(),
        threshold: 1,
        roots: vec![GroupRootV2 {
            device_id: root_dev.clone(),
            votes: 1,
        }],
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(root_signing_pubs),
        recovery_commitment: None,
        recovery: None,
        rendezvous_key_hash: Some(rendezvous_key_hash_b64url(&gid, &rv_key).unwrap()),
        edge_bootstrap_hash: Some(edge_bootstrap_hash_b64url(&gid, &edge_key).unwrap()),
        members: vec![GroupMemberV2::new(
            root_id.static_key().public_bytes(),
            "root",
            GroupMemberMode::Root,
            &root_pub,
            vec!["direct:192.0.2.1:9000".into()],
            vec![format!("group.send:{gid}")],
        )],
        revoked_members: Vec::new(),
    };
    let sig =
        sign_manifest_share_deterministic(&unsigned, &root_dev, root_id.signing_key()).unwrap();
    let manifest = assemble_quorum_manifest(unsigned, vec![sig]).unwrap();

    let batch = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        epoch_manifests: vec![manifest.clone()],
        checkpoint_signing_pubs: None,
        tip: Some(manifest.clone()),
        quorum_grant: None,
    };

    let crl_unsigned = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: genesis_hash_b64.clone(),
        root_epoch: 1,
        seq: 1,
        revoked_devices: Vec::new(),
        revoked_nonces: Vec::new(),
        ts: "2026-11-25T00:00:00Z".into(),
    };
    let crl_sig =
        sign_quorum_crl_deterministic(&crl_unsigned, &root_dev, root_id.signing_key()).unwrap();
    let crl = assemble_quorum_crl(crl_unsigned, vec![crl_sig]).unwrap();

    let grant_unsigned = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        genesis_hash: genesis_hash_b64.clone(),
        root_epoch: 1,
        subject: edge_id.device_id(),
        mode: GroupMemberMode::Spoke,
        subject_static_pub: b64url_encode(edge_id.static_key().public_bytes()),
        caps: vec![format!("group.send:{gid}")],
        not_before: "2026-11-25T00:00:00Z".into(),
        not_after: "2026-12-05T00:00:00Z".into(),
        nonce: b64url_encode(&[0x77; 16]),
    };
    let grant_sig =
        sign_quorum_grant_deterministic(&grant_unsigned, &root_dev, root_id.signing_key()).unwrap();
    let grant = assemble_quorum_grant(grant_unsigned, vec![grant_sig]).unwrap();

    let summary = GroupSyncSummary {
        v: GROUP_V2_VERSION,
        group_id: gid.clone(),
        root_epoch: 1,
        seq: 1,
        crl_epoch: Some(1),
        crl_seq: Some(1),
    };

    Fixture {
        manifest,
        batch,
        crl,
        grant,
        summary,
        gid,
        genesis_hash_b64,
        rv_key,
        edge_key,
        root_id,
        edge_id,
    }
}

fn empty_hello(device_id: &str) -> SessionHello {
    SessionHello {
        device_id: device_id.into(),
        grant: None,
        crl_seq: None,
        groups: None,
        route_seq: None,
        upgrade: Vec::new(),
        group_v2: None,
        groups_v2: None,
        quorum_grant: None,
        share_claim: None,
    }
}

fn paired_rosters(
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    secret: Option<[u8; 32]>,
) -> (Roster, Roster) {
    let mut host_roster = Roster::new();
    host_roster
        .record_pending_pair(
            *client.static_key().public_bytes(),
            None,
            "cli".into(),
            "cli".into(),
            "abcd".into(),
        )
        .unwrap();
    host_roster
        .confirm_peer(&client.device_id(), Some("abcd"))
        .unwrap();
    if let Some(s) = secret {
        host_roster
            .upgrade_peer_to_v2(
                &client.device_id(),
                tendril_core::roster::V2PeerSecrets::new(s, [0x99; 32]),
            )
            .unwrap();
    }

    let mut client_roster = Roster::new();
    client_roster
        .insert_pinned_host(
            host.host_id().into(),
            "host".into(),
            *host.static_key().public_bytes(),
            Some(host.signing_key().public_key().clone()),
            0,
            vec![],
        )
        .unwrap();
    if let Some(s) = secret {
        client_roster
            .upgrade_peer_to_v2(
                host.host_id(),
                tendril_core::roster::V2PeerSecrets::new(s, [0x99; 32]),
            )
            .unwrap();
    }
    (host_roster, client_roster)
}

fn v1_wire(actions: Vec<SessionAction>) -> Vec<u8> {
    let mut out = Vec::new();
    for action in actions {
        if let SessionAction::WriteBytes(b) = action {
            out.extend_from_slice(&b);
        }
    }
    out
}

fn v2_wire(actions: Vec<V2SessionAction>) -> Vec<u8> {
    let mut out = Vec::new();
    for action in actions {
        if let V2SessionAction::WriteBytes(b) = action {
            out.extend_from_slice(&b);
        }
    }
    out
}

fn establish_v1(
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    configure: impl FnOnce(SessionMachine) -> SessionMachine,
) -> (SessionMachine, SessionMachine, Roster, Roster) {
    let (mut host_roster, mut client_roster) = paired_rosters(host, client, None);
    let mut init =
        configure(SessionMachine::new_initiator(client, host.host_id(), None, None, None).unwrap());
    let mut resp = SessionMachine::new_responder(host, None).unwrap();

    let m1 = v1_wire(init.start().unwrap());
    let m2 = v1_wire(
        resp.feed_bytes(&m1, NOW_UNIX, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v1_wire(
        init.feed_bytes(&m2, NOW_UNIX, NOW_MS, &mut client_roster)
            .unwrap(),
    );
    resp.feed_bytes(&m3, NOW_UNIX, NOW_MS, &mut host_roster)
        .unwrap();
    (init, resp, host_roster, client_roster)
}

fn establish_v2(
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    init_padding: PaddingPolicy,
    resp_padding: PaddingPolicy,
    configure: impl FnOnce(V2SessionInitiator) -> V2SessionInitiator,
) -> (V2SessionInitiator, V2SessionResponder, Roster, Roster) {
    let secret = [0x88; 32];
    let (mut host_roster, mut client_roster) = paired_rosters(host, client, Some(secret));
    let mut init = configure(
        V2SessionInitiator::new(client, host.host_id(), secret, None, None)
            .unwrap()
            .with_padding_policy(init_padding),
    );
    let mut resp = V2SessionResponder::new(host)
        .unwrap()
        .with_padding_policy(resp_padding);

    let m1 = v2_wire(init.start(NOW_UNIX).unwrap());
    let m2 = v2_wire(
        resp.feed_bytes(&m1, NOW_UNIX, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        init.feed_bytes(&m2, NOW_UNIX, NOW_MS, &mut client_roster)
            .unwrap(),
    );
    resp.feed_bytes(&m3, NOW_UNIX, NOW_MS, &mut host_roster)
        .unwrap();
    (init, resp, host_roster, client_roster)
}

fn establish_v2_raw_initiator_res(
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    resp_padding: PaddingPolicy,
    hello: SessionHello,
) -> (
    V2SessionResponder,
    tendril_core::noise::NoiseTransport,
    Roster,
    Result<Vec<V2SessionAction>, CoreError>,
) {
    let secret = [0x88; 32];
    let (mut host_roster, _) = paired_rosters(host, client, Some(secret));
    let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
    let mut raw_init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(client.static_key().secret_bytes())
        .prologue(&preamble)
        .build_initiator()
        .unwrap();
    let nonce = [0x12; 16];
    let msg1 = raw_init
        .write_msg1_with_payload(|e_pub, ek_bytes| {
            use sha2::{Digest, Sha256};
            let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
            let mac = compute_rendezvous_mac(&secret, &preamble, e_pub, &ek_hash, &nonce, NOW_UNIX);
            let mut p = Vec::with_capacity(56);
            p.extend_from_slice(&nonce);
            p.extend_from_slice(&NOW_UNIX.to_be_bytes());
            p.extend_from_slice(&mac);
            Ok(p)
        })
        .unwrap();
    let mut w1 = preamble.to_vec();
    w1.extend_from_slice(&encode_frame(&msg1).unwrap());

    let mut resp = V2SessionResponder::new(host)
        .unwrap()
        .with_padding_policy(resp_padding);
    let mut cache = RendezvousReplayCache::new();
    let m2 = v2_wire(
        resp.feed_bytes_with_replay_cache(&w1, NOW_UNIX, NOW_MS, &mut host_roster, &mut cache)
            .unwrap(),
    );
    let (env, h_pre) = raw_init
        .read_msg2_with_pre_payload_hash(decode_frame(&m2).unwrap().0)
        .unwrap();
    let hh_json = unseal_v2_hello_envelope(&secret, &nonce, &h_pre, &env).unwrap();
    let hh: HostHello = serde_json::from_slice(&hh_json).unwrap();
    assert_eq!(hh.proto_version, 2);

    let msg3_json = serde_json::to_vec(&hello).unwrap();
    let msg3 = raw_init
        .write_message_vec(&pad_msg3_payload(&msg3_json).unwrap())
        .unwrap();
    let res = resp.feed_bytes_with_replay_cache(
        &encode_frame(&msg3).unwrap(),
        NOW_UNIX,
        NOW_MS,
        &mut host_roster,
        &mut cache,
    );
    (
        resp,
        raw_init.into_transport_mode().unwrap(),
        host_roster,
        res,
    )
}

fn establish_v2_raw_responder(
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    init_padding: PaddingPolicy,
    configure: impl FnOnce(V2SessionInitiator) -> V2SessionInitiator,
) -> (
    V2SessionInitiator,
    tendril_core::noise::NoiseTransport,
    Roster,
) {
    let secret = [0x88; 32];
    let (_, mut client_roster) = paired_rosters(host, client, Some(secret));
    let mut init = configure(
        V2SessionInitiator::new(client, host.host_id(), secret, None, None)
            .unwrap()
            .with_padding_policy(init_padding),
    );
    let w1 = v2_wire(init.start(NOW_UNIX).unwrap());
    let preamble: [u8; 6] = w1[..6].try_into().unwrap();
    let (msg1_body, _) = decode_frame(&w1[6..]).unwrap();
    let mut r_nonce = [0u8; 16];
    r_nonce.copy_from_slice(
        &msg1_body[tendril_core::noise::MSG1_LEN..tendril_core::noise::MSG1_LEN + 16],
    );

    let mut raw_resp = NoiseHfsHandshakeBuilder::new()
        .local_private_key(host.static_key().secret_bytes())
        .prologue(&preamble)
        .build_responder()
        .unwrap();
    raw_resp.read_message_vec(msg1_body).unwrap();
    let msg2 = raw_resp
        .write_msg2_with_hash(|h_pre| {
            let proof = tendril_core::identity::sign_host_key_proof(
                host.signing_key(),
                h_pre,
                host.static_key().public_bytes(),
            )?;
            let hh = HostHello {
                host_id: host.host_id().into(),
                proto_version: 2,
                signing_pub: host.signing_key().public_key().to_b64url(),
                key_proof: b64url_encode(&proof),
                rotation: Vec::new(),
                upgrade: Vec::new(),
            };
            let hh_json = serde_json::to_vec(&hh).map_err(|e| CoreError::Json(e.to_string()))?;
            seal_v2_hello_envelope(&secret, &r_nonce, h_pre, &hh_json)
        })
        .unwrap();
    let m3 = v2_wire(
        init.feed_bytes(
            &encode_frame(&msg2).unwrap(),
            NOW_UNIX,
            NOW_MS,
            &mut client_roster,
        )
        .unwrap(),
    );
    raw_resp
        .read_message_vec(decode_frame(&m3).unwrap().0)
        .unwrap();
    (init, raw_resp.into_transport_mode().unwrap(), client_roster)
}

fn establish_v2_raw_initiator(
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    resp_padding: PaddingPolicy,
    hello: SessionHello,
) -> (
    V2SessionResponder,
    tendril_core::noise::NoiseTransport,
    Roster,
) {
    let (resp, tx, roster, res) = establish_v2_raw_initiator_res(host, client, resp_padding, hello);
    res.unwrap();
    (resp, tx, roster)
}

fn establish_v1_raw_peer(
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    hello: SessionHello,
) -> (SessionMachine, tendril_core::noise::NoiseTransport, Roster) {
    let (mut host_roster, _) = paired_rosters(host, client, None);
    let preamble = Preamble::v1(Intent::Session).encode();
    let mut raw_init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(client.static_key().secret_bytes())
        .prologue(&preamble)
        .build_initiator()
        .unwrap();
    let msg1 = raw_init.write_message_vec(&[]).unwrap();
    let mut w1 = preamble.to_vec();
    w1.extend_from_slice(&encode_frame(&msg1).unwrap());
    let mut resp = SessionMachine::new_responder(host, None).unwrap();
    let m2 = v1_wire(
        resp.feed_bytes(&w1, NOW_UNIX, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    raw_init
        .read_message_vec(decode_frame(&m2).unwrap().0)
        .unwrap();
    let msg3 = raw_init
        .write_message_vec(&serde_json::to_vec(&hello).unwrap())
        .unwrap();
    resp.feed_bytes(
        &encode_frame(&msg3).unwrap(),
        NOW_UNIX,
        NOW_MS,
        &mut host_roster,
    )
    .unwrap();
    (resp, raw_init.into_transport_mode().unwrap(), host_roster)
}

fn raw_v1_noise_frame(
    tx: &mut tendril_core::noise::NoiseTransport,
    kind: InnerFrameType,
    payload: &[u8],
) -> Vec<u8> {
    let inner = encode_inner_frame(kind, payload).unwrap();
    encode_frame(&tx.write_message_vec(&inner).unwrap()).unwrap()
}

fn raw_v2_padded_frame(
    tx: &mut tendril_core::noise::NoiseTransport,
    kind: InnerFrameType,
    payload: &[u8],
    policy: &PaddingPolicy,
) -> Vec<u8> {
    let pt = pad_inner_frame(kind, payload, policy).unwrap();
    encode_frame(&tx.write_message_vec(&pt).unwrap()).unwrap()
}

fn make_chunk(
    bundle_id: u32,
    kind: u8,
    total_len: u32,
    chunk_idx: u16,
    total_chunks: u16,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(BUNDLE_CHUNK_HEADER_LEN + body.len());
    out.extend_from_slice(&bundle_id.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&chunk_idx.to_be_bytes());
    out.extend_from_slice(&total_chunks.to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[test]
fn session_hello_v2_serialization_and_validation() {
    let fx = fixture(0x01);
    let dev = fx.edge_id.device_id();

    let base = empty_hello(&dev);
    let base_json = serde_json::to_string(&base).unwrap();
    assert_eq!(base_json, format!(r#"{{"device_id":"{dev}"}}"#));
    assert!(!base_json.contains("group_v2"));
    assert!(!base_json.contains("groups_v2"));
    assert!(!base_json.contains("quorum_grant"));
    assert_eq!(
        serde_json::from_str::<SessionHello>(&base_json).unwrap(),
        base
    );

    let admin_push = SessionHello {
        group_v2: Some(true),
        upgrade: vec![UPGRADE_CAP_WEBRTC_V1.into()],
        ..base.clone()
    };
    let admin_json = serde_json::to_string(&admin_push).unwrap();
    assert_eq!(
        serde_json::from_str::<SessionHello>(&admin_json).unwrap(),
        admin_push
    );

    let seq = GroupSeqV2 {
        group_id: fx.gid.clone(),
        seq: 1,
        root_epoch: 1,
        crl_epoch: Some(1),
        crl_seq: Some(2),
    };
    let group_dial = SessionHello {
        group_v2: Some(true),
        groups_v2: Some(vec![seq.clone()]),
        quorum_grant: Some(fx.grant.clone()),
        upgrade: vec![UPGRADE_CAP_WEBRTC_V1.into()],
        ..base.clone()
    };
    let dial_json = serde_json::to_string(&group_dial).unwrap();
    assert_eq!(
        serde_json::from_str::<SessionHello>(&dial_json).unwrap(),
        group_dial
    );

    let dial_no_grant = SessionHello {
        quorum_grant: None,
        groups_v2: Some(vec![GroupSeqV2 {
            crl_epoch: None,
            crl_seq: None,
            ..seq.clone()
        }]),
        ..group_dial.clone()
    };
    let no_grant_json = serde_json::to_string(&dial_no_grant).unwrap();
    assert!(!no_grant_json.contains("crl_epoch"));
    assert!(!no_grant_json.contains("quorum_grant"));
    assert_eq!(
        serde_json::from_str::<SessionHello>(&no_grant_json).unwrap(),
        dial_no_grant
    );

    let seq_json = serde_json::to_value(&seq).unwrap();
    let seq_no_crl = serde_json::json!({
        "group_id": fx.gid,
        "seq": 1,
        "root_epoch": 1
    });
    let bad_cases = vec![
        serde_json::json!({ "device_id": dev, "group_v2": false }),
        serde_json::json!({ "device_id": dev, "group_v2": null }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": null }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [seq_json, seq_no_crl] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [{ "group_id": fx.gid, "seq": 1, "root_epoch": 1, "crl_epoch": 1 }] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [{ "group_id": fx.gid, "seq": 1, "root_epoch": 1, "crl_seq": 1 }] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [{ "group_id": fx.gid, "seq": 1, "root_epoch": 1, "crl_epoch": null }] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [{ "group_id": fx.gid, "seq": 1, "root_epoch": 1, "crl_seq": null }] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [{ "group_id": fx.gid, "seq": 0, "root_epoch": 1 }] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [{ "group_id": fx.gid, "seq": MAX_GROUP_V2_SEQ + 1, "root_epoch": 1 }] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [{ "group_id": "bad", "seq": 1, "root_epoch": 1 }] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "groups_v2": [{ "group_id": fx.gid, "seq": 1, "root_epoch": 1, "extra": 1 }] }),
        serde_json::json!({ "device_id": dev, "groups_v2": [seq_no_crl] }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "quorum_grant": null }),
        serde_json::json!({ "device_id": dev, "group_v2": true, "quorum_grant": fx.grant }),
        serde_json::json!({
            "device_id": dev,
            "group_v2": true,
            "groups_v2": [{ "group_id": OTHER_GID, "seq": 1, "root_epoch": 1 }],
            "quorum_grant": fx.grant
        }),
        serde_json::json!({
            "device_id": dev,
            "group_v2": true,
            "groups_v2": [seq_no_crl],
            "groups": [{ "group_id": fx.gid, "seq": 1 }]
        }),
        serde_json::json!({
            "device_id": dev,
            "group_v2": true,
            "groups_v2": [seq_no_crl],
            "grant": {
                "v": 1,
                "issuer": dev,
                "subject": dev,
                "caps": ["fs.read:/tmp"],
                "not_before": "2026-11-25T00:00:00Z",
                "not_after": "2026-12-05T00:00:00Z",
                "nonce": "nonce",
                "sig": "sig"
            }
        }),
        serde_json::json!({ "device_id": dev, "unknown_field": 1 }),
    ];
    for (idx, case) in bad_cases.into_iter().enumerate() {
        assert!(
            serde_json::from_value::<SessionHello>(case).is_err(),
            "case {idx} should fail"
        );
    }
    let mut bad_manual = SessionHello {
        groups: Some(vec![GroupSeq {
            group_id: fx.gid.clone(),
            seq: 1,
        }]),
        group_v2: Some(true),
        groups_v2: Some(vec![seq]),
        ..base
    };
    assert!(bad_manual.validate().is_err());
    bad_manual.groups = None;
    bad_manual.group_v2 = Some(false);
    assert!(bad_manual.validate().is_err());
}

#[test]
fn edge_bootstrap_frame_codec_redaction_and_gates() {
    let fx = fixture(0x02);
    let frame = GroupEdgeBootstrapFrame::new(fx.gid.clone(), 7, fx.edge_key).unwrap();
    let encoded = encode_group_edge_bootstrap_frame(&frame).unwrap();
    assert_eq!(encoded.len(), 60);
    let decoded = decode_group_edge_bootstrap_frame(&encoded[..]).unwrap();
    assert_eq!(decoded, frame);
    assert_eq!(decoded.group_id(), fx.gid);
    assert_eq!(decoded.rv_seq(), 7);
    assert_eq!(decoded.edge_bootstrap(), &fx.edge_key);

    let key_hex = hex::encode(fx.edge_key);
    let dbg = format!("{frame:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains(&key_hex));
    assert!(!dbg.contains(&format!("{:?}", &fx.edge_key[..4])));

    let inner_dbg = format!(
        "{:?}",
        V2InnerFrame::Frame {
            kind: InnerFrameType::GroupEdgeBootstrap,
            payload: zeroize::Zeroizing::new(encoded.to_vec()),
        }
    );
    assert!(inner_dbg.contains("<redacted>"));
    assert!(!inner_dbg.contains(&format!("{}", fx.edge_key[0])));

    let mut bad_rv_zero = *encoded;
    bad_rv_zero[20..28].copy_from_slice(&0u64.to_be_bytes());
    assert!(decode_group_edge_bootstrap_frame(&bad_rv_zero).is_err());

    let mut bad_rv_max = *encoded;
    bad_rv_max[20..28].copy_from_slice(&(MAX_GROUP_V2_SEQ + 1).to_be_bytes());
    assert!(decode_group_edge_bootstrap_frame(&bad_rv_max).is_err());

    let mut bad_gid = *encoded;
    bad_gid[..20].copy_from_slice(b"grp_ZZZZZZZZZZZZZZZZ");
    assert!(decode_group_edge_bootstrap_frame(&bad_gid).is_err());

    assert!(decode_group_edge_bootstrap_frame(&encoded[..59]).is_err());
    assert!(decode_group_edge_bootstrap_frame(&[0u8; 61]).is_err());

    // Bare 0x0F rejected on Wire v2 under both enabled and disabled padding.
    let bare = encode_inner_frame(InnerFrameType::GroupEdgeBootstrap, &encoded[..]).unwrap();
    assert_eq!(
        decode_v2_inner_frame(&bare, true),
        Err(CoreError::UnknownInnerFrameType(0x0F))
    );
    assert_eq!(
        decode_v2_inner_frame(&bare, false),
        Err(CoreError::UnknownInnerFrameType(0x0F))
    );

    // Padding-disabled v2 initiator clears opt-in and rejects send/receive.
    let (mut init_nopad, mut resp_nopad, mut host_roster, mut client_roster) = establish_v2(
        &fx.root_id,
        &fx.edge_id,
        PaddingPolicy::disabled(),
        PaddingPolicy::disabled(),
        |i| i.with_group_v2_opt_in(true).unwrap(),
    );
    assert!(!init_nopad.supports_group_v2());
    assert!(!resp_nopad.supports_group_v2());
    assert_eq!(resp_nopad.peer_group_v2(), None);
    init_nopad.set_group_v2_supported(true);
    resp_nopad.set_group_v2_supported(true);
    assert_eq!(
        resp_nopad.seal_group_edge_bootstrap(&frame, NOW_MS),
        Err(CoreError::UnknownInnerFrameType(0x0F))
    );
    assert_eq!(
        init_nopad.seal_group_bundle(GroupBundleKind::GroupSyncSummary, b"{}", NOW_MS),
        Err(CoreError::UnknownInnerFrameType(0x0E))
    );

    // Bare 0x0F sent to padding-disabled responder is rejected with UnknownInnerFrameType.
    let (mut resp_raw_nopad, mut raw_tx, mut rr) = establish_v2_raw_initiator(
        &fx.root_id,
        &fx.edge_id,
        PaddingPolicy::disabled(),
        empty_hello(&fx.edge_id.device_id()),
    );
    let bare_wire = raw_v1_noise_frame(
        &mut raw_tx,
        InnerFrameType::GroupEdgeBootstrap,
        &encoded[..],
    );
    assert_eq!(
        resp_raw_nopad.feed_bytes(&bare_wire, NOW_UNIX, NOW_MS, &mut rr),
        Err(CoreError::UnknownInnerFrameType(0x0F))
    );

    // Cross-group 0x0F and 0x0B rejected with GroupUnauthorized on bound sessions.
    let (mut init_v2, mut resp_v2, mut hr, mut cr) = establish_v2(
        &fx.root_id,
        &fx.edge_id,
        PaddingPolicy::v2_default(),
        PaddingPolicy::v2_default(),
        |i| {
            i.with_groups_v2(
                GroupSeqV2 {
                    group_id: fx.gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                None,
            )
            .unwrap()
        },
    );
    init_v2.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Spoke),
        Some(GroupMemberMode::Root),
    );
    let ok_wire = v2_wire(resp_v2.seal_group_edge_bootstrap(&frame, NOW_MS).unwrap());
    let events = init_v2
        .feed_bytes(&ok_wire, NOW_UNIX, NOW_MS, &mut cr)
        .unwrap();
    assert_eq!(
        events,
        vec![V2SessionAction::GroupEdgeBootstrapReceived(frame.clone())]
    );

    let other_0f = GroupEdgeBootstrapFrame::new(OTHER_GID, 1, [0x66; 32]).unwrap();
    assert!(matches!(
        resp_v2.seal_group_edge_bootstrap(&other_0f, NOW_MS),
        Err(CoreError::GroupUnauthorized(_))
    ));
    resp_v2.set_group_session_binding(None, None, None);
    let bad_0f_wire = v2_wire(
        resp_v2
            .seal_group_edge_bootstrap(&other_0f, NOW_MS)
            .unwrap(),
    );
    assert!(matches!(
        init_v2.feed_bytes(&bad_0f_wire, NOW_UNIX, NOW_MS, &mut cr),
        Err(CoreError::GroupUnauthorized(_))
    ));
    assert!(init_v2.is_closed());

    let (mut init_0b, mut resp_0b, _, mut cr2) = establish_v2(
        &fx.root_id,
        &fx.edge_id,
        PaddingPolicy::v2_default(),
        PaddingPolicy::v2_default(),
        |i| i.with_group_v2_opt_in(true).unwrap(),
    );
    init_0b.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Mesh),
        Some(GroupMemberMode::Root),
    );
    let wrong_rv = encode_group_rendezvous_frame(OTHER_GID, 1, &fx.rv_key).unwrap();
    let wrong_rv_wire = v2_wire(
        resp_0b
            .seal_group_rendezvous(&wrong_rv[..], NOW_MS)
            .unwrap(),
    );
    assert!(matches!(
        init_0b.feed_bytes(&wrong_rv_wire, NOW_UNIX, NOW_MS, &mut cr2),
        Err(CoreError::GroupUnauthorized(_))
    ));
    assert!(init_0b.is_closed());

    // Unnegotiated initiator silently discards malformed 0x0F before parse; responder closes.
    let (mut init_plain, mut resp_plain, _, mut cr3) = establish_v2(
        &fx.root_id,
        &fx.edge_id,
        PaddingPolicy::v2_default(),
        PaddingPolicy::v2_default(),
        |i| i,
    );
    assert!(!init_plain.supports_group_v2());
    assert!(!resp_plain.supports_group_v2());
    assert!(matches!(
        resp_plain.seal_group_edge_bootstrap(&frame, NOW_MS),
        Err(CoreError::NotReady(_))
    ));
    // Force responder to send a malformed 0x0F (via raw Noise transport) to unnegotiated initiator.
    let (mut resp_v1_unneg, mut raw_v1_tx, mut hr_v1) = establish_v1_raw_peer(
        &fx.root_id,
        &fx.edge_id,
        empty_hello(&fx.edge_id.device_id()),
    );
    let malformed_0f =
        raw_v1_noise_frame(&mut raw_v1_tx, InnerFrameType::GroupEdgeBootstrap, b"bad");
    assert_eq!(
        resp_v1_unneg.feed_bytes(&malformed_0f, NOW_UNIX, NOW_MS, &mut hr_v1),
        Err(CoreError::InvalidInnerFramePayload(
            "unsolicited GROUP_EDGE_BOOTSTRAP from unnegotiated peer"
        ))
    );
    assert!(resp_v1_unneg.is_closed());

    let mut unneg_state = GroupV2SessionState::new(true);
    assert_eq!(
        unneg_state.receive_edge_bootstrap(b"not-60-bytes"),
        Ok(None)
    );
    assert_eq!(unneg_state.receive_bundle_chunk(b"x", NOW_MS), Ok(None));
    let mut unneg_resp = GroupV2SessionState::new(false);
    assert!(matches!(
        unneg_resp.receive_edge_bootstrap(b"not-60-bytes"),
        Err(CoreError::InvalidInnerFramePayload(_))
    ));
    assert!(matches!(
        unneg_resp.receive_bundle_chunk(b"x", NOW_MS),
        Err(CoreError::InvalidInnerFramePayload(_))
    ));
    let _ = (
        &mut host_roster,
        &mut client_roster,
        &mut hr,
        &mut cr3,
        &mut init_plain,
    );
}

#[test]
fn group_bundle_round_trip_all_kinds_v1_and_v2() {
    let fx = fixture(0x03);
    let m_bytes = fx.manifest.to_wire_bytes().unwrap();
    let b_bytes = fx.batch.to_wire_bytes().unwrap();
    let c_bytes = fx.crl.to_wire_bytes().unwrap();
    let g_bytes = fx.grant.to_wire_bytes().unwrap();
    let s_bytes = fx.summary.to_wire_bytes().unwrap();

    // Wire v1 round-trip (hub <-> hub for 0x01..=0x03/0x05; separate pair for 0x04 hub <-> edge).
    let (mut init_v1, mut resp_v1, mut hr1, mut cr1) =
        establish_v1(&fx.root_id, &fx.edge_id, |i| {
            i.with_groups_v2(
                GroupSeqV2 {
                    group_id: fx.gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                None,
            )
            .unwrap()
        });
    assert!(init_v1.supports_group_v2());
    assert!(resp_v1.supports_group_v2());
    assert_eq!(resp_v1.peer_group_v2(), Some(true));
    assert_eq!(resp_v1.peer_groups_v2().unwrap().len(), 1);
    init_v1.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Mesh),
        Some(GroupMemberMode::Root),
    );
    resp_v1.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Root),
        Some(GroupMemberMode::Mesh),
    );

    let cases = [
        (
            GroupBundleKind::ManifestV2,
            m_bytes.as_slice(),
            GroupBundleArtifact::ManifestV2(Box::new(fx.manifest.clone())),
        ),
        (
            GroupBundleKind::EpochBatch,
            b_bytes.as_slice(),
            GroupBundleArtifact::EpochBatch(Box::new(fx.batch.clone())),
        ),
        (
            GroupBundleKind::QuorumCrl,
            c_bytes.as_slice(),
            GroupBundleArtifact::QuorumCrl(Box::new(fx.crl.clone())),
        ),
        (
            GroupBundleKind::GroupSyncSummary,
            s_bytes.as_slice(),
            GroupBundleArtifact::GroupSyncSummary(fx.summary.clone()),
        ),
    ];
    for (kind, bytes, expected) in &cases {
        let w = v1_wire(resp_v1.send_group_bundle(*kind, bytes, NOW_MS).unwrap());
        let actions = init_v1.feed_bytes(&w, NOW_UNIX, NOW_MS, &mut cr1).unwrap();
        assert_eq!(
            actions,
            vec![SessionAction::GroupBundleReceived(Box::new(
                expected.clone()
            ))]
        );
    }

    // Wire v1 0x04 round-trip on hub <-> edge.
    let (mut init_e1, mut resp_h1, mut hr_e1, mut cr_e1) =
        establish_v1(&fx.root_id, &fx.edge_id, |i| {
            i.with_groups_v2(
                GroupSeqV2 {
                    group_id: fx.gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                Some(fx.grant.clone()),
            )
            .unwrap()
        });
    assert_eq!(resp_h1.peer_quorum_grant(), Some(&fx.grant));
    init_e1.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Spoke),
        Some(GroupMemberMode::Root),
    );
    resp_h1.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Root),
        Some(GroupMemberMode::Spoke),
    );
    let wg1 = v1_wire(
        resp_h1
            .send_group_bundle(GroupBundleKind::QuorumGrant, &g_bytes, NOW_MS)
            .unwrap(),
    );
    assert_eq!(
        init_e1
            .feed_bytes(&wg1, NOW_UNIX, NOW_MS, &mut cr_e1)
            .unwrap(),
        vec![SessionAction::GroupBundleReceived(Box::new(
            GroupBundleArtifact::QuorumGrant(Box::new(fx.grant.clone()))
        ))]
    );
    let wg1_rev = v1_wire(
        init_e1
            .send_group_bundle(GroupBundleKind::QuorumGrant, &g_bytes, NOW_MS)
            .unwrap(),
    );
    assert_eq!(
        resp_h1
            .feed_bytes(&wg1_rev, NOW_UNIX, NOW_MS, &mut hr_e1)
            .unwrap(),
        vec![SessionAction::GroupBundleReceived(Box::new(
            GroupBundleArtifact::QuorumGrant(Box::new(fx.grant.clone()))
        ))]
    );

    // Wire v2 multi-chunk round-trip with custom PaddingPolicy (max_bucket = 2048 -> max_chunk = 2031).
    let custom = PaddingPolicy::with_buckets(vec![256, 512, 1024, 2048], false).unwrap();
    let (mut init_v2, mut resp_v2, _, mut cr2) =
        establish_v2(&fx.root_id, &fx.edge_id, custom.clone(), custom, |i| {
            i.with_groups_v2(
                GroupSeqV2 {
                    group_id: fx.gid.clone(),
                    seq: 1,
                    root_epoch: 1,
                    crl_epoch: None,
                    crl_seq: None,
                },
                None,
            )
            .unwrap()
        });
    init_v2.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Mesh),
        Some(GroupMemberMode::Root),
    );
    resp_v2.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Root),
        Some(GroupMemberMode::Mesh),
    );
    let mut multi_chunks_sent = 0usize;
    for (kind, bytes, expected) in &cases {
        let actions = resp_v2.seal_group_bundle(*kind, bytes, NOW_MS).unwrap();
        if *kind == GroupBundleKind::EpochBatch {
            assert!(actions.len() > 1, "expected multi-chunk EpochBatch");
            multi_chunks_sent = actions.len();
        }
        let w = v2_wire(actions);
        let got = init_v2.feed_bytes(&w, NOW_UNIX, NOW_MS, &mut cr2).unwrap();
        assert_eq!(
            got,
            vec![V2SessionAction::GroupBundleReceived(Box::new(
                expected.clone()
            ))]
        );
    }
    assert!(multi_chunks_sent >= 2);
    let _ = (&mut hr1, &fx.genesis_hash_b64);
}

#[test]
fn custom_bucket_chunking_and_atomic_pre_send_failure() {
    let fx = fixture(0x04);

    // max_bucket = 17 fails FrameTooLarge; 18 allows 1 B payload but refuses multi-chunk < 1024 B.
    assert!(matches!(
        chunk_group_bundle(1, GroupBundleKind::ManifestV2, b"x", Some(17)),
        Err(CoreError::FrameTooLarge { len: 18, max: 17 })
    ));
    assert_eq!(
        chunk_group_bundle(1, GroupBundleKind::ManifestV2, b"x", Some(18))
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        chunk_group_bundle(1, GroupBundleKind::ManifestV2, b"xy", Some(18)),
        Err(CoreError::GroupBundleTooLarge { .. })
    ));
    // 1024 + 17 = 1041 fits multi-chunk; 32 * 1024 = 32768 ok, 32769 exceeds 32 chunks.
    let c32 = chunk_group_bundle(
        1,
        GroupBundleKind::EpochBatch,
        &vec![b'a'; 32 * 1024],
        Some(1041),
    )
    .unwrap();
    assert_eq!(c32.len(), MAX_BUNDLE_CHUNKS);
    assert!(matches!(
        chunk_group_bundle(
            1,
            GroupBundleKind::EpochBatch,
            &vec![b'a'; 32 * 1024 + 1],
            Some(1041)
        ),
        Err(CoreError::GroupBundleTooLarge { .. })
    ));

    // Pre-send failure on Wire v2 must leave TX cipher state/nonces untouched.
    let small = PaddingPolicy::with_buckets(vec![256, 512, 1024], false).unwrap();
    let (mut init_v2, mut resp_v2, _, mut cr) =
        establish_v2(&fx.root_id, &fx.edge_id, small.clone(), small, |i| {
            i.with_group_v2_opt_in(true).unwrap()
        });
    // 1007 = 1024 - 17 max chunk; b_bytes exceeds 32 * 1007 = 32224? Check with 33 * 1007 bytes.
    let too_many_chunks = vec![b'x'; 33 * 1007];
    assert!(matches!(
        resp_v2.seal_group_bundle(GroupBundleKind::EpochBatch, &too_many_chunks, NOW_MS),
        Err(CoreError::GroupBundleTooLarge { .. })
    ));
    // Subsequent valid frame must decrypt cleanly (proving TX nonce never advanced).
    let ping_wire = v2_wire(resp_v2.seal_ping(42, NOW_MS).unwrap());
    let pong_wire = v2_wire(
        init_v2
            .feed_bytes(&ping_wire, NOW_UNIX, NOW_MS, &mut cr)
            .unwrap(),
    );
    assert!(!pong_wire.is_empty());

    // Bare 0x0E rejected on Wire v2.
    let bare_0e = encode_inner_frame(InnerFrameType::GroupBundle, &c32[0]).unwrap();
    assert_eq!(
        decode_v2_inner_frame(&bare_0e, true),
        Err(CoreError::UnknownInnerFrameType(0x0E))
    );
    assert_eq!(
        decode_v2_inner_frame(&bare_0e, false),
        Err(CoreError::UnknownInnerFrameType(0x0E))
    );
}

#[test]
fn group_bundle_mode_gates_header_bounds_rates_and_timeout() {
    let fx = fixture(0x05);
    let m_bytes = fx.manifest.to_wire_bytes().unwrap();
    let g_bytes = fx.grant.to_wire_bytes().unwrap();
    let s_bytes = fx.summary.to_wire_bytes().unwrap();

    // Mode gates: edge sending 0x01..=0x03/0x05 denied.
    for kind_byte in [0x01u8, 0x02, 0x03, 0x05] {
        let mut st = GroupV2SessionState::new(false);
        st.set_group_v2_supported(true);
        st.set_group_session_binding(
            Some(fx.gid.clone()),
            Some(GroupMemberMode::Root),
            Some(GroupMemberMode::Spoke),
        );
        let chunk = make_chunk(1, kind_byte, 2, 0, 1, b"{}");
        assert!(matches!(
            st.receive_bundle_chunk(&chunk, NOW_MS),
            Err(CoreError::GroupModeDenied(_))
        ));
    }

    // 0x04 denied on root<->root, mesh<->mesh, root<->mesh, spoke<->spoke.
    for (local, peer) in [
        (GroupMemberMode::Root, GroupMemberMode::Root),
        (GroupMemberMode::Mesh, GroupMemberMode::Mesh),
        (GroupMemberMode::Root, GroupMemberMode::Mesh),
        (GroupMemberMode::Spoke, GroupMemberMode::Spoke),
    ] {
        let mut st = GroupV2SessionState::new(true);
        st.set_group_v2_supported(true);
        st.set_group_session_binding(Some(fx.gid.clone()), Some(local), Some(peer));
        let chunk = make_chunk(1, 0x04, 2, 0, 1, b"{}");
        assert!(matches!(
            st.receive_bundle_chunk(&chunk, NOW_MS),
            Err(CoreError::GroupModeDenied(_))
        ));
    }

    // 0x05 denied on unbound, denied on responder, and 2nd 0x05 denied with ProtocolViolation.
    let mut unbound = GroupV2SessionState::new(true);
    unbound.set_group_v2_supported(true);
    assert!(matches!(
        unbound.receive_bundle_chunk(
            &make_chunk(1, 0x05, s_bytes.len() as u32, 0, 1, &s_bytes),
            NOW_MS
        ),
        Err(CoreError::GroupModeDenied(_))
    ));
    let mut hub_resp = GroupV2SessionState::new(false);
    hub_resp.set_group_v2_supported(true);
    hub_resp.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Root),
        Some(GroupMemberMode::Mesh),
    );
    assert!(matches!(
        hub_resp.receive_bundle_chunk(
            &make_chunk(1, 0x05, s_bytes.len() as u32, 0, 1, &s_bytes),
            NOW_MS
        ),
        Err(CoreError::GroupModeDenied(_))
    ));
    let mut hub_init = GroupV2SessionState::new(true);
    hub_init.set_group_v2_supported(true);
    hub_init.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Mesh),
        Some(GroupMemberMode::Root),
    );
    assert!(
        hub_init
            .receive_bundle_chunk(
                &make_chunk(1, 0x05, s_bytes.len() as u32, 0, 1, &s_bytes),
                NOW_MS
            )
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        hub_init.receive_bundle_chunk(
            &make_chunk(2, 0x05, s_bytes.len() as u32, 0, 1, &s_bytes),
            NOW_MS
        ),
        Err(CoreError::ProtocolViolation(_))
    ));

    // Header and bounds rejections.
    let fresh = || {
        let mut s = GroupV2SessionState::new(true);
        s.set_group_v2_supported(true);
        s
    };
    assert!(matches!(
        fresh().receive_bundle_chunk(&[0u8; 13], NOW_MS),
        Err(CoreError::InvalidInnerFramePayload(_))
    ));
    assert!(matches!(
        fresh().receive_bundle_chunk(
            &vec![0u8; BUNDLE_CHUNK_HEADER_LEN + MAX_BUNDLE_CHUNK_PAYLOAD + 1],
            NOW_MS
        ),
        Err(CoreError::GroupBundleTooLarge { .. })
    ));
    assert!(
        fresh()
            .receive_bundle_chunk(&make_chunk(0, 0x01, 2, 0, 1, b"{}"), NOW_MS)
            .is_err()
    );
    assert!(
        fresh()
            .receive_bundle_chunk(&make_chunk(1, 0x09, 2, 0, 1, b"{}"), NOW_MS)
            .is_err()
    );
    assert!(
        fresh()
            .receive_bundle_chunk(&make_chunk(1, 0x01, 0, 0, 1, b"{}"), NOW_MS)
            .is_err()
    );
    assert!(matches!(
        fresh().receive_bundle_chunk(
            &make_chunk(1, 0x01, (MAX_GROUP_V2_BUNDLE_LEN + 1) as u32, 0, 1, b"{}"),
            NOW_MS
        ),
        Err(CoreError::GroupBundleTooLarge { .. })
    ));
    assert!(matches!(
        fresh().receive_bundle_chunk(
            &make_chunk(
                1,
                0x05,
                (MAX_GROUP_SYNC_SUMMARY_LEN + 1) as u32,
                0,
                1,
                b"{}"
            ),
            NOW_MS
        ),
        Err(CoreError::GroupBundleTooLarge { .. })
    ));
    assert!(
        fresh()
            .receive_bundle_chunk(&make_chunk(1, 0x01, 2, 0, 0, b"{}"), NOW_MS)
            .is_err()
    );
    assert!(matches!(
        fresh().receive_bundle_chunk(&make_chunk(1, 0x01, 2, 0, 33, b"{}"), NOW_MS),
        Err(CoreError::GroupBundleTooLarge { .. })
    ));
    assert!(
        fresh()
            .receive_bundle_chunk(&make_chunk(1, 0x01, 2, 1, 1, b"{}"), NOW_MS)
            .is_err()
    );
    assert!(
        fresh()
            .receive_bundle_chunk(
                &make_chunk(1, 0x01, (MAX_BUNDLE_CHUNK_PAYLOAD + 1) as u32, 0, 1, b"{}"),
                NOW_MS
            )
            .is_err()
    );
    assert!(
        fresh()
            .receive_bundle_chunk(
                &make_chunk(
                    1,
                    0x01,
                    2000,
                    0,
                    2,
                    &vec![b'a'; MIN_NON_FINAL_CHUNK_LEN - 1]
                ),
                NOW_MS
            )
            .is_err()
    );
    assert!(
        fresh()
            .receive_bundle_chunk(&make_chunk(1, 0x01, 2, 0, 1, b"abc"), NOW_MS)
            .is_err()
    );
    assert!(
        fresh()
            .receive_bundle_chunk(
                &make_chunk(1, 0x01, 2, 0, 2, &vec![b'a'; MIN_NON_FINAL_CHUNK_LEN]),
                NOW_MS
            )
            .is_err()
    );

    // Overlapping 2nd in-flight bundle, out-of-order chunk, and final len mismatch.
    let mut ov = fresh();
    assert_eq!(
        ov.receive_bundle_chunk(&make_chunk(1, 0x01, 2048, 0, 2, &vec![b'a'; 1024]), NOW_MS),
        Ok(None)
    );
    assert!(matches!(
        ov.receive_bundle_chunk(&make_chunk(2, 0x01, 2048, 0, 2, &vec![b'a'; 1024]), NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    let mut ooo = fresh();
    assert!(matches!(
        ooo.receive_bundle_chunk(&make_chunk(1, 0x01, 2048, 1, 2, &vec![b'a'; 1024]), NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    let mut mismatch = fresh();
    assert_eq!(
        mismatch.receive_bundle_chunk(&make_chunk(1, 0x01, 2048, 0, 2, &vec![b'a'; 1024]), NOW_MS),
        Ok(None)
    );
    assert!(matches!(
        mismatch.receive_bundle_chunk(&make_chunk(1, 0x01, 2048, 1, 2, &vec![b'a'; 1023]), NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));

    // Rolling 10 s completion cap: 4 ok, 5th ProtocolViolation, ok again after 10 s.
    let mut rate = fresh();
    for id in 1..=4 {
        let got = rate
            .receive_bundle_chunk(
                &make_chunk(id, 0x01, m_bytes.len() as u32, 0, 1, &m_bytes),
                NOW_MS,
            )
            .unwrap();
        assert!(got.is_some());
    }
    assert!(matches!(
        rate.receive_bundle_chunk(
            &make_chunk(5, 0x01, m_bytes.len() as u32, 0, 1, &m_bytes),
            NOW_MS + 9_999
        ),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(
        rate.receive_bundle_chunk(
            &make_chunk(6, 0x01, m_bytes.len() as u32, 0, 1, &m_bytes),
            NOW_MS + BUNDLE_RATE_WINDOW_MS
        )
        .unwrap()
        .is_some()
    );

    // 0x04 1 / 10 s pre-parse drop (even malformed JSON is dropped silently inside window).
    let mut g_state = fresh();
    g_state.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Spoke),
        Some(GroupMemberMode::Root),
    );
    assert!(
        g_state
            .receive_bundle_chunk(
                &make_chunk(1, 0x04, g_bytes.len() as u32, 0, 1, &g_bytes),
                NOW_MS
            )
            .unwrap()
            .is_some()
    );
    assert_eq!(
        g_state.receive_bundle_chunk(&make_chunk(2, 0x04, 3, 0, 1, b"{{{"), NOW_MS + 9_999),
        Ok(None)
    );
    assert!(
        g_state
            .receive_bundle_chunk(
                &make_chunk(3, 0x04, g_bytes.len() as u32, 0, 1, &g_bytes),
                NOW_MS + BUNDLE_RATE_WINDOW_MS
            )
            .unwrap()
            .is_some()
    );

    // 10 s timeout via incoming chunk.
    let mut timeout_chunk = fresh();
    assert_eq!(
        timeout_chunk
            .receive_bundle_chunk(&make_chunk(1, 0x01, 2048, 0, 2, &vec![b'a'; 1024]), NOW_MS),
        Ok(None)
    );
    assert_eq!(
        timeout_chunk.receive_bundle_chunk(
            &make_chunk(1, 0x01, 2048, 1, 2, &vec![b'a'; 1024]),
            NOW_MS + BUNDLE_REASSEMBLY_TIMEOUT_MS
        ),
        Err(CoreError::GroupBundleTimeout)
    );

    // Cross-group artifact rejected with GroupUnauthorized.
    let mut bound = fresh();
    bound.set_group_session_binding(
        Some(OTHER_GID.into()),
        Some(GroupMemberMode::Mesh),
        Some(GroupMemberMode::Root),
    );
    assert!(matches!(
        bound.receive_bundle_chunk(
            &make_chunk(1, 0x01, m_bytes.len() as u32, 0, 1, &m_bytes),
            NOW_MS
        ),
        Err(CoreError::GroupUnauthorized(_))
    ));

    // Timeout via tick() on Wire v1 SessionMachine and Wire v2 V2SessionResponder.
    let (mut init_t1, mut raw_t1_tx, mut cr_t1) = {
        let (resp, tx, roster) = establish_v1_raw_peer(
            &fx.root_id,
            &fx.edge_id,
            SessionHello {
                group_v2: Some(true),
                ..empty_hello(&fx.edge_id.device_id())
            },
        );
        (resp, tx, roster)
    };
    let half_chunk = make_chunk(1, 0x01, 2048, 0, 2, &vec![b'a'; 1024]);
    let w_half = raw_v1_noise_frame(&mut raw_t1_tx, InnerFrameType::GroupBundle, &half_chunk);
    assert_eq!(
        init_t1
            .feed_bytes(&w_half, NOW_UNIX, NOW_MS, &mut cr_t1)
            .unwrap(),
        vec![]
    );
    assert_eq!(
        init_t1.tick(NOW_UNIX, NOW_MS + BUNDLE_REASSEMBLY_TIMEOUT_MS, &cr_t1),
        Err(CoreError::GroupBundleTimeout)
    );
    assert!(init_t1.is_closed());

    let policy = PaddingPolicy::v2_default();
    let (mut resp_t2, mut raw_t2_tx, mut hr_t2) = establish_v2_raw_initiator(
        &fx.root_id,
        &fx.edge_id,
        policy.clone(),
        SessionHello {
            group_v2: Some(true),
            ..empty_hello(&fx.edge_id.device_id())
        },
    );
    let w2_half = raw_v2_padded_frame(
        &mut raw_t2_tx,
        InnerFrameType::GroupBundle,
        &half_chunk,
        &policy,
    );
    assert_eq!(
        resp_t2
            .feed_bytes(&w2_half, NOW_UNIX, NOW_MS, &mut hr_t2)
            .unwrap(),
        vec![]
    );
    assert_eq!(
        resp_t2.tick(NOW_UNIX, NOW_MS + BUNDLE_REASSEMBLY_TIMEOUT_MS, &hr_t2),
        Err(CoreError::GroupBundleTimeout)
    );
    assert!(resp_t2.is_closed());

    // Ensure SealedSession::unseal rejects bare 0x0E and 0x0F even under v2_default.
    let mut s_init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(fx.edge_id.static_key().secret_bytes())
        .build_initiator()
        .unwrap();
    let mut s_resp = NoiseHfsHandshakeBuilder::new()
        .local_private_key(fx.root_id.static_key().secret_bytes())
        .build_responder()
        .unwrap();
    let m1 = s_init.write_message_vec(&[]).unwrap();
    s_resp.read_message_vec(&m1).unwrap();
    let m2 = s_resp.write_message_vec(&[]).unwrap();
    s_init.read_message_vec(&m2).unwrap();
    let m3 = s_init.write_message_vec(&[]).unwrap();
    s_resp.read_message_vec(&m3).unwrap();
    let mut raw_tx = s_init.into_transport_mode().unwrap();
    let mut sealed_rx = SealedSession::with_v2_policies(
        s_resp.into_transport_mode().unwrap(),
        PaddingPolicy::v2_default(),
        RekeyThresholds::default(),
        None,
        NOW_MS,
    );
    let bare_0e_ct = raw_tx
        .write_message_vec(&encode_inner_frame(InnerFrameType::GroupBundle, &half_chunk).unwrap())
        .unwrap();
    assert_eq!(
        sealed_rx.unseal(&bare_0e_ct),
        Err(CoreError::UnknownInnerFrameType(0x0E))
    );
    let frame_0f = GroupEdgeBootstrapFrame::new(fx.gid, 1, fx.edge_key).unwrap();
    let encoded_0f = encode_group_edge_bootstrap_frame(&frame_0f).unwrap();
    let bare_0f_ct = raw_tx
        .write_message_vec(
            &encode_inner_frame(InnerFrameType::GroupEdgeBootstrap, &encoded_0f[..]).unwrap(),
        )
        .unwrap();
    assert_eq!(
        sealed_rx.unseal(&bare_0f_ct),
        Err(CoreError::UnknownInnerFrameType(0x0F))
    );
}

#[test]
fn round1_security_regressions() {
    let fx = fixture(0x06);
    let seq = GroupSeqV2 {
        group_id: fx.gid.clone(),
        seq: 1,
        root_epoch: 1,
        crl_epoch: None,
        crl_seq: None,
    };
    let g_bytes = fx.grant.to_wire_bytes().unwrap();

    // 1. Padding-disabled V2SessionResponder rejects group_v2 / groups_v2 / quorum_grant on msg3.
    let disabled_cases = vec![
        SessionHello {
            group_v2: Some(true),
            ..empty_hello(&fx.edge_id.device_id())
        },
        SessionHello {
            group_v2: Some(true),
            groups_v2: Some(vec![seq.clone()]),
            ..empty_hello(&fx.edge_id.device_id())
        },
        SessionHello {
            group_v2: Some(true),
            groups_v2: Some(vec![seq.clone()]),
            quorum_grant: Some(fx.grant.clone()),
            ..empty_hello(&fx.edge_id.device_id())
        },
    ];
    for hello in disabled_cases {
        let (resp, _, _, res) = establish_v2_raw_initiator_res(
            &fx.root_id,
            &fx.edge_id,
            PaddingPolicy::disabled(),
            hello,
        );
        assert_eq!(
            res,
            Err(CoreError::ProtocolViolation(
                "groups_v2 requires padding enabled"
            ))
        );
        assert!(resp.is_closed());
    }

    // 2. 0x04 1/10s drop enforces Step 4 framing/overlap checks before silent drop.
    let fresh_edge = || {
        let mut s = GroupV2SessionState::new(true);
        s.set_group_v2_supported(true);
        s.set_group_session_binding(
            Some(fx.gid.clone()),
            Some(GroupMemberMode::Spoke),
            Some(GroupMemberMode::Root),
        );
        assert!(
            s.receive_bundle_chunk(
                &make_chunk(1, 0x04, g_bytes.len() as u32, 0, 1, &g_bytes),
                NOW_MS,
            )
            .unwrap()
            .is_some()
        );
        s
    };

    // Valid-framed single-chunk excess 0x04 with malformed JSON still drops silently.
    let mut g_single = fresh_edge();
    assert_eq!(
        g_single.receive_bundle_chunk(&make_chunk(2, 0x04, 3, 0, 1, b"{{{"), NOW_MS + 100),
        Ok(None)
    );

    // Valid-framed multi-chunk excess 0x04 with malformed JSON drops cleanly without buffering.
    let mut g_multi = fresh_edge();
    assert_eq!(
        g_multi.receive_bundle_chunk(
            &make_chunk(2, 0x04, 1536, 0, 2, &vec![b'{'; 1024]),
            NOW_MS + 100
        ),
        Ok(None)
    );
    assert_eq!(
        g_multi.receive_bundle_chunk(
            &make_chunk(2, 0x04, 1536, 1, 2, &vec![b'{'; 512]),
            NOW_MS + 200
        ),
        Ok(None)
    );

    // Forged idle 0x04 with chunk_idx > 0 fails with ProtocolViolation.
    let mut g_forged = fresh_edge();
    assert!(matches!(
        g_forged.receive_bundle_chunk(
            &make_chunk(9, 0x04, 2048, 1, 2, &vec![b'a'; 1024]),
            NOW_MS + 100
        ),
        Err(CoreError::ProtocolViolation(_))
    ));

    // Length-mismatched single-chunk 0x04 inside the drop window fails with ProtocolViolation.
    let mut g_len = fresh_edge();
    assert!(matches!(
        g_len.receive_bundle_chunk(&make_chunk(2, 0x04, 10, 0, 1, b"{{{"), NOW_MS + 100),
        Err(CoreError::ProtocolViolation(_))
    ));

    // Overlapping 0x04 during an active non-grant transfer fails with ProtocolViolation.
    let mut g_overlap = fresh_edge();
    assert_eq!(
        g_overlap.receive_bundle_chunk(
            &make_chunk(2, 0x01, 2048, 0, 2, &vec![b'a'; 1024]),
            NOW_MS + 100
        ),
        Ok(None)
    );
    assert!(matches!(
        g_overlap.receive_bundle_chunk(&make_chunk(3, 0x04, 3, 0, 1, b"{{{"), NOW_MS + 200),
        Err(CoreError::ProtocolViolation(_))
    ));

    // 3. End-to-end Wire v2 (padding-enabled) unnegotiated initiator discards malformed 0x0E/0x0F;
    // unnegotiated responder closes before parse.
    let policy = PaddingPolicy::v2_default();
    let (mut unneg_init_v2, mut raw_resp_tx, mut cr_u) =
        establish_v2_raw_responder(&fx.root_id, &fx.edge_id, policy.clone(), |i| i);
    assert!(!unneg_init_v2.supports_group_v2());
    for kind in [
        InnerFrameType::GroupBundle,
        InnerFrameType::GroupEdgeBootstrap,
    ] {
        let w = raw_v2_padded_frame(&mut raw_resp_tx, kind, b"bad", &policy);
        assert_eq!(
            unneg_init_v2
                .feed_bytes(&w, NOW_UNIX, NOW_MS, &mut cr_u)
                .unwrap(),
            vec![]
        );
        assert!(unneg_init_v2.is_established());
    }

    for kind in [
        InnerFrameType::GroupBundle,
        InnerFrameType::GroupEdgeBootstrap,
    ] {
        let (mut unneg_resp_v2, mut raw_init_tx, mut hr_u) = establish_v2_raw_initiator(
            &fx.root_id,
            &fx.edge_id,
            policy.clone(),
            empty_hello(&fx.edge_id.device_id()),
        );
        assert!(!unneg_resp_v2.supports_group_v2());
        let w = raw_v2_padded_frame(&mut raw_init_tx, kind, b"bad", &policy);
        assert!(matches!(
            unneg_resp_v2.feed_bytes(&w, NOW_UNIX, NOW_MS, &mut hr_u),
            Err(CoreError::InvalidInnerFramePayload(_))
        ));
        assert!(unneg_resp_v2.is_closed());
    }

    // 4. V2SessionInitiator::tick() closes session with GroupBundleTimeout.
    let (mut init_timeout_v2, mut raw_resp_t, mut cr_t) =
        establish_v2_raw_responder(&fx.root_id, &fx.edge_id, policy.clone(), |i| {
            i.with_group_v2_opt_in(true).unwrap()
        });
    let half_chunk = make_chunk(1, 0x01, 2048, 0, 2, &vec![b'a'; 1024]);
    let w_half = raw_v2_padded_frame(
        &mut raw_resp_t,
        InnerFrameType::GroupBundle,
        &half_chunk,
        &policy,
    );
    assert_eq!(
        init_timeout_v2
            .feed_bytes(&w_half, NOW_UNIX, NOW_MS, &mut cr_t)
            .unwrap(),
        vec![]
    );
    assert_eq!(
        init_timeout_v2.tick(NOW_UNIX, NOW_MS + BUNDLE_REASSEMBLY_TIMEOUT_MS, &cr_t),
        Err(CoreError::GroupBundleTimeout)
    );
    assert!(init_timeout_v2.is_closed());

    // 5. SessionHello rejects oversized quorum_grant (> 49_152 compact bytes) at parse time.
    let mut big_grant = fx.grant.clone();
    big_grant.caps = vec!["a".repeat(50_000)];
    let big_hello = SessionHello {
        group_v2: Some(true),
        groups_v2: Some(vec![seq.clone()]),
        quorum_grant: Some(big_grant),
        ..empty_hello(&fx.edge_id.device_id())
    };
    assert!(matches!(
        big_hello.validate(),
        Err(CoreError::GroupBundleTooLarge { .. })
    ));
    let big_json = serde_json::to_string(&big_hello).unwrap();
    assert!(serde_json::from_str::<SessionHello>(&big_json).is_err());

    // Nits: set_local_groups rejects coexisting groups_v2; TX 0x0F enforces bound_group_id.
    let mut s1 = tendril_core::session::SessionMachine::new_initiator(
        &fx.edge_id,
        fx.root_id.host_id(),
        None,
        None,
        None,
    )
    .unwrap()
    .with_groups_v2(seq.clone(), None)
    .unwrap();
    assert!(
        s1.set_local_groups(vec![GroupSeq {
            group_id: fx.gid.clone(),
            seq: 1,
        }])
        .is_err()
    );
    let mut s2 = V2SessionInitiator::new(&fx.edge_id, fx.root_id.host_id(), [0x88; 32], None, None)
        .unwrap()
        .with_groups_v2(seq, None)
        .unwrap();
    assert!(
        s2.set_local_groups(vec![GroupSeq {
            group_id: fx.gid.clone(),
            seq: 1,
        }])
        .is_err()
    );
    let (mut init_tx, mut resp_tx, _, _) =
        establish_v2(&fx.root_id, &fx.edge_id, policy.clone(), policy, |i| {
            i.with_group_v2_opt_in(true).unwrap()
        });
    resp_tx.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Root),
        Some(GroupMemberMode::Spoke),
    );
    let other_0f = GroupEdgeBootstrapFrame::new(OTHER_GID, 1, [0x66; 32]).unwrap();
    assert!(matches!(
        resp_tx.seal_group_edge_bootstrap(&other_0f, NOW_MS),
        Err(CoreError::GroupUnauthorized(_))
    ));
    init_tx.set_group_session_binding(
        Some(fx.gid.clone()),
        Some(GroupMemberMode::Spoke),
        Some(GroupMemberMode::Root),
    );
    assert!(matches!(
        init_tx.seal_group_edge_bootstrap(&other_0f, NOW_MS),
        Err(CoreError::GroupUnauthorized(_))
    ));
}

#[test]
fn pr4_review_regressions() {
    let fx = fixture(0x07);
    let seq = GroupSeqV2 {
        group_id: fx.gid.clone(),
        seq: 1,
        root_epoch: 1,
        crl_epoch: None,
        crl_seq: None,
    };
    let m_bytes = fx.manifest.to_wire_bytes().unwrap();
    let chunk_0e = make_chunk(1, 0x01, m_bytes.len() as u32, 0, 1, &m_bytes);
    let other_0f = GroupEdgeBootstrapFrame::new(OTHER_GID, 1, [0x66; 32]).unwrap();
    let other_0f_bytes = encode_group_edge_bootstrap_frame(&other_0f).unwrap();
    let policy = PaddingPolicy::v2_default();
    let secret = [0x88; 32];

    // 1a. Coalesced msg3 + 0x0E and msg3 + cross-group 0x0F on Wire v2 responder fail closed.
    for (label, kind, payload, expect_mode_denied) in [
        ("v2_0e", InnerFrameType::GroupBundle, &chunk_0e[..], true),
        (
            "v2_0f",
            InnerFrameType::GroupEdgeBootstrap,
            &other_0f_bytes[..],
            false,
        ),
    ] {
        let (mut host_roster, _) = paired_rosters(&fx.root_id, &fx.edge_id, Some(secret));
        let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
        let mut raw_init = NoiseHfsHandshakeBuilder::new()
            .local_private_key(fx.edge_id.static_key().secret_bytes())
            .prologue(&preamble)
            .build_initiator()
            .unwrap();
        let nonce = [0x34; 16];
        let msg1 = raw_init
            .write_msg1_with_payload(|e_pub, ek_bytes| {
                use sha2::{Digest, Sha256};
                let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
                let mac =
                    compute_rendezvous_mac(&secret, &preamble, e_pub, &ek_hash, &nonce, NOW_UNIX);
                let mut p = Vec::with_capacity(56);
                p.extend_from_slice(&nonce);
                p.extend_from_slice(&NOW_UNIX.to_be_bytes());
                p.extend_from_slice(&mac);
                Ok(p)
            })
            .unwrap();
        let mut w1 = preamble.to_vec();
        w1.extend_from_slice(&encode_frame(&msg1).unwrap());

        let mut resp = V2SessionResponder::new(&fx.root_id)
            .unwrap()
            .with_padding_policy(policy.clone());
        let mut cache = RendezvousReplayCache::new();
        let m2 = v2_wire(
            resp.feed_bytes_with_replay_cache(&w1, NOW_UNIX, NOW_MS, &mut host_roster, &mut cache)
                .unwrap(),
        );
        let (env, h_pre) = raw_init
            .read_msg2_with_pre_payload_hash(decode_frame(&m2).unwrap().0)
            .unwrap();
        let hh_json = unseal_v2_hello_envelope(&secret, &nonce, &h_pre, &env).unwrap();
        let hh: HostHello = serde_json::from_slice(&hh_json).unwrap();
        assert_eq!(hh.proto_version, 2);

        let hello = SessionHello {
            group_v2: Some(true),
            groups_v2: Some(vec![seq.clone()]),
            ..empty_hello(&fx.edge_id.device_id())
        };
        let msg3_json = serde_json::to_vec(&hello).unwrap();
        let msg3 = raw_init
            .write_message_vec(&pad_msg3_payload(&msg3_json).unwrap())
            .unwrap();
        let mut raw_tx = raw_init.into_transport_mode().unwrap();
        let mut coalesced = encode_frame(&msg3).unwrap();
        coalesced.extend_from_slice(&raw_v2_padded_frame(&mut raw_tx, kind, payload, &policy));

        let res = resp.feed_bytes_with_replay_cache(
            &coalesced,
            NOW_UNIX,
            NOW_MS,
            &mut host_roster,
            &mut cache,
        );
        if expect_mode_denied {
            assert!(
                matches!(res, Err(CoreError::GroupModeDenied(_))),
                "{label}: expected GroupModeDenied, got {res:?}"
            );
        } else {
            assert!(
                matches!(res, Err(CoreError::GroupUnauthorized(_))),
                "{label}: expected GroupUnauthorized, got {res:?}"
            );
        }
        assert!(resp.is_closed(), "{label}: responder must close");
    }

    // 1b. Coalesced msg3 + 0x0E and msg3 + cross-group 0x0F on Wire v1 responder fail closed.
    for (label, kind, payload, expect_mode_denied) in [
        ("v1_0e", InnerFrameType::GroupBundle, &chunk_0e[..], true),
        (
            "v1_0f",
            InnerFrameType::GroupEdgeBootstrap,
            &other_0f_bytes[..],
            false,
        ),
    ] {
        let (mut host_roster, _) = paired_rosters(&fx.root_id, &fx.edge_id, None);
        let preamble = Preamble::v1(Intent::Session).encode();
        let mut raw_init = NoiseHfsHandshakeBuilder::new()
            .local_private_key(fx.edge_id.static_key().secret_bytes())
            .prologue(&preamble)
            .build_initiator()
            .unwrap();
        let msg1 = raw_init.write_message_vec(&[]).unwrap();
        let mut w1 = preamble.to_vec();
        w1.extend_from_slice(&encode_frame(&msg1).unwrap());
        let mut resp = SessionMachine::new_responder(&fx.root_id, None).unwrap();
        let m2 = v1_wire(
            resp.feed_bytes(&w1, NOW_UNIX, NOW_MS, &mut host_roster)
                .unwrap(),
        );
        raw_init
            .read_message_vec(decode_frame(&m2).unwrap().0)
            .unwrap();
        let hello = SessionHello {
            group_v2: Some(true),
            groups_v2: Some(vec![seq.clone()]),
            ..empty_hello(&fx.edge_id.device_id())
        };
        let msg3 = raw_init
            .write_message_vec(&serde_json::to_vec(&hello).unwrap())
            .unwrap();
        let mut raw_tx = raw_init.into_transport_mode().unwrap();
        let mut coalesced = encode_frame(&msg3).unwrap();
        coalesced.extend_from_slice(&raw_v1_noise_frame(&mut raw_tx, kind, payload));

        let res = resp.feed_bytes(&coalesced, NOW_UNIX, NOW_MS, &mut host_roster);
        if expect_mode_denied {
            assert!(
                matches!(res, Err(CoreError::GroupModeDenied(_))),
                "{label}: expected GroupModeDenied, got {res:?}"
            );
        } else {
            assert!(
                matches!(res, Err(CoreError::GroupUnauthorized(_))),
                "{label}: expected GroupUnauthorized, got {res:?}"
            );
        }
        assert!(resp.is_closed(), "{label}: responder must close");
    }

    // 1c. Pre-binding on v2 and v1 initiators rejects 0x0E and cross-group 0x0F before bind.
    for (label, kind, payload, expect_mode_denied) in [
        (
            "v2_init_0e",
            InnerFrameType::GroupBundle,
            &chunk_0e[..],
            true,
        ),
        (
            "v2_init_0f",
            InnerFrameType::GroupEdgeBootstrap,
            &other_0f_bytes[..],
            false,
        ),
    ] {
        let (mut init, mut raw_tx, mut client_roster) =
            establish_v2_raw_responder(&fx.root_id, &fx.edge_id, policy.clone(), |i| {
                i.with_groups_v2(seq.clone(), None).unwrap()
            });
        let wire = raw_v2_padded_frame(&mut raw_tx, kind, payload, &policy);
        let res = init.feed_bytes(&wire, NOW_UNIX, NOW_MS, &mut client_roster);
        if expect_mode_denied {
            assert!(
                matches!(res, Err(CoreError::GroupModeDenied(_))),
                "{label}: expected GroupModeDenied, got {res:?}"
            );
        } else {
            assert!(
                matches!(res, Err(CoreError::GroupUnauthorized(_))),
                "{label}: expected GroupUnauthorized, got {res:?}"
            );
        }
        assert!(init.is_closed(), "{label}: initiator must close");
    }

    for (label, expect_mode_denied) in [("v1_init_0e", true), ("v1_init_0f", false)] {
        let (mut init, mut resp, _, mut client_roster) =
            establish_v1(&fx.root_id, &fx.edge_id, |i| {
                i.with_groups_v2(seq.clone(), None).unwrap()
            });
        resp.set_group_session_binding(None, None, None);
        let bad_wire = if expect_mode_denied {
            v1_wire(
                resp.send_group_bundle(GroupBundleKind::ManifestV2, &m_bytes, NOW_MS)
                    .unwrap(),
            )
        } else {
            v1_wire(resp.send_group_edge_bootstrap(&other_0f, NOW_MS).unwrap())
        };
        let res = init.feed_bytes(&bad_wire, NOW_UNIX, NOW_MS, &mut client_roster);
        if expect_mode_denied {
            assert!(
                matches!(res, Err(CoreError::GroupModeDenied(_))),
                "{label}: expected GroupModeDenied, got {res:?}"
            );
        } else {
            assert!(
                matches!(res, Err(CoreError::GroupUnauthorized(_))),
                "{label}: expected GroupUnauthorized, got {res:?}"
            );
        }
        assert!(init.is_closed(), "{label}: initiator must close");
    }

    // 2 & 6. TX bundle rate window is 11_000 ms (1 s margin) and returns NotReady.
    let mut tx_state = GroupV2SessionState::new(false);
    tx_state.set_group_v2_supported(true);
    for _ in 0..4 {
        tx_state
            .prepare_send_bundle(GroupBundleKind::ManifestV2, &m_bytes, None, NOW_MS)
            .unwrap();
        tx_state.commit_send_bundle(GroupBundleKind::ManifestV2, NOW_MS);
    }
    assert_eq!(
        tx_state.prepare_send_bundle(GroupBundleKind::ManifestV2, &m_bytes, None, NOW_MS + 10_500),
        Err(CoreError::NotReady(
            "outbound GROUP_BUNDLE rate limit exceeded"
        ))
    );
    assert!(
        tx_state
            .prepare_send_bundle(GroupBundleKind::ManifestV2, &m_bytes, None, NOW_MS + 11_000)
            .is_ok()
    );

    // commit_send_bundle retains across the full 11_000 ms window.
    let mut tx_retain = GroupV2SessionState::new(false);
    tx_retain.set_group_v2_supported(true);
    for _ in 0..3 {
        tx_retain
            .prepare_send_bundle(GroupBundleKind::ManifestV2, &m_bytes, None, NOW_MS)
            .unwrap();
        tx_retain.commit_send_bundle(GroupBundleKind::ManifestV2, NOW_MS);
    }
    tx_retain
        .prepare_send_bundle(GroupBundleKind::ManifestV2, &m_bytes, None, NOW_MS + 10_500)
        .unwrap();
    tx_retain.commit_send_bundle(GroupBundleKind::ManifestV2, NOW_MS + 10_500);
    assert_eq!(
        tx_retain.prepare_send_bundle(GroupBundleKind::ManifestV2, &m_bytes, None, NOW_MS + 10_600),
        Err(CoreError::NotReady(
            "outbound GROUP_BUNDLE rate limit exceeded"
        ))
    );

    // 3. V2SessionInitiator::start() rejects with_groups_v2 when padding is disabled.
    for grant in [None, Some(fx.grant.clone())] {
        let mut init_nopad =
            V2SessionInitiator::new(&fx.edge_id, fx.root_id.host_id(), secret, None, None)
                .unwrap()
                .with_padding_policy(PaddingPolicy::disabled())
                .with_groups_v2(seq.clone(), grant)
                .unwrap();
        assert_eq!(
            init_nopad.start(NOW_UNIX),
            Err(CoreError::ProtocolViolation(
                "groups_v2 requires padding enabled"
            ))
        );
    }
}
