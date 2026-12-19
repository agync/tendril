//! Integration tests for GroupBook v2 persistence, R12 barrier, sealed custody, edge LRU cache,
//! and `msg1` midstate candidate scanning.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Barrier};
use std::thread;

use tempfile::TempDir;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode, device_id};
use tendril_core::error::CoreError;
use tendril_core::grants::{RevocationListUnsigned, sign_crl};
use tendril_core::group::{
    GroupBuildParams, GroupMember, V2GroupSecrets, create_group, derive_pair_bootstrap,
};
use tendril_core::group_v2::{
    EpochBatch, GenesisAnchor, GenesisRoot, GroupManifestV2, GroupManifestV2Unsigned,
    GroupMemberMode, GroupMemberV2, GroupRootV2, MAX_EDGE_PEERS_TOTAL,
    MAX_MANIFEST_V2_VALIDITY_SECS, QuorumGrant, QuorumGrantUnsigned, QuorumRevocationList,
    QuorumRevocationListUnsigned, RecoveryAnchor, SIG_SCHEME_HYBRID_V1, V2EdgeSecrets,
    assemble_quorum_crl, assemble_quorum_grant, assemble_quorum_manifest, derive_edge_bootstrap,
    derive_genesis_hash, derive_recovery_commitment, edge_bootstrap_hash_b64url,
    epoch_hash_from_signed_bytes, group_id_from_genesis_hash, manifest_v2_signed_bytes,
    rendezvous_key_hash_b64url, sign_manifest_share_deterministic, sign_quorum_crl_deterministic,
    sign_quorum_grant_deterministic,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::v2::{RendezvousMacInput, compute_rendezvous_mac};
use tendril_runtime::{
    EdgePeerSecretCache, EdgePromotionAction, GroupV2GrantSender, Msg1CandidateSource,
    Msg1MidstateTable, RuntimeError, StateStore, format_rfc3339_utc, group_v2_forget,
    group_v2_ingest_crl, group_v2_ingest_epoch_batch, group_v2_ingest_local_grant,
    group_v2_ingest_manifest, group_v2_init_single, group_v2_install_edge_secrets,
    group_v2_install_secrets, group_v2_prepare_and_sign_manifest, group_v2_register_pinned_genesis,
    group_v2_validate_proposal,
};

const NOW: u64 = 1_795_564_800;
const TS: &str = "2026-11-25T00:00:00Z";
const EXPIRES: &str = "2026-12-25T00:00:00Z";
const GRANT_EXPIRES: &str = "2026-12-20T00:00:00Z";

fn ident(seed: u8) -> EndpointIdentity {
    let mut scalar = [seed; 32];
    scalar[31] = (scalar[31] & 0x7F) | 0x40;
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar(scalar),
        SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]),
    )
}

fn static_pub_for(idx: u32) -> ([u8; 32], String) {
    let mut scalar = [0x11u8; 32];
    scalar[0] &= 248;
    scalar[1..5].copy_from_slice(&idx.to_le_bytes());
    scalar[31] = (scalar[31] & 0x7F) | 0x40;
    let kp = StaticKeypair::from_scalar(scalar);
    let pub_bytes = *kp.public_bytes();
    let id = device_id(&pub_bytes);
    (pub_bytes, id)
}

fn member_v2(id: &EndpointIdentity, mode: GroupMemberMode, gid: &str) -> GroupMemberV2 {
    GroupMemberV2::new(
        id.static_key().public_bytes(),
        "m",
        mode,
        id.signing_key().public_key(),
        Vec::new(),
        vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
    )
}

fn valid_gid(tag: u8) -> String {
    format!("grp_{}", format!("{tag:02x}").repeat(8))
}

fn genesis_body(
    roots: &[(&EndpointIdentity, u16)],
    threshold: u16,
    members: &[(&EndpointIdentity, GroupMemberMode)],
    salt: [u8; 16],
    rv_key: [u8; 32],
    min_wire_version: u8,
    recovery: Option<&RecoveryAnchor>,
) -> ([u8; 32], String, [u8; 32], GroupManifestV2Unsigned) {
    let mut initial_roots: Vec<GenesisRoot> = roots
        .iter()
        .map(|(id, votes)| GenesisRoot {
            device_id: id.device_id(),
            signing_pub_hash: b64url_encode(&id.signing_key().signing_pub_hash()),
            votes: *votes,
        })
        .collect();
    initial_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let recovery_commitment =
        recovery.map(|r| b64url_encode(&derive_recovery_commitment(r).unwrap()));
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&salt),
        threshold,
        initial_roots,
        recovery_commitment: recovery_commitment.clone(),
    };
    let gh = derive_genesis_hash(&anchor).unwrap();
    let gid = group_id_from_genesis_hash(&gh);
    let edge_key = *derive_edge_bootstrap(&rv_key, &gh, &gid).unwrap();

    let mut manifest_roots: Vec<GroupRootV2> = roots
        .iter()
        .map(|(id, votes)| GroupRootV2 {
            device_id: id.device_id(),
            votes: *votes,
        })
        .collect();
    manifest_roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let root_signing_pubs: BTreeMap<String, String> = roots
        .iter()
        .map(|(id, _)| (id.device_id(), id.signing_key().public_key().to_b64url()))
        .collect();

    let mut member_list: Vec<GroupMemberV2> = members
        .iter()
        .map(|(id, mode)| member_v2(id, *mode, &gid))
        .collect();
    member_list.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let (rv_seq, rv_hash, eb_hash) = if min_wire_version == 2 {
        (
            1,
            Some(rendezvous_key_hash_b64url(&gid, &rv_key).unwrap()),
            Some(edge_bootstrap_hash_b64url(&gid, &edge_key).unwrap()),
        )
    } else {
        (0, None, None)
    };

    let unsigned = GroupManifestV2Unsigned {
        v: 2,
        group_id: gid.clone(),
        genesis_hash: b64url_encode(&gh),
        name: "g2".to_owned(),
        seq: 1,
        root_epoch: 1,
        rv_seq,
        min_wire_version,
        ts: TS.to_owned(),
        expires_at: EXPIRES.to_owned(),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_owned(),
        threshold,
        roots: manifest_roots,
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(root_signing_pubs),
        recovery_commitment,
        recovery: None,
        rendezvous_key_hash: rv_hash,
        edge_bootstrap_hash: eb_hash,
        members: member_list,
        revoked_members: Vec::new(),
    };
    (gh, gid, edge_key, unsigned)
}

fn sign_all(unsigned: &GroupManifestV2Unsigned, signers: &[&EndpointIdentity]) -> GroupManifestV2 {
    let shares = signers
        .iter()
        .map(|id| {
            sign_manifest_share_deterministic(unsigned, &id.device_id(), id.signing_key()).unwrap()
        })
        .collect();
    assemble_quorum_manifest(unsigned.clone(), shares).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_grant(
    gid: &str,
    gh: &[u8; 32],
    root_epoch: u64,
    subject: &EndpointIdentity,
    mode: GroupMemberMode,
    not_before: &str,
    nonce: [u8; 16],
    signers: &[&EndpointIdentity],
) -> QuorumGrant {
    let unsigned = QuorumGrantUnsigned {
        v: 2,
        group_id: gid.to_owned(),
        genesis_hash: b64url_encode(gh),
        root_epoch,
        subject: subject.device_id(),
        mode,
        subject_static_pub: b64url_encode(subject.static_key().public_bytes()),
        caps: vec![format!("group.recv:{gid}"), format!("group.send:{gid}")],
        not_before: not_before.to_owned(),
        not_after: GRANT_EXPIRES.to_owned(),
        nonce: b64url_encode(&nonce),
    };
    let shares = signers
        .iter()
        .map(|r| {
            sign_quorum_grant_deterministic(&unsigned, &r.device_id(), r.signing_key()).unwrap()
        })
        .collect();
    assemble_quorum_grant(unsigned, shares).unwrap()
}

fn make_crl(
    gid: &str,
    gh: &[u8; 32],
    root_epoch: u64,
    seq: u64,
    mut revoked_devices: Vec<String>,
    mut revoked_nonces: Vec<String>,
    signers: &[&EndpointIdentity],
) -> QuorumRevocationList {
    revoked_devices.sort();
    revoked_nonces.sort();
    let unsigned = QuorumRevocationListUnsigned {
        v: 2,
        group_id: gid.to_owned(),
        genesis_hash: b64url_encode(gh),
        root_epoch,
        seq,
        revoked_devices,
        revoked_nonces,
        ts: TS.to_owned(),
    };
    let shares = signers
        .iter()
        .map(|r| sign_quorum_crl_deterministic(&unsigned, &r.device_id(), r.signing_key()).unwrap())
        .collect();
    assemble_quorum_crl(unsigned, shares).unwrap()
}

fn open_store(dir: &TempDir, id: &EndpointIdentity, sealed: bool) -> StateStore {
    if sealed {
        StateStore::open_sealed(dir.path(), id).unwrap()
    } else {
        StateStore::open_or_create(dir.path()).unwrap()
    }
}

fn pin_ordinary_peer(store: &StateStore, peer: &EndpointIdentity, secrets: Option<V2PeerSecrets>) {
    store
        .update_roster(|r| {
            r.insert_pinned_host(
                peer.device_id(),
                "peer".to_owned(),
                *peer.static_key().public_bytes(),
                Some(peer.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )?;
            if let Some(s) = secrets {
                r.upgrade_peer_to_v2(&peer.device_id(), s)?;
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn r12_concurrent_signing_epoch_lock_recovery_and_forget() {
    for sealed in [false, true] {
        let r1 = ident(1);
        let r2 = ident(2);
        let r3 = ident(3);
        let rec_key = ident(4);
        let rec_anchor = RecoveryAnchor {
            v: 2,
            salt: b64url_encode(&[0x90; 16]),
            threshold: 1,
            recovery_roots: vec![GenesisRoot {
                device_id: rec_key.device_id(),
                signing_pub_hash: b64url_encode(&rec_key.signing_key().signing_pub_hash()),
                votes: 1,
            }],
        };

        let (gh, gid, _eb, u1) = genesis_body(
            &[(&r1, 1), (&r2, 1)],
            2,
            &[(&r1, GroupMemberMode::Root), (&r2, GroupMemberMode::Root)],
            [0x10; 16],
            [0x20; 32],
            2,
            Some(&rec_anchor),
        );
        let m1 = sign_all(&u1, &[&r1, &r2]);
        let m1_hash = epoch_hash_from_signed_bytes(&manifest_v2_signed_bytes(&u1).unwrap());

        let dir = TempDir::new().unwrap();
        let store = open_store(&dir, &r2, sealed);
        group_v2_register_pinned_genesis(&store, gh, None).unwrap();
        group_v2_ingest_manifest(
            &store,
            &m1,
            &r2.device_id(),
            r2.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();

        // Active root cannot forget the group.
        let forget_err = group_v2_forget(&store, &r2.device_id(), &gid)
            .expect_err("active root must not forget group");
        assert!(
            matches!(
                forget_err,
                RuntimeError::Core(CoreError::GroupUnauthorized(_))
            ),
            "sealed={sealed}: {forget_err:?}"
        );

        // Concurrent threads racing under .groups.lock on conflicting seq=2 bodies.
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for idx in 0u8..4 {
            let b = Arc::clone(&barrier);
            let s = store.clone();
            let id = r2.clone();
            let mut candidate = u1.clone();
            candidate.seq = 2;
            candidate.genesis = None;
            candidate.root_signing_pubs = None;
            candidate.name = format!("race-{idx}");
            handles.push(thread::spawn(move || {
                b.wait();
                group_v2_prepare_and_sign_manifest(&s, &candidate, &id, &[], NOW)
            }));
        }
        let mut ok_count = 0usize;
        let mut eq_err_count = 0usize;
        let mut winning_name = None;
        for (idx, handle) in handles.into_iter().enumerate() {
            match handle.join().unwrap() {
                Ok(_) => {
                    ok_count += 1;
                    winning_name = Some(format!("race-{idx}"));
                }
                Err(RuntimeError::Core(CoreError::GroupEquivocation(_))) => eq_err_count += 1,
                Err(other) => panic!("unexpected race error (sealed={sealed}): {other:?}"),
            }
        }
        assert_eq!(ok_count, 1, "sealed={sealed}");
        assert_eq!(eq_err_count, 3, "sealed={sealed}");

        // Idempotent retry of the winning seq=2 proposal succeeds across concurrent threads.
        let mut winner = u1.clone();
        winner.seq = 2;
        winner.genesis = None;
        winner.root_signing_pubs = None;
        winner.name = winning_name.unwrap();
        let idemp_barrier = Arc::new(Barrier::new(2));
        let idemp_handles: Vec<_> = (0..2)
            .map(|_| {
                let b = Arc::clone(&idemp_barrier);
                let s = store.clone();
                let id = r2.clone();
                let w = winner.clone();
                thread::spawn(move || {
                    b.wait();
                    group_v2_prepare_and_sign_manifest(&s, &w, &id, &[], NOW)
                })
            })
            .collect();
        for h in idemp_handles {
            h.join().unwrap().unwrap();
        }

        // Epoch transition seq=3, root_epoch=2: {r1, r2} -> {r2, r3}, threshold 2, rotating rv_seq.
        let rv_key2 = [0x21u8; 32];
        let edge_key2 = *derive_edge_bootstrap(&rv_key2, &gh, &gid).unwrap();
        let mut u_epoch2 = u1.clone();
        u_epoch2.seq = 3;
        u_epoch2.root_epoch = 2;
        u_epoch2.rv_seq = 2;
        u_epoch2.rendezvous_key_hash = Some(rendezvous_key_hash_b64url(&gid, &rv_key2).unwrap());
        u_epoch2.edge_bootstrap_hash = Some(edge_bootstrap_hash_b64url(&gid, &edge_key2).unwrap());
        u_epoch2.genesis = None;
        u_epoch2.prev_epoch_hash = Some(b64url_encode(&m1_hash));
        u_epoch2.roots = {
            let mut v = vec![
                GroupRootV2 {
                    device_id: r2.device_id(),
                    votes: 1,
                },
                GroupRootV2 {
                    device_id: r3.device_id(),
                    votes: 1,
                },
            ];
            v.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            v
        };
        u_epoch2.root_signing_pubs = Some(BTreeMap::from([(
            r3.device_id(),
            r3.signing_key().public_key().to_b64url(),
        )]));
        u_epoch2.members = {
            let mut v = vec![
                member_v2(&r1, GroupMemberMode::Spoke, &gid),
                member_v2(&r2, GroupMemberMode::Root, &gid),
                member_v2(&r3, GroupMemberMode::Root, &gid),
            ];
            v.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            v
        };

        // Strictly new root r3 signs first without pre-signed shares.
        let r3_share =
            sign_manifest_share_deterministic(&u_epoch2, &r3.device_id(), r3.signing_key())
                .unwrap();

        // Overlapping root r2 checks validate_manifest_proposal_v2 first.
        let pv = group_v2_validate_proposal(
            &store,
            &u_epoch2,
            &r2.device_id(),
            std::slice::from_ref(&r3_share),
            NOW,
        )
        .unwrap();
        assert_eq!(pv.required_pre_signed_new_weight, 1);

        // r2 signs epoch 2 opening, setting durable pending_epoch_opening.
        let r2_share = group_v2_prepare_and_sign_manifest(
            &store,
            &u_epoch2,
            &r2,
            std::slice::from_ref(&r3_share),
            NOW,
        )
        .unwrap();

        // Reopen from disk: conflicting epoch 2 seq=4 and lower epoch 1 seq=4 are blocked.
        let reopened = open_store(&dir, &r2, sealed);
        let mut alt_epoch2 = u_epoch2.clone();
        alt_epoch2.seq = 4;
        alt_epoch2.name = "conflict-epoch2".to_owned();
        let alt_r3_share =
            sign_manifest_share_deterministic(&alt_epoch2, &r3.device_id(), r3.signing_key())
                .unwrap();
        assert!(matches!(
            group_v2_prepare_and_sign_manifest(
                &reopened,
                &alt_epoch2,
                &r2,
                std::slice::from_ref(&alt_r3_share),
                NOW,
            ),
            Err(RuntimeError::Core(CoreError::GroupEquivocation(_)))
        ));
        let mut lower_epoch = u1.clone();
        lower_epoch.seq = 4;
        lower_epoch.genesis = None;
        lower_epoch.root_signing_pubs = None;
        lower_epoch.name = "lower-epoch".to_owned();
        assert!(matches!(
            group_v2_prepare_and_sign_manifest(&reopened, &lower_epoch, &r2, &[], NOW),
            Err(RuntimeError::Core(CoreError::GroupEquivocation(_)))
        ));

        // Recovery proposal at epoch 2 seq=4 is exempt from pending_epoch_opening.
        let mut recovery_u = u_epoch2.clone();
        recovery_u.seq = 4;
        recovery_u.name = "recovery-exempt".to_owned();
        recovery_u.threshold = 1;
        recovery_u.roots = vec![GroupRootV2 {
            device_id: r2.device_id(),
            votes: 1,
        }];
        recovery_u.members = vec![member_v2(&r2, GroupMemberMode::Root, &gid)];
        recovery_u.revoked_members = vec![r1.device_id()];
        recovery_u.root_signing_pubs = None;
        recovery_u.recovery_commitment = None;
        recovery_u.recovery = Some(tendril_core::group_v2::GroupRecoveryV2Unsigned {
            anchor: rec_anchor.clone(),
            signing_pubs: BTreeMap::from([(
                rec_key.device_id(),
                rec_key.signing_key().public_key().to_b64url(),
            )]),
        });
        group_v2_validate_proposal(&reopened, &recovery_u, &r2.device_id(), &[], NOW)
            .expect("recovery proposal must bypass pending_epoch_opening");
        group_v2_prepare_and_sign_manifest(&reopened, &recovery_u, &r2, &[], NOW)
            .expect("signing recovery proposal must bypass pending_epoch_opening");

        // Committing the signed epoch 2 opening clears pending_epoch_opening.
        let r1_share =
            sign_manifest_share_deterministic(&u_epoch2, &r1.device_id(), r1.signing_key())
                .unwrap();
        let m_epoch2 =
            assemble_quorum_manifest(u_epoch2.clone(), vec![r1_share, r2_share, r3_share]).unwrap();
        group_v2_ingest_manifest(
            &reopened,
            &m_epoch2,
            &r2.device_id(),
            r2.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();

        let mut post_commit = u_epoch2.clone();
        post_commit.seq = 5;
        post_commit.prev_epoch_hash = None;
        post_commit.root_signing_pubs = None;
        post_commit.name = "after-commit".to_owned();
        group_v2_prepare_and_sign_manifest(&reopened, &post_commit, &r2, &[], NOW)
            .expect("pending_epoch_opening must clear on commit");

        // Retired root r1 may forget the group, while durable signing_guards_v2 remain.
        let r1_dir = TempDir::new().unwrap();
        let r1_store = open_store(&r1_dir, &r1, sealed);
        group_v2_register_pinned_genesis(&r1_store, gh, None).unwrap();
        group_v2_ingest_manifest(
            &r1_store,
            &m1,
            &r1.device_id(),
            r1.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();
        group_v2_prepare_and_sign_manifest(&r1_store, &winner, &r1, &[], NOW).unwrap();
        group_v2_ingest_manifest(
            &r1_store,
            &m_epoch2,
            &r1.device_id(),
            r1.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();
        group_v2_forget(&r1_store, &r1.device_id(), &gid).unwrap();

        let r1_reopened = open_store(&r1_dir, &r1, sealed);
        let book = r1_reopened.load_group_book().unwrap();
        assert!(book.manifest_v2(&gid).is_none());
        let json = serde_json::to_value(&book).unwrap();
        assert!(
            json["signing_guards_v2"]
                .get(b64url_encode(&gh).as_str())
                .is_some(),
            "sealed={sealed}: signing_guards_v2 must survive group_v2_forget"
        );
        // Regressed seq=1 proposal hits the durable guard and fails GroupEquivocation even after forget.
        let forget_guard_err = group_v2_prepare_and_sign_manifest(&r1_reopened, &u1, &r1, &[], NOW)
            .expect_err("forgotten group must still enforce durable R12 guard");
        assert!(
            matches!(
                forget_guard_err,
                RuntimeError::Core(CoreError::GroupEquivocation(_))
            ),
            "sealed={sealed}: {forget_guard_err:?}"
        );
    }
}

#[test]
fn admin_facade_sealed_custody_and_rekey_with_unbound_paired_sender() {
    let old_id = ident(21);
    let new_id = ident(22);
    let root = ident(23);
    let rv_key = [0x51u8; 32];

    let (gh, gid, edge_key, u1) = genesis_body(
        &[(&root, 1)],
        1,
        &[(&root, GroupMemberMode::Root)],
        [0x55; 16],
        rv_key,
        2,
        None,
    );
    let m1 = sign_all(&u1, &[&root]);
    let grant = make_grant(
        &gid,
        &gh,
        1,
        &old_id,
        GroupMemberMode::Spoke,
        TS,
        [0x56; 16],
        &[&root],
    );
    let crl = make_crl(
        &gid,
        &gh,
        1,
        1,
        vec![ident(29).device_id()],
        vec![],
        &[&root],
    );

    let dir = TempDir::new().unwrap();
    let store = StateStore::open_sealed(dir.path(), &old_id).unwrap();
    pin_ordinary_peer(
        &store,
        &root,
        Some(V2PeerSecrets::new([0x31; 32], [0x32; 32])),
    );
    group_v2_register_pinned_genesis(&store, gh, None).unwrap();

    // Intermediate EpochBatch (tip == None) is rejected before touching disk.
    let stamp_before_inter = store.groups_stamp().unwrap();
    let intermediate_batch = EpochBatch {
        v: 2,
        group_id: gid.clone(),
        epoch_manifests: vec![m1.clone()],
        checkpoint_signing_pubs: None,
        tip: None,
        quorum_grant: None,
    };
    let inter_err = group_v2_ingest_epoch_batch(
        &store,
        7,
        &intermediate_batch,
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        NOW,
        None,
        Some(&root.device_id()),
        None,
    )
    .expect_err("tip == None must be rejected by disk facade");
    assert!(
        matches!(
            inter_err,
            RuntimeError::Core(CoreError::InvalidGroupManifest(ref msg)) if msg.contains("requires tip")
        ),
        "{inter_err:?}"
    );
    assert_eq!(store.groups_stamp().unwrap(), stamp_before_inter);

    let batch = EpochBatch {
        v: 2,
        group_id: gid.clone(),
        epoch_manifests: Vec::new(),
        checkpoint_signing_pubs: None,
        tip: Some(m1),
        quorum_grant: Some(grant.clone()),
    };
    group_v2_ingest_epoch_batch(
        &store,
        7,
        &batch,
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        NOW,
        None,
        Some(&root.device_id()),
        None,
    )
    .unwrap();

    // Update local grant via UnboundPaired sender (exercises load_roster before update_group_book).
    let grant2 = make_grant(
        &gid,
        &gh,
        1,
        &old_id,
        GroupMemberMode::Observer,
        "2026-11-25T00:00:10Z",
        [0x57; 16],
        &[&root],
    );
    group_v2_ingest_local_grant(
        &store,
        &grant2,
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        GroupV2GrantSender::UnboundPaired {
            sender_device_id: &root.device_id(),
        },
        NOW,
    )
    .unwrap();

    // GroupBound sender path also updates local grant through admin facade.
    let grant3 = make_grant(
        &gid,
        &gh,
        1,
        &old_id,
        GroupMemberMode::Spoke,
        "2026-11-25T00:00:20Z",
        [0x59; 16],
        &[&root],
    );
    group_v2_ingest_local_grant(
        &store,
        &grant3,
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        GroupV2GrantSender::GroupBound {
            sender_device_id: &root.device_id(),
            sender_is_routed_mesh: false,
        },
        NOW,
    )
    .unwrap();

    // Unpaired and revoked Roster senders fail closed through UnboundPaired / ingest_manifest.
    let unpaired = ident(28);
    let grant4 = make_grant(
        &gid,
        &gh,
        1,
        &old_id,
        GroupMemberMode::Observer,
        "2026-11-25T00:00:25Z",
        [0x5A; 16],
        &[&root],
    );
    assert!(matches!(
        group_v2_ingest_local_grant(
            &store,
            &grant4,
            &old_id.device_id(),
            old_id.static_key().public_bytes(),
            GroupV2GrantSender::UnboundPaired {
                sender_device_id: &unpaired.device_id(),
            },
            NOW,
        ),
        Err(RuntimeError::Core(CoreError::GroupUnauthorized(_)))
    ));
    let (u_gh, _u_gid, _u_eb, u_unpaired) = genesis_body(
        &[(&unpaired, 1)],
        1,
        &[
            (&unpaired, GroupMemberMode::Root),
            (&old_id, GroupMemberMode::Spoke),
        ],
        [0x5B; 16],
        rv_key,
        2,
        None,
    );
    let m_unpaired = sign_all(&u_unpaired, &[&unpaired]);
    assert!(matches!(
        group_v2_ingest_manifest(
            &store,
            &m_unpaired,
            &old_id.device_id(),
            old_id.static_key().public_bytes(),
            NOW,
            None,
            Some(&unpaired.device_id()),
        ),
        Err(RuntimeError::Core(CoreError::GroupUnauthorized(_)))
    ));
    let revoked_root = ident(27);
    store
        .update_roster(|r| {
            r.insert_pinned_host(
                revoked_root.device_id(),
                "rev-root".to_owned(),
                *revoked_root.static_key().public_bytes(),
                Some(revoked_root.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )?;
            r.revoke_peer(&revoked_root.device_id())?;
            Ok(())
        })
        .unwrap();
    let (_rr_gh, _rr_gid, _rr_eb, rr_u) = genesis_body(
        &[(&revoked_root, 1)],
        1,
        &[
            (&revoked_root, GroupMemberMode::Root),
            (&old_id, GroupMemberMode::Spoke),
        ],
        [0x5C; 16],
        rv_key,
        2,
        None,
    );
    let m_rev_root = sign_all(&rr_u, &[&revoked_root]);
    assert!(matches!(
        group_v2_ingest_manifest(
            &store,
            &m_rev_root,
            &old_id.device_id(),
            old_id.static_key().public_bytes(),
            NOW,
            None,
            Some(&revoked_root.device_id()),
        ),
        Err(RuntimeError::Core(CoreError::GroupUnauthorized(_)))
    ));
    let _ = u_gh;

    // Re-apply grant2 (note: grant3 was Spoke at +20s, so use a fresh Observer grant at +28s) and
    // proceed to edge_secrets + CRL + rekey check.
    let grant_final = make_grant(
        &gid,
        &gh,
        1,
        &old_id,
        GroupMemberMode::Observer,
        "2026-11-25T00:00:28Z",
        [0x5D; 16],
        &[&root],
    );
    group_v2_ingest_local_grant(
        &store,
        &grant_final,
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        GroupV2GrantSender::UnboundPaired {
            sender_device_id: &root.device_id(),
        },
        NOW,
    )
    .unwrap();
    // Revoking root in the roster blocks UnboundPaired grant updates.
    let revoked_dir = TempDir::new().unwrap();
    let revoked_store = StateStore::open_or_create(revoked_dir.path()).unwrap();
    pin_ordinary_peer(&revoked_store, &root, None);
    group_v2_register_pinned_genesis(&revoked_store, gh, None).unwrap();
    let r_batch = EpochBatch {
        v: 2,
        group_id: gid.clone(),
        epoch_manifests: Vec::new(),
        checkpoint_signing_pubs: None,
        tip: Some(sign_all(&u1, &[&root])),
        quorum_grant: Some(grant.clone()),
    };
    group_v2_ingest_epoch_batch(
        &revoked_store,
        9,
        &r_batch,
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        NOW,
        None,
        Some(&root.device_id()),
        None,
    )
    .unwrap();
    revoked_store
        .update_roster(|r| {
            r.revoke_peer(&root.device_id())?;
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        group_v2_ingest_local_grant(
            &revoked_store,
            &grant4,
            &old_id.device_id(),
            old_id.static_key().public_bytes(),
            GroupV2GrantSender::UnboundPaired {
                sender_device_id: &root.device_id(),
            },
            NOW,
        ),
        Err(RuntimeError::Core(CoreError::GroupUnauthorized(_)))
    ));

    group_v2_install_edge_secrets(
        &store,
        &gid,
        &root.device_id(),
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        V2EdgeSecrets::new(edge_key, 1),
        NOW,
    )
    .unwrap();
    group_v2_ingest_crl(&store, &crl, &old_id.device_id(), NOW).unwrap();

    let rotated = store.rekey_sealed_with(&new_id, || Ok(())).unwrap();
    let book = rotated.load_group_book().unwrap();
    assert_eq!(
        book.edge_secrets_v2(&gid),
        Some(&V2EdgeSecrets::new(edge_key, 1))
    );
    assert_eq!(book.local_grant_v2(&gid), Some(&grant_final));
    assert!(book.verified_local_grant_v2(&gid).is_some());
    assert_eq!(book.active_crl_v2(&gid), Some(&crl));

    // Also test hub 0x0B installation + signing_guards_v2 via admin facade + rekey.
    let (h_gh, h_gid, _h_eb, h_u1) = genesis_body(
        &[(&old_id, 1)],
        1,
        &[(&old_id, GroupMemberMode::Root)],
        [0x58; 16],
        rv_key,
        2,
        None,
    );
    let h_m1 = sign_all(&h_u1, &[&old_id]);
    group_v2_prepare_and_sign_manifest(&rotated, &h_u1, &old_id, &[], NOW).unwrap();
    group_v2_register_pinned_genesis(&rotated, h_gh, None).unwrap();
    group_v2_ingest_manifest(
        &rotated,
        &h_m1,
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        NOW,
        None,
        None,
    )
    .unwrap();
    group_v2_install_secrets(
        &rotated,
        &h_gid,
        &old_id.device_id(),
        &old_id.device_id(),
        old_id.static_key().public_bytes(),
        V2GroupSecrets::new(rv_key, 1),
        NOW,
    )
    .unwrap();
    let h_reopened = StateStore::open_sealed(dir.path(), &new_id).unwrap();
    assert_eq!(
        h_reopened.load_group_book().unwrap().secrets_v2(&h_gid),
        Some(&V2GroupSecrets::new(rv_key, 1))
    );
}

#[test]
fn edge_peer_secret_cache_capacity_lru_expiry_promotion_and_sweep() {
    assert_eq!(EdgePeerSecretCache::with_capacity(0).capacity(), 1);
    assert_eq!(
        EdgePeerSecretCache::with_capacity(MAX_EDGE_PEERS_TOTAL + 500).capacity(),
        MAX_EDGE_PEERS_TOTAL
    );

    let g1 = valid_gid(0xA1);
    let g2 = valid_gid(0xA2);
    let (p0_pub, p0_id) = static_pub_for(0);

    // Validation rejections.
    let mut val_cache = EdgePeerSecretCache::with_capacity(4);
    assert!(matches!(
        val_cache.insert(
            "bad-gid",
            &p0_id,
            p0_pub,
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([1; 32], [2; 32]),
            "n0",
            NOW + 60,
            NOW,
        ),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        val_cache.insert(
            &g1,
            &p0_id,
            p0_pub,
            GroupMemberMode::Mesh,
            V2PeerSecrets::new([1; 32], [2; 32]),
            "n0",
            NOW + 60,
            NOW,
        ),
        Err(CoreError::GroupModeDenied(_))
    ));
    assert!(matches!(
        val_cache.insert(
            &g1,
            "dev_0000000000000000",
            p0_pub,
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([1; 32], [2; 32]),
            "n0",
            NOW + 60,
            NOW,
        ),
        Err(CoreError::GroupUnauthorized(_))
    ));
    assert!(matches!(
        val_cache.insert(
            &g1,
            &p0_id,
            p0_pub,
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([1; 32], [2; 32]),
            "n0",
            NOW,
            NOW,
        ),
        Err(CoreError::GroupUnauthorized(_))
    ));
    assert!(matches!(
        val_cache.insert(
            &g1,
            &p0_id,
            p0_pub,
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([1; 32], [2; 32]),
            "",
            NOW + 60,
            NOW,
        ),
        Err(CoreError::GroupUnauthorized(_))
    ));
    assert!(val_cache.is_empty());

    // Endpoint-wide MAX_EDGE_PEERS_TOTAL = 1024 across two groups.
    let mut full = EdgePeerSecretCache::new();
    assert_eq!(full.capacity(), MAX_EDGE_PEERS_TOTAL);
    for i in 0..MAX_EDGE_PEERS_TOTAL as u32 {
        let gid = if i < 512 { &g1 } else { &g2 };
        let (sp, did) = static_pub_for(100 + i);
        full.insert(
            gid,
            &did,
            sp,
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([i as u8; 32], [(i >> 8) as u8; 32]),
            &format!("n{i}"),
            NOW + 600,
            NOW,
        )
        .unwrap();
    }
    assert_eq!(full.len(), MAX_EDGE_PEERS_TOTAL);
    let (extra_pub, extra_id) = static_pub_for(9_999);
    let (_, oldest_id) = static_pub_for(100);
    full.insert(
        &g2,
        &extra_id,
        extra_pub,
        GroupMemberMode::Observer,
        V2PeerSecrets::new([0xEE; 32], [0xEF; 32]),
        "n-extra",
        NOW + 600,
        NOW,
    )
    .unwrap();
    assert_eq!(full.len(), MAX_EDGE_PEERS_TOTAL);
    assert!(full.peek(&g1, &oldest_id).is_none());
    assert!(full.peek(&g2, &extra_id).is_some());

    // Expiry-before-LRU eviction + get_and_touch recency refresh + peek non-refresh.
    let mut lru = EdgePeerSecretCache::with_capacity(2);
    let (a_pub, a_id) = static_pub_for(1);
    let (b_pub, b_id) = static_pub_for(2);
    let (c_pub, c_id) = static_pub_for(3);
    lru.insert(
        &g1,
        &a_id,
        a_pub,
        GroupMemberMode::Spoke,
        V2PeerSecrets::new([0x11; 32], [0x12; 32]),
        "na",
        NOW + 100,
        NOW,
    )
    .unwrap();
    lru.insert(
        &g1,
        &b_id,
        b_pub,
        GroupMemberMode::Spoke,
        V2PeerSecrets::new([0x21; 32], [0x22; 32]),
        "nb",
        NOW + 10,
        NOW,
    )
    .unwrap();
    // Redacted Debug hides secrets and nonce.
    let dbg = format!("{:?}", lru.peek(&g1, &a_id).unwrap());
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("na"));

    // At NOW + 20, b is expired while a is live; inserting c purges b, keeping a.
    lru.insert(
        &g1,
        &c_id,
        c_pub,
        GroupMemberMode::Operator,
        V2PeerSecrets::new([0x31; 32], [0x32; 32]),
        "nc",
        NOW + 100,
        NOW + 20,
    )
    .unwrap();
    assert!(lru.peek(&g1, &a_id).is_some());
    assert!(lru.peek(&g1, &b_id).is_none());
    assert!(lru.peek(&g1, &c_id).is_some());

    // Touch a (not peek c), then insert b: c is evicted while a stays.
    assert!(lru.get_and_touch(&g1, &a_id, NOW + 20).is_some());
    let _ = lru.peek(&g1, &c_id);
    lru.insert(
        &g1,
        &b_id,
        b_pub,
        GroupMemberMode::Spoke,
        V2PeerSecrets::new([0x23; 32], [0x24; 32]),
        "nb2",
        NOW + 100,
        NOW + 20,
    )
    .unwrap();
    assert!(lru.peek(&g1, &a_id).is_some());
    assert!(lru.peek(&g1, &c_id).is_none());
    assert!(lru.peek(&g1, &b_id).is_some());
    assert!(lru.get_and_touch(&g1, &a_id, NOW + 200).is_none());
    assert!(lru.peek(&g1, &a_id).is_none());

    // Offline inline promotion migration, duplicate discard, static collision, and sweep_for_group.
    let root = ident(31);
    let mesh = ident(32);
    let promoted = ident(33);
    let dup_promoted = ident(34);
    let collider = ident(35);
    let crl_dev = ident(36);
    let crl_nonce_peer = ident(37);
    let live_edge = ident(38);
    let expired_edge = ident(39);

    let (gh, gid, _eb, u1) = genesis_body(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh, GroupMemberMode::Mesh),
            (&promoted, GroupMemberMode::Spoke),
            (&dup_promoted, GroupMemberMode::Spoke),
            (&collider, GroupMemberMode::Spoke),
        ],
        [0x61; 16],
        [0x62; 32],
        2,
        None,
    );
    let m1 = sign_all(&u1, &[&root]);
    let mut book = tendril_core::group::GroupBook::new();
    book.register_pinned_genesis_hash(gh, None).unwrap();
    book.ingest_group_manifest_v2(
        &m1,
        &root.device_id(),
        root.static_key().public_bytes(),
        NOW,
        None,
        None,
    )
    .unwrap();
    let existing_pw = V2PeerSecrets::new([0xAA; 32], [0xAB; 32]);
    let migrated_pw = V2PeerSecrets::new([0xBA; 32], [0xBB; 32]);
    book.set_pairwise_secrets_v2(&gid, &dup_promoted.device_id(), existing_pw.clone())
        .unwrap();

    let revoked_nonce = b64url_encode(&[0x77; 16]);
    let crl = make_crl(
        &gid,
        &gh,
        1,
        1,
        vec![crl_dev.device_id()],
        vec![revoked_nonce.clone()],
        &[&root],
    );
    book.ingest_quorum_crl(&crl, &root.device_id(), NOW)
        .unwrap();

    let mut sweep_cache = EdgePeerSecretCache::new();
    sweep_cache
        .insert(
            &gid,
            &promoted.device_id(),
            *promoted.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            migrated_pw.clone(),
            "n-prom",
            NOW + 500,
            NOW,
        )
        .unwrap();
    sweep_cache
        .insert(
            &gid,
            &dup_promoted.device_id(),
            *dup_promoted.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0xCA; 32], [0xCB; 32]),
            "n-dup",
            NOW + 500,
            NOW,
        )
        .unwrap();
    sweep_cache
        .insert(
            &gid,
            &crl_dev.device_id(),
            *crl_dev.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0xDA; 32], [0xDB; 32]),
            "n-crl-dev",
            NOW + 500,
            NOW,
        )
        .unwrap();
    sweep_cache
        .insert(
            &gid,
            &crl_nonce_peer.device_id(),
            *crl_nonce_peer.static_key().public_bytes(),
            GroupMemberMode::Observer,
            V2PeerSecrets::new([0xEA; 32], [0xEB; 32]),
            &revoked_nonce,
            NOW + 500,
            NOW,
        )
        .unwrap();
    sweep_cache
        .insert(
            &gid,
            &live_edge.device_id(),
            *live_edge.static_key().public_bytes(),
            GroupMemberMode::Operator,
            V2PeerSecrets::new([0xFA; 32], [0xFB; 32]),
            "n-live",
            NOW + 500,
            NOW,
        )
        .unwrap();
    sweep_cache
        .insert(
            &gid,
            &expired_edge.device_id(),
            *expired_edge.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0xF1; 32], [0xF2; 32]),
            "n-exp",
            NOW + 5,
            NOW,
        )
        .unwrap();

    // Direct migrate_or_purge_promoted on static collision and mode-disallowed.
    let mut forged_collider = member_v2(&collider, GroupMemberMode::Spoke, &gid);
    forged_collider.static_pub = b64url_encode(live_edge.static_key().public_bytes());
    sweep_cache
        .insert(
            &gid,
            &collider.device_id(),
            *collider.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x1A; 32], [0x1B; 32]),
            "n-col",
            NOW + 500,
            NOW,
        )
        .unwrap();
    assert_eq!(
        sweep_cache.migrate_or_purge_promoted(
            &mut book,
            &gid,
            &forged_collider,
            GroupMemberMode::Root,
            true,
        ),
        EdgePromotionAction::PurgedStaticCollision
    );
    let real_collider = member_v2(&collider, GroupMemberMode::Spoke, &gid);
    sweep_cache
        .insert(
            &gid,
            &collider.device_id(),
            *collider.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x1C; 32], [0x1D; 32]),
            "n-col2",
            NOW + 500,
            NOW,
        )
        .unwrap();
    assert_eq!(
        sweep_cache.migrate_or_purge_promoted(
            &mut book,
            &gid,
            &real_collider,
            GroupMemberMode::Mesh,
            false,
        ),
        EdgePromotionAction::PurgedModeDisallowed
    );
    assert_eq!(
        sweep_cache.migrate_or_purge_promoted(
            &mut book,
            &gid,
            &real_collider,
            GroupMemberMode::Root,
            true,
        ),
        EdgePromotionAction::NotFound
    );

    let report = sweep_cache.sweep_for_group(
        &mut book,
        &gid,
        &root.device_id(),
        root.static_key().public_bytes(),
        true,
        NOW + 10,
    );
    assert_eq!(report.migrated_to_inline, 1);
    assert_eq!(report.discarded_duplicate_inline, 1);
    assert_eq!(report.purged_expired, 1);
    assert_eq!(report.purged_revoked, 2);
    assert_eq!(
        book.pairwise_secrets_v2(&gid, &promoted.device_id()),
        Some(&migrated_pw)
    );
    assert_eq!(
        book.pairwise_secrets_v2(&gid, &dup_promoted.device_id()),
        Some(&existing_pw)
    );
    assert!(sweep_cache.peek(&gid, &live_edge.device_id()).is_some());

    // Unrouted mesh sweep purges remaining edge entry.
    let mesh_report = sweep_cache.sweep_for_group(
        &mut book,
        &gid,
        &mesh.device_id(),
        mesh.static_key().public_bytes(),
        false,
        NOW + 10,
    );
    assert_eq!(mesh_report.purged_mode_disallowed, 1);
    assert!(sweep_cache.is_empty());

    // Self-revocation, static collision, and expired manifest purge entire group.
    for case in ["self_revoked", "self_collision", "expired", "missing"] {
        sweep_cache
            .insert(
                &gid,
                &live_edge.device_id(),
                *live_edge.static_key().public_bytes(),
                GroupMemberMode::Spoke,
                V2PeerSecrets::new([0x2A; 32], [0x2B; 32]),
                "n-re",
                NOW + 100 * 86_400,
                NOW,
            )
            .unwrap();
        let (target_gid, local_id, local_pub, sweep_now) = match case {
            "self_revoked" => (
                gid.as_str(),
                crl_dev.device_id(),
                crl_dev.static_key().public_bytes(),
                NOW + 10,
            ),
            "self_collision" => (
                gid.as_str(),
                root.device_id(),
                mesh.static_key().public_bytes(),
                NOW + 10,
            ),
            "expired" => (
                gid.as_str(),
                root.device_id(),
                root.static_key().public_bytes(),
                NOW + 40 * 86_400,
            ),
            _ => (
                g2.as_str(),
                root.device_id(),
                root.static_key().public_bytes(),
                NOW + 10,
            ),
        };
        let r = sweep_cache
            .sweep_for_group(&mut book, target_gid, &local_id, local_pub, true, sweep_now);
        if case == "missing" {
            assert_eq!(r.purged_group, 0);
            sweep_cache.purge_group(&gid);
        } else {
            assert_eq!(r.purged_group, 1, "{case}");
        }
    }
}

#[test]
fn msg1_midstate_table_covers_all_five_classes_and_exclusions() {
    let root = ident(41);
    let mesh = ident(42);
    let spoke = ident(43);
    let observer = ident(44);
    let edge_ok = ident(45);
    let edge_revoked_nonce = ident(46);
    let roster_active = ident(47);
    let roster_pending = ident(48);
    let roster_revoked = ident(49);
    let roster_crl = ident(50);
    let roster_v3 = ident(51);

    let rv_key = [0x88u8; 32];
    let (gh, gid, edge_key, u1) = genesis_body(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&mesh, GroupMemberMode::Mesh),
            (&spoke, GroupMemberMode::Spoke),
            (&observer, GroupMemberMode::Observer),
        ],
        [0x71; 16],
        rv_key,
        2,
        None,
    );
    let m1 = sign_all(&u1, &[&root]);
    let mut book = tendril_core::group::GroupBook::new();
    book.register_pinned_genesis_hash(gh, None).unwrap();
    book.ingest_group_manifest_v2(
        &m1,
        &root.device_id(),
        root.static_key().public_bytes(),
        NOW,
        None,
        None,
    )
    .unwrap();
    book.install_secrets_v2(
        &gid,
        &root.device_id(),
        &root.device_id(),
        root.static_key().public_bytes(),
        V2GroupSecrets::new(rv_key, 1),
        NOW,
    )
    .unwrap();

    let pw_mesh = V2PeerSecrets::new([0x11; 32], [0x12; 32]);
    let pw_spoke = V2PeerSecrets::new([0x21; 32], [0x22; 32]);
    let pw_obs = V2PeerSecrets::new([0x31; 32], [0x32; 32]);
    book.set_pairwise_secrets_v2(&gid, &mesh.device_id(), pw_mesh.clone())
        .unwrap();
    book.set_pairwise_secrets_v2(&gid, &spoke.device_id(), pw_spoke.clone())
        .unwrap();
    book.set_pairwise_secrets_v2(&gid, &observer.device_id(), pw_obs.clone())
        .unwrap();

    let revoked_nonce = b64url_encode(&[0x99; 16]);
    let crl = make_crl(
        &gid,
        &gh,
        1,
        1,
        Vec::new(),
        vec![revoked_nonce.clone()],
        &[&root],
    );
    book.ingest_quorum_crl(&crl, &root.device_id(), NOW)
        .unwrap();

    let edge_ok_secret = V2PeerSecrets::new([0x41; 32], [0x42; 32]);
    let mut cache = EdgePeerSecretCache::new();
    cache
        .insert(
            &gid,
            &edge_ok.device_id(),
            *edge_ok.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            edge_ok_secret.clone(),
            "n-edge-ok",
            NOW + 600,
            NOW,
        )
        .unwrap();
    cache
        .insert(
            &gid,
            &edge_revoked_nonce.device_id(),
            *edge_revoked_nonce.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x43; 32], [0x44; 32]),
            &revoked_nonce,
            NOW + 600,
            NOW,
        )
        .unwrap();
    // Inline member duplicated in edge cache must be excluded.
    cache
        .insert(
            &gid,
            &spoke.device_id(),
            *spoke.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x45; 32], [0x46; 32]),
            "n-dup-inline",
            NOW + 600,
            NOW,
        )
        .unwrap();

    // Ordinary roster with active, pending, revoked, CRL-revoked, and min_wire_version > 2 entries.
    let mut roster = Roster::new();
    let roster_active_sec = V2PeerSecrets::new([0x51; 32], [0x52; 32]);
    roster
        .insert_pinned_host(
            roster_active.device_id(),
            "active".to_owned(),
            *roster_active.static_key().public_bytes(),
            Some(roster_active.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
    roster
        .upgrade_peer_to_v2(&roster_active.device_id(), roster_active_sec.clone())
        .unwrap();

    roster
        .record_pending_pair(
            *roster_pending.static_key().public_bytes(),
            Some(roster_pending.signing_key().public_key().clone()),
            "pend".to_owned(),
            "cli".to_owned(),
            "1111".to_owned(),
        )
        .unwrap();
    roster
        .set_peer_v2_secrets(
            &roster_pending.device_id(),
            V2PeerSecrets::new([0x53; 32], [0x54; 32]),
        )
        .unwrap();

    roster
        .insert_pinned_host(
            roster_revoked.device_id(),
            "rev".to_owned(),
            *roster_revoked.static_key().public_bytes(),
            Some(roster_revoked.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
    roster
        .upgrade_peer_to_v2(
            &roster_revoked.device_id(),
            V2PeerSecrets::new([0x55; 32], [0x56; 32]),
        )
        .unwrap();
    roster.revoke_peer(&roster_revoked.device_id()).unwrap();

    roster
        .insert_pinned_host(
            roster_crl.device_id(),
            "crl-peer".to_owned(),
            *roster_crl.static_key().public_bytes(),
            Some(roster_crl.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
    roster
        .upgrade_peer_to_v2(
            &roster_crl.device_id(),
            V2PeerSecrets::new([0x57; 32], [0x58; 32]),
        )
        .unwrap();
    let v1_crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: root.device_id(),
            seq: 1,
            revoked_devices: vec![roster_crl.device_id()],
            revoked_nonces: Vec::new(),
            ts: TS.to_owned(),
        },
        root.signing_key(),
    )
    .unwrap();
    roster
        .ingest_crl(v1_crl, &root.device_id(), root.signing_key().public_key())
        .unwrap();

    // Roster entry without v2_secrets is excluded (note: Roster itself rejects min_wire_version > 2
    // at both setter and serde boundaries, so v3 cannot be constructed via public Roster APIs).
    let roster_no_secrets = roster_v3;
    roster
        .insert_pinned_host(
            roster_no_secrets.device_id(),
            "no-v2".to_owned(),
            *roster_no_secrets.static_key().public_bytes(),
            Some(roster_no_secrets.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();

    let preamble = [0x54, 0x44, 0x02, 0x01, 0x00, 0x00];
    let e_i_pub = [0x61; 32];
    let ekem_hash = [0x62; 32];
    let nonce = [0x63; 16];
    let input = RendezvousMacInput::new(&preamble, &e_i_pub, &ekem_hash, &nonce, NOW);

    let table = Msg1MidstateTable::build(
        &book,
        &cache,
        Some(&roster),
        &root.device_id(),
        root.static_key().public_bytes(),
        &BTreeSet::new(),
        Some(&gid),
        NOW,
    );
    assert_eq!(table.len(), 7);
    assert!(format!("{:?}", table.candidates()[0]).contains("<redacted>"));

    type SourcePredicate = fn(&Msg1CandidateSource) -> bool;
    let pair_secret = derive_pair_bootstrap(&rv_key, 1, &root.device_id(), &mesh.device_id());
    let expected_classes: Vec<([u8; 32], SourcePredicate)> = vec![
        (*pw_mesh.reconnect_secret(), |s| {
            matches!(s, Msg1CandidateSource::InlineMember { .. })
        }),
        (*pair_secret, |s| {
            matches!(s, Msg1CandidateSource::PairBootstrap { seq: 1, .. })
        }),
        (edge_key, |s| {
            matches!(s, Msg1CandidateSource::EdgeBootstrap { rv_seq: 1, .. })
        }),
        (*edge_ok_secret.reconnect_secret(), |s| {
            matches!(s, Msg1CandidateSource::EdgeCache { .. })
        }),
        (*roster_active_sec.reconnect_secret(), |s| {
            matches!(s, Msg1CandidateSource::OrdinaryRoster { .. })
        }),
    ];
    for (sec, pred) in expected_classes {
        let mac = compute_rendezvous_mac(&sec, &preamble, &e_i_pub, &ekem_hash, &nonce, NOW);
        let hits = table.scan_constant_time(&input, &mac, true);
        assert_eq!(hits.len(), 1);
        assert!(pred(hits[0].source()));
        assert!(table.scan_constant_time(&input, &mac, false).is_empty());
    }

    // Expired manifest skips the group completely.
    let expired_table = Msg1MidstateTable::build(
        &book,
        &cache,
        None,
        &root.device_id(),
        root.static_key().public_bytes(),
        &BTreeSet::new(),
        None,
        NOW + 40 * 86_400,
    );
    assert!(expired_table.is_empty());

    // Unrouted mesh excludes inline Spoke/Observer, EdgeBootstrap, and EdgeCache.
    let mut mesh_book = tendril_core::group::GroupBook::new();
    mesh_book.register_pinned_genesis_hash(gh, None).unwrap();
    mesh_book
        .ingest_group_manifest_v2(
            &m1,
            &mesh.device_id(),
            mesh.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();
    mesh_book
        .install_secrets_v2(
            &gid,
            &root.device_id(),
            &mesh.device_id(),
            mesh.static_key().public_bytes(),
            V2GroupSecrets::new(rv_key, 1),
            NOW,
        )
        .unwrap();
    mesh_book
        .set_pairwise_secrets_v2(&gid, &root.device_id(), pw_mesh.clone())
        .unwrap();
    mesh_book
        .set_pairwise_secrets_v2(&gid, &spoke.device_id(), pw_spoke.clone())
        .unwrap();
    let unrouted = Msg1MidstateTable::build(
        &mesh_book,
        &cache,
        None,
        &mesh.device_id(),
        mesh.static_key().public_bytes(),
        &BTreeSet::new(),
        None,
        NOW,
    );
    assert_eq!(unrouted.len(), 2);
    assert!(unrouted.candidates().iter().all(|c| matches!(
        c.source(),
        Msg1CandidateSource::InlineMember {
            peer_mode: GroupMemberMode::Root,
            ..
        } | Msg1CandidateSource::PairBootstrap {
            peer_mode: GroupMemberMode::Root,
            ..
        }
    )));

    // Routed mesh includes EdgeBootstrap, EdgeCache, and inline Spoke.
    let routed = Msg1MidstateTable::build(
        &mesh_book,
        &cache,
        None,
        &mesh.device_id(),
        mesh.static_key().public_bytes(),
        &BTreeSet::from([gid.clone()]),
        None,
        NOW,
    );
    assert!(
        routed
            .candidates()
            .iter()
            .any(|c| matches!(c.source(), Msg1CandidateSource::EdgeBootstrap { .. }))
    );
    assert!(
        routed
            .candidates()
            .iter()
            .any(|c| matches!(c.source(), Msg1CandidateSource::EdgeCache { .. }))
    );
    assert!(routed.candidates().iter().any(|c| matches!(
        c.source(),
        Msg1CandidateSource::InlineMember {
            peer_mode: GroupMemberMode::Spoke,
            ..
        }
    )));

    // Inline Spoke gets Root inline + 0x0F EdgeBootstrap (not PairBootstrap/EdgeCache).
    let mut spoke_book = tendril_core::group::GroupBook::new();
    spoke_book.register_pinned_genesis_hash(gh, None).unwrap();
    spoke_book
        .ingest_group_manifest_v2(
            &m1,
            &spoke.device_id(),
            spoke.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();
    spoke_book
        .install_edge_secrets_v2(
            &gid,
            &root.device_id(),
            &spoke.device_id(),
            spoke.static_key().public_bytes(),
            V2EdgeSecrets::new(edge_key, 1),
            NOW,
        )
        .unwrap();
    spoke_book
        .set_pairwise_secrets_v2(&gid, &root.device_id(), pw_spoke.clone())
        .unwrap();
    spoke_book
        .set_pairwise_secrets_v2(&gid, &mesh.device_id(), pw_mesh.clone())
        .unwrap();
    let spoke_table = Msg1MidstateTable::build(
        &spoke_book,
        &cache,
        None,
        &spoke.device_id(),
        spoke.static_key().public_bytes(),
        &BTreeSet::new(),
        None,
        NOW,
    );
    assert_eq!(spoke_table.len(), 2);
    assert!(spoke_table.candidates().iter().any(|c| matches!(
        c.source(),
        Msg1CandidateSource::EdgeBootstrap { rv_seq: 1, .. }
    )));
    assert!(spoke_table.candidates().iter().any(|c| matches!(
        c.source(),
        Msg1CandidateSource::InlineMember {
            peer_mode: GroupMemberMode::Root,
            ..
        }
    )));

    // Promoted Spoke -> Mesh awaiting 0x0B (edge_secrets_outbound_only == true) excludes EdgeBootstrap.
    let mut prom_u2 = u1.clone();
    prom_u2.seq = 2;
    prom_u2.genesis = None;
    prom_u2.root_signing_pubs = None;
    prom_u2
        .members
        .iter_mut()
        .find(|m| m.device_id == spoke.device_id())
        .unwrap()
        .mode = GroupMemberMode::Mesh;
    let prom_m2 = sign_all(&prom_u2, &[&root]);
    let prom_out = spoke_book
        .ingest_group_manifest_v2(
            &prom_m2,
            &spoke.device_id(),
            spoke.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();
    assert!(prom_out.promoted_to_hub);
    assert!(spoke_book.edge_secrets_outbound_only(&gid));
    let prom_table = Msg1MidstateTable::build(
        &spoke_book,
        &cache,
        None,
        &spoke.device_id(),
        spoke.static_key().public_bytes(),
        &BTreeSet::from([gid.clone()]),
        None,
        NOW,
    );
    assert!(
        !prom_table
            .candidates()
            .iter()
            .any(|c| matches!(c.source(), Msg1CandidateSource::EdgeBootstrap { .. }))
    );

    // Observer skips the group completely.
    let obs_table = Msg1MidstateTable::build(
        &book,
        &cache,
        None,
        &observer.device_id(),
        observer.static_key().public_bytes(),
        &BTreeSet::from([gid.clone()]),
        None,
        NOW,
    );
    assert!(obs_table.is_empty());
}

#[test]
fn edge_cache_and_midstate_round1_edge_cases() {
    let g1 = valid_gid(0xB1);
    let (a_pub, a_id) = static_pub_for(200);
    let (b_pub, b_id) = static_pub_for(201);
    let (c_pub, c_id) = static_pub_for(202);

    // Overwrite at full capacity refreshes target without evicting the other live entry; purge_peer.
    let mut cap = EdgePeerSecretCache::with_capacity(2);
    cap.insert(
        &g1,
        &a_id,
        a_pub,
        GroupMemberMode::Spoke,
        V2PeerSecrets::new([0x11; 32], [0x12; 32]),
        "na",
        NOW + 100,
        NOW,
    )
    .unwrap();
    cap.insert(
        &g1,
        &b_id,
        b_pub,
        GroupMemberMode::Spoke,
        V2PeerSecrets::new([0x21; 32], [0x22; 32]),
        "nb",
        NOW + 100,
        NOW,
    )
    .unwrap();
    cap.insert(
        &g1,
        &a_id,
        a_pub,
        GroupMemberMode::Operator,
        V2PeerSecrets::new([0x13; 32], [0x14; 32]),
        "na2",
        NOW + 200,
        NOW,
    )
    .unwrap();
    assert_eq!(cap.len(), 2);
    assert!(cap.peek(&g1, &b_id).is_some());
    assert_eq!(
        cap.peek(&g1, &a_id).unwrap().peer_mode,
        GroupMemberMode::Operator
    );
    // Inserting c evicts b (older), keeping refreshed a.
    cap.insert(
        &g1,
        &c_id,
        c_pub,
        GroupMemberMode::Observer,
        V2PeerSecrets::new([0x31; 32], [0x32; 32]),
        "nc",
        NOW + 200,
        NOW,
    )
    .unwrap();
    assert!(cap.peek(&g1, &a_id).is_some());
    assert!(cap.peek(&g1, &b_id).is_none());
    assert!(cap.purge_peer(&g1, &a_id));
    assert!(!cap.purge_peer(&g1, &a_id));

    // sweep_for_group: bogus self-entry not migrated, g2 untouched, static collision in sweep,
    // demotion to Spoke/Observer, and local_is_inline == false (valid vs expired/revoked grant).
    let root = ident(61);
    let spoke_m = ident(62);
    let obs_m = ident(63);
    let edge_grant_peer = ident(64);
    let cached_edge = ident(65);
    let rv1 = [0x61u8; 32];
    let rv2 = [0x62u8; 32];
    let (gh1, gid1, eb1, u1_g1) = genesis_body(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&spoke_m, GroupMemberMode::Spoke),
            (&obs_m, GroupMemberMode::Observer),
        ],
        [0x81; 16],
        rv1,
        2,
        None,
    );
    let (gh2, gid2, eb2, u1_g2) = genesis_body(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&spoke_m, GroupMemberMode::Spoke),
        ],
        [0x82; 16],
        rv2,
        2,
        None,
    );
    let m1_g1 = sign_all(&u1_g1, &[&root]);
    let m1_g2 = sign_all(&u1_g2, &[&root]);

    let mut book = tendril_core::group::GroupBook::new();
    book.register_pinned_genesis_hash(gh1, None).unwrap();
    book.ingest_group_manifest_v2(
        &m1_g1,
        &root.device_id(),
        root.static_key().public_bytes(),
        NOW,
        None,
        None,
    )
    .unwrap();
    book.install_secrets_v2(
        &gid1,
        &root.device_id(),
        &root.device_id(),
        root.static_key().public_bytes(),
        V2GroupSecrets::new(rv1, 1),
        NOW,
    )
    .unwrap();
    book.register_pinned_genesis_hash(gh2, None).unwrap();
    book.ingest_group_manifest_v2(
        &m1_g2,
        &root.device_id(),
        root.static_key().public_bytes(),
        NOW,
        None,
        None,
    )
    .unwrap();
    book.install_secrets_v2(
        &gid2,
        &root.device_id(),
        &root.device_id(),
        root.static_key().public_bytes(),
        V2GroupSecrets::new(rv2, 1),
        NOW,
    )
    .unwrap();

    // Bogus self-entry in cache must not migrate into book.pairwise[root]; gid2 entry stays untouched.
    let mut sweep_cache = EdgePeerSecretCache::new();
    sweep_cache
        .insert(
            &gid1,
            &root.device_id(),
            *root.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x71; 32], [0x72; 32]),
            "n-self",
            NOW + 500,
            NOW,
        )
        .unwrap();
    sweep_cache
        .insert(
            &gid2,
            &cached_edge.device_id(),
            *cached_edge.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x73; 32], [0x74; 32]),
            "n-g2",
            NOW + 500,
            NOW,
        )
        .unwrap();
    let self_report = sweep_cache.sweep_for_group(
        &mut book,
        &gid1,
        &root.device_id(),
        root.static_key().public_bytes(),
        true,
        NOW,
    );
    assert_eq!(self_report.migrated_to_inline, 0);
    assert!(book.pairwise_secrets_v2(&gid1, &root.device_id()).is_none());
    assert!(sweep_cache.peek(&gid2, &cached_edge.device_id()).is_some());

    // Static collision during sweep_for_group (via serialized book with forged member static_pub).
    let mut json = serde_json::to_value(&book).unwrap();
    json["groups_v2"][&gid1]["manifest"]["members"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|m| m["device_id"] == spoke_m.device_id())
        .unwrap()["static_pub"] =
        serde_json::json!(b64url_encode(cached_edge.static_key().public_bytes()));
    let mut col_book: tendril_core::group::GroupBook = serde_json::from_value(json).unwrap();
    sweep_cache
        .insert(
            &gid1,
            &spoke_m.device_id(),
            *spoke_m.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x75; 32], [0x76; 32]),
            "n-col",
            NOW + 500,
            NOW,
        )
        .unwrap();
    let col_report = sweep_cache.sweep_for_group(
        &mut col_book,
        &gid1,
        &root.device_id(),
        root.static_key().public_bytes(),
        true,
        NOW,
    );
    assert_eq!(col_report.purged_static_collision, 1);

    // Demotion to Spoke and Observer purges non-hub edge cache entries.
    for (id, mode_label) in [(&spoke_m, "spoke"), (&obs_m, "observer")] {
        sweep_cache
            .insert(
                &gid1,
                &cached_edge.device_id(),
                *cached_edge.static_key().public_bytes(),
                GroupMemberMode::Spoke,
                V2PeerSecrets::new([0x77; 32], [0x78; 32]),
                "n-demote",
                NOW + 500,
                NOW,
            )
            .unwrap();
        let demote_rep = sweep_cache.sweep_for_group(
            &mut book,
            &gid1,
            &id.device_id(),
            id.static_key().public_bytes(),
            true,
            NOW,
        );
        assert_eq!(demote_rep.purged_mode_disallowed, 1, "{mode_label}");
        assert!(sweep_cache.peek(&gid1, &cached_edge.device_id()).is_none());
    }

    // local_is_inline == false: valid QuorumGrant purges mode_disallowed (not purged_group);
    // expired or revoked QuorumGrant purges the whole group.
    let mut edge_book = tendril_core::group::GroupBook::new();
    edge_book.register_pinned_genesis_hash(gh1, None).unwrap();
    let local_grant = make_grant(
        &gid1,
        &gh1,
        1,
        &edge_grant_peer,
        GroupMemberMode::Spoke,
        TS,
        [0x85; 16],
        &[&root],
    );
    edge_book
        .ingest_epoch_batch(
            1,
            &EpochBatch {
                v: 2,
                group_id: gid1.clone(),
                epoch_manifests: Vec::new(),
                checkpoint_signing_pubs: None,
                tip: Some(m1_g1.clone()),
                quorum_grant: Some(local_grant.clone()),
            },
            &edge_grant_peer.device_id(),
            edge_grant_peer.static_key().public_bytes(),
            NOW,
            None,
            None,
            None,
        )
        .unwrap();
    sweep_cache
        .insert(
            &gid1,
            &cached_edge.device_id(),
            *cached_edge.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x79; 32], [0x7A; 32]),
            "n-eg",
            NOW + 40 * 86_400,
            NOW,
        )
        .unwrap();
    let eg_valid = sweep_cache.sweep_for_group(
        &mut edge_book,
        &gid1,
        &edge_grant_peer.device_id(),
        edge_grant_peer.static_key().public_bytes(),
        true,
        NOW,
    );
    assert_eq!(eg_valid.purged_mode_disallowed, 1);
    assert_eq!(eg_valid.purged_group, 0);

    sweep_cache
        .insert(
            &gid1,
            &cached_edge.device_id(),
            *cached_edge.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x79; 32], [0x7A; 32]),
            "n-eg2",
            NOW + 40 * 86_400,
            NOW,
        )
        .unwrap();
    let eg_expired = sweep_cache.sweep_for_group(
        &mut edge_book,
        &gid1,
        &edge_grant_peer.device_id(),
        edge_grant_peer.static_key().public_bytes(),
        true,
        NOW + 26 * 86_400,
    );
    assert_eq!(eg_expired.purged_group, 1);

    let rev_grant_crl = make_crl(
        &gid1,
        &gh1,
        1,
        1,
        Vec::new(),
        vec![local_grant.nonce.clone()],
        &[&root],
    );
    edge_book
        .ingest_quorum_crl(&rev_grant_crl, &edge_grant_peer.device_id(), NOW)
        .unwrap();
    sweep_cache
        .insert(
            &gid1,
            &cached_edge.device_id(),
            *cached_edge.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x79; 32], [0x7A; 32]),
            "n-eg3",
            NOW + 40 * 86_400,
            NOW,
        )
        .unwrap();
    let eg_revoked = sweep_cache.sweep_for_group(
        &mut edge_book,
        &gid1,
        &edge_grant_peer.device_id(),
        edge_grant_peer.static_key().public_bytes(),
        true,
        NOW,
    );
    assert_eq!(eg_revoked.purged_group, 1);

    // Msg1MidstateTable: group_filter isolation across g1 and g2, plus missing/expired/observer
    // filter emitting zero OrdinaryRoster candidates.
    let shared_secret = [0x91u8; 32];
    let pw_g1 = V2PeerSecrets::new(shared_secret, [0x92; 32]);
    let pw_g2 = V2PeerSecrets::new(shared_secret, [0x93; 32]);
    book.set_pairwise_secrets_v2(&gid1, &spoke_m.device_id(), pw_g1)
        .unwrap();
    book.set_pairwise_secrets_v2(&gid2, &spoke_m.device_id(), pw_g2)
        .unwrap();
    let mut roster = Roster::new();
    roster
        .insert_pinned_host(
            edge_grant_peer.device_id(),
            "ord".to_owned(),
            *edge_grant_peer.static_key().public_bytes(),
            Some(edge_grant_peer.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
    roster
        .upgrade_peer_to_v2(
            &edge_grant_peer.device_id(),
            V2PeerSecrets::new([0x94; 32], [0x95; 32]),
        )
        .unwrap();
    let mut table_cache = EdgePeerSecretCache::new();
    table_cache
        .insert(
            &gid1,
            &cached_edge.device_id(),
            *cached_edge.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x96; 32], [0x97; 32]),
            "n-t1",
            NOW + 500,
            NOW,
        )
        .unwrap();
    table_cache
        .insert(
            &gid2,
            &cached_edge.device_id(),
            *cached_edge.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x98; 32], [0x99; 32]),
            "n-t2",
            NOW + 500,
            NOW,
        )
        .unwrap();
    // Expired and CRL-revoked-by-device edge_cache entries excluded.
    let exp_e = ident(66);
    let rev_e = ident(67);
    table_cache
        .insert(
            &gid1,
            &exp_e.device_id(),
            *exp_e.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x9A; 32], [0x9B; 32]),
            "n-exp",
            NOW + 5,
            NOW,
        )
        .unwrap();
    table_cache
        .insert(
            &gid1,
            &rev_e.device_id(),
            *rev_e.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x9C; 32], [0x9D; 32]),
            "n-revd",
            NOW + 500,
            NOW,
        )
        .unwrap();
    let rev_e_crl = make_crl(
        &gid1,
        &gh1,
        1,
        1,
        vec![rev_e.device_id()],
        Vec::new(),
        &[&root],
    );
    book.ingest_quorum_crl(&rev_e_crl, &root.device_id(), NOW)
        .unwrap();

    let filtered_g1 = Msg1MidstateTable::build(
        &book,
        &table_cache,
        Some(&roster),
        &root.device_id(),
        root.static_key().public_bytes(),
        &BTreeSet::new(),
        Some(&gid1),
        NOW + 10,
    );
    assert!(filtered_g1.candidates().iter().all(|c| match c.source() {
        Msg1CandidateSource::InlineMember {
            group_id,
            peer_device_id,
            ..
        } => {
            group_id == &gid1 && peer_device_id != &rev_e.device_id()
        }
        Msg1CandidateSource::PairBootstrap { group_id, .. }
        | Msg1CandidateSource::EdgeBootstrap { group_id, .. } => group_id == &gid1,
        Msg1CandidateSource::EdgeCache {
            group_id,
            peer_device_id,
            ..
        } => {
            group_id == &gid1
                && peer_device_id != &exp_e.device_id()
                && peer_device_id != &rev_e.device_id()
        }
        Msg1CandidateSource::OrdinaryRoster { .. } => true,
    }));
    assert!(
        filtered_g1
            .candidates()
            .iter()
            .any(|c| matches!(c.source(), Msg1CandidateSource::OrdinaryRoster { .. }))
    );

    // Missing, expired, and observer-filtered groups emit zero OrdinaryRoster candidates.
    for (filter_gid, local_id, local_pub, at) in [
        (
            valid_gid(0xFF),
            root.device_id(),
            root.static_key().public_bytes(),
            NOW,
        ),
        (
            gid1.clone(),
            root.device_id(),
            root.static_key().public_bytes(),
            NOW + 40 * 86_400,
        ),
        (
            gid1.clone(),
            obs_m.device_id(),
            obs_m.static_key().public_bytes(),
            NOW,
        ),
        (
            gid1.clone(),
            rev_e.device_id(),
            rev_e.static_key().public_bytes(),
            NOW,
        ),
        (
            gid1.clone(),
            root.device_id(),
            spoke_m.static_key().public_bytes(),
            NOW,
        ),
        (
            gid1.clone(),
            edge_grant_peer.device_id(),
            edge_grant_peer.static_key().public_bytes(),
            NOW,
        ),
    ] {
        let empty = Msg1MidstateTable::build(
            &book,
            &table_cache,
            Some(&roster),
            &local_id,
            local_pub,
            &BTreeSet::new(),
            Some(&filter_gid),
            at,
        );
        assert!(empty.is_empty(), "expected empty table for {filter_gid}");
    }

    // group_filter = None still emits OrdinaryRoster even with no matching group.
    let mixed_empty = Msg1MidstateTable::build(
        &book,
        &table_cache,
        Some(&roster),
        &obs_m.device_id(),
        obs_m.static_key().public_bytes(),
        &BTreeSet::new(),
        None,
        NOW,
    );
    assert_eq!(mixed_empty.len(), 1);
    assert!(matches!(
        mixed_empty.candidates()[0].source(),
        Msg1CandidateSource::OrdinaryRoster { .. }
    ));

    // scan_constant_time returns 0 matches on wrong MAC and multiple matches on shared secret.
    let preamble = [0x54, 0x44, 0x02, 0x01, 0x00, 0x00];
    let e_i_pub = [0x31; 32];
    let ekem_hash = [0x32; 32];
    let nonce = [0x33; 16];
    let input = RendezvousMacInput::new(&preamble, &e_i_pub, &ekem_hash, &nonce, NOW);
    let unfiltered = Msg1MidstateTable::build(
        &book,
        &table_cache,
        Some(&roster),
        &root.device_id(),
        root.static_key().public_bytes(),
        &BTreeSet::new(),
        None,
        NOW,
    );
    let wrong_mac =
        compute_rendezvous_mac(&[0xEE; 32], &preamble, &e_i_pub, &ekem_hash, &nonce, NOW);
    assert!(
        unfiltered
            .scan_constant_time(&input, &wrong_mac, true)
            .is_empty()
    );
    let shared_mac =
        compute_rendezvous_mac(&shared_secret, &preamble, &e_i_pub, &ekem_hash, &nonce, NOW);
    assert_eq!(
        unfiltered
            .scan_constant_time(&input, &shared_mac, true)
            .len(),
        2
    );

    // Inline member revoked in manifest and CRL excluded from Msg1MidstateTable.
    let mut rev_u2 = u1_g1.clone();
    rev_u2.seq = 2;
    rev_u2.rv_seq = 2;
    let rv1_b = [0x6Au8; 32];
    let eb1_b = *derive_edge_bootstrap(&rv1_b, &gh1, &gid1).unwrap();
    rev_u2.rendezvous_key_hash = Some(rendezvous_key_hash_b64url(&gid1, &rv1_b).unwrap());
    rev_u2.edge_bootstrap_hash = Some(edge_bootstrap_hash_b64url(&gid1, &eb1_b).unwrap());
    rev_u2.genesis = None;
    rev_u2.root_signing_pubs = None;
    rev_u2.members.retain(|m| m.device_id != obs_m.device_id());
    rev_u2.revoked_members = vec![obs_m.device_id()];
    let mut rev_book = book.clone();
    rev_book
        .ingest_group_manifest_v2(
            &sign_all(&rev_u2, &[&root]),
            &root.device_id(),
            root.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();
    let rev_crl = make_crl(
        &gid1,
        &gh1,
        1,
        2,
        vec![rev_e.device_id(), spoke_m.device_id()],
        Vec::new(),
        &[&root],
    );
    rev_book
        .ingest_quorum_crl(&rev_crl, &root.device_id(), NOW)
        .unwrap();
    let rev_table = Msg1MidstateTable::build(
        &rev_book,
        &table_cache,
        None,
        &root.device_id(),
        root.static_key().public_bytes(),
        &BTreeSet::new(),
        Some(&gid1),
        NOW + 10,
    );
    assert_eq!(rev_table.len(), 1);
    assert!(matches!(
        rev_table.candidates()[0].source(),
        Msg1CandidateSource::EdgeCache {
            peer_device_id,
            ..
        } if peer_device_id == &cached_edge.device_id()
    ));

    // Local Spoke with edge_secrets_outbound_only == true excludes EdgeBootstrap.
    let mut spoke_book = tendril_core::group::GroupBook::new();
    spoke_book.register_pinned_genesis_hash(gh1, None).unwrap();
    spoke_book
        .ingest_group_manifest_v2(
            &m1_g1,
            &spoke_m.device_id(),
            spoke_m.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();
    spoke_book
        .install_edge_secrets_v2(
            &gid1,
            &root.device_id(),
            &spoke_m.device_id(),
            spoke_m.static_key().public_bytes(),
            V2EdgeSecrets::new(eb1, 1),
            NOW,
        )
        .unwrap();
    let mut sp_json = serde_json::to_value(&spoke_book).unwrap();
    sp_json["groups_v2"][&gid1]["edge_secrets_outbound_only"] = serde_json::json!(true);
    let sp_outbound_only: tendril_core::group::GroupBook = serde_json::from_value(sp_json).unwrap();
    assert!(sp_outbound_only.edge_secrets_outbound_only(&gid1));
    let sp_tbl = Msg1MidstateTable::build(
        &sp_outbound_only,
        &EdgePeerSecretCache::new(),
        None,
        &spoke_m.device_id(),
        spoke_m.static_key().public_bytes(),
        &BTreeSet::new(),
        Some(&gid1),
        NOW,
    );
    assert!(
        !sp_tbl
            .candidates()
            .iter()
            .any(|c| matches!(c.source(), Msg1CandidateSource::EdgeBootstrap { .. }))
    );

    // min_wire_version == 1 keeps InlineMember, EdgeCache, and OrdinaryRoster,
    // and excludes PairBootstrap and EdgeBootstrap.
    let (v1_gh, v1_gid, _v1_eb, v1_u) = genesis_body(
        &[(&root, 1)],
        1,
        &[
            (&root, GroupMemberMode::Root),
            (&spoke_m, GroupMemberMode::Spoke),
        ],
        [0x83; 16],
        [0x84; 32],
        1,
        None,
    );
    let v1_m = sign_all(&v1_u, &[&root]);
    let mut v1_book = tendril_core::group::GroupBook::new();
    v1_book.register_pinned_genesis_hash(v1_gh, None).unwrap();
    v1_book
        .ingest_group_manifest_v2(
            &v1_m,
            &root.device_id(),
            root.static_key().public_bytes(),
            NOW,
            None,
            None,
        )
        .unwrap();
    v1_book
        .set_pairwise_secrets_v2(
            &v1_gid,
            &spoke_m.device_id(),
            V2PeerSecrets::new([0x41; 32], [0x42; 32]),
        )
        .unwrap();
    let mut v1_cache = EdgePeerSecretCache::new();
    v1_cache
        .insert(
            &v1_gid,
            &cached_edge.device_id(),
            *cached_edge.static_key().public_bytes(),
            GroupMemberMode::Spoke,
            V2PeerSecrets::new([0x43; 32], [0x44; 32]),
            "n-v1",
            NOW + 500,
            NOW,
        )
        .unwrap();
    let v1_tbl = Msg1MidstateTable::build(
        &v1_book,
        &v1_cache,
        Some(&roster),
        &root.device_id(),
        root.static_key().public_bytes(),
        &BTreeSet::new(),
        Some(&v1_gid),
        NOW,
    );
    assert_eq!(v1_tbl.len(), 3);
    assert!(
        v1_tbl
            .candidates()
            .iter()
            .any(|c| matches!(c.source(), Msg1CandidateSource::InlineMember { .. }))
    );
    assert!(
        v1_tbl
            .candidates()
            .iter()
            .any(|c| matches!(c.source(), Msg1CandidateSource::EdgeCache { .. }))
    );
    assert!(
        v1_tbl
            .candidates()
            .iter()
            .any(|c| matches!(c.source(), Msg1CandidateSource::OrdinaryRoster { .. }))
    );
    assert!(!v1_tbl.candidates().iter().any(|c| matches!(
        c.source(),
        Msg1CandidateSource::PairBootstrap { .. } | Msg1CandidateSource::EdgeBootstrap { .. }
    )));
    let _ = eb2;
}

#[test]
fn pure_v1_groups_json_forward_loads_and_omits_v2_keys_on_resave() {
    let dir = TempDir::new().unwrap();
    let store = StateStore::open_or_create(dir.path()).unwrap();
    let root = ident(0x91);
    let gid = tendril_core::group::group_id_from_root(root.signing_key().public_key());
    let root_member = GroupMember::new(
        root.static_key().public_bytes(),
        "root",
        root.signing_key().public_key(),
        Vec::new(),
        vec![format!("group.send:{gid}"), format!("group.recv:{gid}")],
    );
    let (manifest, secrets) = create_group(
        root.signing_key(),
        "legacy-v1",
        2,
        root_member,
        GroupBuildParams::new(NOW),
    )
    .unwrap();
    let mut v1_book = tendril_core::group::GroupBook::new();
    v1_book.ingest_group_manifest(&manifest, NOW, None).unwrap();
    v1_book.install_secrets(&gid, secrets).unwrap();

    let mut raw_val = serde_json::to_value(&v1_book).unwrap();
    let obj = raw_val.as_object_mut().unwrap();
    obj.remove("groups_v2");
    obj.remove("pinned_genesis_hashes");
    obj.remove("signing_guards_v2");
    assert_eq!(obj.len(), 1);
    assert!(obj.contains_key("groups"));

    let groups_path = dir.path().join("groups.json");
    std::fs::write(&groups_path, serde_json::to_vec_pretty(&raw_val).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&groups_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let loaded = store.load_group_book().unwrap();
    assert_eq!(loaded.manifest(&gid), Some(&manifest));
    assert!(loaded.manifest_v2(&gid).is_none());

    store.save_group_book(&loaded).unwrap();
    let resaved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&groups_path).unwrap()).unwrap();
    let resaved_obj = resaved.as_object().unwrap();
    assert!(resaved_obj.contains_key("groups"));
    assert!(!resaved_obj.contains_key("groups_v2"));
    assert!(!resaved_obj.contains_key("pinned_genesis_hashes"));
    assert!(!resaved_obj.contains_key("signing_guards_v2"));

    let reloaded = store.load_group_book().unwrap();
    assert_eq!(reloaded.manifest(&gid), Some(&manifest));
}

#[test]
fn format_rfc3339_utc_spot_checks() {
    assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_rfc3339_utc(951_868_799), "2000-02-29T23:59:59Z");
    assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
    assert_eq!(format_rfc3339_utc(4_107_542_400), "2100-03-01T00:00:00Z");
    assert_eq!(format_rfc3339_utc(253_402_300_799), "9999-12-31T23:59:59Z");
}

#[test]
fn group_v2_init_single_v2_and_v1_persist_expected_state() {
    let dir_v2 = TempDir::new().unwrap();
    let store_v2 = StateStore::open_or_create(dir_v2.path()).unwrap();
    let root = ident(0x92);
    let res_v2 = group_v2_init_single(
        &store_v2,
        &root,
        "solo-v2",
        2,
        vec!["127.0.0.1:9443".to_owned()],
        3600,
        NOW,
    )
    .unwrap();
    assert_eq!(res_v2.group_id, res_v2.manifest.group_id);
    assert_eq!(
        res_v2.manifest.genesis_hash,
        b64url_encode(&res_v2.genesis_hash)
    );
    assert_eq!(res_v2.manifest.rv_seq, 1);
    assert_eq!(res_v2.manifest.min_wire_version, 2);
    assert_eq!(
        res_v2.manifest.members[0].endpoints,
        vec!["direct:127.0.0.1:9443"]
    );
    assert_eq!(res_v2.manifest.ts, format_rfc3339_utc(NOW));
    assert_eq!(res_v2.manifest.expires_at, format_rfc3339_utc(NOW + 3600));
    let parsed_v2 = GroupManifestV2::from_wire_bytes(&res_v2.manifest_wire_bytes).unwrap();
    assert_eq!(parsed_v2, res_v2.manifest);

    let book_v2 = store_v2.load_group_book().unwrap();
    assert_eq!(
        book_v2.manifest_v2(&res_v2.group_id),
        Some(&res_v2.manifest)
    );
    let raw_v2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir_v2.path().join("groups.json")).unwrap()).unwrap();
    assert!(
        raw_v2["pinned_genesis_hashes"]
            .get(&res_v2.group_id)
            .is_some()
    );
    assert!(
        raw_v2["signing_guards_v2"]
            .get(b64url_encode(&res_v2.genesis_hash))
            .is_some()
    );
    let stored_secrets = book_v2.secrets_v2(&res_v2.group_id).unwrap();
    let expected_rv =
        rendezvous_key_hash_b64url(&res_v2.group_id, stored_secrets.group_rendezvous_key())
            .unwrap();
    let expected_edge_key = derive_edge_bootstrap(
        stored_secrets.group_rendezvous_key(),
        &res_v2.genesis_hash,
        &res_v2.group_id,
    )
    .unwrap();
    let expected_edge = edge_bootstrap_hash_b64url(&res_v2.group_id, &expected_edge_key).unwrap();
    assert_eq!(
        res_v2.manifest.rendezvous_key_hash.as_deref(),
        Some(expected_rv.as_str())
    );
    assert_eq!(
        res_v2.manifest.edge_bootstrap_hash.as_deref(),
        Some(expected_edge.as_str())
    );

    let dir_v1 = TempDir::new().unwrap();
    let store_v1 = StateStore::open_or_create(dir_v1.path()).unwrap();
    let res_v1 =
        group_v2_init_single(&store_v1, &root, "solo-v1", 1, Vec::new(), 3600, NOW).unwrap();
    assert_eq!(res_v1.manifest.rv_seq, 0);
    assert_eq!(res_v1.manifest.min_wire_version, 1);
    assert!(res_v1.manifest.rendezvous_key_hash.is_none());
    assert!(res_v1.manifest.edge_bootstrap_hash.is_none());
    let parsed_v1 = GroupManifestV2::from_wire_bytes(&res_v1.manifest_wire_bytes).unwrap();
    assert_eq!(parsed_v1, res_v1.manifest);

    let book_v1 = store_v1.load_group_book().unwrap();
    assert_eq!(
        book_v1.manifest_v2(&res_v1.group_id),
        Some(&res_v1.manifest)
    );
    let raw_v1: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir_v1.path().join("groups.json")).unwrap()).unwrap();
    assert!(
        raw_v1["pinned_genesis_hashes"]
            .get(&res_v1.group_id)
            .is_some()
    );
    assert!(
        raw_v1["signing_guards_v2"]
            .get(b64url_encode(&res_v1.genesis_hash))
            .is_some()
    );
    assert!(book_v1.secrets_v2(&res_v1.group_id).is_none());
}

#[test]
fn group_v2_init_single_rejects_invalid_inputs() {
    let dir = TempDir::new().unwrap();
    let store = StateStore::open_or_create(dir.path()).unwrap();
    let root = ident(0x93);

    for bad_ver in [0u8, 3u8] {
        let err =
            group_v2_init_single(&store, &root, "g", bad_ver, Vec::new(), 60, NOW).unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::Core(CoreError::InvalidGroupManifest(_))
        ));
    }
    for bad_ttl in [0u64, MAX_MANIFEST_V2_VALIDITY_SECS + 1] {
        let err =
            group_v2_init_single(&store, &root, "g", 2, Vec::new(), bad_ttl, NOW).unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::Core(CoreError::InvalidGroupManifest(_))
        ));
    }
    let overflow_err =
        group_v2_init_single(&store, &root, "g", 2, Vec::new(), 10, u64::MAX - 5).unwrap_err();
    assert!(matches!(
        overflow_err,
        RuntimeError::Core(CoreError::InvalidTimestamp(_))
    ));
    let max_year_err =
        group_v2_init_single(&store, &root, "g", 2, Vec::new(), 1, 253_402_300_799).unwrap_err();
    assert!(matches!(
        max_year_err,
        RuntimeError::Core(CoreError::InvalidTimestamp(_))
    ));
    let too_long_name = "a".repeat(65);
    for bad_name in ["", "bad\nname", too_long_name.as_str()] {
        let err =
            group_v2_init_single(&store, &root, bad_name, 2, Vec::new(), 60, NOW).unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::Core(CoreError::InvalidGroupManifest(_))
        ));
    }
    let too_many_eps: Vec<String> = (0..9)
        .map(|i| format!("direct:127.0.0.1:{}", 9000 + i))
        .collect();
    for bad_eps in [
        vec!["local:sock".to_owned()],
        vec!["unix:///tmp/x".to_owned()],
        too_many_eps,
    ] {
        let err = group_v2_init_single(&store, &root, "g", 2, bad_eps, 60, NOW).unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::Core(CoreError::InvalidGroupManifest(_))
        ));
    }
    assert!(!dir.path().join("groups.json").exists());
}
