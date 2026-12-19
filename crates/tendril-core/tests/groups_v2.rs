//! Adversarial tests for groups v2 types, quorum, derivations, and verification.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use tendril_core::crypto::{
    ED25519_SIG_LEN, SigningKeypair, StaticKeypair, b64url_decode, b64url_decode_array,
    b64url_encode, device_id,
};
use tendril_core::error::CoreError;
use tendril_core::grants::canonical_json;
use tendril_core::group::is_valid_group_id;
use tendril_core::group_v2::*;

const NOW: u64 = 1_795_564_800;
const TS: &str = "2026-11-25T00:00:00Z";
const EXP: &str = "2026-12-25T00:00:00Z";

#[derive(Clone)]
struct Dev {
    st: StaticKeypair,
    sk: SigningKeypair,
}

impl Dev {
    fn new(seed: u8) -> Self {
        let mut scalar = [seed; 32];
        scalar[0] = seed ^ 0x5A;
        Self {
            st: StaticKeypair::from_scalar(scalar),
            sk: SigningKeypair::from_seed([seed.wrapping_add(0x80); 32]),
        }
    }

    fn id(&self) -> String {
        device_id(self.st.public_bytes())
    }

    fn member(&self, group_id: &str, mode: GroupMemberMode) -> GroupMemberV2 {
        GroupMemberV2::new(
            self.st.public_bytes(),
            "node",
            mode,
            self.sk.public_key(),
            vec!["wss://relay.example/v2/relay".to_string()],
            vec![
                format!("group.send:{group_id}"),
                format!("group.recv:{group_id}"),
            ],
        )
    }
}

fn root_id(n: u8) -> String {
    format!("dev_{n:016x}")
}

fn roots_spec(specs: &[(u8, u16)]) -> Vec<GroupRootV2> {
    let mut roots: Vec<GroupRootV2> = specs
        .iter()
        .map(|(id, votes)| GroupRootV2 {
            device_id: root_id(*id),
            votes: *votes,
        })
        .collect();
    roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    roots
}

fn commitments_for(
    group_id: &str,
    min_wire_version: u8,
    rv_seq: u64,
) -> (u64, Option<String>, Option<String>) {
    if min_wire_version == 1 {
        return (0, None, None);
    }
    let rv_key = [rv_seq.wrapping_add(1) as u8; 32];
    let edge_key = [rv_seq.wrapping_add(0x5A) as u8; 32];
    (
        rv_seq,
        Some(rendezvous_key_hash_b64url(group_id, &rv_key).unwrap()),
        Some(edge_bootstrap_hash_b64url(group_id, &edge_key).unwrap()),
    )
}

#[allow(clippy::too_many_arguments)]
fn genesis_unsigned(
    roots: &[(&Dev, u16)],
    threshold: u16,
    salt_byte: u8,
    recovery_commitment: Option<String>,
    min_wire_version: u8,
    rv_seq: u64,
    ts: &str,
    expires: &str,
) -> (GroupManifestV2Unsigned, [u8; 32]) {
    let mut sorted = roots.to_vec();
    sorted.sort_by_key(|a| a.0.id());
    let initial_roots: Vec<GenesisRoot> = sorted
        .iter()
        .map(|(dev, votes)| GenesisRoot {
            device_id: dev.id(),
            signing_pub_hash: b64url_encode(&dev.sk.signing_pub_hash()),
            votes: *votes,
        })
        .collect();
    let anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[salt_byte; 16]),
        threshold,
        initial_roots,
        recovery_commitment: recovery_commitment.clone(),
    };
    let genesis_hash = derive_genesis_hash(&anchor).unwrap();
    let group_id = group_id_from_genesis_hash(&genesis_hash);
    let roots_v2: Vec<GroupRootV2> = sorted
        .iter()
        .map(|(dev, votes)| GroupRootV2 {
            device_id: dev.id(),
            votes: *votes,
        })
        .collect();
    let members: Vec<GroupMemberV2> = sorted
        .iter()
        .map(|(dev, _)| dev.member(&group_id, GroupMemberMode::Root))
        .collect();
    let root_signing_pubs: BTreeMap<String, String> = sorted
        .iter()
        .map(|(dev, _)| (dev.id(), dev.sk.public_key().to_b64url()))
        .collect();
    let (rv_seq, rendezvous_key_hash, edge_bootstrap_hash) =
        commitments_for(&group_id, min_wire_version, rv_seq);
    let unsigned = GroupManifestV2Unsigned {
        v: 2,
        group_id,
        genesis_hash: b64url_encode(&genesis_hash),
        name: "home".to_string(),
        seq: 1,
        root_epoch: 1,
        rv_seq,
        min_wire_version,
        ts: ts.to_string(),
        expires_at: expires.to_string(),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_string(),
        threshold,
        roots: roots_v2,
        genesis: Some(anchor),
        prev_epoch_hash: None,
        root_signing_pubs: Some(root_signing_pubs),
        recovery_commitment,
        recovery: None,
        rendezvous_key_hash,
        edge_bootstrap_hash,
        members,
        revoked_members: Vec::new(),
    };
    (unsigned, genesis_hash)
}

fn sign_manifest_with(unsigned: &GroupManifestV2Unsigned, signers: &[&Dev]) -> GroupManifestV2 {
    let shares = signers
        .iter()
        .map(|dev| sign_manifest_share_deterministic(unsigned, &dev.id(), &dev.sk).unwrap())
        .collect();
    assemble_quorum_manifest(unsigned.clone(), shares).unwrap()
}

fn sign_recovery_manifest_with(
    unsigned: &GroupManifestV2Unsigned,
    recovery_signers: &[&Dev],
    new_root_signers: &[&Dev],
) -> GroupManifestV2 {
    let recovery_shares = recovery_signers
        .iter()
        .map(|dev| sign_recovery_share_deterministic(unsigned, &dev.id(), &dev.sk).unwrap())
        .collect();
    let new_root_shares = new_root_signers
        .iter()
        .map(|dev| sign_manifest_share_deterministic(unsigned, &dev.id(), &dev.sk).unwrap())
        .collect();
    assemble_recovery_manifest(unsigned.clone(), recovery_shares, new_root_shares).unwrap()
}

fn verify_genesis(manifest: &GroupManifestV2) -> VerifiedGroupManifestV2 {
    verify_group_manifest_v2(manifest, NOW, false, false, None, None).unwrap()
}

fn prior_from(verified: &VerifiedGroupManifestV2) -> PriorManifestContextV2 {
    let recovery_commitment = verified
        .manifest()
        .recovery_commitment
        .as_deref()
        .map(|encoded| b64url_decode_array::<32>(encoded).unwrap());
    PriorManifestContextV2::new(
        verified.manifest().clone(),
        verified.root_signing_pubs().clone(),
        *verified.epoch_hash(),
        recovery_commitment,
    )
}

fn epoch_of(manifest: &GroupManifestV2) -> [u8; 32] {
    let bytes = manifest_v2_signed_bytes(&manifest.unsigned()).unwrap();
    epoch_hash_from_signed_bytes(&bytes)
}

#[allow(clippy::too_many_arguments)]
fn transition_unsigned(
    local: &GroupManifestV2,
    local_epoch_hash: [u8; 32],
    new_roots: &[(&Dev, u16)],
    new_threshold: u16,
    min_wire_version: u8,
    rv_seq: u64,
    recovery_commitment: Option<String>,
    ts: &str,
    expires: &str,
) -> GroupManifestV2Unsigned {
    let mut sorted = new_roots.to_vec();
    sorted.sort_by_key(|a| a.0.id());
    let group_id = local.group_id.clone();
    let old_root_ids: std::collections::BTreeSet<String> =
        local.roots.iter().map(|r| r.device_id.clone()).collect();
    let new_root_ids: std::collections::BTreeSet<String> =
        sorted.iter().map(|(dev, _)| dev.id()).collect();
    let mut revoked = local.revoked_members.clone();
    for old_id in &old_root_ids {
        if !new_root_ids.contains(old_id) {
            revoked.push(old_id.clone());
        }
    }
    revoked.sort();
    revoked.dedup();
    let roots_v2: Vec<GroupRootV2> = sorted
        .iter()
        .map(|(dev, votes)| GroupRootV2 {
            device_id: dev.id(),
            votes: *votes,
        })
        .collect();
    let mut members: Vec<GroupMemberV2> = sorted
        .iter()
        .map(|(dev, _)| dev.member(&group_id, GroupMemberMode::Root))
        .collect();
    for member in &local.members {
        if !old_root_ids.contains(&member.device_id)
            && !revoked.contains(&member.device_id)
            && !members
                .iter()
                .any(|existing| existing.device_id == member.device_id)
        {
            members.push(member.clone());
        }
    }
    let mut introduced = BTreeMap::new();
    for (dev, _) in &sorted {
        if !old_root_ids.contains(&dev.id()) {
            introduced.insert(dev.id(), dev.sk.public_key().to_b64url());
        }
    }
    let root_signing_pubs = if introduced.is_empty() {
        None
    } else {
        Some(introduced)
    };
    let (rv_seq, rendezvous_key_hash, edge_bootstrap_hash) =
        commitments_for(&group_id, min_wire_version, rv_seq);
    GroupManifestV2Unsigned {
        v: 2,
        group_id,
        genesis_hash: local.genesis_hash.clone(),
        name: local.name.clone(),
        seq: local.seq + 1,
        root_epoch: local.root_epoch + 1,
        rv_seq,
        min_wire_version,
        ts: ts.to_string(),
        expires_at: expires.to_string(),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_string(),
        threshold: new_threshold,
        roots: roots_v2,
        genesis: None,
        prev_epoch_hash: Some(b64url_encode(&local_epoch_hash)),
        root_signing_pubs,
        recovery_commitment,
        recovery: None,
        rendezvous_key_hash,
        edge_bootstrap_hash,
        members,
        revoked_members: revoked,
    }
}

fn same_epoch_unsigned(local: &GroupManifestV2, seq: u64) -> GroupManifestV2Unsigned {
    let mut unsigned = local.unsigned();
    unsigned.seq = seq;
    unsigned.genesis = None;
    unsigned.prev_epoch_hash = None;
    unsigned.root_signing_pubs = None;
    unsigned.recovery = None;
    unsigned
}

fn make_recovery_anchor(roots: &[(&Dev, u16)], threshold: u16, salt_byte: u8) -> RecoveryAnchor {
    let mut sorted = roots.to_vec();
    sorted.sort_by_key(|a| a.0.id());
    RecoveryAnchor {
        v: 2,
        salt: b64url_encode(&[salt_byte; 16]),
        threshold,
        recovery_roots: sorted
            .iter()
            .map(|(dev, votes)| GenesisRoot {
                device_id: dev.id(),
                signing_pub_hash: b64url_encode(&dev.sk.signing_pub_hash()),
                votes: *votes,
            })
            .collect(),
    }
}

fn attach_recovery(
    mut unsigned: GroupManifestV2Unsigned,
    anchor: RecoveryAnchor,
    signers: &[&Dev],
) -> GroupManifestV2Unsigned {
    let signing_pubs = signers
        .iter()
        .map(|dev| (dev.id(), dev.sk.public_key().to_b64url()))
        .collect();
    unsigned.recovery = Some(GroupRecoveryV2Unsigned {
        anchor,
        signing_pubs,
    });
    unsigned
}

struct RecoveryFixture {
    old: Dev,
    new: Dev,
    rec1: Dev,
    rec2: Dev,
    recovery_anchor: RecoveryAnchor,
    recovery_commitment: String,
    prior: PriorManifestContextV2,
    unsigned: GroupManifestV2Unsigned,
    manifest: GroupManifestV2,
}

fn recovery_fixture() -> RecoveryFixture {
    let old = Dev::new(1);
    let new = Dev::new(2);
    let rec1 = Dev::new(3);
    let rec2 = Dev::new(4);
    let recovery_anchor = make_recovery_anchor(&[(&rec1, 1), (&rec2, 1)], 2, 0x33);
    let recovery_commitment = b64url_encode(&derive_recovery_commitment(&recovery_anchor).unwrap());
    let (u1, _) = genesis_unsigned(
        &[(&old, 1)],
        1,
        0x11,
        Some(recovery_commitment.clone()),
        1,
        0,
        TS,
        EXP,
    );
    let m1 = sign_manifest_with(&u1, &[&old]);
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);
    let unsigned = transition_unsigned(&m1, *v1.epoch_hash(), &[(&new, 1)], 1, 1, 0, None, TS, EXP);
    let unsigned = attach_recovery(unsigned, recovery_anchor.clone(), &[&rec1, &rec2]);
    let manifest = sign_recovery_manifest_with(&unsigned, &[&rec1, &rec2], &[&new]);
    RecoveryFixture {
        old,
        new,
        rec1,
        rec2,
        recovery_anchor,
        recovery_commitment,
        prior,
        unsigned,
        manifest,
    }
}

#[test]
fn genesis_hash_jcs_salt_isolation_group_id_and_duplicate_hash_rejection() {
    let a = Dev::new(1);
    let (u, genesis_hash) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let anchor = u.genesis.as_ref().unwrap();
    let jcs = canonical_json(anchor).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(GENESIS_DOMAIN);
    hasher.update(jcs.as_bytes());
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(derive_genesis_hash(anchor).unwrap(), expected);
    assert_eq!(genesis_hash, expected);
    assert_eq!(
        u.group_id,
        format!("grp_{}", hex::encode(&genesis_hash[..8]))
    );
    assert_eq!(u.group_id, group_id_from_genesis_hash(&genesis_hash));
    assert!(is_valid_group_id(&u.group_id));

    let (u2, genesis_hash2) = genesis_unsigned(&[(&a, 1)], 1, 0x22, None, 1, 0, TS, EXP);
    assert_ne!(genesis_hash, genesis_hash2);
    assert_ne!(u.group_id, u2.group_id);
    assert_eq!(u.roots, u2.roots);

    let duplicate_anchor = GenesisAnchor {
        v: 2,
        salt: b64url_encode(&[0x44; 16]),
        threshold: 2,
        initial_roots: vec![
            GenesisRoot {
                device_id: root_id(1),
                signing_pub_hash: b64url_encode(&[0x55; 32]),
                votes: 1,
            },
            GenesisRoot {
                device_id: root_id(2),
                signing_pub_hash: b64url_encode(&[0x55; 32]),
                votes: 1,
            },
        ],
        recovery_commitment: None,
    };
    assert!(matches!(
        validate_genesis_anchor(&duplicate_anchor),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

#[test]
fn weighted_strict_majority_r2_rules() {
    assert_eq!(
        validate_weighted_quorum(&roots_spec(&[(1, 1)]), 1).unwrap(),
        1
    );
    assert_eq!(
        validate_weighted_quorum(&roots_spec(&[(1, 1), (2, 1), (3, 1)]), 2).unwrap(),
        3
    );
    assert_eq!(
        validate_weighted_quorum(&roots_spec(&[(1, 1), (2, 1), (3, 1), (4, 1), (5, 1)]), 3)
            .unwrap(),
        5
    );
    assert_eq!(
        validate_weighted_quorum(&roots_spec(&[(1, 2), (2, 1)]), 2).unwrap(),
        3
    );
    assert!(matches!(
        validate_weighted_quorum(&roots_spec(&[(1, 2), (2, 1)]), 1),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        validate_weighted_quorum(&roots_spec(&[(1, 0)]), 1),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        validate_weighted_quorum(&roots_spec(&[(1, 101)]), 1),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        validate_weighted_quorum(&roots_spec(&[(1, 1), (2, 1)]), 3),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        validate_weighted_quorum(&roots_spec(&[(1, 1), (2, 1)]), 1),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        validate_weighted_quorum(&roots_spec(&[(1, 1), (2, 1)]), 0),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    let unsorted = vec![
        GroupRootV2 {
            device_id: root_id(2),
            votes: 1,
        },
        GroupRootV2 {
            device_id: root_id(1),
            votes: 1,
        },
    ];
    assert!(matches!(
        validate_weighted_quorum(&unsorted, 2),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

#[test]
fn epoch_chain_one_of_one_two_of_three_three_of_five() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);
    let d = Dev::new(4);
    let e = Dev::new(5);
    let f = Dev::new(6);
    let g = Dev::new(7);
    let h = Dev::new(8);
    let i = Dev::new(9);

    let m1 = sign_manifest_with(
        &genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP).0,
        &[&a],
    );
    let v1 = verify_genesis(&m1);
    let p1 = prior_from(&v1);

    let u2 = transition_unsigned(
        &m1,
        *v1.epoch_hash(),
        &[(&b, 1), (&c, 1), (&d, 1)],
        2,
        1,
        0,
        None,
        TS,
        EXP,
    );
    let m2 = sign_manifest_with(&u2, &[&a, &b, &c]);
    let v2 = verify_group_manifest_v2(&m2, NOW, false, false, None, Some(&p1)).unwrap();
    assert!(v2.is_epoch_transition());
    assert_eq!(v2.manifest().root_epoch, 2);
    assert_eq!(v2.manifest().threshold, 2);
    let p2 = prior_from(&v2);

    let u3 = transition_unsigned(
        &m2,
        *v2.epoch_hash(),
        &[(&e, 1), (&f, 1), (&g, 1), (&h, 1), (&i, 1)],
        3,
        1,
        0,
        None,
        TS,
        EXP,
    );
    let m3 = sign_manifest_with(&u3, &[&b, &c, &e, &f, &g]);
    let v3 = verify_group_manifest_v2(&m3, NOW, false, false, None, Some(&p2)).unwrap();
    assert!(v3.is_epoch_transition());
    assert_eq!(v3.manifest().root_epoch, 3);
    assert_eq!(v3.manifest().threshold, 3);

    let from_genesis =
        verify_epoch_transition_chain(None, &[m1.clone(), m2.clone(), m3.clone()], NOW, None, true)
            .unwrap();
    assert_eq!(from_genesis.len(), 3);
    assert!(!from_genesis[0].is_epoch_transition());
    assert!(from_genesis[1].is_epoch_transition());
    assert!(from_genesis[2].is_epoch_transition());

    let from_prior = verify_epoch_transition_chain(Some(&p1), &[m2, m3], NOW, None, true).unwrap();
    assert_eq!(from_prior.len(), 2);
}

#[test]
fn expired_intermediate_passes_chain_but_fails_standalone() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);
    let d = Dev::new(4);
    let e = Dev::new(5);
    let f = Dev::new(6);
    let g = Dev::new(7);
    let h = Dev::new(8);
    let i = Dev::new(9);

    let m1 = sign_manifest_with(
        &genesis_unsigned(
            &[(&a, 1)],
            1,
            0x11,
            None,
            1,
            0,
            "2026-09-01T00:00:00Z",
            "2026-09-20T00:00:00Z",
        )
        .0,
        &[&a],
    );
    let v1_old = verify_group_manifest_v2(&m1, 1_789_434_000, false, false, None, None).unwrap();
    let p1_old = prior_from(&v1_old);

    let u2 = transition_unsigned(
        &m1,
        *v1_old.epoch_hash(),
        &[(&b, 1), (&c, 1), (&d, 1)],
        2,
        1,
        0,
        None,
        "2026-10-01T00:00:00Z",
        "2026-10-20T00:00:00Z",
    );
    let m2 = sign_manifest_with(&u2, &[&a, &b, &c]);

    let u3 = transition_unsigned(
        &m2,
        epoch_of(&m2),
        &[(&e, 1), (&f, 1), (&g, 1), (&h, 1), (&i, 1)],
        3,
        1,
        0,
        None,
        "2026-11-20T00:00:00Z",
        "2026-12-20T00:00:00Z",
    );
    let m3 = sign_manifest_with(&u3, &[&b, &c, &e, &f, &g]);

    assert!(matches!(
        verify_group_manifest_v2(&m1, NOW, false, false, None, None),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        verify_group_manifest_v2(&m2, NOW, false, false, None, Some(&p1_old)),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let chain = verify_epoch_transition_chain(None, &[m1, m2, m3], NOW, None, true).unwrap();
    assert_eq!(chain.len(), 3);
}

#[test]
fn verify_epoch_transition_chain_checks_final_liveness() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);
    let d = Dev::new(4);

    let m1 = sign_manifest_with(
        &genesis_unsigned(
            &[(&a, 1)],
            1,
            0x11,
            None,
            1,
            0,
            "2026-09-01T00:00:00Z",
            "2026-09-20T00:00:00Z",
        )
        .0,
        &[&a],
    );
    let v1_old = verify_group_manifest_v2(&m1, 1_789_434_000, false, false, None, None).unwrap();

    let u2 = transition_unsigned(
        &m1,
        *v1_old.epoch_hash(),
        &[(&b, 1), (&c, 1), (&d, 1)],
        2,
        1,
        0,
        None,
        "2026-10-01T00:00:00Z",
        "2026-10-20T00:00:00Z",
    );
    let m2 = sign_manifest_with(&u2, &[&a, &b, &c]);

    let historical =
        verify_epoch_transition_chain(None, &[m1.clone(), m2.clone()], NOW, None, false).unwrap();
    assert_eq!(historical.len(), 2);

    assert!(matches!(
        verify_epoch_transition_chain(None, &[m1, m2], NOW, None, true),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

#[test]
fn seq_jump_rejected_direct_and_allowed_when_ignored() {
    let a = Dev::new(1);
    let m1 = sign_manifest_with(
        &genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP).0,
        &[&a],
    );
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);

    let u_jump = same_epoch_unsigned(&m1, 1 + MAX_GROUP_V2_SEQ_JUMP + 1);
    let m_jump = sign_manifest_with(&u_jump, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&m_jump, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    let verified = verify_group_manifest_v2(&m_jump, NOW, false, true, None, Some(&prior)).unwrap();
    assert_eq!(verified.manifest().seq, 1 + MAX_GROUP_V2_SEQ_JUMP + 1);

    let u_ok = same_epoch_unsigned(&m1, 1 + MAX_GROUP_V2_SEQ_JUMP);
    let m_ok = sign_manifest_with(&u_ok, &[&a]);
    assert!(verify_group_manifest_v2(&m_ok, NOW, false, false, None, Some(&prior)).is_ok());
}

#[test]
fn epoch_transition_structure_and_root_signing_pubs_bounds() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);
    let m1 = sign_manifest_with(
        &genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP).0,
        &[&a],
    );
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);
    let base = transition_unsigned(&m1, *v1.epoch_hash(), &[(&b, 1)], 1, 1, 0, None, TS, EXP);

    let valid = sign_manifest_with(&base, &[&a, &b]);
    assert!(verify_group_manifest_v2(&valid, NOW, false, false, None, Some(&prior)).is_ok());

    let mut broken = base.clone();
    broken.prev_epoch_hash = Some(b64url_encode(&[0xAA; 32]));
    let broken_manifest = sign_manifest_with(&broken, &[&a, &b]);
    assert!(matches!(
        verify_group_manifest_v2(&broken_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::GroupEpochChainInvalid(_))
    ));

    let mut skipped = base.clone();
    skipped.root_epoch = 3;
    let skipped_manifest = sign_manifest_with(&skipped, &[&a, &b]);
    assert!(matches!(
        verify_group_manifest_v2(&skipped_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::GroupEpochMismatch {
            expected: 2,
            got: 3
        })
    ));

    let mut empty_map = base.clone();
    empty_map.root_signing_pubs = Some(BTreeMap::new());
    let empty_manifest = sign_manifest_with(&empty_map, &[&a, &b]);
    assert!(matches!(
        verify_group_manifest_v2(&empty_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let mut missing_map = base.clone();
    missing_map.root_signing_pubs = None;
    let missing_manifest = sign_manifest_with(&missing_map, &[&a, &b]);
    assert!(matches!(
        verify_group_manifest_v2(&missing_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let mut extra_map = base.clone();
    extra_map
        .root_signing_pubs
        .as_mut()
        .unwrap()
        .insert(a.id(), a.sk.public_key().to_b64url());
    let extra_manifest = sign_manifest_with(&extra_map, &[&a, &b]);
    assert!(matches!(
        verify_group_manifest_v2(&extra_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let mut wrong_key = base;
    wrong_key
        .root_signing_pubs
        .as_mut()
        .unwrap()
        .insert(b.id(), c.sk.public_key().to_b64url());
    let wrong_manifest = sign_manifest_with(&wrong_key, &[&a, &b]);
    assert!(matches!(
        verify_group_manifest_v2(&wrong_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

#[test]
fn same_epoch_replay_fork_rollback_and_r4_field_rules() {
    let a = Dev::new(1);
    let m1 = sign_manifest_with(
        &genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP).0,
        &[&a],
    );
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);

    let replay = verify_group_manifest_v2(&m1, NOW, false, false, None, Some(&prior)).unwrap();
    assert!(replay.is_idempotent_replay());
    assert!(!replay.is_epoch_transition());

    let u2 = same_epoch_unsigned(&m1, 2);
    let m2 = sign_manifest_with(&u2, &[&a]);
    let v2 = verify_group_manifest_v2(&m2, NOW, false, false, None, Some(&prior)).unwrap();
    assert!(!v2.is_idempotent_replay());
    let p2 = prior_from(&v2);
    let replay2 = verify_group_manifest_v2(&m2, NOW, false, false, None, Some(&p2)).unwrap();
    assert!(replay2.is_idempotent_replay());

    let mut fork = m1.unsigned();
    fork.name = "other".to_string();
    let m_fork = sign_manifest_with(&fork, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&m_fork, NOW, false, false, None, Some(&prior)),
        Err(CoreError::GroupManifestFork { seq: 1 })
    ));
    let mut fork2 = u2.clone();
    fork2.name = "other".to_string();
    let m_fork2 = sign_manifest_with(&fork2, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&m_fork2, NOW, false, false, None, Some(&p2)),
        Err(CoreError::GroupManifestFork { seq: 2 })
    ));
    assert!(matches!(
        verify_group_manifest_v2(&m1, NOW, false, false, None, Some(&p2)),
        Err(CoreError::GroupSeqRollback { current: 2, got: 1 })
    ));

    let mut forbidden = u2.clone();
    forbidden.genesis = m1.genesis.clone();
    let m_forbidden = sign_manifest_with(&forbidden, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&m_forbidden, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

#[test]
fn recovery_transition_valid_and_break_glass_failures() {
    let fx = recovery_fixture();
    let verified =
        verify_group_manifest_v2(&fx.manifest, NOW, false, false, None, Some(&fx.prior)).unwrap();
    assert!(verified.is_epoch_transition());
    assert!(verified.manifest().recovery.is_some());
    assert_eq!(verified.manifest().revoked_members, vec![fx.old.id()]);

    let mut no_commitment = fx.prior.clone();
    no_commitment.local_recovery_commitment = None;
    assert!(matches!(
        verify_group_manifest_v2(&fx.manifest, NOW, false, false, None, Some(&no_commitment)),
        Err(CoreError::GroupRecoveryInvalid(_))
    ));

    let mut reused = fx.unsigned.clone();
    reused.recovery_commitment = Some(fx.recovery_commitment.clone());
    let reused_manifest = sign_recovery_manifest_with(&reused, &[&fx.rec1, &fx.rec2], &[&fx.new]);
    assert!(matches!(
        verify_group_manifest_v2(&reused_manifest, NOW, false, false, None, Some(&fx.prior)),
        Err(CoreError::GroupRecoveryInvalid(_))
    ));

    let mut evicted = fx.unsigned.clone();
    evicted.revoked_members.clear();
    evicted
        .members
        .push(fx.old.member(&evicted.group_id, GroupMemberMode::Mesh));
    let evicted_manifest = sign_recovery_manifest_with(&evicted, &[&fx.rec1, &fx.rec2], &[&fx.new]);
    assert!(matches!(
        verify_group_manifest_v2(&evicted_manifest, NOW, false, false, None, Some(&fx.prior)),
        Err(CoreError::GroupRecoveryInvalid(_))
    ));

    let mut missing_pub = fx.manifest.clone();
    missing_pub
        .recovery
        .as_mut()
        .unwrap()
        .signing_pubs
        .remove(&fx.rec2.id());
    assert!(matches!(
        verify_group_manifest_v2(&missing_pub, NOW, false, false, None, Some(&fx.prior)),
        Err(CoreError::GroupRecoveryInvalid(_))
    ));

    let mut wrong_pub = fx.manifest.clone();
    wrong_pub
        .recovery
        .as_mut()
        .unwrap()
        .signing_pubs
        .insert(fx.rec2.id(), fx.rec1.sk.public_key().to_b64url());
    assert!(matches!(
        verify_group_manifest_v2(&wrong_pub, NOW, false, false, None, Some(&fx.prior)),
        Err(CoreError::GroupRecoveryInvalid(_))
    ));

    assert_ne!(fx.recovery_anchor.salt, String::new());
}

#[test]
fn recovery_replay_exact_succeeds_and_tampered_recovery_sigs_fail() {
    let fx = recovery_fixture();
    let v2 =
        verify_group_manifest_v2(&fx.manifest, NOW, false, false, None, Some(&fx.prior)).unwrap();
    let prior2 = prior_from(&v2);
    let replay =
        verify_group_manifest_v2(&fx.manifest, NOW, false, false, None, Some(&prior2)).unwrap();
    assert!(replay.is_idempotent_replay());

    let mut tampered = fx.manifest.clone();
    let mut sig_bytes = b64url_decode(&tampered.recovery.as_mut().unwrap().sigs[0].sig).unwrap();
    sig_bytes[0] ^= 0x01;
    tampered.recovery.as_mut().unwrap().sigs[0].sig = b64url_encode(&sig_bytes);
    assert_eq!(
        verify_group_manifest_v2(&tampered, NOW, false, false, None, Some(&prior2)),
        Err(CoreError::InvalidSignature)
    );
}

#[test]
fn recovery_and_manifest_signature_domains_are_separated() {
    let old = Dev::new(1);
    let new = Dev::new(2);
    let recovery_anchor = make_recovery_anchor(&[(&new, 1)], 1, 0x44);
    let commitment = b64url_encode(&derive_recovery_commitment(&recovery_anchor).unwrap());
    let (u1, _) = genesis_unsigned(&[(&old, 1)], 1, 0x11, Some(commitment), 1, 0, TS, EXP);
    let m1 = sign_manifest_with(&u1, &[&old]);
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);
    let mut u2 = transition_unsigned(&m1, *v1.epoch_hash(), &[(&new, 1)], 1, 1, 0, None, TS, EXP);
    u2 = attach_recovery(u2, recovery_anchor, &[&new]);

    let manifest_share = sign_manifest_share_deterministic(&u2, &new.id(), &new.sk).unwrap();
    let recovery_share = sign_recovery_share_deterministic(&u2, &new.id(), &new.sk).unwrap();

    let recovery_as_top = assemble_recovery_manifest(
        u2.clone(),
        vec![recovery_share.clone()],
        vec![recovery_share.clone()],
    )
    .unwrap();
    assert_eq!(
        verify_group_manifest_v2(&recovery_as_top, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidSignature)
    );

    let top_as_recovery = assemble_recovery_manifest(
        u2.clone(),
        vec![manifest_share.clone()],
        vec![manifest_share],
    )
    .unwrap();
    assert_eq!(
        verify_group_manifest_v2(&top_as_recovery, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidSignature)
    );
}

#[test]
fn two_pass_hybrid_verification_and_weight_before_crypto() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);
    let outsider = Dev::new(9);
    let roots = [(&a, 1), (&b, 1), (&c, 1)];
    let (u, _) = genesis_unsigned(&roots, 2, 0x11, None, 1, 0, TS, EXP);
    let valid = sign_manifest_with(&u, &[&a, &b]);

    for corrupt in [0usize, ED25519_SIG_LEN + 10] {
        let mut bad = valid.clone();
        let mut bytes = b64url_decode(&bad.sigs[0].sig).unwrap();
        bytes[corrupt] ^= 0x01;
        bad.sigs[0].sig = b64url_encode(&bytes);
        assert_eq!(
            verify_group_manifest_v2(&bad, NOW, false, false, None, None),
            Err(CoreError::InvalidSignature)
        );
    }

    let minority = sign_manifest_with(&u, &[&a]);
    assert_eq!(
        verify_group_manifest_v2(&minority, NOW, false, false, None, None),
        Err(CoreError::GroupQuorumInsufficient {
            required: 2,
            got: 1
        })
    );
    let mut minority_corrupt = minority.clone();
    let mut bytes = b64url_decode(&minority_corrupt.sigs[0].sig).unwrap();
    bytes[0] ^= 0x01;
    minority_corrupt.sigs[0].sig = b64url_encode(&bytes);
    assert_eq!(
        verify_group_manifest_v2(&minority_corrupt, NOW, false, false, None, None),
        Err(CoreError::GroupQuorumInsufficient {
            required: 2,
            got: 1
        })
    );

    let mut unsorted = valid.clone();
    unsorted.sigs.swap(0, 1);
    assert!(matches!(
        verify_group_manifest_v2(&unsorted, NOW, false, false, None, None),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let mut duplicate = valid.clone();
    duplicate.sigs[1] = duplicate.sigs[0].clone();
    assert!(matches!(
        verify_group_manifest_v2(&duplicate, NOW, false, false, None, None),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let extra_share = sign_manifest_share_deterministic(&u, &outsider.id(), &outsider.sk).unwrap();
    let mut extraneous = valid;
    extraneous.sigs.push(extra_share);
    extraneous
        .sigs
        .sort_by(|x, y| x.device_id.cmp(&y.device_id));
    assert!(matches!(
        verify_group_manifest_v2(&extraneous, NOW, false, false, None, None),
        Err(CoreError::GroupUnauthorized(_))
    ));
}

#[test]
fn r3_immutable_keys_r9_revocation_and_r10_capabilities() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);
    let gid_seed = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP).0;
    let gid = gid_seed.group_id.clone();

    let mut u_with_b = gid_seed.clone();
    u_with_b.members.push(b.member(&gid, GroupMemberMode::Mesh));
    let m1 = sign_manifest_with(&u_with_b, &[&a]);
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);

    let mut key_swap = same_epoch_unsigned(&m1, 2);
    key_swap.members[0].signing_pub_hash = b64url_encode(&b.sk.signing_pub_hash());
    let key_swap_manifest = sign_manifest_with(&key_swap, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&key_swap_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let mut unrevoked_removal = same_epoch_unsigned(&m1, 2);
    unrevoked_removal.members.retain(|m| m.device_id != b.id());
    let unrevoked_manifest = sign_manifest_with(&unrevoked_removal, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&unrevoked_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let mut revoked_ok = same_epoch_unsigned(&m1, 2);
    revoked_ok.members.retain(|m| m.device_id != b.id());
    revoked_ok.revoked_members = vec![b.id()];
    let revoked_manifest = sign_manifest_with(&revoked_ok, &[&a]);
    let v2 =
        verify_group_manifest_v2(&revoked_manifest, NOW, false, false, None, Some(&prior)).unwrap();
    let p2 = prior_from(&v2);

    let mut readded = same_epoch_unsigned(&revoked_manifest, 3);
    readded.members.push(b.member(&gid, GroupMemberMode::Mesh));
    let readded_manifest = sign_manifest_with(&readded, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&readded_manifest, NOW, false, false, None, Some(&p2)),
        Err(CoreError::GroupMemberRevoked(_))
    ));

    let mut bad_scope = gid_seed.clone();
    bad_scope.members[0].caps = vec!["fs.read:/outside".to_string()];
    let bad_scope_manifest = sign_manifest_with(&bad_scope, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&bad_scope_manifest, NOW, false, false, None, None),
        Err(CoreError::InvalidGroupCapabilityScope(_))
    ));

    let mut admin_cap = gid_seed.clone();
    admin_cap.members[0].caps = vec![format!("group.admin:{gid}")];
    let admin_manifest = sign_manifest_with(&admin_cap, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&admin_manifest, NOW, false, false, None, None),
        Err(CoreError::InvalidGroupCapabilityScope(_))
    ));

    let mut escaped = gid_seed.clone();
    escaped.members[0].caps = vec![format!("group.send:{gid}/../escape")];
    let escaped_manifest = sign_manifest_with(&escaped, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&escaped_manifest, NOW, false, false, None, None),
        Err(CoreError::InvalidGroupCapabilityScope(_))
    ));

    let mut nested_ok = gid_seed;
    nested_ok.members[0].caps = vec![format!("group.send:{gid}/sub")];
    let nested_manifest = sign_manifest_with(&nested_ok, &[&a]);
    let verified =
        verify_group_manifest_v2(&nested_manifest, NOW, false, false, None, None).unwrap();
    assert_eq!(verified.manifest().group_id, gid);

    let _ = c;
}

#[test]
fn r11_rv_seq_rollback_rotation_and_demotion_rules() {
    let a = Dev::new(1);
    let b = Dev::new(2);

    let (u1, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 2, 2, TS, EXP);
    let m1 = sign_manifest_with(&u1, &[&a]);
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);
    let mut rollback = same_epoch_unsigned(&m1, 2);
    let (rv, rvh, eh) = commitments_for(&m1.group_id, 2, 1);
    rollback.rv_seq = rv;
    rollback.rendezvous_key_hash = rvh;
    rollback.edge_bootstrap_hash = eh;
    let rollback_manifest = sign_manifest_with(&rollback, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&rollback_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::GroupRendezvousMismatch(_))
    ));

    let (mut u1_member, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 2, 1, TS, EXP);
    let gid = u1_member.group_id.clone();
    u1_member
        .members
        .push(b.member(&gid, GroupMemberMode::Mesh));
    let m1_member = sign_manifest_with(&u1_member, &[&a]);
    let v1_member = verify_genesis(&m1_member);
    let prior_member = prior_from(&v1_member);

    let mut unrotated_revocation = same_epoch_unsigned(&m1_member, 2);
    unrotated_revocation
        .members
        .retain(|member| member.device_id != b.id());
    unrotated_revocation.revoked_members = vec![b.id()];
    let unrotated_revocation_manifest = sign_manifest_with(&unrotated_revocation, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(
            &unrotated_revocation_manifest,
            NOW,
            false,
            false,
            None,
            Some(&prior_member)
        ),
        Err(CoreError::GroupRendezvousMismatch(_))
    ));

    let mut rotated_revocation = unrotated_revocation;
    let (rv, rvh, eh) = commitments_for(&gid, 2, 2);
    rotated_revocation.rv_seq = rv;
    rotated_revocation.rendezvous_key_hash = rvh;
    rotated_revocation.edge_bootstrap_hash = eh;
    let rotated_revocation_manifest = sign_manifest_with(&rotated_revocation, &[&a]);
    assert!(
        verify_group_manifest_v2(
            &rotated_revocation_manifest,
            NOW,
            false,
            false,
            None,
            Some(&prior_member)
        )
        .is_ok()
    );

    for demoted_mode in [GroupMemberMode::Spoke, GroupMemberMode::Observer] {
        let mut demoted = same_epoch_unsigned(&m1_member, 2);
        for member in &mut demoted.members {
            if member.device_id == b.id() {
                member.mode = demoted_mode;
            }
        }
        let demoted_manifest = sign_manifest_with(&demoted, &[&a]);
        assert!(matches!(
            verify_group_manifest_v2(
                &demoted_manifest,
                NOW,
                false,
                false,
                None,
                Some(&prior_member)
            ),
            Err(CoreError::GroupRendezvousMismatch(_))
        ));
    }

    let mut voluntary = same_epoch_unsigned(&m1_member, 2);
    let (rv, rvh, eh) = commitments_for(&gid, 2, 2);
    voluntary.rv_seq = rv;
    voluntary.rendezvous_key_hash = rvh;
    voluntary.edge_bootstrap_hash = eh;
    let voluntary_manifest = sign_manifest_with(&voluntary, &[&a]);
    let verified_voluntary = verify_group_manifest_v2(
        &voluntary_manifest,
        NOW,
        false,
        false,
        None,
        Some(&prior_member),
    )
    .unwrap();
    assert_eq!(verified_voluntary.manifest().rv_seq, 2);

    let mut unrotated = same_epoch_unsigned(&m1_member, 2);
    unrotated.rv_seq = 2;
    let unrotated_manifest = sign_manifest_with(&unrotated, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(
            &unrotated_manifest,
            NOW,
            false,
            false,
            None,
            Some(&prior_member)
        ),
        Err(CoreError::GroupRendezvousMismatch(_))
    ));

    let (u_roots, _) = genesis_unsigned(&[(&a, 1), (&b, 1)], 2, 0x11, None, 2, 1, TS, EXP);
    let m_roots = sign_manifest_with(&u_roots, &[&a, &b]);
    let v_roots = verify_genesis(&m_roots);
    let prior_roots = prior_from(&v_roots);
    let mut demote_root = transition_unsigned(
        &m_roots,
        *v_roots.epoch_hash(),
        &[(&a, 1)],
        1,
        2,
        1,
        None,
        TS,
        EXP,
    );
    demote_root.revoked_members.clear();
    demote_root
        .members
        .push(b.member(&m_roots.group_id, GroupMemberMode::Spoke));
    let demote_root_manifest = sign_manifest_with(&demote_root, &[&a, &b]);
    assert!(matches!(
        verify_group_manifest_v2(
            &demote_root_manifest,
            NOW,
            false,
            false,
            None,
            Some(&prior_roots)
        ),
        Err(CoreError::GroupRendezvousMismatch(_))
    ));
}

#[test]
fn r13_mode_matrix_operator_forbidden_and_r15_wire_floor() {
    let modes = [
        GroupMemberMode::Root,
        GroupMemberMode::Mesh,
        GroupMemberMode::Spoke,
        GroupMemberMode::Observer,
        GroupMemberMode::Operator,
    ];
    for local in modes {
        for remote in modes {
            let expected = match local {
                GroupMemberMode::Root | GroupMemberMode::Mesh => true,
                GroupMemberMode::Spoke | GroupMemberMode::Observer | GroupMemberMode::Operator => {
                    matches!(remote, GroupMemberMode::Root | GroupMemberMode::Mesh)
                }
            };
            assert_eq!(
                can_group_peers_connect(local, remote),
                expected,
                "{local:?} -> {remote:?}"
            );
        }
    }
    assert!(GroupMemberMode::Root.is_inline_allowed());
    assert!(GroupMemberMode::Mesh.is_inline_allowed());
    assert!(GroupMemberMode::Spoke.is_inline_allowed());
    assert!(GroupMemberMode::Observer.is_inline_allowed());
    assert!(!GroupMemberMode::Operator.is_inline_allowed());
    assert!(GroupMemberMode::Spoke.is_grant_allowed());
    assert!(GroupMemberMode::Observer.is_grant_allowed());
    assert!(GroupMemberMode::Operator.is_grant_allowed());
    assert!(!GroupMemberMode::Root.is_grant_allowed());
    assert!(!GroupMemberMode::Mesh.is_grant_allowed());
    assert!(GroupMemberMode::Root.is_hub());
    assert!(GroupMemberMode::Mesh.is_hub());
    assert!(!GroupMemberMode::Spoke.is_hub());

    let a = Dev::new(1);
    let mut operator_member = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP).0;
    operator_member.members[0].mode = GroupMemberMode::Operator;
    let operator_manifest = sign_manifest_with(&operator_member, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&operator_manifest, NOW, false, false, None, None),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let (u2, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 2, 1, TS, EXP);
    let m2 = sign_manifest_with(&u2, &[&a]);
    let v2 = verify_genesis(&m2);
    let prior2 = prior_from(&v2);
    let mut downgrade = same_epoch_unsigned(&m2, 2);
    downgrade.min_wire_version = 1;
    downgrade.rv_seq = 0;
    downgrade.rendezvous_key_hash = None;
    downgrade.edge_bootstrap_hash = None;
    let downgrade_manifest = sign_manifest_with(&downgrade, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&downgrade_manifest, NOW, false, false, None, Some(&prior2)),
        Err(CoreError::GroupWireDowngrade { current: 2, got: 1 })
    ));

    let (u_up, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let m_up = sign_manifest_with(&u_up, &[&a]);
    let v_up = verify_genesis(&m_up);
    let prior_up = prior_from(&v_up);
    let mut upgrade = same_epoch_unsigned(&m_up, 2);
    upgrade.min_wire_version = 2;
    let (rv, rvh, eh) = commitments_for(&m_up.group_id, 2, 1);
    upgrade.rv_seq = rv;
    upgrade.rendezvous_key_hash = rvh;
    upgrade.edge_bootstrap_hash = eh;
    let upgrade_manifest = sign_manifest_with(&upgrade, &[&a]);
    assert!(
        verify_group_manifest_v2(&upgrade_manifest, NOW, false, false, None, Some(&prior_up))
            .is_ok()
    );
}

#[test]
fn version_downgrade_v2_to_v1_and_other_versions() {
    let a = Dev::new(1);
    let m1 = sign_manifest_with(
        &genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP).0,
        &[&a],
    );
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);

    let mut downgraded = sign_manifest_with(&same_epoch_unsigned(&m1, 2), &[&a]);
    downgraded.v = 1;
    assert!(matches!(
        verify_group_manifest_v2(&downgraded, NOW, false, false, None, Some(&prior)),
        Err(CoreError::GroupVersionDowngrade { current: 2, got: 1 })
    ));

    let mut future = m1;
    future.v = 3;
    assert!(matches!(
        verify_group_manifest_v2(&future, NOW, false, false, None, None),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

fn assert_unknown_field_rejected<T: Serialize + DeserializeOwned>(value: &T) {
    let mut json_value = serde_json::to_value(value).unwrap();
    json_value
        .as_object_mut()
        .unwrap()
        .insert("unexpected_field".to_string(), json!(true));
    assert!(serde_json::from_value::<T>(json_value).is_err());
}

fn assert_null_optional_rejected<T: Serialize + DeserializeOwned>(value: &T, field: &str) {
    let mut json_value = serde_json::to_value(value).unwrap();
    json_value
        .as_object_mut()
        .unwrap()
        .insert(field.to_string(), Value::Null);
    assert!(
        serde_json::from_value::<T>(json_value).is_err(),
        "field {field} must reject null"
    );
}

#[test]
fn serde_rejects_nulls_and_unknown_fields_at_every_level() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let rec_anchor = make_recovery_anchor(&[(&b, 1)], 1, 0x33);
    let commitment = b64url_encode(&derive_recovery_commitment(&rec_anchor).unwrap());
    let (mut u, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, Some(commitment), 1, 0, TS, EXP);
    let anchor = u.genesis.as_ref().unwrap();

    let mut recovery_unsigned = u.clone();
    recovery_unsigned.recovery = Some(GroupRecoveryV2Unsigned {
        anchor: rec_anchor.clone(),
        signing_pubs: BTreeMap::from([(b.id(), b.sk.public_key().to_b64url())]),
    });
    let recovery_sig = QuorumSignature {
        device_id: b.id(),
        sig: b64url_encode(&[0x11; 3373]),
    };
    let recovery_signed = GroupRecoveryV2 {
        anchor: rec_anchor.clone(),
        signing_pubs: BTreeMap::from([(b.id(), b.sk.public_key().to_b64url())]),
        sigs: vec![recovery_sig.clone()],
    };

    let manifest = sign_manifest_with(&u, &[&a]);

    assert_unknown_field_rejected(&anchor.initial_roots[0]);
    assert_unknown_field_rejected(anchor);
    assert_null_optional_rejected(anchor, "recovery_commitment");
    assert_unknown_field_rejected(&rec_anchor);
    assert_unknown_field_rejected(&manifest.roots[0]);
    assert_unknown_field_rejected(&manifest.members[0]);
    assert_unknown_field_rejected(&manifest.sigs[0]);
    assert_unknown_field_rejected(&GroupRecoveryV2Unsigned {
        anchor: rec_anchor.clone(),
        signing_pubs: BTreeMap::new(),
    });
    assert_unknown_field_rejected(&recovery_signed);
    assert_unknown_field_rejected(&u);
    assert_unknown_field_rejected(&manifest);
    for field in [
        "genesis",
        "prev_epoch_hash",
        "root_signing_pubs",
        "recovery_commitment",
        "recovery",
        "rendezvous_key_hash",
        "edge_bootstrap_hash",
    ] {
        assert_null_optional_rejected(&u, field);
        assert_null_optional_rejected(&manifest, field);
    }
    u.recovery = Some(GroupRecoveryV2Unsigned {
        anchor: rec_anchor,
        signing_pubs: BTreeMap::new(),
    });
    assert!(!serde_json::to_value(&u).unwrap().is_null());
    let _ = recovery_unsigned;

    assert!(serde_json::from_str::<GroupMemberMode>("\"banana\"").is_err());
    assert!(serde_json::from_str::<GroupMemberMode>("null").is_err());
    assert_eq!(
        serde_json::from_str::<GroupMemberMode>("\"operator\"").unwrap(),
        GroupMemberMode::Operator
    );

    let malformed = b"{ not json";
    assert!(matches!(
        GroupManifestV2::from_wire_bytes(malformed),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    let huge = vec![b'x'; MAX_GROUP_V2_MANIFEST_LEN + 1];
    assert!(matches!(
        GroupManifestV2::from_wire_bytes(&huge),
        Err(CoreError::GroupManifestTooLarge { .. })
    ));
    let mut oversized = manifest;
    oversized.name = "x".repeat(MAX_GROUP_V2_MANIFEST_LEN + 1);
    assert!(matches!(
        oversized.to_wire_bytes(),
        Err(CoreError::GroupManifestTooLarge { .. })
    ));
}

#[test]
fn edge_derivations_and_edge_secrets_hygiene() {
    let a = Dev::new(1);
    let gid = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP)
        .0
        .group_id;
    let rv_key = [0x11; 32];
    let edge_bootstrap_key = [0x22; 32];
    let genesis_hash = [0x33; 32];

    let rv_hash = rendezvous_key_hash(&gid, &rv_key).unwrap();
    assert_eq!(rv_hash, rendezvous_key_hash(&gid, &rv_key).unwrap());
    assert_ne!(rv_hash, rendezvous_key_hash(&gid, &[0x12; 32]).unwrap());
    assert_eq!(
        rendezvous_key_hash_b64url(&gid, &rv_key).unwrap(),
        b64url_encode(&rv_hash)
    );
    assert!(rendezvous_key_hash("grp_bad", &rv_key).is_err());

    let edge_hash = edge_bootstrap_hash(&gid, &edge_bootstrap_key).unwrap();
    assert_eq!(
        edge_hash,
        edge_bootstrap_hash(&gid, &edge_bootstrap_key).unwrap()
    );
    assert_ne!(edge_hash, edge_bootstrap_hash(&gid, &[0x23; 32]).unwrap());
    assert_ne!(edge_hash, rv_hash);
    assert_eq!(
        edge_bootstrap_hash_b64url(&gid, &edge_bootstrap_key).unwrap(),
        b64url_encode(&edge_hash)
    );

    let bootstrap = derive_edge_bootstrap(&rv_key, &genesis_hash, &gid).unwrap();
    assert_eq!(
        *bootstrap,
        *derive_edge_bootstrap(&rv_key, &genesis_hash, &gid).unwrap()
    );
    assert_ne!(
        *bootstrap,
        *derive_edge_bootstrap(&[0x12; 32], &genesis_hash, &gid).unwrap()
    );
    assert_ne!(
        *bootstrap,
        *derive_edge_bootstrap(&rv_key, &[0x34; 32], &gid).unwrap()
    );
    assert!(derive_edge_bootstrap(&rv_key, &genesis_hash, "bad").is_err());

    let mailbox = derive_group_edge_mailbox_secret(&bootstrap, 3, &a.id()).unwrap();
    assert_eq!(
        *mailbox,
        *derive_group_edge_mailbox_secret(&bootstrap, 3, &a.id()).unwrap()
    );
    assert_ne!(
        *mailbox,
        *derive_group_edge_mailbox_secret(&bootstrap, 4, &a.id()).unwrap()
    );
    assert_ne!(
        *mailbox,
        *derive_group_edge_mailbox_secret(&bootstrap, 3, &root_id(9)).unwrap()
    );
    assert!(derive_group_edge_mailbox_secret(&bootstrap, 3, "bad").is_err());
    assert!(derive_group_edge_mailbox_secret(&bootstrap, 0, &a.id()).is_err());

    let secret = [0xAA; 32];
    let e1 = V2EdgeSecrets::new(secret, 5);
    let e2 = V2EdgeSecrets::new(secret, 5);
    let e3 = V2EdgeSecrets::new([0xAB; 32], 5);
    let e4 = V2EdgeSecrets::new(secret, 6);
    assert_eq!(e1, e2);
    assert_ne!(e1, e3);
    assert_ne!(e1, e4);
    let debug = format!("{e1:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains(&b64url_encode(&secret)));
    assert!(!debug.contains(&hex::encode(secret)));

    let encoded = serde_json::to_value(&e1).unwrap();
    assert!(encoded.get("edge_bootstrap").is_some());
    assert_eq!(encoded.get("rv_seq").and_then(Value::as_u64), Some(5));
    let decoded: V2EdgeSecrets = serde_json::from_value(encoded.clone()).unwrap();
    assert_eq!(decoded, e1);
    let mut unknown = encoded;
    unknown
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(1));
    assert!(serde_json::from_value::<V2EdgeSecrets>(unknown).is_err());
    assert!(
        serde_json::from_value::<V2EdgeSecrets>(json!({
            "edge_bootstrap": null,
            "rv_seq": 5
        }))
        .is_err()
    );
}

#[test]
fn evaluate_epoch_overlap_precondition_cases() {
    let old = roots_spec(&[(1, 1), (2, 1), (3, 1)]);
    let shrink = roots_spec(&[(1, 1), (2, 1)]);
    let shrink_validation = evaluate_epoch_overlap_precondition(&old, 2, &shrink, 2, &[]).unwrap();
    assert_eq!(shrink_validation.required_pre_signed_new_weight, 0);
    assert!(shrink_validation.clamped);
    assert_eq!(shrink_validation.overlap_new_weight_needed, 2);
    assert_eq!(
        shrink_validation.critical_overlap_roots,
        vec![root_id(1), root_id(2)]
    );

    let swap = roots_spec(&[(1, 1), (2, 1), (4, 1)]);
    let swap_validation = evaluate_epoch_overlap_precondition(&old, 2, &swap, 2, &[]).unwrap();
    assert!(!swap_validation.clamped);
    assert_eq!(swap_validation.required_pre_signed_new_weight, 1);
    assert_eq!(swap_validation.overlap_new_weight_needed, 2);
    assert_eq!(
        swap_validation.critical_overlap_roots,
        vec![root_id(1), root_id(2)]
    );

    let bump = roots_spec(&[(1, 1), (2, 1), (3, 1)]);
    let bump_validation = evaluate_epoch_overlap_precondition(&old, 2, &bump, 3, &[]).unwrap();
    assert!(bump_validation.clamped);
    assert_eq!(bump_validation.required_pre_signed_new_weight, 0);
    assert_eq!(bump_validation.overlap_new_weight_needed, 3);
    assert_eq!(
        bump_validation.critical_overlap_roots,
        vec![root_id(1), root_id(2), root_id(3)]
    );

    let expanded = roots_spec(&[(1, 1), (2, 1), (4, 1), (5, 1)]);
    assert!(matches!(
        evaluate_epoch_overlap_precondition(&old, 2, &expanded, 3, &[root_id(5), root_id(4)]),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        evaluate_epoch_overlap_precondition(&old, 2, &expanded, 3, &[root_id(4), root_id(4)]),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        evaluate_epoch_overlap_precondition(&old, 2, &expanded, 3, &[root_id(1)]),
        Err(CoreError::GroupUnauthorized(_))
    ));
    assert!(matches!(
        evaluate_epoch_overlap_precondition(&old, 2, &expanded, 3, &[root_id(9)]),
        Err(CoreError::GroupUnauthorized(_))
    ));
    let valid_pre =
        evaluate_epoch_overlap_precondition(&old, 2, &expanded, 3, &[root_id(4), root_id(5)])
            .unwrap();
    assert!(!valid_pre.clamped);
    assert_eq!(valid_pre.required_pre_signed_new_weight, 2);
    assert_eq!(valid_pre.overlap_new_weight_needed, 1);
    assert!(valid_pre.critical_overlap_roots.is_empty());
}

#[test]
fn builder_helpers_assemble_sort_reject_and_verify_shares() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let (u, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let signed_bytes = manifest_v2_signed_bytes(&u).unwrap();
    let share_a = sign_manifest_share(&u, &a.id(), &a.sk).unwrap();
    let share_b = sign_manifest_share(&u, &b.id(), &b.sk).unwrap();
    assert!(verify_manifest_share(&signed_bytes, &share_a, a.sk.public_key()).is_ok());
    assert!(verify_manifest_share(&signed_bytes, &share_a, b.sk.public_key()).is_err());

    let assembled = assemble_quorum_manifest(u.clone(), vec![share_b, share_a.clone()]).unwrap();
    assert_eq!(assembled.sigs.len(), 2);
    assert!(assembled.sigs[0].device_id < assembled.sigs[1].device_id);
    assert!(matches!(
        assemble_quorum_manifest(u.clone(), vec![share_a.clone(), share_a.clone()]),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(matches!(
        assemble_quorum_manifest(u, Vec::new()),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    let too_many: Vec<QuorumSignature> = (1..=19)
        .map(|idx| QuorumSignature {
            device_id: root_id(idx),
            sig: b64url_encode(&[0u8; 1]),
        })
        .collect();
    let (u2, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    assert!(matches!(
        assemble_quorum_manifest(u2, too_many),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

#[test]
fn prior_context_rejects_spoofed_group_id_with_matching_genesis_hash() {
    let a = Dev::new(1);
    let (u1, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let m1 = sign_manifest_with(&u1, &[&a]);
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);

    let spoof_group_id = genesis_unsigned(&[(&a, 1)], 1, 0x22, None, 1, 0, TS, EXP)
        .0
        .group_id;
    assert_ne!(spoof_group_id, m1.group_id);

    let mut spoof = same_epoch_unsigned(&m1, 2);
    spoof.group_id = spoof_group_id.clone();
    for member in &mut spoof.members {
        member.caps = vec![
            format!("group.send:{spoof_group_id}"),
            format!("group.recv:{spoof_group_id}"),
        ];
    }
    let spoof_manifest = sign_manifest_with(&spoof, &[&a]);
    assert_eq!(spoof_manifest.genesis_hash, m1.genesis_hash);
    assert!(matches!(
        verify_group_manifest_v2(&spoof_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::GroupUnauthorized(_))
    ));
}

#[test]
fn retired_old_root_epoch_opening_replay_exact_succeeds_and_tampered_fails() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);

    let (u1, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let m1 = sign_manifest_with(&u1, &[&a]);
    let v1 = verify_genesis(&m1);
    let prior1 = prior_from(&v1);
    let u2 = transition_unsigned(
        &m1,
        *v1.epoch_hash(),
        &[(&b, 1), (&c, 1)],
        2,
        1,
        0,
        None,
        TS,
        EXP,
    );
    let m2 = sign_manifest_with(&u2, &[&a, &b, &c]);
    let v2 = verify_group_manifest_v2(&m2, NOW, false, false, None, Some(&prior1)).unwrap();
    assert!(v2.root_signing_pubs().contains_key(&b.id()));
    assert!(v2.root_signing_pubs().contains_key(&c.id()));
    assert!(!v2.root_signing_pubs().contains_key(&a.id()));
    let prior2 = prior_from(&v2);

    let replay = verify_group_manifest_v2(&m2, NOW, false, false, None, Some(&prior2)).unwrap();
    assert!(replay.is_idempotent_replay());

    let mut tampered_sig = m2.clone();
    tampered_sig.sigs.retain(|sig| sig.device_id != a.id());
    let idx = tampered_sig
        .sigs
        .iter()
        .position(|sig| sig.device_id == b.id())
        .unwrap();
    let mut bytes = b64url_decode(&tampered_sig.sigs[idx].sig).unwrap();
    bytes[0] ^= 0x01;
    tampered_sig.sigs[idx].sig = b64url_encode(&bytes);
    assert_eq!(
        verify_group_manifest_v2(&tampered_sig, NOW, false, false, None, Some(&prior2)),
        Err(CoreError::InvalidSignature)
    );

    let mut forged_old = m2;
    let old_idx = forged_old
        .sigs
        .iter()
        .position(|sig| sig.device_id == a.id())
        .unwrap();
    forged_old.sigs[old_idx].sig = b64url_encode(&[0u8; 1]);
    assert!(matches!(
        verify_group_manifest_v2(&forged_old, NOW, false, false, None, Some(&prior2)),
        Err(CoreError::GroupUnauthorized(_))
    ));
}

#[test]
fn epoch_chain_rejects_regressing_manifest_timestamps() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let (u1, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let m1 = sign_manifest_with(&u1, &[&a]);
    let v1 = verify_genesis(&m1);
    let u2 = transition_unsigned(
        &m1,
        *v1.epoch_hash(),
        &[(&b, 1)],
        1,
        1,
        0,
        None,
        "2026-11-24T00:00:00Z",
        "2026-12-24T00:00:00Z",
    );
    let m2 = sign_manifest_with(&u2, &[&a, &b]);
    assert!(verify_group_manifest_v2(&m2, NOW, false, false, None, Some(&prior_from(&v1))).is_ok());
    assert!(matches!(
        verify_epoch_transition_chain(None, &[m1, m2], NOW, None, true),
        Err(CoreError::GroupEpochChainInvalid(_))
    ));
}

#[test]
fn recovery_removing_evicted_old_root_without_revocation_is_recovery_invalid() {
    let fx = recovery_fixture();
    let mut unsigned = fx.unsigned.clone();
    unsigned.revoked_members.clear();
    assert!(
        unsigned
            .members
            .iter()
            .all(|member| member.device_id != fx.old.id())
    );
    let manifest = sign_recovery_manifest_with(&unsigned, &[&fx.rec1, &fx.rec2], &[&fx.new]);
    assert!(matches!(
        verify_group_manifest_v2(&manifest, NOW, false, false, None, Some(&fx.prior)),
        Err(CoreError::GroupRecoveryInvalid(_))
    ));
}

#[test]
fn assemble_recovery_manifest_caps_new_root_shares_at_nine() {
    let fx = recovery_fixture();
    let recovery_shares = vec![
        sign_recovery_share_deterministic(&fx.unsigned, &fx.rec1.id(), &fx.rec1.sk).unwrap(),
        sign_recovery_share_deterministic(&fx.unsigned, &fx.rec2.id(), &fx.rec2.sk).unwrap(),
    ];
    let shares = |count: u8| -> Vec<QuorumSignature> {
        (1..=count)
            .map(|idx| QuorumSignature {
                device_id: root_id(idx),
                sig: b64url_encode(&[0u8; 1]),
            })
            .collect()
    };
    assert!(matches!(
        assemble_recovery_manifest(fx.unsigned.clone(), recovery_shares.clone(), shares(10)),
        Err(CoreError::InvalidGroupManifest(_))
    ));
    assert!(assemble_recovery_manifest(fx.unsigned, recovery_shares, shares(9)).is_ok());
}

#[test]
fn r5_dual_quorum_shortfalls_and_weight_changes() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);

    let (u1, _) = genesis_unsigned(&[(&a, 1), (&b, 1)], 2, 0x11, None, 1, 0, TS, EXP);
    let m1 = sign_manifest_with(&u1, &[&a, &b]);
    let v1 = verify_genesis(&m1);
    let p1 = prior_from(&v1);

    let u_old_short = transition_unsigned(
        &m1,
        *v1.epoch_hash(),
        &[(&a, 2), (&c, 1)],
        2,
        1,
        0,
        None,
        TS,
        EXP,
    );
    let m_old_short = sign_manifest_with(&u_old_short, &[&a, &c]);
    assert_eq!(
        verify_group_manifest_v2(&m_old_short, NOW, false, false, None, Some(&p1)),
        Err(CoreError::GroupQuorumInsufficient {
            required: 2,
            got: 1
        })
    );

    let u_new_short = transition_unsigned(
        &m1,
        *v1.epoch_hash(),
        &[(&a, 1), (&b, 1), (&c, 1)],
        3,
        1,
        0,
        None,
        TS,
        EXP,
    );
    let m_new_short = sign_manifest_with(&u_new_short, &[&a, &b]);
    assert_eq!(
        verify_group_manifest_v2(&m_new_short, NOW, false, false, None, Some(&p1)),
        Err(CoreError::GroupQuorumInsufficient {
            required: 3,
            got: 2
        })
    );

    let (u2, _) = genesis_unsigned(&[(&a, 3), (&b, 1)], 3, 0x12, None, 1, 0, TS, EXP);
    let m2 = sign_manifest_with(&u2, &[&a, &b]);
    let v2 = verify_genesis(&m2);
    let p2 = prior_from(&v2);
    let u_weight = transition_unsigned(
        &m2,
        *v2.epoch_hash(),
        &[(&a, 1), (&c, 2)],
        2,
        1,
        0,
        None,
        TS,
        EXP,
    );
    let m_only_a = sign_manifest_with(&u_weight, &[&a]);
    assert_eq!(
        verify_group_manifest_v2(&m_only_a, NOW, false, false, None, Some(&p2)),
        Err(CoreError::GroupQuorumInsufficient {
            required: 2,
            got: 1
        })
    );
    let m_a_c = sign_manifest_with(&u_weight, &[&a, &c]);
    let verified = verify_group_manifest_v2(&m_a_c, NOW, false, false, None, Some(&p2)).unwrap();
    assert!(verified.is_epoch_transition());
    assert_eq!(verified.manifest().threshold, 2);

    let u_rev = transition_unsigned(
        &m1,
        *v1.epoch_hash(),
        &[(&a, 3), (&c, 1)],
        3,
        1,
        0,
        None,
        TS,
        EXP,
    );
    let m_rev = sign_manifest_with(&u_rev, &[&a]);
    assert_eq!(
        verify_group_manifest_v2(&m_rev, NOW, false, false, None, Some(&p1)),
        Err(CoreError::GroupQuorumInsufficient {
            required: 2,
            got: 1
        })
    );
}

#[test]
fn r7_recovery_shortfall_evicted_signer_and_rotated_commitment() {
    let fx = recovery_fixture();

    let mut short_unsigned = fx.unsigned.clone();
    short_unsigned
        .recovery
        .as_mut()
        .unwrap()
        .signing_pubs
        .retain(|id, _| id == &fx.rec1.id());
    let short_manifest = sign_recovery_manifest_with(&short_unsigned, &[&fx.rec1], &[&fx.new]);
    assert_eq!(
        verify_group_manifest_v2(&short_manifest, NOW, false, false, None, Some(&fx.prior)),
        Err(CoreError::GroupQuorumInsufficient {
            required: 2,
            got: 1
        })
    );

    let recovery_shares = vec![
        sign_recovery_share_deterministic(&fx.unsigned, &fx.rec1.id(), &fx.rec1.sk).unwrap(),
        sign_recovery_share_deterministic(&fx.unsigned, &fx.rec2.id(), &fx.rec2.sk).unwrap(),
    ];
    let old_top =
        sign_manifest_share_deterministic(&fx.unsigned, &fx.old.id(), &fx.old.sk).unwrap();
    let new_top =
        sign_manifest_share_deterministic(&fx.unsigned, &fx.new.id(), &fx.new.sk).unwrap();
    let bad_top = assemble_recovery_manifest(
        fx.unsigned.clone(),
        recovery_shares.clone(),
        vec![old_top, new_top],
    )
    .unwrap();
    assert!(matches!(
        verify_group_manifest_v2(&bad_top, NOW, false, false, None, Some(&fx.prior)),
        Err(CoreError::GroupUnauthorized(_))
    ));

    let mut rotated_unsigned = fx.unsigned.clone();
    let rotated_commitment = b64url_encode(&[0x77; 32]);
    rotated_unsigned.recovery_commitment = Some(rotated_commitment.clone());
    let rotated_manifest =
        sign_recovery_manifest_with(&rotated_unsigned, &[&fx.rec1, &fx.rec2], &[&fx.new]);
    let verified =
        verify_group_manifest_v2(&rotated_manifest, NOW, false, false, None, Some(&fx.prior))
            .unwrap();
    assert_eq!(
        verified.manifest().recovery_commitment.as_deref(),
        Some(rotated_commitment.as_str())
    );
}

#[test]
fn r11_upgrade_single_hash_rotation_and_root_to_observer_demotion() {
    let a = Dev::new(1);
    let b = Dev::new(2);

    let (u1, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let m1 = sign_manifest_with(&u1, &[&a]);
    let v1 = verify_genesis(&m1);
    let p1 = prior_from(&v1);
    let mut upgrade = same_epoch_unsigned(&m1, 2);
    upgrade.min_wire_version = 2;
    let (rv, rvh, eh) = commitments_for(&m1.group_id, 2, 1);
    upgrade.rv_seq = rv;
    upgrade.rendezvous_key_hash = rvh;
    upgrade.edge_bootstrap_hash = eh;
    let upgrade_manifest = sign_manifest_with(&upgrade, &[&a]);
    assert!(
        verify_group_manifest_v2(&upgrade_manifest, NOW, false, false, None, Some(&p1)).is_ok()
    );

    let (u2, _) = genesis_unsigned(&[(&a, 1)], 1, 0x12, None, 2, 1, TS, EXP);
    let m2 = sign_manifest_with(&u2, &[&a]);
    let v2 = verify_genesis(&m2);
    let p2 = prior_from(&v2);
    let (_, rvh2, eh2) = commitments_for(&m2.group_id, 2, 2);

    let mut rotate_only_edge = same_epoch_unsigned(&m2, 2);
    rotate_only_edge.rv_seq = 2;
    rotate_only_edge.rendezvous_key_hash = m2.rendezvous_key_hash.clone();
    rotate_only_edge.edge_bootstrap_hash = eh2;
    let rotate_only_edge_manifest = sign_manifest_with(&rotate_only_edge, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(
            &rotate_only_edge_manifest,
            NOW,
            false,
            false,
            None,
            Some(&p2)
        ),
        Err(CoreError::GroupRendezvousMismatch(_))
    ));

    let mut rotate_only_rv = same_epoch_unsigned(&m2, 2);
    rotate_only_rv.rv_seq = 2;
    rotate_only_rv.rendezvous_key_hash = rvh2;
    rotate_only_rv.edge_bootstrap_hash = m2.edge_bootstrap_hash.clone();
    let rotate_only_rv_manifest = sign_manifest_with(&rotate_only_rv, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&rotate_only_rv_manifest, NOW, false, false, None, Some(&p2)),
        Err(CoreError::GroupRendezvousMismatch(_))
    ));

    let (u_roots, _) = genesis_unsigned(&[(&a, 1), (&b, 1)], 2, 0x13, None, 2, 1, TS, EXP);
    let m_roots = sign_manifest_with(&u_roots, &[&a, &b]);
    let v_roots = verify_genesis(&m_roots);
    let p_roots = prior_from(&v_roots);
    let mut demote = transition_unsigned(
        &m_roots,
        *v_roots.epoch_hash(),
        &[(&a, 1)],
        1,
        2,
        1,
        None,
        TS,
        EXP,
    );
    demote.revoked_members.clear();
    demote
        .members
        .push(b.member(&m_roots.group_id, GroupMemberMode::Observer));
    let demote_unrotated = sign_manifest_with(&demote, &[&a, &b]);
    assert!(matches!(
        verify_group_manifest_v2(&demote_unrotated, NOW, false, false, None, Some(&p_roots)),
        Err(CoreError::GroupRendezvousMismatch(_))
    ));
    let (rv3, rvh3, eh3) = commitments_for(&m_roots.group_id, 2, 2);
    demote.rv_seq = rv3;
    demote.rendezvous_key_hash = rvh3;
    demote.edge_bootstrap_hash = eh3;
    let demote_rotated = sign_manifest_with(&demote, &[&a, &b]);
    assert!(
        verify_group_manifest_v2(&demote_rotated, NOW, false, false, None, Some(&p_roots)).is_ok()
    );
}

#[test]
fn r4_same_epoch_rejects_prev_epoch_hash_root_signing_pubs_and_recovery() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let (u1, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let m1 = sign_manifest_with(&u1, &[&a]);
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);

    let mut with_prev = same_epoch_unsigned(&m1, 2);
    with_prev.prev_epoch_hash = Some(b64url_encode(&[0xAA; 32]));
    let m_prev = sign_manifest_with(&with_prev, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&m_prev, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let mut with_pubs = same_epoch_unsigned(&m1, 2);
    with_pubs.root_signing_pubs = Some(BTreeMap::from([(a.id(), a.sk.public_key().to_b64url())]));
    let m_pubs = sign_manifest_with(&with_pubs, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&m_pubs, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));

    let mut with_recovery = same_epoch_unsigned(&m1, 2);
    with_recovery.recovery = Some(GroupRecoveryV2Unsigned {
        anchor: make_recovery_anchor(&[(&b, 1)], 1, 0x33),
        signing_pubs: BTreeMap::from([(b.id(), b.sk.public_key().to_b64url())]),
    });
    let top_share = sign_manifest_share_deterministic(&with_recovery, &a.id(), &a.sk).unwrap();
    let recovery_share = QuorumSignature {
        device_id: b.id(),
        sig: b64url_encode(&[0u8; 1]),
    };
    let m_recovery =
        assemble_recovery_manifest(with_recovery, vec![recovery_share], vec![top_share]).unwrap();
    assert!(matches!(
        verify_group_manifest_v2(&m_recovery, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

#[test]
fn r3_rejects_relay_pub_swap_for_existing_member() {
    let a = Dev::new(1);
    let b = Dev::new(2);
    let c = Dev::new(3);
    let (mut u, _) = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP);
    let gid = u.group_id.clone();
    u.members.push(b.member(&gid, GroupMemberMode::Mesh));
    let m1 = sign_manifest_with(&u, &[&a]);
    let v1 = verify_genesis(&m1);
    let prior = prior_from(&v1);

    let mut swap = same_epoch_unsigned(&m1, 2);
    for member in &mut swap.members {
        if member.device_id == b.id() {
            member.relay_pub = b64url_encode(c.sk.public_key().ed25519_bytes());
        }
    }
    let swap_manifest = sign_manifest_with(&swap, &[&a]);
    assert!(matches!(
        verify_group_manifest_v2(&swap_manifest, NOW, false, false, None, Some(&prior)),
        Err(CoreError::InvalidGroupManifest(_))
    ));
}

type HmacSha256 = Hmac<Sha256>;

fn raw_hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut extract = HmacSha256::new_from_slice(salt).unwrap();
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();
    let mut expand = HmacSha256::new_from_slice(&prk).unwrap();
    expand.update(info);
    expand.update(&[0x01]);
    expand.finalize().into_bytes().into()
}

#[test]
fn spec_3_2_and_8_1_derivations_match_raw_sha256_and_hkdf() {
    let a = Dev::new(1);
    let gid = genesis_unsigned(&[(&a, 1)], 1, 0x11, None, 1, 0, TS, EXP)
        .0
        .group_id;
    let rv_key = [0x11; 32];
    let genesis_hash = [0x33; 32];

    let mut hasher = Sha256::new();
    hasher.update(RV_KEY_HASH_DOMAIN);
    hasher.update(gid.as_bytes());
    hasher.update(rv_key);
    let expected_rv: [u8; 32] = hasher.finalize().into();
    assert_eq!(rendezvous_key_hash(&gid, &rv_key).unwrap(), expected_rv);
    assert_eq!(
        rendezvous_key_hash_b64url(&gid, &rv_key).unwrap(),
        b64url_encode(&expected_rv)
    );

    let mut bootstrap_info = EDGE_BOOTSTRAP_INFO_PREFIX.to_vec();
    bootstrap_info.extend_from_slice(gid.as_bytes());
    let expected_bootstrap = raw_hkdf_sha256_32(&rv_key, &genesis_hash, &bootstrap_info);
    let bootstrap = derive_edge_bootstrap(&rv_key, &genesis_hash, &gid).unwrap();
    assert_eq!(*bootstrap, expected_bootstrap);

    let mut hasher = Sha256::new();
    hasher.update(EDGE_BOOTSTRAP_HASH_DOMAIN);
    hasher.update(gid.as_bytes());
    hasher.update(expected_bootstrap);
    let expected_edge: [u8; 32] = hasher.finalize().into();
    assert_eq!(
        edge_bootstrap_hash(&gid, &expected_bootstrap).unwrap(),
        expected_edge
    );
    assert_eq!(
        edge_bootstrap_hash_b64url(&gid, &expected_bootstrap).unwrap(),
        b64url_encode(&expected_edge)
    );

    let member_id = a.id();
    let mut mailbox_info = GROUP_EDGE_MAILBOX_INFO_PREFIX.to_vec();
    mailbox_info.extend_from_slice(member_id.as_bytes());
    let expected_mailbox =
        raw_hkdf_sha256_32(&expected_bootstrap, &7u64.to_be_bytes(), &mailbox_info);
    let mailbox = derive_group_edge_mailbox_secret(&expected_bootstrap, 7, &member_id).unwrap();
    assert_eq!(*mailbox, expected_mailbox);
}

fn duplicate_first_json_map_key(raw: &str, field: &str, escaped: bool) -> String {
    let prefix = format!("\"{field}\":{{");
    let start = raw
        .find(&prefix)
        .unwrap_or_else(|| panic!("missing object field {field}"));
    let body_start = start + prefix.len();
    let rest = &raw[body_start..];
    let key_end = rest[1..].find('"').expect("key closing quote") + 1;
    let key = &rest[1..key_end];
    let dup_key = if escaped {
        let first = key.chars().next().expect("non-empty key");
        format!("\\u{:04x}{}", first as u32, &key[first.len_utf8()..])
    } else {
        key.to_string()
    };
    let val_start = key_end + 3;
    let val_end = rest[val_start..].find('"').expect("value closing quote") + val_start;
    let val = &rest[val_start..val_end];
    let mut out = String::with_capacity(raw.len() + dup_key.len() + val.len() + 6);
    out.push_str(&raw[..body_start]);
    out.push('"');
    out.push_str(&dup_key);
    out.push_str("\":\"");
    out.push_str(val);
    out.push_str("\",");
    out.push_str(rest);
    out
}

#[test]
fn serde_rejects_duplicate_json_map_keys() {
    let fx = recovery_fixture();
    let manifest_raw = serde_json::to_string(&fx.manifest).unwrap();
    let unsigned_raw = serde_json::to_string(&fx.unsigned).unwrap();
    let rec_raw = serde_json::to_string(fx.manifest.recovery.as_ref().unwrap()).unwrap();
    let rec_unsigned_raw = serde_json::to_string(fx.unsigned.recovery.as_ref().unwrap()).unwrap();

    for escaped in [false, true] {
        let dup_manifest_root =
            duplicate_first_json_map_key(&manifest_raw, "root_signing_pubs", escaped);
        assert!(matches!(
            GroupManifestV2::from_wire_bytes(dup_manifest_root.as_bytes()),
            Err(CoreError::InvalidGroupManifest(_))
        ));

        let dup_unsigned_root =
            duplicate_first_json_map_key(&unsigned_raw, "root_signing_pubs", escaped);
        assert!(serde_json::from_str::<GroupManifestV2Unsigned>(&dup_unsigned_root).is_err());

        let dup_manifest_rec = duplicate_first_json_map_key(&manifest_raw, "signing_pubs", escaped);
        assert!(matches!(
            GroupManifestV2::from_wire_bytes(dup_manifest_rec.as_bytes()),
            Err(CoreError::InvalidGroupManifest(_))
        ));

        let dup_unsigned_rec = duplicate_first_json_map_key(&unsigned_raw, "signing_pubs", escaped);
        assert!(serde_json::from_str::<GroupManifestV2Unsigned>(&dup_unsigned_rec).is_err());

        let dup_rec = duplicate_first_json_map_key(&rec_raw, "signing_pubs", escaped);
        assert!(serde_json::from_str::<GroupRecoveryV2>(&dup_rec).is_err());

        let dup_rec_unsigned =
            duplicate_first_json_map_key(&rec_unsigned_raw, "signing_pubs", escaped);
        assert!(serde_json::from_str::<GroupRecoveryV2Unsigned>(&dup_rec_unsigned).is_err());
    }
}
