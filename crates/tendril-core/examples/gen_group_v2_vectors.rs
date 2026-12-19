//! Generates `spec/vectors/groups_v2.json` deterministically using real hybrid signatures.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use tendril_core::crypto::{
    SigningKeypair, StaticKeypair, b64url_decode, b64url_encode, device_id,
    x25519_public_from_scalar,
};
use tendril_core::grants::canonical_json;
use tendril_core::group_v2::{
    EDGE_BOOTSTRAP_HASH_DOMAIN, EDGE_BOOTSTRAP_INFO_PREFIX, EpochBatch,
    GROUP_EDGE_BOOTSTRAP_FRAME_LEN, GROUP_EDGE_MAILBOX_INFO_PREFIX, GROUP_V2_VERSION,
    GenesisAnchor, GenesisRoot, GroupManifestV2, GroupManifestV2Unsigned, GroupMemberMode,
    GroupMemberV2, GroupRecoveryV2, GroupRecoveryV2Unsigned, GroupRootV2, GroupSyncSummary,
    MAX_BUNDLE_CHUNK_PAYLOAD, MAX_BUNDLE_CHUNKS, MAX_CATCHUP_EPOCHS, MAX_EDGE_PEERS_TOTAL,
    MAX_EPOCH_BATCH_LEN, MAX_GROUP_SYNC_SUMMARY_LEN, MAX_GROUP_V2_BUNDLE_LEN,
    MAX_GROUP_V2_MANIFEST_LEN, MAX_GROUP_V2_MEMBERS, MAX_GROUP_V2_REVOKED, MAX_GROUP_V2_ROOTS,
    MAX_GROUP_V2_SEQ, MAX_GROUP_V2_SEQ_JUMP, MAX_INFLIGHT_BUNDLES_PER_SESSION,
    MAX_MANIFEST_V2_VALIDITY_SECS, MAX_PENDING_CATCHUPS, MAX_QUORUM_CRL_DEVICES,
    MAX_QUORUM_CRL_LEN, MAX_QUORUM_CRL_NONCES, MAX_QUORUM_GRANT_LEN,
    MAX_QUORUM_GRANT_VALIDITY_SECS, MAX_ROOT_WEIGHT, MAX_SIGS_PER_MANIFEST,
    MIN_NON_FINAL_CHUNK_LEN, PriorManifestContextV2, ProposalValidation, QuorumGrant,
    QuorumGrantUnsigned, QuorumRevocationList, QuorumRevocationListUnsigned, QuorumSignature,
    RV_KEY_HASH_DOMAIN, RecoveryAnchor, SIG_SCHEME_HYBRID_V1, assemble_quorum_crl,
    assemble_quorum_grant, assemble_quorum_manifest, assemble_recovery_manifest,
    derive_edge_bootstrap, derive_genesis_hash, derive_group_edge_mailbox_secret,
    derive_recovery_commitment, edge_bootstrap_hash, edge_bootstrap_hash_b64url,
    epoch_hash_from_signed_bytes, evaluate_epoch_overlap_precondition, group_id_from_genesis_hash,
    manifest_v2_signed_bytes, quorum_crl_signed_bytes, quorum_grant_signed_bytes,
    recovery_signed_bytes_from_manifest, rendezvous_key_hash, rendezvous_key_hash_b64url,
    sign_manifest_share_deterministic, sign_quorum_crl_deterministic,
    sign_quorum_grant_deterministic, sign_recovery_share_deterministic, verify_group_manifest_v2,
    verify_quorum_crl, verify_quorum_grant,
};

const NOW: u64 = 1_795_564_800; // 2026-11-25T00:00:00Z
const DAY: u64 = 86_400;
const RELAY_HINT: &str = "wss://relay.example/v2/relay";

struct Dev {
    label: &'static str,
    st: StaticKeypair,
    sk: SigningKeypair,
    st_scalar: [u8; 32],
    sk_seed: [u8; 32],
}

impl Dev {
    fn new(label: &'static str, seed: u8) -> Self {
        let mut scalar = [seed; 32];
        scalar[0] = seed ^ 0x5A;
        let sk_seed = [seed.wrapping_add(0x80); 32];
        Self {
            label,
            st: StaticKeypair::from_scalar(scalar),
            sk: SigningKeypair::from_seed(sk_seed),
            st_scalar: scalar,
            sk_seed,
        }
    }

    fn id(&self) -> String {
        device_id(self.st.public_bytes())
    }

    fn pub_b64(&self) -> String {
        self.sk.public_key().to_b64url()
    }

    fn signing_pub_hash_b64(&self) -> String {
        b64url_encode(&self.sk.public_key().sha256_hash())
    }

    fn genesis_root(&self, votes: u16) -> GenesisRoot {
        GenesisRoot {
            device_id: self.id(),
            signing_pub_hash: self.signing_pub_hash_b64(),
            votes,
        }
    }

    fn group_root(&self, votes: u16) -> GroupRootV2 {
        GroupRootV2 {
            device_id: self.id(),
            votes,
        }
    }

    fn member(&self, name: &str, mode: GroupMemberMode, gid: &str) -> GroupMemberV2 {
        GroupMemberV2::new(
            self.st.public_bytes(),
            name,
            mode,
            self.sk.public_key(),
            vec![RELAY_HINT.to_string()],
            vec![format!("group.send:{gid}"), format!("group.recv:{gid}")],
        )
    }

    fn json(&self) -> Value {
        json!({
            "device_id": self.id(),
            "static_scalar_hex": hex::encode(self.st_scalar),
            "static_pub_hex": hex::encode(x25519_public_from_scalar(&self.st_scalar)),
            "signing_seed_hex": hex::encode(self.sk_seed),
            "signing_pub_hex": hex::encode(self.sk.public_bytes()),
        })
    }
}

fn rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / DAY) as i64;
    let secs_of_day = unix_secs % DAY;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn sorted_genesis_roots(mut roots: Vec<GenesisRoot>) -> Vec<GenesisRoot> {
    roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    roots
}

fn sorted_group_roots(mut roots: Vec<GroupRootV2>) -> Vec<GroupRootV2> {
    roots.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    roots
}

fn sorted_strings(mut items: Vec<String>) -> Vec<String> {
    items.sort();
    items
}

fn root_pub_map(devs: &[&Dev]) -> BTreeMap<String, String> {
    devs.iter().map(|d| (d.id(), d.pub_b64())).collect()
}

fn rv_commitments(
    gid: &str,
    genesis_hash: &[u8; 32],
    rv_key: &[u8; 32],
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let edge = derive_edge_bootstrap(rv_key, genesis_hash, gid)?;
    Ok((
        rendezvous_key_hash_b64url(gid, rv_key)?,
        edge_bootstrap_hash_b64url(gid, &edge)?,
    ))
}

fn make_genesis_anchor(
    salt: [u8; 16],
    threshold: u16,
    roots: Vec<(&Dev, u16)>,
    recovery_commitment: Option<[u8; 32]>,
) -> GenesisAnchor {
    GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&salt),
        threshold,
        initial_roots: sorted_genesis_roots(
            roots.into_iter().map(|(d, v)| d.genesis_root(v)).collect(),
        ),
        recovery_commitment: recovery_commitment.map(|h| b64url_encode(&h)),
    }
}

fn make_recovery_anchor(salt: [u8; 16], threshold: u16, roots: Vec<(&Dev, u16)>) -> RecoveryAnchor {
    RecoveryAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&salt),
        threshold,
        recovery_roots: sorted_genesis_roots(
            roots.into_iter().map(|(d, v)| d.genesis_root(v)).collect(),
        ),
    }
}

type GenesisBuild = (GroupManifestV2, [u8; 32], [u8; 32]);
type TransitionBuild = (GroupManifestV2, Vec<u8>, [u8; 32]);

#[allow(clippy::too_many_arguments)]
fn build_genesis_manifest(
    name: &str,
    anchor: GenesisAnchor,
    min_wire_version: u8,
    rv_key: Option<[u8; 32]>,
    root_devs: &[&Dev],
    extra_members: Vec<GroupMemberV2>,
    signers: &[&Dev],
    ts_unix: u64,
    expires_unix: u64,
) -> Result<GenesisBuild, Box<dyn std::error::Error>> {
    let genesis_hash = derive_genesis_hash(&anchor)?;
    let gid = group_id_from_genesis_hash(&genesis_hash);
    let mut members: Vec<GroupMemberV2> = root_devs
        .iter()
        .map(|d| d.member(d.label, GroupMemberMode::Root, &gid))
        .collect();
    members.extend(extra_members);
    let roots = sorted_group_roots(
        anchor
            .initial_roots
            .iter()
            .map(|r| GroupRootV2 {
                device_id: r.device_id.clone(),
                votes: r.votes,
            })
            .collect(),
    );
    let (rv_seq, rv_hash, edge_hash) = if min_wire_version == 2 {
        let key = rv_key.expect("rv_key required for min_wire_version 2");
        let (rh, eh) = rv_commitments(&gid, &genesis_hash, &key)?;
        (1, Some(rh), Some(eh))
    } else {
        (0, None, None)
    };
    let unsigned = GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: gid,
        genesis_hash: b64url_encode(&genesis_hash),
        name: name.to_string(),
        seq: 1,
        root_epoch: 1,
        rv_seq,
        min_wire_version,
        ts: rfc3339_utc(ts_unix),
        expires_at: rfc3339_utc(expires_unix),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_string(),
        threshold: anchor.threshold,
        roots,
        genesis: Some(anchor.clone()),
        prev_epoch_hash: None,
        root_signing_pubs: Some(root_pub_map(root_devs)),
        recovery_commitment: anchor.recovery_commitment,
        recovery: None,
        rendezvous_key_hash: rv_hash,
        edge_bootstrap_hash: edge_hash,
        members,
        revoked_members: Vec::new(),
    };
    let shares = signers
        .iter()
        .map(|d| sign_manifest_share_deterministic(&unsigned, &d.id(), &d.sk))
        .collect::<Result<Vec<_>, _>>()?;
    let manifest = assemble_quorum_manifest(unsigned, shares)?;
    let signed = manifest_v2_signed_bytes(&manifest.unsigned())?;
    let epoch_hash = epoch_hash_from_signed_bytes(&signed);
    Ok((manifest, genesis_hash, epoch_hash))
}

#[allow(clippy::too_many_arguments)]
fn build_transition_unsigned(
    prior: &GroupManifestV2,
    prev_epoch_hash: [u8; 32],
    name: &str,
    seq: u64,
    root_epoch: u64,
    rv_seq: u64,
    rv_key: [u8; 32],
    genesis_hash: [u8; 32],
    threshold: u16,
    roots: Vec<(&Dev, u16)>,
    introduced_root_devs: &[&Dev],
    members: Vec<GroupMemberV2>,
    revoked_members: Vec<String>,
    recovery_commitment: Option<[u8; 32]>,
    recovery: Option<GroupRecoveryV2Unsigned>,
    ts_unix: u64,
    expires_unix: u64,
) -> Result<GroupManifestV2Unsigned, Box<dyn std::error::Error>> {
    let (rh, eh) = rv_commitments(&prior.group_id, &genesis_hash, &rv_key)?;
    let root_signing_pubs = if introduced_root_devs.is_empty() {
        None
    } else {
        Some(root_pub_map(introduced_root_devs))
    };
    Ok(GroupManifestV2Unsigned {
        v: GROUP_V2_VERSION,
        group_id: prior.group_id.clone(),
        genesis_hash: prior.genesis_hash.clone(),
        name: name.to_string(),
        seq,
        root_epoch,
        rv_seq,
        min_wire_version: 2,
        ts: rfc3339_utc(ts_unix),
        expires_at: rfc3339_utc(expires_unix),
        sig_scheme: SIG_SCHEME_HYBRID_V1.to_string(),
        threshold,
        roots: sorted_group_roots(roots.into_iter().map(|(d, v)| d.group_root(v)).collect()),
        genesis: None,
        prev_epoch_hash: Some(b64url_encode(&prev_epoch_hash)),
        root_signing_pubs,
        recovery_commitment: recovery_commitment.map(|h| b64url_encode(&h)),
        recovery,
        rendezvous_key_hash: Some(rh),
        edge_bootstrap_hash: Some(eh),
        members,
        revoked_members: sorted_strings(revoked_members),
    })
}

fn sign_and_assemble(
    unsigned: GroupManifestV2Unsigned,
    signers: &[&Dev],
) -> Result<TransitionBuild, Box<dyn std::error::Error>> {
    let shares = signers
        .iter()
        .map(|d| sign_manifest_share_deterministic(&unsigned, &d.id(), &d.sk))
        .collect::<Result<Vec<_>, _>>()?;
    let manifest = assemble_quorum_manifest(unsigned, shares)?;
    let signed = manifest_v2_signed_bytes(&manifest.unsigned())?;
    let epoch_hash = epoch_hash_from_signed_bytes(&signed);
    Ok((manifest, signed, epoch_hash))
}

fn build_grant(
    manifest: &GroupManifestV2,
    subject: &Dev,
    mode: GroupMemberMode,
    caps: Vec<String>,
    nonce: [u8; 16],
    window: (u64, u64),
    signers: &[&Dev],
) -> Result<(QuorumGrant, Vec<u8>), Box<dyn std::error::Error>> {
    let unsigned = QuorumGrantUnsigned {
        v: GROUP_V2_VERSION,
        group_id: manifest.group_id.clone(),
        genesis_hash: manifest.genesis_hash.clone(),
        root_epoch: manifest.root_epoch,
        subject: subject.id(),
        mode,
        subject_static_pub: b64url_encode(subject.st.public_bytes()),
        caps,
        not_before: rfc3339_utc(window.0),
        not_after: rfc3339_utc(window.1),
        nonce: b64url_encode(&nonce),
    };
    let shares = signers
        .iter()
        .map(|d| sign_quorum_grant_deterministic(&unsigned, &d.id(), &d.sk))
        .collect::<Result<Vec<_>, _>>()?;
    let grant = assemble_quorum_grant(unsigned, shares)?;
    let signed = quorum_grant_signed_bytes(&grant.unsigned())?;
    Ok((grant, signed))
}

fn build_crl(
    manifest: &GroupManifestV2,
    seq: u64,
    revoked_devices: Vec<String>,
    revoked_nonces: Vec<String>,
    ts_unix: u64,
    signers: &[&Dev],
) -> Result<(QuorumRevocationList, Vec<u8>), Box<dyn std::error::Error>> {
    let unsigned = QuorumRevocationListUnsigned {
        v: GROUP_V2_VERSION,
        group_id: manifest.group_id.clone(),
        genesis_hash: manifest.genesis_hash.clone(),
        root_epoch: manifest.root_epoch,
        seq,
        revoked_devices: sorted_strings(revoked_devices),
        revoked_nonces: sorted_strings(revoked_nonces),
        ts: rfc3339_utc(ts_unix),
    };
    let shares = signers
        .iter()
        .map(|d| sign_quorum_crl_deterministic(&unsigned, &d.id(), &d.sk))
        .collect::<Result<Vec<_>, _>>()?;
    let crl = assemble_quorum_crl(unsigned, shares)?;
    let signed = quorum_crl_signed_bytes(&crl.unsigned())?;
    Ok((crl, signed))
}

fn make_context(
    manifest: &GroupManifestV2,
    root_devs: &[&Dev],
    epoch_opening_hash: [u8; 32],
    recovery_commitment: Option<[u8; 32]>,
) -> Value {
    let refs: BTreeMap<String, &str> = root_devs.iter().map(|d| (d.id(), d.label)).collect();
    json!({
        "manifest": manifest,
        "pinned_root_key_refs": refs,
        "local_epoch_opening_hash_hex": hex::encode(epoch_opening_hash),
        "local_recovery_commitment_hex": recovery_commitment.map(hex::encode),
    })
}

fn prior_ctx(
    manifest: &GroupManifestV2,
    root_devs: &[&Dev],
    epoch_opening_hash: [u8; 32],
    recovery_commitment: Option<[u8; 32]>,
) -> PriorManifestContextV2 {
    let pubs = root_devs
        .iter()
        .map(|d| (d.id(), d.sk.public_key().clone()))
        .collect();
    PriorManifestContextV2::new(
        manifest.clone(),
        pubs,
        epoch_opening_hash,
        recovery_commitment,
    )
}

fn proposal_json(v: &ProposalValidation) -> Value {
    json!({
        "required_pre_signed_new_weight": v.required_pre_signed_new_weight,
        "clamped": v.clamped,
        "overlap_new_weight_needed": v.overlap_new_weight_needed,
        "critical_overlap_roots": v.critical_overlap_roots,
    })
}

fn manifest_entry(
    id: &str,
    label: &str,
    m: &GroupManifestV2,
) -> Result<Value, Box<dyn std::error::Error>> {
    let signed = manifest_v2_signed_bytes(&m.unsigned())?;
    let epoch_hash = epoch_hash_from_signed_bytes(&signed);
    Ok(json!({
        "id": id,
        "label": label,
        "manifest": m,
        "signed_bytes_hex": hex::encode(&signed),
        "epoch_hash_hex": hex::encode(epoch_hash),
        "wire_len": m.to_wire_bytes()?.len(),
    }))
}

fn raw_sign_manifest(unsigned: GroupManifestV2Unsigned, signers: &[&Dev]) -> GroupManifestV2 {
    let msg = manifest_v2_signed_bytes(&unsigned).expect("manifest signed bytes");
    let mut sigs: Vec<QuorumSignature> = signers
        .iter()
        .map(|d| QuorumSignature {
            device_id: d.id(),
            sig: b64url_encode(&d.sk.sign_deterministic(&msg).expect("sign")),
        })
        .collect();
    sigs.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    GroupManifestV2 {
        v: unsigned.v,
        group_id: unsigned.group_id,
        genesis_hash: unsigned.genesis_hash,
        name: unsigned.name,
        seq: unsigned.seq,
        root_epoch: unsigned.root_epoch,
        rv_seq: unsigned.rv_seq,
        min_wire_version: unsigned.min_wire_version,
        ts: unsigned.ts,
        expires_at: unsigned.expires_at,
        sig_scheme: unsigned.sig_scheme,
        threshold: unsigned.threshold,
        roots: unsigned.roots,
        genesis: unsigned.genesis,
        prev_epoch_hash: unsigned.prev_epoch_hash,
        root_signing_pubs: unsigned.root_signing_pubs,
        recovery_commitment: unsigned.recovery_commitment,
        recovery: unsigned.recovery.map(|r| GroupRecoveryV2 {
            anchor: r.anchor,
            signing_pubs: r.signing_pubs,
            sigs: Vec::new(),
        }),
        rendezvous_key_hash: unsigned.rendezvous_key_hash,
        edge_bootstrap_hash: unsigned.edge_bootstrap_hash,
        members: unsigned.members,
        revoked_members: unsigned.revoked_members,
        sigs,
    }
}

fn raw_sign_grant(unsigned: QuorumGrantUnsigned, signers: &[&Dev]) -> QuorumGrant {
    let msg = quorum_grant_signed_bytes(&unsigned).expect("grant signed bytes");
    let mut sigs: Vec<QuorumSignature> = signers
        .iter()
        .map(|d| QuorumSignature {
            device_id: d.id(),
            sig: b64url_encode(&d.sk.sign_deterministic(&msg).expect("sign")),
        })
        .collect();
    sigs.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    QuorumGrant {
        v: unsigned.v,
        group_id: unsigned.group_id,
        genesis_hash: unsigned.genesis_hash,
        root_epoch: unsigned.root_epoch,
        subject: unsigned.subject,
        mode: unsigned.mode,
        subject_static_pub: unsigned.subject_static_pub,
        caps: unsigned.caps,
        not_before: unsigned.not_before,
        not_after: unsigned.not_after,
        nonce: unsigned.nonce,
        sigs,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");

    let r1 = Dev::new("r1", 1);
    let r2 = Dev::new("r2", 2);
    let r3 = Dev::new("r3", 3);
    let r4 = Dev::new("r4", 4);
    let r5 = Dev::new("r5", 5);
    let r6 = Dev::new("r6", 6);
    let rec1 = Dev::new("rec1", 11);
    let rec2 = Dev::new("rec2", 12);
    let rec3 = Dev::new("rec3", 13);
    let mesh1 = Dev::new("mesh1", 21);
    let spoke1 = Dev::new("spoke1", 22);
    let obs1 = Dev::new("obs1", 23);
    let op1 = Dev::new("op1", 24);
    let attacker = Dev::new("attacker", 99);

    let all_devs = [
        &r1, &r2, &r3, &r4, &r5, &r6, &rec1, &rec2, &rec3, &mesh1, &spoke1, &obs1, &op1, &attacker,
    ];
    let mut keys = BTreeMap::new();
    for d in all_devs {
        keys.insert(d.label, d.json());
    }

    let rv_key_1 = [0x11u8; 32];
    let rv_key_2 = [0x22u8; 32];
    let rv_key_3 = [0x33u8; 32];
    let rv_key_4 = [0x44u8; 32];

    // 1. GV2-GEN-*
    let rec_anchor_1 =
        make_recovery_anchor([0xA1; 16], 2, vec![(&rec1, 1), (&rec2, 1), (&rec3, 1)]);
    let rec_commit_1 = derive_recovery_commitment(&rec_anchor_1)?;
    let rec_anchor_2 =
        make_recovery_anchor([0xA2; 16], 2, vec![(&rec1, 1), (&rec2, 1), (&rec3, 1)]);
    let rec_commit_2 = derive_recovery_commitment(&rec_anchor_2)?;

    let gen_1 = make_genesis_anchor([0x01; 16], 1, vec![(&r1, 1)], None);
    let gen_1_salt_alt = make_genesis_anchor([0x02; 16], 1, vec![(&r1, 1)], None);
    let gen_3 = make_genesis_anchor(
        [0x03; 16],
        2,
        vec![(&r1, 1), (&r2, 1), (&r3, 1)],
        Some(rec_commit_1),
    );
    let mut genesis_vectors = Vec::new();
    for (id, label, anchor) in [
        ("GV2-GEN-001", "one_of_one_no_recovery", &gen_1),
        ("GV2-GEN-002", "one_of_one_salt_isolation", &gen_1_salt_alt),
        ("GV2-GEN-003", "two_of_three_with_recovery", &gen_3),
    ] {
        let jcs = canonical_json(anchor)?;
        let hash = derive_genesis_hash(anchor)?;
        let gid = group_id_from_genesis_hash(&hash);
        genesis_vectors.push(json!({
            "id": id,
            "label": label,
            "anchor": anchor,
            "jcs": jcs,
            "genesis_hash_hex": hex::encode(hash),
            "genesis_hash_b64url": b64url_encode(&hash),
            "group_id": gid,
        }));
    }
    assert_ne!(
        derive_genesis_hash(&gen_1)?,
        derive_genesis_hash(&gen_1_salt_alt)?
    );

    // 2. GV2-MAN-*
    let gen_man_1 = make_genesis_anchor([0x11; 16], 1, vec![(&r1, 1)], Some(rec_commit_1));
    let (man_1, gen_man_1_hash, man_1_eh) = build_genesis_manifest(
        "cluster-1of1",
        gen_man_1,
        2,
        Some(rv_key_1),
        &[&r1],
        vec![],
        &[&r1],
        NOW,
        NOW + 30 * DAY,
    )?;
    verify_group_manifest_v2(&man_1, NOW, false, false, Some(&gen_man_1_hash), None)?;

    let gid_3 = group_id_from_genesis_hash(&derive_genesis_hash(&gen_3)?);
    let (man_2, gen_man_2_hash, man_2_eh) = build_genesis_manifest(
        "cluster-2of3",
        gen_3.clone(),
        2,
        Some(rv_key_1),
        &[&r1, &r2, &r3],
        vec![
            mesh1.member("mesh1", GroupMemberMode::Mesh, &gid_3),
            spoke1.member("spoke1", GroupMemberMode::Spoke, &gid_3),
            obs1.member("obs1", GroupMemberMode::Observer, &gid_3),
        ],
        &[&r1, &r2],
        NOW,
        NOW + 30 * DAY,
    )?;
    verify_group_manifest_v2(&man_2, NOW, false, false, Some(&gen_man_2_hash), None)?;

    let gen_weighted = make_genesis_anchor([0x14; 16], 2, vec![(&r1, 2), (&r2, 1)], None);
    let (man_3, gen_man_3_hash, man_3_eh) = build_genesis_manifest(
        "cluster-weighted",
        gen_weighted,
        2,
        Some(rv_key_1),
        &[&r1, &r2],
        vec![],
        &[&r1],
        NOW,
        NOW + 30 * DAY,
    )?;
    verify_group_manifest_v2(&man_3, NOW, false, false, Some(&gen_man_3_hash), None)?;

    let gen_v1_floor = make_genesis_anchor([0x15; 16], 1, vec![(&r1, 1)], None);
    let (man_4, gen_man_4_hash, man_4_eh) = build_genesis_manifest(
        "cluster-wire-v1-floor",
        gen_v1_floor,
        1,
        None,
        &[&r1],
        vec![],
        &[&r1],
        NOW,
        NOW + 30 * DAY,
    )?;
    verify_group_manifest_v2(&man_4, NOW, false, false, Some(&gen_man_4_hash), None)?;

    let manifests = vec![
        manifest_entry("GV2-MAN-001", "one_of_one_v2", &man_1)?,
        manifest_entry("GV2-MAN-002", "two_of_three_v2_with_modes", &man_2)?,
        manifest_entry("GV2-MAN-003", "weighted_votes_2_single_signer", &man_3)?,
        manifest_entry("GV2-MAN-004", "one_of_one_wire_v1_floor", &man_4)?,
    ];

    // 3. GV2-EPOCH-*
    // GV2-EPOCH-001: 1-of-1 -> 2-of-3 -> 3-of-5
    let ch_gen = make_genesis_anchor([0x21; 16], 1, vec![(&r1, 1)], None);
    let (ch_e1, ch_gen_hash, ch_e1_eh) = build_genesis_manifest(
        "epoch-chain",
        ch_gen,
        2,
        Some(rv_key_1),
        &[&r1],
        vec![],
        &[&r1],
        NOW,
        NOW + 30 * DAY,
    )?;
    let ch_gid = ch_e1.group_id.clone();
    let ch_e2_members = vec![
        r1.member("r1", GroupMemberMode::Root, &ch_gid),
        r2.member("r2", GroupMemberMode::Root, &ch_gid),
        r3.member("r3", GroupMemberMode::Root, &ch_gid),
    ];
    let ch_e2_u = build_transition_unsigned(
        &ch_e1,
        ch_e1_eh,
        "epoch-chain",
        2,
        2,
        1,
        rv_key_1,
        ch_gen_hash,
        2,
        vec![(&r1, 1), (&r2, 1), (&r3, 1)],
        &[&r2, &r3],
        ch_e2_members.clone(),
        vec![],
        None,
        None,
        NOW + 10,
        NOW + 30 * DAY,
    )?;
    let (ch_e2, _, ch_e2_eh) = sign_and_assemble(ch_e2_u, &[&r1, &r2])?;
    verify_group_manifest_v2(
        &ch_e2,
        NOW + 10,
        false,
        false,
        Some(&ch_gen_hash),
        Some(&prior_ctx(&ch_e1, &[&r1], ch_e1_eh, None)),
    )?;

    let ch_e3_members = vec![
        r1.member("r1", GroupMemberMode::Root, &ch_gid),
        r2.member("r2", GroupMemberMode::Root, &ch_gid),
        r3.member("r3", GroupMemberMode::Root, &ch_gid),
        r4.member("r4", GroupMemberMode::Root, &ch_gid),
        r5.member("r5", GroupMemberMode::Root, &ch_gid),
    ];
    let ch_e3_u = build_transition_unsigned(
        &ch_e2,
        ch_e2_eh,
        "epoch-chain",
        3,
        3,
        1,
        rv_key_1,
        ch_gen_hash,
        3,
        vec![(&r1, 1), (&r2, 1), (&r3, 1), (&r4, 1), (&r5, 1)],
        &[&r4, &r5],
        ch_e3_members.clone(),
        vec![],
        None,
        None,
        NOW + 20,
        NOW + 30 * DAY,
    )?;
    let (ch_e3, _, ch_e3_eh) = sign_and_assemble(ch_e3_u, &[&r1, &r2, &r4])?;
    verify_group_manifest_v2(
        &ch_e3,
        NOW + 20,
        false,
        false,
        Some(&ch_gen_hash),
        Some(&prior_ctx(&ch_e2, &[&r1, &r2, &r3], ch_e2_eh, None)),
    )?;

    // GV2-EPOCH-002: root eviction (r3 revoked) + replacement (r4) from ch_e2
    let evict_members = vec![
        r1.member("r1", GroupMemberMode::Root, &ch_gid),
        r2.member("r2", GroupMemberMode::Root, &ch_gid),
        r4.member("r4", GroupMemberMode::Root, &ch_gid),
    ];
    let evict_u = build_transition_unsigned(
        &ch_e2,
        ch_e2_eh,
        "epoch-chain-evict",
        3,
        3,
        2,
        rv_key_2,
        ch_gen_hash,
        2,
        vec![(&r1, 1), (&r2, 1), (&r4, 1)],
        &[&r4],
        evict_members,
        vec![r3.id()],
        None,
        None,
        NOW + 20,
        NOW + 30 * DAY,
    )?;
    let (evict_e3, _, evict_e3_eh) = sign_and_assemble(evict_u, &[&r1, &r2, &r4])?;
    verify_group_manifest_v2(
        &evict_e3,
        NOW + 20,
        false,
        false,
        Some(&ch_gen_hash),
        Some(&prior_ctx(&ch_e2, &[&r1, &r2, &r3], ch_e2_eh, None)),
    )?;

    // GV2-EPOCH-003: intermediate expired links staged + live tip committed
    let exp_gen = make_genesis_anchor([0x23; 16], 1, vec![(&r1, 1)], None);
    let (exp_e1, exp_gen_hash, exp_e1_eh) = build_genesis_manifest(
        "expired-chain",
        exp_gen,
        2,
        Some(rv_key_1),
        &[&r1],
        vec![],
        &[&r1],
        NOW - 120 * DAY,
        NOW - 60 * DAY,
    )?;
    let exp_gid = exp_e1.group_id.clone();
    let exp_e2_u = build_transition_unsigned(
        &exp_e1,
        exp_e1_eh,
        "expired-chain",
        2,
        2,
        1,
        rv_key_1,
        exp_gen_hash,
        2,
        vec![(&r1, 1), (&r2, 1), (&r3, 1)],
        &[&r2, &r3],
        vec![
            r1.member("r1", GroupMemberMode::Root, &exp_gid),
            r2.member("r2", GroupMemberMode::Root, &exp_gid),
            r3.member("r3", GroupMemberMode::Root, &exp_gid),
        ],
        vec![],
        None,
        None,
        NOW - 50 * DAY,
        NOW - 10 * DAY,
    )?;
    let (exp_e2, _, exp_e2_eh) = sign_and_assemble(exp_e2_u, &[&r1, &r2])?;
    let exp_tip_u = build_transition_unsigned(
        &exp_e2,
        exp_e2_eh,
        "expired-chain",
        3,
        3,
        1,
        rv_key_1,
        exp_gen_hash,
        2,
        vec![(&r1, 1), (&r2, 1), (&r4, 1)],
        &[&r4],
        vec![
            r1.member("r1", GroupMemberMode::Root, &exp_gid),
            r2.member("r2", GroupMemberMode::Root, &exp_gid),
            r3.member("r3", GroupMemberMode::Mesh, &exp_gid),
            r4.member("r4", GroupMemberMode::Root, &exp_gid),
        ],
        vec![],
        None,
        None,
        NOW - 5,
        NOW + 30 * DAY,
    )?;
    let (exp_tip, _, _exp_tip_eh) = sign_and_assemble(exp_tip_u, &[&r1, &r2, &r4])?;
    let exp_batch_intermediate = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: exp_gid.clone(),
        epoch_manifests: vec![exp_e1.clone(), exp_e2.clone()],
        checkpoint_signing_pubs: None,
        tip: None,
        quorum_grant: None,
    };
    let exp_batch_final = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: exp_gid.clone(),
        epoch_manifests: vec![],
        checkpoint_signing_pubs: None,
        tip: Some(exp_tip.clone()),
        quorum_grant: None,
    };

    // GV2-EPOCH-004: tip skipping > 65_536 seq values (same-epoch 1 -> 70_000)
    let mut skip_u = man_1.unsigned();
    skip_u.genesis = None;
    skip_u.root_signing_pubs = None;
    skip_u.seq = 70_000;
    skip_u.ts = rfc3339_utc(NOW + 5);
    skip_u.expires_at = rfc3339_utc(NOW + 30 * DAY);
    let (skip_tip, _, _) = sign_and_assemble(skip_u, &[&r1])?;
    let skip_batch = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: man_1.group_id.clone(),
        epoch_manifests: vec![],
        checkpoint_signing_pubs: None,
        tip: Some(skip_tip.clone()),
        quorum_grant: None,
    };

    // GV2-EPOCH-005: out-of-band checkpoint onboarding at epoch 3 (ch_e3) -> tip e4
    let ch_e4_u = build_transition_unsigned(
        &ch_e3,
        ch_e3_eh,
        "epoch-chain",
        4,
        4,
        1,
        rv_key_1,
        ch_gen_hash,
        3,
        vec![(&r1, 1), (&r2, 1), (&r3, 1), (&r4, 1), (&r6, 1)],
        &[&r6],
        vec![
            r1.member("r1", GroupMemberMode::Root, &ch_gid),
            r2.member("r2", GroupMemberMode::Root, &ch_gid),
            r3.member("r3", GroupMemberMode::Root, &ch_gid),
            r4.member("r4", GroupMemberMode::Root, &ch_gid),
            r5.member("r5", GroupMemberMode::Mesh, &ch_gid),
            r6.member("r6", GroupMemberMode::Root, &ch_gid),
        ],
        vec![],
        None,
        None,
        NOW + 25,
        NOW + 30 * DAY,
    )?;
    let (ch_e4, _, _) = sign_and_assemble(ch_e4_u, &[&r1, &r2, &r3, &r6])?;
    let cp_batch = EpochBatch {
        v: GROUP_V2_VERSION,
        group_id: ch_gid.clone(),
        epoch_manifests: vec![ch_e3.clone()],
        checkpoint_signing_pubs: Some(root_pub_map(&[&r1, &r2, &r3])),
        tip: Some(ch_e4.clone()),
        quorum_grant: None,
    };

    // GV2-EPOCH-006..009: R12 evaluate_epoch_overlap_precondition
    let overlap_cases = [
        (
            "GV2-EPOCH-006",
            "overlapping_no_presign",
            vec![r1.group_root(1), r2.group_root(1), r3.group_root(1)],
            2u16,
            vec![
                r1.group_root(1),
                r2.group_root(1),
                r4.group_root(1),
                r5.group_root(1),
                r6.group_root(1),
            ],
            3u16,
            vec![],
        ),
        (
            "GV2-EPOCH-007",
            "disjoint_rotation",
            vec![r1.group_root(1), r2.group_root(1), r3.group_root(1)],
            2u16,
            vec![r4.group_root(1), r5.group_root(1), r6.group_root(1)],
            2u16,
            vec![],
        ),
        (
            "GV2-EPOCH-008",
            "clamped_weighted_with_presign",
            vec![r1.group_root(1), r2.group_root(1), r3.group_root(1)],
            2u16,
            vec![r1.group_root(2), r2.group_root(1), r4.group_root(1)],
            3u16,
            vec![r4.id()],
        ),
        (
            "GV2-EPOCH-009",
            "pure_shrink_clamped",
            vec![r1.group_root(1), r2.group_root(1), r3.group_root(1)],
            2u16,
            vec![r1.group_root(1), r2.group_root(1)],
            2u16,
            vec![],
        ),
    ];
    let mut overlap_vectors = Vec::new();
    for (id, label, old_r, old_t, new_r, new_t, presign) in overlap_cases {
        let old_sorted = sorted_group_roots(old_r);
        let new_sorted = sorted_group_roots(new_r);
        let presign_sorted = sorted_strings(presign);
        let res = evaluate_epoch_overlap_precondition(
            &old_sorted,
            old_t,
            &new_sorted,
            new_t,
            &presign_sorted,
        )?;
        overlap_vectors.push(json!({
            "id": id,
            "label": label,
            "old_roots": old_sorted,
            "old_threshold": old_t,
            "new_roots": new_sorted,
            "new_threshold": new_t,
            "pre_signed_new_ids": presign_sorted,
            "expected": proposal_json(&res),
        }));
    }

    // 4. GV2-REC-*
    let rec_anchor_1_jcs = canonical_json(&rec_anchor_1)?;
    let rec_man_u = build_transition_unsigned(
        &man_1,
        man_1_eh,
        "cluster-1of1-recovered",
        2,
        2,
        2,
        rv_key_2,
        gen_man_1_hash,
        1,
        vec![(&r2, 1)],
        &[&r2],
        vec![r2.member("r2", GroupMemberMode::Root, &man_1.group_id)],
        vec![r1.id()],
        Some(rec_commit_2),
        Some(GroupRecoveryV2Unsigned {
            anchor: rec_anchor_1.clone(),
            signing_pubs: root_pub_map(&[&rec1, &rec2]),
        }),
        NOW + 15,
        NOW + 30 * DAY,
    )?;
    let rec_shares = vec![
        sign_recovery_share_deterministic(&rec_man_u, &rec1.id(), &rec1.sk)?,
        sign_recovery_share_deterministic(&rec_man_u, &rec2.id(), &rec2.sk)?,
    ];
    let rec_new_shares = vec![sign_manifest_share_deterministic(
        &rec_man_u,
        &r2.id(),
        &r2.sk,
    )?];
    let rec_man = assemble_recovery_manifest(rec_man_u, rec_shares, rec_new_shares)?;
    let rec_man_signed = manifest_v2_signed_bytes(&rec_man.unsigned())?;
    let rec_exec_signed = recovery_signed_bytes_from_manifest(&rec_man_signed);
    verify_group_manifest_v2(
        &rec_man,
        NOW + 15,
        false,
        false,
        Some(&gen_man_1_hash),
        Some(&prior_ctx(&man_1, &[&r1], man_1_eh, Some(rec_commit_1))),
    )?;

    // 5. GV2-GRANT-*, GV2-CRL-*, GV2-SYNC-*
    // Prior-epoch weighted transition fixture: {r1:2, r2:1} t=2 -> {r1:1, r2:1, r3:1} t=2
    let (wb_e2, _, wb_e2_eh) = {
        let gid_w = man_3.group_id.clone();
        let u = build_transition_unsigned(
            &man_3,
            man_3_eh,
            "cluster-weighted-rebalanced",
            2,
            2,
            1,
            rv_key_1,
            gen_man_3_hash,
            2,
            vec![(&r1, 1), (&r2, 1), (&r3, 1)],
            &[&r3],
            vec![
                r1.member("r1", GroupMemberMode::Root, &gid_w),
                r2.member("r2", GroupMemberMode::Root, &gid_w),
                r3.member("r3", GroupMemberMode::Root, &gid_w),
            ],
            vec![],
            None,
            None,
            NOW + 10,
            NOW + 30 * DAY,
        )?;
        sign_and_assemble(u, &[&r1, &r2, &r3])?
    };
    verify_group_manifest_v2(
        &wb_e2,
        NOW + 10,
        false,
        false,
        Some(&gen_man_3_hash),
        Some(&prior_ctx(&man_3, &[&r1, &r2], man_3_eh, None)),
    )?;

    let (grant_current, grant_current_signed) = build_grant(
        &man_2,
        &op1,
        GroupMemberMode::Operator,
        vec![format!("group.send:{}", man_2.group_id)],
        [0x51; 16],
        (NOW, NOW + 7 * DAY),
        &[&r1, &r2],
    )?;
    let pinned_man_2: BTreeMap<String, _> = [&r1, &r2, &r3]
        .iter()
        .map(|d| (d.id(), d.sk.public_key().clone()))
        .collect();
    verify_quorum_grant(
        &grant_current,
        &man_2,
        &pinned_man_2,
        None,
        tendril_core::group_v2::QuorumGrantVerifierRole::Hub {
            authenticated_remote_device_id: &op1.id(),
            authenticated_remote_static_pub: op1.st.public_bytes(),
        },
        NOW,
    )?;

    let (grant_surviving, grant_surviving_signed) = build_grant(
        &man_3,
        &op1,
        GroupMemberMode::Spoke,
        vec![format!("group.recv:{}", man_3.group_id)],
        [0x52; 16],
        (NOW, NOW + 7 * DAY),
        &[&r1, &r2],
    )?;
    let pinned_wb_e2: BTreeMap<String, _> = [&r1, &r2, &r3]
        .iter()
        .map(|d| (d.id(), d.sk.public_key().clone()))
        .collect();
    verify_quorum_grant(
        &grant_surviving,
        &wb_e2,
        &pinned_wb_e2,
        None,
        tendril_core::group_v2::QuorumGrantVerifierRole::Hub {
            authenticated_remote_device_id: &op1.id(),
            authenticated_remote_static_pub: op1.st.public_bytes(),
        },
        NOW + 10,
    )?;

    // A-only grant valid under man_3 ({r1:2, r2:1} t=2), fails under wb_e2 ({r1:1, r2:1, r3:1} t=2)
    let (grant_cutoff, grant_cutoff_signed) = build_grant(
        &man_3,
        &op1,
        GroupMemberMode::Observer,
        vec![format!("group.recv:{}", man_3.group_id)],
        [0x53; 16],
        (NOW, NOW + 7 * DAY),
        &[&r1],
    )?;
    let pinned_man_3: BTreeMap<String, _> = [&r1, &r2]
        .iter()
        .map(|d| (d.id(), d.sk.public_key().clone()))
        .collect();
    verify_quorum_grant(
        &grant_cutoff,
        &man_3,
        &pinned_man_3,
        None,
        tendril_core::group_v2::QuorumGrantVerifierRole::Hub {
            authenticated_remote_device_id: &op1.id(),
            authenticated_remote_static_pub: op1.st.public_bytes(),
        },
        NOW,
    )?;

    let (crl_valid, crl_valid_signed) = build_crl(
        &man_2,
        1,
        vec![attacker.id()],
        vec![b64url_encode(&[0x51; 16])],
        NOW,
        &[&r1, &r2],
    )?;
    verify_quorum_crl(&crl_valid, &man_2, &pinned_man_2, None, NOW)?;

    let sync_bare = GroupSyncSummary {
        v: GROUP_V2_VERSION,
        group_id: man_2.group_id.clone(),
        root_epoch: 1,
        seq: 1,
        crl_epoch: None,
        crl_seq: None,
    };
    let sync_with_crl = GroupSyncSummary {
        v: GROUP_V2_VERSION,
        group_id: man_2.group_id.clone(),
        root_epoch: 1,
        seq: 1,
        crl_epoch: Some(1),
        crl_seq: Some(1),
    };
    let sync_bare_json = String::from_utf8(sync_bare.to_wire_bytes()?)?;
    let sync_crl_json = String::from_utf8(sync_with_crl.to_wire_bytes()?)?;

    // 6. GV2-KDF-*
    let kdf_rv_key = [0x3Au8; 32];
    let kdf_genesis = gen_man_2_hash;
    let kdf_gid = man_2.group_id.clone();
    let kdf_rv_seq = 7u64;
    let kdf_edge = derive_edge_bootstrap(&kdf_rv_key, &kdf_genesis, &kdf_gid)?;
    let kdf_edge_mb = derive_group_edge_mailbox_secret(&kdf_edge, kdf_rv_seq, &spoke1.id())?;
    let kdf_rv_hash = rendezvous_key_hash(&kdf_gid, &kdf_rv_key)?;
    let kdf_edge_hash = edge_bootstrap_hash(&kdf_gid, &kdf_edge)?;
    let mut edge_info = EDGE_BOOTSTRAP_INFO_PREFIX.to_vec();
    edge_info.extend_from_slice(kdf_gid.as_bytes());
    let mut mb_info = GROUP_EDGE_MAILBOX_INFO_PREFIX.to_vec();
    mb_info.extend_from_slice(spoke1.id().as_bytes());
    let mut frame_0f = Vec::with_capacity(GROUP_EDGE_BOOTSTRAP_FRAME_LEN);
    frame_0f.extend_from_slice(kdf_gid.as_bytes());
    frame_0f.extend_from_slice(&kdf_rv_seq.to_be_bytes());
    frame_0f.extend_from_slice(&*kdf_edge);
    assert_eq!(frame_0f.len(), GROUP_EDGE_BOOTSTRAP_FRAME_LEN);

    let kdf_vectors = json!([
        {
            "id": "GV2-KDF-001",
            "kind": "edge_bootstrap",
            "group_rendezvous_key_hex": hex::encode(kdf_rv_key),
            "salt_genesis_hash_hex": hex::encode(kdf_genesis),
            "group_id": kdf_gid,
            "info_hex": hex::encode(&edge_info),
            "output_hex": hex::encode(*kdf_edge),
        },
        {
            "id": "GV2-KDF-002",
            "kind": "group_edge_mailbox",
            "edge_bootstrap_hex": hex::encode(*kdf_edge),
            "rv_seq": kdf_rv_seq,
            "member_device_id": spoke1.id(),
            "info_hex": hex::encode(&mb_info),
            "output_hex": hex::encode(*kdf_edge_mb),
        },
        {
            "id": "GV2-KDF-003",
            "kind": "rendezvous_key_hash",
            "domain_hex": hex::encode(RV_KEY_HASH_DOMAIN),
            "group_id": kdf_gid,
            "group_rendezvous_key_hex": hex::encode(kdf_rv_key),
            "output_hex": hex::encode(kdf_rv_hash),
            "output_b64url": b64url_encode(&kdf_rv_hash),
        },
        {
            "id": "GV2-KDF-004",
            "kind": "edge_bootstrap_hash",
            "domain_hex": hex::encode(EDGE_BOOTSTRAP_HASH_DOMAIN),
            "group_id": kdf_gid,
            "edge_bootstrap_hex": hex::encode(*kdf_edge),
            "output_hex": hex::encode(kdf_edge_hash),
            "output_b64url": b64url_encode(&kdf_edge_hash),
        },
        {
            "id": "GV2-KDF-005",
            "kind": "frame_0f",
            "group_id": kdf_gid,
            "rv_seq": kdf_rv_seq,
            "edge_bootstrap_hex": hex::encode(*kdf_edge),
            "frame_hex": hex::encode(&frame_0f),
            "frame_len": frame_0f.len(),
        },
    ]);

    // Shared contexts for negative vectors
    let mut contexts = BTreeMap::new();
    contexts.insert(
        "man_1_with_rec",
        make_context(&man_1, &[&r1], man_1_eh, Some(rec_commit_1)),
    );
    contexts.insert(
        "man_2",
        make_context(&man_2, &[&r1, &r2, &r3], man_2_eh, None),
    );
    contexts.insert("man_3", make_context(&man_3, &[&r1, &r2], man_3_eh, None));
    contexts.insert(
        "wb_e2",
        make_context(&wb_e2, &[&r1, &r2, &r3], wb_e2_eh, None),
    );
    contexts.insert("man_4_v1", make_context(&man_4, &[&r1], man_4_eh, None));
    contexts.insert(
        "ch_e2",
        make_context(&ch_e2, &[&r1, &r2, &r3], ch_e2_eh, None),
    );
    contexts.insert(
        "evict_e3",
        make_context(&evict_e3, &[&r1, &r2, &r4], evict_e3_eh, None),
    );

    // 7. GV2-NEG-* (50 vectors)
    let mut negatives = Vec::new();
    let push_manifest_neg =
        |out: &mut Vec<Value>, id: &str, name: &str, err: &str, prior: Option<&str>, m: Value| {
            out.push(json!({
                "id": id,
                "name": name,
                "kind": "manifest",
                "expected_error": err,
                "prior_key": prior,
                "payload": m,
            }));
        };
    let push_grant_neg =
        |out: &mut Vec<Value>, id: &str, name: &str, err: &str, target: &str, g: Value| {
            out.push(json!({
                "id": id,
                "name": name,
                "kind": "grant",
                "expected_error": err,
                "target_key": target,
                "subject_device_id": op1.id(),
                "subject_static_pub_hex": hex::encode(op1.st.public_bytes()),
                "payload": g,
            }));
        };
    let push_crl_neg =
        |out: &mut Vec<Value>, id: &str, name: &str, err: &str, target: &str, c: Value| {
            out.push(json!({
                "id": id,
                "name": name,
                "kind": "crl",
                "expected_error": err,
                "target_key": target,
                "payload": c,
            }));
        };

    // GV2-NEG-001: explicit null optional in GroupManifestV2
    let mut null_man = serde_json::to_value(&man_1)?;
    null_man["prev_epoch_hash"] = Value::Null;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-001",
        "explicit_null_prev_epoch_hash",
        "InvalidGroupManifest",
        None,
        null_man,
    );

    // GV2-NEG-002: explicit null optional in GenesisAnchor
    let mut null_gen = serde_json::to_value(&gen_1)?;
    null_gen["recovery_commitment"] = Value::Null;
    negatives.push(json!({
        "id": "GV2-NEG-002",
        "name": "explicit_null_genesis_recovery_commitment",
        "kind": "genesis_anchor",
        "expected_error": "InvalidGroupManifest",
        "payload": null_gen,
    }));

    // GV2-NEG-003: duplicate signing_pub_hash in GenesisAnchor
    let dup_gen = GenesisAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&[0x31; 16]),
        threshold: 2,
        initial_roots: sorted_genesis_roots(vec![
            GenesisRoot {
                device_id: r1.id(),
                signing_pub_hash: r1.signing_pub_hash_b64(),
                votes: 1,
            },
            GenesisRoot {
                device_id: r2.id(),
                signing_pub_hash: r1.signing_pub_hash_b64(),
                votes: 1,
            },
        ]),
        recovery_commitment: None,
    };
    negatives.push(json!({
        "id": "GV2-NEG-003",
        "name": "duplicate_signing_pub_hash_genesis",
        "kind": "genesis_anchor",
        "expected_error": "InvalidGroupManifest",
        "payload": dup_gen,
    }));

    // GV2-NEG-004: duplicate signing_pub_hash in RecoveryAnchor
    let dup_rec = RecoveryAnchor {
        v: GROUP_V2_VERSION,
        salt: b64url_encode(&[0x32; 16]),
        threshold: 2,
        recovery_roots: sorted_genesis_roots(vec![
            GenesisRoot {
                device_id: rec1.id(),
                signing_pub_hash: rec1.signing_pub_hash_b64(),
                votes: 1,
            },
            GenesisRoot {
                device_id: rec2.id(),
                signing_pub_hash: rec1.signing_pub_hash_b64(),
                votes: 1,
            },
        ]),
    };
    negatives.push(json!({
        "id": "GV2-NEG-004",
        "name": "duplicate_signing_pub_hash_recovery",
        "kind": "recovery_anchor",
        "expected_error": "InvalidGroupManifest",
        "payload": dup_rec,
    }));

    // GV2-NEG-005: threshold > sum(votes)
    let mut over_thr = man_2.unsigned();
    over_thr.threshold = 4;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-005",
        "threshold_exceeds_sum_votes",
        "InvalidGroupManifest",
        None,
        serde_json::to_value(raw_sign_manifest(over_thr, &[&r1, &r2]))?,
    );

    // GV2-NEG-006: 2 * threshold <= sum(votes)
    let mut non_maj_u = man_2.unsigned();
    non_maj_u.roots =
        sorted_group_roots(vec![r1.group_root(2), r2.group_root(1), r3.group_root(1)]);
    non_maj_u.threshold = 2;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-006",
        "non_strict_majority_threshold",
        "InvalidGroupManifest",
        None,
        serde_json::to_value(raw_sign_manifest(non_maj_u, &[&r1]))?,
    );

    // GV2-NEG-007: minority weight signature
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-007",
        "minority_weight_signature",
        "GroupQuorumInsufficient",
        None,
        serde_json::to_value(raw_sign_manifest(man_2.unsigned(), &[&r1]))?,
    );

    // GV2-NEG-008: duplicate signer in manifest sigs
    let mut dup_sig = man_2.clone();
    dup_sig.sigs.push(dup_sig.sigs[0].clone());
    dup_sig.sigs.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-008",
        "duplicate_manifest_signer",
        "InvalidGroupManifest",
        None,
        serde_json::to_value(dup_sig)?,
    );

    // GV2-NEG-009: extraneous non-root sig on current-epoch manifest (R8)
    let mut ext_man_u = man_2.unsigned();
    ext_man_u.genesis = None;
    ext_man_u.root_signing_pubs = None;
    ext_man_u.seq = 2;
    ext_man_u.ts = rfc3339_utc(NOW + 5);
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-009",
        "extraneous_non_root_manifest_signer",
        "GroupUnauthorized",
        Some("man_2"),
        serde_json::to_value(raw_sign_manifest(ext_man_u, &[&r1, &r2, &spoke1]))?,
    );

    // GV2-NEG-010: extraneous non-root sig on current-epoch QuorumGrant (R8)
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-010",
        "extraneous_non_root_grant_signer",
        "GroupUnauthorized",
        "man_2",
        serde_json::to_value(raw_sign_grant(
            grant_current.unsigned(),
            &[&r1, &r2, &spoke1],
        ))?,
    );

    // GV2-NEG-011: grant.root_epoch > local_epoch
    let mut future_g = grant_current.unsigned();
    future_g.root_epoch = 2;
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-011",
        "grant_root_epoch_ahead_of_local",
        "GroupUnauthorized",
        "man_2",
        serde_json::to_value(raw_sign_grant(future_g, &[&r1, &r2]))?,
    );

    // GV2-NEG-012: prior-epoch QuorumGrant quorum-breaking cutoff
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-012",
        "prior_epoch_grant_quorum_cutoff",
        "GroupQuorumInsufficient",
        "wb_e2",
        serde_json::to_value(&grant_cutoff)?,
    );

    // GV2-NEG-013: Root mode in QuorumGrant
    let mut root_mode_g = grant_current.unsigned();
    root_mode_g.mode = GroupMemberMode::Root;
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-013",
        "quorum_grant_root_mode_denied",
        "GroupModeDenied",
        "man_2",
        serde_json::to_value(raw_sign_grant(root_mode_g, &[&r1, &r2]))?,
    );

    // GV2-NEG-014: Mesh mode in QuorumGrant
    let mut mesh_mode_g = grant_current.unsigned();
    mesh_mode_g.mode = GroupMemberMode::Mesh;
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-014",
        "quorum_grant_mesh_mode_denied",
        "GroupModeDenied",
        "man_2",
        serde_json::to_value(raw_sign_grant(mesh_mode_g, &[&r1, &r2]))?,
    );

    // GV2-NEG-015: skipped root_epoch (1 -> 3)
    let skip_ep_u = build_transition_unsigned(
        &man_2,
        man_2_eh,
        "cluster-2of3",
        2,
        3,
        1,
        rv_key_1,
        gen_man_2_hash,
        2,
        vec![(&r1, 1), (&r2, 1), (&r3, 1)],
        &[],
        man_2.members.clone(),
        vec![],
        None,
        None,
        NOW + 5,
        NOW + 30 * DAY,
    )?;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-015",
        "skipped_root_epoch",
        "GroupEpochMismatch",
        Some("man_2"),
        serde_json::to_value(raw_sign_manifest(skip_ep_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-016: broken prev_epoch_hash
    let mut bad_prev = ch_e2_eh;
    bad_prev[0] ^= 0xFF;
    let mut bad_chain_u = evict_e3.unsigned();
    bad_chain_u.prev_epoch_hash = Some(b64url_encode(&bad_prev));
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-016",
        "broken_prev_epoch_hash",
        "GroupEpochChainInvalid",
        Some("ch_e2"),
        serde_json::to_value(raw_sign_manifest(bad_chain_u, &[&r1, &r2, &r4]))?,
    );

    // GV2-NEG-017: recovery.signing_pubs hash mismatch
    let mut bad_rec_pubs = root_pub_map(&[&rec1, &rec2]);
    bad_rec_pubs.insert(rec1.id(), attacker.pub_b64());
    let bad_rec_u = build_transition_unsigned(
        &man_1,
        man_1_eh,
        "cluster-1of1-recovered",
        2,
        2,
        2,
        rv_key_2,
        gen_man_1_hash,
        1,
        vec![(&r2, 1)],
        &[&r2],
        vec![r2.member("r2", GroupMemberMode::Root, &man_1.group_id)],
        vec![r1.id()],
        Some(rec_commit_2),
        Some(GroupRecoveryV2Unsigned {
            anchor: rec_anchor_1.clone(),
            signing_pubs: bad_rec_pubs,
        }),
        NOW + 15,
        NOW + 30 * DAY,
    )?;
    let bad_rec_shares = vec![
        sign_recovery_share_deterministic(&bad_rec_u, &rec1.id(), &attacker.sk)?,
        sign_recovery_share_deterministic(&bad_rec_u, &rec2.id(), &rec2.sk)?,
    ];
    let bad_rec_new = vec![sign_manifest_share_deterministic(
        &bad_rec_u,
        &r2.id(),
        &r2.sk,
    )?];
    let bad_rec_man = assemble_recovery_manifest(bad_rec_u, bad_rec_shares, bad_rec_new)?;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-017",
        "recovery_signing_pubs_hash_mismatch",
        "GroupRecoveryInvalid",
        Some("man_1_with_rec"),
        serde_json::to_value(bad_rec_man)?,
    );

    // GV2-NEG-018: reused recovery_commitment
    let reuse_rec_u = build_transition_unsigned(
        &man_1,
        man_1_eh,
        "cluster-1of1-recovered",
        2,
        2,
        2,
        rv_key_2,
        gen_man_1_hash,
        1,
        vec![(&r2, 1)],
        &[&r2],
        vec![r2.member("r2", GroupMemberMode::Root, &man_1.group_id)],
        vec![r1.id()],
        Some(rec_commit_1),
        Some(GroupRecoveryV2Unsigned {
            anchor: rec_anchor_1.clone(),
            signing_pubs: root_pub_map(&[&rec1, &rec2]),
        }),
        NOW + 15,
        NOW + 30 * DAY,
    )?;
    let reuse_rec_shares = vec![
        sign_recovery_share_deterministic(&reuse_rec_u, &rec1.id(), &rec1.sk)?,
        sign_recovery_share_deterministic(&reuse_rec_u, &rec2.id(), &rec2.sk)?,
    ];
    let reuse_rec_new = vec![sign_manifest_share_deterministic(
        &reuse_rec_u,
        &r2.id(),
        &r2.sk,
    )?];
    let reuse_rec_man = assemble_recovery_manifest(reuse_rec_u, reuse_rec_shares, reuse_rec_new)?;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-018",
        "reused_recovery_commitment",
        "GroupRecoveryInvalid",
        Some("man_1_with_rec"),
        serde_json::to_value(reuse_rec_man)?,
    );

    // GV2-NEG-019: genesis_hash mismatch on QuorumGrant
    let mut bad_g_hash = gen_man_2_hash;
    bad_g_hash[0] ^= 0x01;
    let mut bad_grant_gen = grant_current.unsigned();
    bad_grant_gen.genesis_hash = b64url_encode(&bad_g_hash);
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-019",
        "grant_genesis_hash_mismatch",
        "GroupUnauthorized",
        "man_2",
        serde_json::to_value(raw_sign_grant(bad_grant_gen, &[&r1, &r2]))?,
    );

    // GV2-NEG-020: genesis_hash mismatch on QuorumRevocationList
    let mut bad_crl_u = crl_valid.unsigned();
    bad_crl_u.genesis_hash = b64url_encode(&bad_g_hash);
    let bad_crl_shares = vec![
        sign_quorum_crl_deterministic(&bad_crl_u, &r1.id(), &r1.sk)?,
        sign_quorum_crl_deterministic(&bad_crl_u, &r2.id(), &r2.sk)?,
    ];
    let bad_crl = assemble_quorum_crl(bad_crl_u, bad_crl_shares)?;
    push_crl_neg(
        &mut negatives,
        "GV2-NEG-020",
        "crl_genesis_hash_mismatch",
        "GroupUnauthorized",
        "man_2",
        serde_json::to_value(bad_crl)?,
    );

    // GV2-NEG-021: rv_seq rollback (2 -> 1)
    let mut rv_rb_u = build_transition_unsigned(
        &evict_e3,
        evict_e3_eh,
        "epoch-chain-evict",
        4,
        3,
        1,
        rv_key_3,
        ch_gen_hash,
        2,
        vec![(&r1, 1), (&r2, 1), (&r4, 1)],
        &[],
        evict_e3.members.clone(),
        evict_e3.revoked_members.clone(),
        None,
        None,
        NOW + 25,
        NOW + 30 * DAY,
    )?;
    rv_rb_u.prev_epoch_hash = None;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-021",
        "rv_seq_rollback",
        "GroupRendezvousMismatch",
        Some("evict_e3"),
        serde_json::to_value(raw_sign_manifest(rv_rb_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-022: unrotated root -> spoke demotion (rv_seq unchanged)
    let demote_root_members = vec![
        r1.member("r1", GroupMemberMode::Spoke, &ch_gid),
        r2.member("r2", GroupMemberMode::Root, &ch_gid),
        r3.member("r3", GroupMemberMode::Root, &ch_gid),
        r4.member("r4", GroupMemberMode::Root, &ch_gid),
    ];
    let demote_root_u = build_transition_unsigned(
        &ch_e2,
        ch_e2_eh,
        "epoch-chain",
        3,
        3,
        1,
        rv_key_1,
        ch_gen_hash,
        2,
        vec![(&r2, 1), (&r3, 1), (&r4, 1)],
        &[&r4],
        demote_root_members,
        vec![],
        None,
        None,
        NOW + 15,
        NOW + 30 * DAY,
    )?;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-022",
        "unrotated_root_to_spoke_demotion",
        "GroupRendezvousMismatch",
        Some("ch_e2"),
        serde_json::to_value(raw_sign_manifest(demote_root_u, &[&r1, &r2, &r4]))?,
    );

    // GV2-NEG-023: unrotated mesh -> spoke demotion (same-epoch, rv_seq unchanged)
    let mut demote_mesh_u = man_2.unsigned();
    demote_mesh_u.genesis = None;
    demote_mesh_u.root_signing_pubs = None;
    demote_mesh_u.seq = 2;
    demote_mesh_u.ts = rfc3339_utc(NOW + 5);
    for m in &mut demote_mesh_u.members {
        if m.device_id == mesh1.id() {
            m.mode = GroupMemberMode::Spoke;
        }
    }
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-023",
        "unrotated_mesh_to_spoke_demotion",
        "GroupRendezvousMismatch",
        Some("man_2"),
        serde_json::to_value(raw_sign_manifest(demote_mesh_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-024: min_wire_version 1 -> 2 with rv_seq == 0 and missing hashes
    let mut upg_u = man_4.unsigned();
    upg_u.genesis = None;
    upg_u.root_signing_pubs = None;
    upg_u.seq = 2;
    upg_u.min_wire_version = 2;
    upg_u.ts = rfc3339_utc(NOW + 5);
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-024",
        "wire_v1_to_v2_missing_rv_seq_and_hashes",
        "InvalidGroupManifest",
        Some("man_4_v1"),
        serde_json::to_value(raw_sign_manifest(upg_u, &[&r1]))?,
    );

    // GV2-NEG-025: unchanged rv_seq with changed hashes
    let mut changed_hash_u = man_2.unsigned();
    changed_hash_u.genesis = None;
    changed_hash_u.root_signing_pubs = None;
    changed_hash_u.seq = 2;
    changed_hash_u.ts = rfc3339_utc(NOW + 5);
    let (rh4, eh4) = rv_commitments(&man_2.group_id, &gen_man_2_hash, &rv_key_4)?;
    changed_hash_u.rendezvous_key_hash = Some(rh4);
    changed_hash_u.edge_bootstrap_hash = Some(eh4);
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-025",
        "unchanged_rv_seq_changed_hashes",
        "GroupRendezvousMismatch",
        Some("man_2"),
        serde_json::to_value(raw_sign_manifest(changed_hash_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-026: immutable device_id key swap
    let mut swap_u = man_2.unsigned();
    swap_u.genesis = None;
    swap_u.root_signing_pubs = None;
    swap_u.seq = 2;
    swap_u.ts = rfc3339_utc(NOW + 5);
    for m in &mut swap_u.members {
        if m.device_id == spoke1.id() {
            m.signing_pub_hash = attacker.signing_pub_hash_b64();
            m.relay_pub = b64url_encode(attacker.sk.public_key().ed25519_bytes());
        }
    }
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-026",
        "immutable_device_id_key_swap",
        "InvalidGroupManifest",
        Some("man_2"),
        serde_json::to_value(raw_sign_manifest(swap_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-027: group.admin in member.caps
    let mut admin_m_u = man_2.unsigned();
    admin_m_u.members[3]
        .caps
        .push(format!("group.admin:{}", man_2.group_id));
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-027",
        "group_admin_in_member_caps",
        "InvalidGroupCapabilityScope",
        None,
        serde_json::to_value(raw_sign_manifest(admin_m_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-028: group.admin in QuorumGrant.caps
    let mut admin_g_u = grant_current.unsigned();
    admin_g_u
        .caps
        .push(format!("group.admin:{}", man_2.group_id));
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-028",
        "group_admin_in_quorum_grant_caps",
        "InvalidGroupCapabilityScope",
        "man_2",
        serde_json::to_value(raw_sign_grant(admin_g_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-029: GroupManifestFork (same seq, different signed bytes)
    let mut fork_u = ch_e2.unsigned();
    fork_u.name = "epoch-chain-fork".to_string();
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-029",
        "same_seq_different_bytes_fork",
        "GroupManifestFork",
        Some("ch_e2"),
        serde_json::to_value(raw_sign_manifest(fork_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-030: GroupSeqRollback (seq 1 < local seq 2)
    let mut rb_u = ch_e2.unsigned();
    rb_u.seq = 1;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-030",
        "seq_rollback",
        "GroupSeqRollback",
        Some("ch_e2"),
        serde_json::to_value(raw_sign_manifest(rb_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-031: GroupEpochMismatch on CRL
    let mut crl_ep_u = crl_valid.unsigned();
    crl_ep_u.group_id = ch_e2.group_id.clone();
    crl_ep_u.genesis_hash = ch_e2.genesis_hash.clone();
    crl_ep_u.root_epoch = 1;
    let crl_ep_shares = vec![
        sign_quorum_crl_deterministic(&crl_ep_u, &r1.id(), &r1.sk)?,
        sign_quorum_crl_deterministic(&crl_ep_u, &r2.id(), &r2.sk)?,
    ];
    let crl_ep = assemble_quorum_crl(crl_ep_u, crl_ep_shares)?;
    push_crl_neg(
        &mut negatives,
        "GV2-NEG-031",
        "crl_epoch_mismatch",
        "GroupEpochMismatch",
        "ch_e2",
        serde_json::to_value(crl_ep)?,
    );

    // GV2-NEG-032: malformed GroupSyncSummary (unpaired crl_epoch without crl_seq)
    negatives.push(json!({
        "id": "GV2-NEG-032",
        "name": "sync_summary_unpaired_crl_epoch",
        "kind": "sync_summary",
        "expected_error": "InvalidGroupManifest",
        "raw_json": format!(r#"{{"v":2,"group_id":"{}","root_epoch":1,"seq":1,"crl_epoch":1}}"#, man_2.group_id),
    }));

    // GV2-NEG-033: malformed GroupSyncSummary (> 256 bytes)
    let mut oversize_sync = sync_bare_json.clone();
    oversize_sync.push_str(&" ".repeat(MAX_GROUP_SYNC_SUMMARY_LEN + 10 - oversize_sync.len()));
    assert!(oversize_sync.len() > MAX_GROUP_SYNC_SUMMARY_LEN);
    negatives.push(json!({
        "id": "GV2-NEG-033",
        "name": "sync_summary_oversize",
        "kind": "sync_summary",
        "expected_error": "GroupBundleTooLarge",
        "raw_json": oversize_sync,
    }));

    let flip_b64_byte = |encoded: &str, idx: usize| -> Result<String, Box<dyn std::error::Error>> {
        let mut raw = b64url_decode(encoded)?;
        raw[idx] ^= 0x01;
        Ok(b64url_encode(&raw))
    };

    // GV2-NEG-034: 1-byte flip in Ed25519 half of manifest sig
    let mut bad_ed = man_2.clone();
    bad_ed.sigs[0].sig = flip_b64_byte(&bad_ed.sigs[0].sig, 0)?;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-034",
        "manifest_sig_ed25519_bit_flip",
        "InvalidSignature",
        None,
        serde_json::to_value(bad_ed)?,
    );

    // GV2-NEG-035: 1-byte flip in ML-DSA-65 half of manifest sig
    let mut bad_pq = man_2.clone();
    bad_pq.sigs[0].sig = flip_b64_byte(&bad_pq.sigs[0].sig, 64)?;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-035",
        "manifest_sig_mldsa65_bit_flip",
        "InvalidSignature",
        None,
        serde_json::to_value(bad_pq)?,
    );

    // GV2-NEG-036: 1-byte flip in recovery.sigs[0]
    let mut bad_rec_sig = rec_man.clone();
    let rec_mut = bad_rec_sig.recovery.as_mut().expect("recovery section");
    rec_mut.sigs[0].sig = flip_b64_byte(&rec_mut.sigs[0].sig, 0)?;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-036",
        "recovery_sig_bit_flip",
        "InvalidSignature",
        Some("man_1_with_rec"),
        serde_json::to_value(bad_rec_sig)?,
    );

    // GV2-NEG-037: GroupWireDowngrade (min_wire_version 2 -> 1)
    let mut wd_u = man_2.unsigned();
    wd_u.genesis = None;
    wd_u.root_signing_pubs = None;
    wd_u.seq = 2;
    wd_u.min_wire_version = 1;
    wd_u.rv_seq = 0;
    wd_u.rendezvous_key_hash = None;
    wd_u.edge_bootstrap_hash = None;
    wd_u.ts = rfc3339_utc(NOW + 5);
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-037",
        "wire_version_downgrade_2_to_1",
        "GroupWireDowngrade",
        Some("man_2"),
        serde_json::to_value(raw_sign_manifest(wd_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-038: GroupMemberRevoked on QuorumGrant for revoked device r3
    let (grant_revoked, _) = build_grant(
        &evict_e3,
        &r3,
        GroupMemberMode::Observer,
        vec![format!("group.recv:{}", evict_e3.group_id)],
        [0x54; 16],
        (NOW + 20, NOW + 7 * DAY),
        &[&r1, &r2],
    )?;
    negatives.push(json!({
        "id": "GV2-NEG-038",
        "name": "quorum_grant_revoked_subject",
        "kind": "grant",
        "expected_error": "GroupMemberRevoked",
        "target_key": "evict_e3",
        "subject_device_id": r3.id(),
        "subject_static_pub_hex": hex::encode(r3.st.public_bytes()),
        "payload": grant_revoked,
    }));

    // GV2-NEG-039: CRL GroupSeqRollback
    let (crl_seq_2, _) = build_crl(
        &man_2,
        2,
        vec![attacker.id()],
        vec![b64url_encode(&[0x51; 16])],
        NOW,
        &[&r1, &r2],
    )?;
    negatives.push(json!({
        "id": "GV2-NEG-039",
        "name": "crl_seq_rollback",
        "kind": "crl",
        "expected_error": "GroupSeqRollback",
        "target_key": "man_2",
        "active_crl": crl_seq_2,
        "payload": crl_valid,
    }));

    // GV2-NEG-040: CRL GroupManifestFork
    let (crl_fork, _) = build_crl(
        &man_2,
        1,
        vec![attacker.id(), op1.id()],
        vec![b64url_encode(&[0x51; 16])],
        NOW,
        &[&r1, &r2],
    )?;
    negatives.push(json!({
        "id": "GV2-NEG-040",
        "name": "crl_same_seq_fork",
        "kind": "crl",
        "expected_error": "GroupManifestFork",
        "target_key": "man_2",
        "active_crl": crl_valid,
        "payload": crl_fork,
    }));

    // GV2-NEG-041: expired manifest tip
    let mut exp_tip_neg_u = man_2.unsigned();
    exp_tip_neg_u.ts = rfc3339_utc(NOW - 2 * DAY);
    exp_tip_neg_u.expires_at = rfc3339_utc(NOW - DAY);
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-041",
        "expired_manifest_tip",
        "InvalidGroupManifest",
        None,
        serde_json::to_value(raw_sign_manifest(exp_tip_neg_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-042: expired QuorumGrant
    let (grant_expired, _) = build_grant(
        &man_2,
        &op1,
        GroupMemberMode::Operator,
        vec![format!("group.send:{}", man_2.group_id)],
        [0x61; 16],
        (NOW - 2 * DAY, NOW - DAY),
        &[&r1, &r2],
    )?;
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-042",
        "expired_quorum_grant",
        "GroupUnauthorized",
        "man_2",
        serde_json::to_value(grant_expired)?,
    );

    // GV2-NEG-043: manifest validity exceeds max_manifest_validity_secs (90 days)
    let mut over_val_man_u = man_2.unsigned();
    over_val_man_u.ts = rfc3339_utc(NOW);
    over_val_man_u.expires_at = rfc3339_utc(NOW + MAX_MANIFEST_V2_VALIDITY_SECS + 1);
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-043",
        "manifest_validity_exceeds_max",
        "InvalidGroupManifest",
        None,
        serde_json::to_value(raw_sign_manifest(over_val_man_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-044: grant validity exceeds max_grant_validity_secs (30 days)
    let mut over_val_g_u = grant_current.unsigned();
    over_val_g_u.nonce = b64url_encode(&[0x62; 16]);
    over_val_g_u.not_before = rfc3339_utc(NOW);
    over_val_g_u.not_after = rfc3339_utc(NOW + MAX_QUORUM_GRANT_VALIDITY_SECS + 1);
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-044",
        "grant_validity_exceeds_max",
        "InvalidGroupManifest",
        "man_2",
        serde_json::to_value(raw_sign_grant(over_val_g_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-045: roots count exceeds MAX_GROUP_V2_ROOTS (10 > 9)
    let mut ten_roots_u = man_2.unsigned();
    ten_roots_u.roots = sorted_group_roots(
        [&r1, &r2, &r3, &r4, &r5, &r6, &rec1, &rec2, &rec3, &mesh1]
            .into_iter()
            .map(|d| d.group_root(1))
            .collect(),
    );
    ten_roots_u.threshold = 6;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-045",
        "manifest_roots_exceed_max",
        "InvalidGroupManifest",
        None,
        serde_json::to_value(raw_sign_manifest(ten_roots_u, &[&r1, &r2]))?,
    );

    // GV2-NEG-046: sigs count exceeds MAX_SIGS_PER_MANIFEST (19 > 18)
    let mut nineteen_sigs = man_2.clone();
    nineteen_sigs.sigs = (0..19)
        .map(|i| QuorumSignature {
            device_id: format!("dev_{i:016x}"),
            sig: man_2.sigs[0].sig.clone(),
        })
        .collect();
    nineteen_sigs.to_wire_bytes()?;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-046",
        "manifest_sigs_exceed_max",
        "InvalidGroupManifest",
        None,
        serde_json::to_value(nineteen_sigs)?,
    );

    // GV2-NEG-047: 1-byte flip in QuorumGrant sig
    let mut bad_grant_sig = grant_current.clone();
    bad_grant_sig.sigs[0].sig = flip_b64_byte(&bad_grant_sig.sigs[0].sig, 0)?;
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-047",
        "grant_sig_bit_flip",
        "InvalidSignature",
        "man_2",
        serde_json::to_value(bad_grant_sig)?,
    );

    // GV2-NEG-048: 1-byte flip in QuorumRevocationList sig
    let mut bad_crl_sig = crl_valid.clone();
    bad_crl_sig.sigs[0].sig = flip_b64_byte(&bad_crl_sig.sigs[0].sig, 0)?;
    push_crl_neg(
        &mut negatives,
        "GV2-NEG-048",
        "crl_sig_bit_flip",
        "InvalidSignature",
        "man_2",
        serde_json::to_value(bad_crl_sig)?,
    );

    // GV2-NEG-049: v: 1 manifest with prior v2 context (R1 GroupVersionDowngrade)
    let mut v1_downgrade = man_2.clone();
    v1_downgrade.v = 1;
    push_manifest_neg(
        &mut negatives,
        "GV2-NEG-049",
        "v1_manifest_with_prior_v2_context",
        "GroupVersionDowngrade",
        Some("man_2"),
        serde_json::to_value(v1_downgrade)?,
    );

    // GV2-NEG-050: current-epoch 1-of-3 grant sub-quorum (1 valid sig, threshold 2)
    let (grant_subquorum, _) = build_grant(
        &man_2,
        &op1,
        GroupMemberMode::Operator,
        vec![format!("group.send:{}", man_2.group_id)],
        [0x63; 16],
        (NOW, NOW + 7 * DAY),
        &[&r1],
    )?;
    push_grant_neg(
        &mut negatives,
        "GV2-NEG-050",
        "grant_current_epoch_subquorum_1_of_3",
        "GroupQuorumInsufficient",
        "man_2",
        serde_json::to_value(grant_subquorum)?,
    );

    assert_eq!(negatives.len(), 50);

    let doc = json!({
        "now_unix": NOW,
        "domains": {
            "genesis_hex": hex::encode(b"tendril-group-v2-genesis\0"),
            "manifest_hex": hex::encode(b"tendril-group-v2\0"),
            "recovery_commitment_hex": hex::encode(b"tendril-group-v2-recovery\0"),
            "recovery_exec_hex": hex::encode(b"tendril-group-v2-recovery-exec\0"),
            "grant_hex": hex::encode(b"tendril-grant-v2\0"),
            "crl_hex": hex::encode(b"tendril-crl-v2\0"),
            "rv_key_hash_hex": hex::encode(RV_KEY_HASH_DOMAIN),
            "edge_bootstrap_hash_hex": hex::encode(EDGE_BOOTSTRAP_HASH_DOMAIN),
            "edge_bootstrap_info_hex": hex::encode(EDGE_BOOTSTRAP_INFO_PREFIX),
            "edge_mailbox_info_hex": hex::encode(GROUP_EDGE_MAILBOX_INFO_PREFIX),
        },
        "limits": {
            "max_roots": MAX_GROUP_V2_ROOTS,
            "max_root_weight": MAX_ROOT_WEIGHT,
            "max_sigs_per_manifest": MAX_SIGS_PER_MANIFEST,
            "max_members": MAX_GROUP_V2_MEMBERS,
            "max_revoked": MAX_GROUP_V2_REVOKED,
            "max_manifest_len": MAX_GROUP_V2_MANIFEST_LEN,
            "max_quorum_grant_len": MAX_QUORUM_GRANT_LEN,
            "max_quorum_crl_len": MAX_QUORUM_CRL_LEN,
            "max_sync_summary_len": MAX_GROUP_SYNC_SUMMARY_LEN,
            "max_bundle_len": MAX_GROUP_V2_BUNDLE_LEN,
            "max_bundle_chunk_payload": MAX_BUNDLE_CHUNK_PAYLOAD,
            "max_bundle_chunks": MAX_BUNDLE_CHUNKS,
            "min_non_final_chunk_len": MIN_NON_FINAL_CHUNK_LEN,
            "max_inflight_bundles": MAX_INFLIGHT_BUNDLES_PER_SESSION,
            "max_epoch_batch_len": MAX_EPOCH_BATCH_LEN,
            "max_pending_catchups": MAX_PENDING_CATCHUPS,
            "max_catchup_epochs": MAX_CATCHUP_EPOCHS,
            "max_seq": MAX_GROUP_V2_SEQ,
            "max_seq_jump": MAX_GROUP_V2_SEQ_JUMP,
            "max_manifest_validity_secs": MAX_MANIFEST_V2_VALIDITY_SECS,
            "max_grant_validity_secs": MAX_QUORUM_GRANT_VALIDITY_SECS,
            "max_crl_devices": MAX_QUORUM_CRL_DEVICES,
            "max_crl_nonces": MAX_QUORUM_CRL_NONCES,
            "max_edge_peers_total": MAX_EDGE_PEERS_TOTAL,
            "frame_0f_len": GROUP_EDGE_BOOTSTRAP_FRAME_LEN,
        },
        "keys": keys,
        "genesis": genesis_vectors,
        "manifests": manifests,
        "epoch_chains": {
            "progressive_chain": {
                "id": "GV2-EPOCH-001",
                "label": "1of1_to_2of3_to_3of5",
                "genesis_hash_hex": hex::encode(ch_gen_hash),
                "epochs": [
                    manifest_entry("GV2-EPOCH-001a", "e1_1of1", &ch_e1)?,
                    manifest_entry("GV2-EPOCH-001b", "e2_2of3", &ch_e2)?,
                    manifest_entry("GV2-EPOCH-001c", "e3_3of5", &ch_e3)?,
                ],
            },
            "eviction_replacement": {
                "id": "GV2-EPOCH-002",
                "label": "evict_r3_add_r4_rotate_rv_seq",
                "prior_key": "ch_e2",
                "manifest": manifest_entry("GV2-EPOCH-002a", "e3_evict_r3_add_r4", &evict_e3)?,
            },
            "expired_intermediate_catchup": {
                "id": "GV2-EPOCH-003",
                "label": "expired_intermediate_staged_live_tip_committed",
                "genesis_hash_hex": hex::encode(exp_gen_hash),
                "intermediate_batch": exp_batch_intermediate,
                "final_batch": exp_batch_final,
                "expected_tip_signed_bytes_hex": hex::encode(manifest_v2_signed_bytes(&exp_tip.unsigned())?),
            },
            "seq_jump_tip": {
                "id": "GV2-EPOCH-004",
                "label": "tip_skips_gt_65536_seq",
                "prior_key": "man_1_with_rec",
                "batch": skip_batch,
                "expected_tip_signed_bytes_hex": hex::encode(manifest_v2_signed_bytes(&skip_tip.unsigned())?),
            },
            "checkpoint_onboarding": {
                "id": "GV2-EPOCH-005",
                "label": "checkpoint_epoch3_with_checkpoint_signing_pubs_to_tip_e4",
                "genesis_hash_hex": hex::encode(ch_gen_hash),
                "checkpoint_root_epoch": 3,
                "checkpoint_epoch_opening_hash_hex": hex::encode(ch_e3_eh),
                "batch": cp_batch,
                "expected_tip_signed_bytes_hex": hex::encode(manifest_v2_signed_bytes(&ch_e4.unsigned())?),
            },
            "overlap_preconditions": overlap_vectors,
        },
        "recovery": {
            "anchor": {
                "id": "GV2-REC-001",
                "anchor": rec_anchor_1,
                "jcs": rec_anchor_1_jcs,
                "recovery_commitment_hex": hex::encode(rec_commit_1),
                "recovery_commitment_b64url": b64url_encode(&rec_commit_1),
            },
            "transition": {
                "id": "GV2-REC-002",
                "prior_key": "man_1_with_rec",
                "manifest": rec_man,
                "manifest_signed_bytes_hex": hex::encode(&rec_man_signed),
                "recovery_signed_bytes_hex": hex::encode(&rec_exec_signed),
                "new_recovery_commitment_hex": hex::encode(rec_commit_2),
                "new_recovery_anchor": rec_anchor_2,
            },
        },
        "grants": [
            {
                "id": "GV2-GRANT-001",
                "label": "current_epoch_operator",
                "target_key": "man_2",
                "subject_key_ref": "op1",
                "grant": grant_current,
                "signed_bytes_hex": hex::encode(&grant_current_signed),
            },
            {
                "id": "GV2-GRANT-002",
                "label": "prior_epoch_surviving_quorum",
                "target_key": "wb_e2",
                "subject_key_ref": "op1",
                "grant": grant_surviving,
                "signed_bytes_hex": hex::encode(&grant_surviving_signed),
            },
            {
                "id": "GV2-GRANT-003",
                "label": "weighted_e1_valid_before_cutoff",
                "target_key": "man_3",
                "subject_key_ref": "op1",
                "grant": grant_cutoff,
                "signed_bytes_hex": hex::encode(&grant_cutoff_signed),
            },
        ],
        "crl": {
            "id": "GV2-CRL-001",
            "label": "valid_crl_v2",
            "target_key": "man_2",
            "crl": crl_valid,
            "signed_bytes_hex": hex::encode(&crl_valid_signed),
        },
        "sync_summary": {
            "id": "GV2-SYNC-001",
            "bare_json": sync_bare_json,
            "with_crl_json": sync_crl_json,
        },
        "kdf": kdf_vectors,
        "contexts": contexts,
        "negatives": negatives,
    });

    // Sanity check SHA-256 of genesis_hash[..8] matches group_id on GV2-MAN-001
    assert_eq!(
        man_1.group_id,
        format!("grp_{}", hex::encode(&gen_man_1_hash[..8]))
    );

    let mut text = serde_json::to_string_pretty(&doc)?;
    text.push('\n');
    fs::write(dir.join("groups_v2.json"), text)?;
    Ok(())
}
