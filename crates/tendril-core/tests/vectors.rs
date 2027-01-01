//! Verifies all canonical v1 and groups-v2 vectors under `spec/vectors/*.json` and negative cases.

use std::fs;
use std::path::PathBuf;

use serde::Deserialize;

use tendril_core::MAX_FRAME_LEN;
use tendril_core::crypto::{
    HYBRID_SIG_LEN, HybridSigningPublicKey, SigningKeypair, argon2id_pairing_key, b64url_decode,
    b64url_decode_array, b64url_encode, compute_code_mac, device_id, fingerprint_device,
    fingerprint_host, normalize_code, pairing_sas, verify_code_mac, x25519_public_from_scalar,
};
use tendril_core::error::CoreError;
use tendril_core::grants::{
    Capability, Grant, GrantUnsigned, RevocationList, canonical_json, crl_signed_bytes,
    grant_allows, grant_signed_bytes, sign_grant, verify_crl_signature, verify_delegation_subset,
    verify_grant_signature, verify_grant_with_chain,
};
use tendril_core::identity::{
    RotationRecord, detect_rotation_fork, rotation_new_signed_bytes, rotation_signed_bytes,
    sign_rotation, verify_host_key_proof, verify_rotation_chain, verify_rotation_record,
};
use tendril_core::meeting::{
    MAX_MEETING_CODE_TTL_SECS, MEETING_ED25519_INFO, MEETING_EPOCH_SECS, MEETING_PREAMBLE,
    MEETING_SALT_DOMAIN, MEETING_SKEW_COVER_SECS, MeetingCode, MeetingRelayHost,
    derive_meeting_mailbox, meeting_close_at, meeting_dial_plan, meeting_key_for_vectors,
    meeting_mailbox_pub_for_host, meeting_mailbox_pub_for_url, meeting_registration_epochs,
    meeting_salt, meeting_ticket_window, mint_meeting_ticket,
};
use tendril_core::noise::{NoiseHfsHandshakeBuilder, NoiseHfsSeeds};
use tendril_core::pairing::{
    ENROLL_PROOF_DOMAIN, EnrollmentPolicy, EnrollmentRouteReject, PAIR_KEY_PROOF_DOMAIN,
    enroll_proof_bytes, pair_key_proof_bytes, sign_enroll_proof_deterministic,
    sign_pair_key_proof_deterministic, verify_enroll_proof, verify_enrollment_route_set,
    verify_enrollment_token, verify_pair_key_proof,
};
use tendril_core::relay_auth::{
    RelayAuthProof, RelayAuthRole, RelayTicket, compute_relay_auth_hmac,
    compute_relay_auth_hmac_b64, relay_auth_hmac_input, relay_ticket_jcs,
    relay_ticket_signed_bytes, verify_relay_auth_hmac, verify_relay_ticket,
};
use tendril_core::roster::Roster;
use tendril_core::routes::RouteSet;
use tendril_core::share::{
    MAX_ACTIVE_SHARES, MAX_SHARE_URI_LEN, MAX_SHARE_URI_WRAPPER_LEN, SHARE_CLAIM_INFO,
    SHARE_CLAIM_MAC_DOMAIN, SHARE_KEY_PROOF_DOMAIN, SHARE_P2P_INFO, SHARE_RELAY_INFO,
    SHARE_ROUTES_DOMAIN, SHARE_RV_INFO, ShareClaim, ShareUri, ShareUriAudience,
    derive_share_claim_key, derive_share_p2p_seed, derive_share_relay_keypair,
    derive_share_rendezvous_key, parse_share_id, share_claim_mac, share_claim_mac_input,
    share_key_proof_bytes, share_route_statement_input, sign_share_key_proof_deterministic,
    verify_share_claim_mac, verify_share_key_proof,
};
use tendril_core::stream::{
    ByteStream, ByteStreamConfig, DEFAULT_STREAM_WINDOW, MAX_STREAM_CHUNK, MAX_STREAM_WINDOW,
    MIN_STREAM_WINDOW, ReadOutcome, ResetCode, StreamError, StreamFrame,
};
use tendril_core::v2::{
    P2P_V2_ED25519_INFO, PAKE_ARGON2_MEMORY_KIB, PAKE_ARGON2_PARALLELISM, PAKE_ARGON2_TIME,
    PaddingPolicy, PakeArgon2Params, V2_MSG2_ENVELOPE_LEN, V2_PAKE_SALT_LEN, V2InnerFrame,
    canonical_relay_host, compute_pake_init_mac, compute_pake_msg1_mac, compute_pake_resp_mac,
    compute_rendezvous_mac, decode_v2_inner_frame, derive_epoch_mailbox, derive_epoch_p2p_identity,
    derive_epoch_p2p_window, derive_pake_keys, derive_pake_master, encode_dummy_cover_frame,
    epoch_for_unix, pad_inner_frame, pad_msg3_payload, pad_pake_msg3_payload, pad_v2_pair_response,
    pake_msg2_bucket_for_hello_len, pake_noise_prologue, seal_pake_host_hello,
    seal_v2_hello_envelope, sign_v2_relay_accept, sign_v2_relay_dial, sign_v2_relay_register,
    unpad_inner_frame, unpad_msg3_payload, unpad_pake_msg3_payload, unpad_v2_pair_response,
    unseal_pake_host_hello, unseal_v2_hello_envelope, v2_relay_accept_signed_bytes,
    v2_relay_dial_signed_bytes, v2_relay_register_signed_bytes, verify_rendezvous_mac,
    verify_v2_relay_accept, verify_v2_relay_dial, verify_v2_relay_register,
};
use tendril_core::wire::{
    HostHello, InnerFrameType, Intent, NOISE_PATTERN, PREAMBLE_FLAG_NONE, PairClaim, PairResponse,
    Preamble, RouteSetField, WIRE_VERSION_V2, decode_frame, decode_inner_frame, encode_frame,
};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

fn decode_hex_array<const N: usize>(s: &str) -> [u8; N] {
    let bytes = hex::decode(s).expect("valid hex");
    bytes.try_into().expect("exact length")
}

fn decode_hybrid_pub(s: &str) -> HybridSigningPublicKey {
    let bytes = hex::decode(s).expect("valid hex");
    HybridSigningPublicKey::from_bytes(&bytes).expect("valid hybrid signing public key")
}

fn init_hfs_seeds(ephem_hex: &str, keygen_seed_hex: &str) -> NoiseHfsSeeds {
    let keygen = decode_hex_array::<64>(keygen_seed_hex);
    NoiseHfsSeeds {
        x25519: decode_hex_array::<32>(ephem_hex),
        mlkem_d: keygen[..32].try_into().unwrap(),
        mlkem_z: keygen[32..].try_into().unwrap(),
        mlkem_m: [0u8; 32],
    }
}

fn resp_hfs_seeds(ephem_hex: &str, encaps_seed_hex: &str) -> NoiseHfsSeeds {
    NoiseHfsSeeds {
        x25519: decode_hex_array::<32>(ephem_hex),
        mlkem_d: [0u8; 32],
        mlkem_z: [0u8; 32],
        mlkem_m: decode_hex_array::<32>(encaps_seed_hex),
    }
}

#[derive(Deserialize)]
struct FingerprintsVector {
    host_static_scalar_hex: String,
    host_static_pub_hex: String,
    host_device_id: String,
    host_fingerprint: String,
    device_static_scalar_hex: String,
    device_static_pub_hex: String,
    device_id: String,
    device_fingerprint: String,
    raw_pubkey_hex: String,
    raw_host_fingerprint: String,
    raw_device_fingerprint: String,
    raw_device_id: String,
    handshake_hash_hex: String,
    pairing_sas: String,
}

#[derive(Deserialize)]
struct PairingMacCase {
    code: String,
    code_normalized: String,
    kdf_hex: String,
    code_mac_hex: String,
    code_mac_b64url: String,
}

#[derive(Deserialize)]
struct PairingMacVector {
    handshake_hash_hex: String,
    salt_hex: String,
    remote_3group: PairingMacCase,
    lan_2group: PairingMacCase,
    key_proof: PairKeyProofCase,
}

#[derive(Deserialize)]
struct PairKeyProofCase {
    domain_hex: String,
    initiator_static_scalar_hex: String,
    initiator_static_pub_hex: String,
    initiator_signing_seed_hex: String,
    initiator_signing_mldsa_seed_hex: String,
    initiator_signing_pub_hex: String,
    key_proof_bytes_hex: String,
    enroll_proof_b64url: String,
    pair_claim_json: String,
}

#[derive(Deserialize)]
struct RotationStep {
    signed_bytes_hex: String,
    new_signed_bytes_hex: String,
    record: RotationRecord,
}

#[derive(Deserialize)]
struct RotationVector {
    pinned_signing_pub_hex: String,
    pinned_static_pub_hex: String,
    step2_signing_seed_hex: String,
    step2_signing_mldsa_seed_hex: String,
    step2_static_scalar_hex: String,
    chain: Vec<RotationStep>,
    fork_record: RotationStep,
}

#[derive(Deserialize)]
struct GrantsVector {
    root_issuer_id: String,
    root_signing_pub_hex: String,
    delegate_id: String,
    delegate_signing_pub_hex: String,
    leaf_id: String,
    root_unsorted_json: String,
    root_jcs_json: String,
    root_signed_bytes_hex: String,
    root_grant: Grant,
    delegated_valid: Grant,
    delegated_widened: Grant,
    crl_jcs_json: String,
    crl_signed_bytes_hex: String,
    revocation_list: RevocationList,
}

#[derive(Deserialize)]
struct PairTranscriptVector {
    preamble_hex: String,
    initiator_static_scalar_hex: String,
    initiator_static_pub_hex: String,
    initiator_ephem_scalar_hex: String,
    initiator_mlkem768_keygen_seed_hex: String,
    responder_static_scalar_hex: String,
    responder_static_pub_hex: String,
    responder_ephem_scalar_hex: String,
    responder_mlkem768_encaps_seed_hex: String,
    host_hello_json: String,
    msg1_frame_hex: String,
    msg2_frame_hex: String,
    post_msg2_handshake_hash_hex: String,
    pairing_code: String,
    pairing_sas: String,
    code_mac_b64url: String,
    pair_claim_json: String,
    msg3_frame_hex: String,
    final_handshake_hash_hex: String,
    pair_response_json: String,
    pair_response_frame_hex: String,
}

#[derive(Deserialize)]
struct SessionTranscriptVector {
    preamble_hex: String,
    initiator_static_scalar_hex: String,
    initiator_ephem_scalar_hex: String,
    initiator_mlkem768_keygen_seed_hex: String,
    responder_static_scalar_hex: String,
    responder_ephem_scalar_hex: String,
    responder_mlkem768_encaps_seed_hex: String,
    host_hello_json: String,
    msg1_frame_hex: String,
    msg2_frame_hex: String,
    post_msg2_handshake_hash_hex: String,
    session_hello_json: String,
    msg3_frame_hex: String,
    final_handshake_hash_hex: String,
    data_inner_hex: String,
    data_frame_hex: String,
    rekey_inner_hex: String,
    rekey_frame_hex: String,
    post_rekey_data_inner_hex: String,
    post_rekey_data_frame_hex: String,
}

#[derive(Deserialize)]
struct HandshakeVector {
    noise_pattern: String,
    pair_transcript: PairTranscriptVector,
    session_transcript: SessionTranscriptVector,
}

#[test]
fn fingerprints_vector_matches() {
    let raw = fs::read_to_string(vectors_dir().join("fingerprints.json")).unwrap();
    let v: FingerprintsVector = serde_json::from_str(&raw).unwrap();

    let host_scalar: [u8; 32] = decode_hex_array(&v.host_static_scalar_hex);
    let host_pub = x25519_public_from_scalar(&host_scalar);
    assert_eq!(hex::encode(host_pub), v.host_static_pub_hex);
    assert_eq!(device_id(&host_pub), v.host_device_id);
    assert_eq!(fingerprint_host(&host_pub), v.host_fingerprint);

    let dev_scalar: [u8; 32] = decode_hex_array(&v.device_static_scalar_hex);
    let dev_pub = x25519_public_from_scalar(&dev_scalar);
    assert_eq!(hex::encode(dev_pub), v.device_static_pub_hex);
    assert_eq!(device_id(&dev_pub), v.device_id);
    assert_eq!(fingerprint_device(&dev_pub), v.device_fingerprint);

    let raw_pub: [u8; 32] = decode_hex_array(&v.raw_pubkey_hex);
    assert_eq!(fingerprint_host(&raw_pub), v.raw_host_fingerprint);
    assert_eq!(fingerprint_device(&raw_pub), v.raw_device_fingerprint);
    assert_eq!(device_id(&raw_pub), v.raw_device_id);

    let h: [u8; 32] = decode_hex_array(&v.handshake_hash_hex);
    assert_eq!(pairing_sas(&h), v.pairing_sas);

    assert_eq!(
        b64url_decode_array::<32>(&b64url_encode(&[0u8; 31])),
        Err(CoreError::InvalidLength {
            expected: 32,
            actual: 31
        })
    );
}

#[test]
fn pairing_mac_vectors_match() {
    let raw = fs::read_to_string(vectors_dir().join("pairing_mac.json")).unwrap();
    let v: PairingMacVector = serde_json::from_str(&raw).unwrap();
    let h: [u8; 32] = decode_hex_array(&v.handshake_hash_hex);
    assert_eq!(hex::encode(&h[..16]), v.salt_hex);

    for case in [&v.remote_3group, &v.lan_2group] {
        assert_eq!(normalize_code(&case.code), case.code_normalized);
        let kdf = argon2id_pairing_key(&case.code, &h).unwrap();
        assert_eq!(hex::encode(*kdf), case.kdf_hex);
        let mac = compute_code_mac(&case.code, &h).unwrap();
        assert_eq!(hex::encode(mac), case.code_mac_hex);
        let decoded: [u8; 32] = b64url_decode_array(&case.code_mac_b64url).unwrap();
        assert!(verify_code_mac(&case.code, &h, &decoded).unwrap());
        assert!(!verify_code_mac("TND-WRONG-CODE", &h, &decoded).unwrap());
    }

    let kp = &v.key_proof;
    assert_eq!(hex::encode(PAIR_KEY_PROOF_DOMAIN), kp.domain_hex);
    let static_pub = x25519_public_from_scalar(&decode_hex_array(&kp.initiator_static_scalar_hex));
    assert_eq!(hex::encode(static_pub), kp.initiator_static_pub_hex);
    let key = SigningKeypair::from_seeds(
        decode_hex_array(&kp.initiator_signing_seed_hex),
        decode_hex_array(&kp.initiator_signing_mldsa_seed_hex),
    );
    assert_eq!(
        key.public_key(),
        &decode_hybrid_pub(&kp.initiator_signing_pub_hex)
    );
    assert_eq!(
        hex::encode(pair_key_proof_bytes(&h, &static_pub)),
        kp.key_proof_bytes_hex
    );
    let sig = sign_pair_key_proof_deterministic(&key, &h, &static_pub).unwrap();
    assert_eq!(b64url_encode(&sig), kp.enroll_proof_b64url);
    verify_pair_key_proof(key.public_key(), &h, &static_pub, &sig).unwrap();
    let mut other_h = h;
    other_h[0] ^= 1;
    assert!(verify_pair_key_proof(key.public_key(), &other_h, &static_pub, &sig).is_err());

    let claim: PairClaim = serde_json::from_str(&kp.pair_claim_json).unwrap();
    assert_eq!(
        claim.code_mac.as_deref(),
        Some(v.remote_3group.code_mac_b64url.as_str())
    );
    assert_eq!(claim.enrollment_token, None);
    assert_eq!(
        claim.signing_pub.as_deref(),
        Some(key.public_key().to_b64url().as_str())
    );
    assert_eq!(
        claim.enroll_proof.as_deref(),
        Some(kp.enroll_proof_b64url.as_str())
    );
}

#[test]
fn rotation_chain_and_fork_detection_match() {
    let raw = fs::read_to_string(vectors_dir().join("rotation.json")).unwrap();
    let v: RotationVector = serde_json::from_str(&raw).unwrap();

    for step in &v.chain {
        let verified = verify_rotation_record(&step.record).unwrap();
        let bytes = rotation_signed_bytes(
            verified.seq,
            &verified.prev_signing_pub,
            &verified.new_signing_pub,
            &verified.new_static_pub,
            verified.ts_unix,
        );
        assert_eq!(hex::encode(bytes), step.signed_bytes_hex);
        let new_bytes = rotation_new_signed_bytes(
            verified.seq,
            &verified.prev_signing_pub,
            &verified.new_signing_pub,
            &verified.new_static_pub,
            verified.ts_unix,
        );
        assert_eq!(hex::encode(new_bytes), step.new_signed_bytes_hex);

        // Replaying prev-key sig into new_sig must fail domain/key verification.
        let mut replayed = step.record.clone();
        replayed.new_sig = replayed.sig.clone();
        assert_eq!(
            verify_rotation_record(&replayed),
            Err(CoreError::InvalidSignature)
        );
    }

    let pinned_signing = decode_hybrid_pub(&v.pinned_signing_pub_hex);
    let pinned_static: [u8; 32] = decode_hex_array(&v.pinned_static_pub_hex);
    let step2_signing_kp = SigningKeypair::from_seeds(
        decode_hex_array::<32>(&v.step2_signing_seed_hex),
        decode_hex_array::<32>(&v.step2_signing_mldsa_seed_hex),
    );
    let step2_signing_pub = step2_signing_kp.public_key().clone();
    let step2_static_pub = x25519_public_from_scalar(&decode_hex_array(&v.step2_static_scalar_hex));

    let records: Vec<RotationRecord> = v.chain.iter().map(|s| s.record.clone()).collect();
    let seq = verify_rotation_chain(
        &pinned_signing,
        &pinned_static,
        0,
        &records,
        &step2_static_pub,
        &step2_signing_pub,
    )
    .unwrap();
    assert_eq!(seq, 2);

    // Fork at seq 2 must be detected immediately by both helpers.
    let fork_verified = verify_rotation_record(&v.fork_record.record).unwrap();
    assert_eq!(
        hex::encode(rotation_new_signed_bytes(
            fork_verified.seq,
            &fork_verified.prev_signing_pub,
            &fork_verified.new_signing_pub,
            &fork_verified.new_static_pub,
            fork_verified.ts_unix,
        )),
        v.fork_record.new_signed_bytes_hex
    );
    let mut forked = records.clone();
    forked.push(v.fork_record.record);
    assert_eq!(
        detect_rotation_fork(&forked),
        Err(CoreError::RotationForkDetected { seq: 2 })
    );
    assert_eq!(
        verify_rotation_chain(
            &pinned_signing,
            &pinned_static,
            0,
            &forked,
            &step2_static_pub,
            &step2_signing_pub,
        ),
        Err(CoreError::RotationForkDetected { seq: 2 })
    );

    // Unanchored colliding seq signed by an unrelated key must fail without fork revocation.
    let rogue_sk = SigningKeypair::from_seed([0xAB; 32]);
    let rogue_rec = sign_rotation(
        2,
        &rogue_sk,
        &step2_signing_kp,
        &step2_static_pub,
        1_795_219_300,
    )
    .unwrap();
    let mut with_unanchored = records;
    with_unanchored.push(rogue_rec);
    let unanchored_res = verify_rotation_chain(
        &pinned_signing,
        &pinned_static,
        0,
        &with_unanchored,
        &step2_static_pub,
        &step2_signing_pub,
    );
    assert!(!matches!(
        unanchored_res,
        Err(CoreError::RotationForkDetected { .. })
    ));
    assert!(unanchored_res.is_err());
}

#[test]
fn grants_and_crl_vectors_match() {
    let raw = fs::read_to_string(vectors_dir().join("grants.json")).unwrap();
    let v: GrantsVector = serde_json::from_str(&raw).unwrap();

    let unsorted: GrantUnsigned = serde_json::from_str(&v.root_unsorted_json).unwrap();
    let jcs = canonical_json(&unsorted).unwrap();
    assert_eq!(jcs, v.root_jcs_json);
    assert_eq!(
        hex::encode(grant_signed_bytes(&unsorted).unwrap()),
        v.root_signed_bytes_hex
    );

    let root_pub = decode_hybrid_pub(&v.root_signing_pub_hex);
    let del_pub = decode_hybrid_pub(&v.delegate_signing_pub_hex);
    verify_grant_signature(&v.root_grant, &root_pub).unwrap();
    verify_grant_signature(&v.delegated_valid, &del_pub).unwrap();
    verify_delegation_subset(&v.delegated_valid, &v.root_grant).unwrap();

    // Valid delegated grant passes chain evaluation at 2026-11-25T00:00:00Z (1795564800)
    verify_crl_signature(&v.revocation_list, &root_pub).unwrap();
    assert_eq!(
        canonical_json(&v.revocation_list.unsigned()).unwrap(),
        v.crl_jcs_json
    );
    assert_eq!(
        hex::encode(crl_signed_bytes(&v.revocation_list.unsigned()).unwrap()),
        v.crl_signed_bytes_hex
    );

    let lookup = |issuer: &str| -> Option<HybridSigningPublicKey> {
        if issuer == v.root_issuer_id {
            Some(root_pub.clone())
        } else if issuer == v.delegate_id {
            Some(del_pub.clone())
        } else {
            None
        }
    };

    verify_grant_with_chain(
        &v.delegated_valid,
        &v.leaf_id,
        &v.root_issuer_id,
        1_795_564_800,
        Some(&v.revocation_list),
        lookup,
    )
    .unwrap();

    assert!(
        grant_allows(
            &v.delegated_valid,
            &Capability::parse("fs.read:/photos/2026/a.jpg").unwrap()
        )
        .unwrap()
    );
    assert!(
        !grant_allows(
            &v.delegated_valid,
            &Capability::parse("fs.read:/photos/2025/a.jpg").unwrap()
        )
        .unwrap()
    );
    assert!(
        !grant_allows(
            &v.delegated_valid,
            &Capability::parse("fs.write:/photos/2026/a.jpg").unwrap()
        )
        .unwrap()
    );

    // Widened child grant must fail both subset check and chain evaluation.
    assert!(matches!(
        verify_delegation_subset(&v.delegated_widened, &v.root_grant),
        Err(CoreError::DelegationDenied(_))
    ));
    assert!(matches!(
        verify_grant_with_chain(
            &v.delegated_widened,
            &v.leaf_id,
            &v.root_issuer_id,
            1_795_564_800,
            Some(&v.revocation_list),
            lookup
        ),
        Err(CoreError::DelegationDenied(_))
    ));

    // Active non-root peer cannot self-sign a forged root grant.
    let rogue_sk = SigningKeypair::from_seed([0xEE; 32]);
    let rogue_pub = rogue_sk.public_key().clone();
    let rogue_id = "dev_eeeeeeeeeeeeeeee";
    let rogue_grant = sign_grant(
        GrantUnsigned {
            v: 1,
            issuer: rogue_id.to_string(),
            subject: rogue_id.to_string(),
            caps: vec!["fs.read:/photos/*".to_string()],
            not_before: "2026-11-20T00:00:00Z".to_string(),
            not_after: "2026-12-20T00:00:00Z".to_string(),
            nonce: "rogue_nonce_0000000001".to_string(),
            delegated_from: vec![],
            uses: None,
            machine: None,
        },
        &rogue_sk,
    )
    .unwrap();
    let lookup_with_rogue = |issuer: &str| -> Option<HybridSigningPublicKey> {
        if issuer == rogue_id {
            Some(rogue_pub.clone())
        } else {
            lookup(issuer)
        }
    };
    assert!(matches!(
        verify_grant_with_chain(
            &rogue_grant,
            rogue_id,
            &v.root_issuer_id,
            1_795_564_800,
            Some(&v.revocation_list),
            lookup_with_rogue,
        ),
        Err(CoreError::GrantDenied(_))
    ));
}

#[test]
fn handshake_transcript_vectors_match() {
    let raw = fs::read_to_string(vectors_dir().join("handshake.json")).unwrap();
    let v: HandshakeVector = serde_json::from_str(&raw).unwrap();
    assert_eq!(v.noise_pattern, NOISE_PATTERN);

    let mut buf = vec![0u8; MAX_FRAME_LEN];
    let mut pt = vec![0u8; MAX_FRAME_LEN];

    // Pair transcript
    let p = &v.pair_transcript;
    let preamble = hex::decode(&p.preamble_hex).unwrap();
    assert_eq!(
        Preamble::decode(&preamble).unwrap(),
        Preamble::v1(Intent::Pair)
    );

    let init_s = decode_hex_array::<32>(&p.initiator_static_scalar_hex);
    let resp_s = decode_hex_array::<32>(&p.responder_static_scalar_hex);

    let mut init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&init_s)
        .prologue(&preamble)
        .fixed_hfs_seeds_for_testing_only(init_hfs_seeds(
            &p.initiator_ephem_scalar_hex,
            &p.initiator_mlkem768_keygen_seed_hex,
        ))
        .build_initiator()
        .unwrap();
    let mut resp = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&resp_s)
        .prologue(&preamble)
        .fixed_hfs_seeds_for_testing_only(resp_hfs_seeds(
            &p.responder_ephem_scalar_hex,
            &p.responder_mlkem768_encaps_seed_hex,
        ))
        .build_responder()
        .unwrap();

    let n1 = init.write_message(&[], &mut buf).unwrap();
    let f1 = encode_frame(&buf[..n1]).unwrap();
    assert_eq!(hex::encode(&f1), p.msg1_frame_hex);
    let (b1, _) = decode_frame(&f1).unwrap();
    resp.read_message(b1, &mut pt).unwrap();

    let n2 = resp
        .write_message(p.host_hello_json.as_bytes(), &mut buf)
        .unwrap();
    let f2 = encode_frame(&buf[..n2]).unwrap();
    assert_eq!(hex::encode(&f2), p.msg2_frame_hex);
    let (b2, _) = decode_frame(&f2).unwrap();
    let (pt2, p_h_pre) = init.read_msg2_with_pre_payload_hash(b2).unwrap();
    assert_eq!(&*pt2, p.host_hello_json.as_bytes());
    let p_resp_static = *init.get_remote_static().unwrap();
    assert_eq!(hex::encode(p_resp_static), p.responder_static_pub_hex);
    let p_host_hello: HostHello = serde_json::from_slice(&pt2).unwrap();
    let p_host_signing = HybridSigningPublicKey::from_b64url(&p_host_hello.signing_pub).unwrap();
    let p_key_proof = b64url_decode(&p_host_hello.key_proof).unwrap();
    verify_host_key_proof(&p_host_signing, &p_h_pre, &p_resp_static, &p_key_proof).unwrap();
    let mut p_wrong_h = p_h_pre;
    p_wrong_h[0] ^= 1;
    assert_eq!(
        verify_host_key_proof(&p_host_signing, &p_wrong_h, &p_resp_static, &p_key_proof),
        Err(CoreError::InvalidSignature)
    );

    let h: [u8; 32] = *init.get_handshake_hash();
    assert_eq!(hex::encode(h), p.post_msg2_handshake_hash_hex);
    assert_eq!(pairing_sas(&h), p.pairing_sas);
    let mac = b64url_decode_array::<32>(&p.code_mac_b64url).unwrap();
    assert!(verify_code_mac(&p.pairing_code, &h, &mac).unwrap());

    let n3 = init
        .write_message(p.pair_claim_json.as_bytes(), &mut buf)
        .unwrap();
    let f3 = encode_frame(&buf[..n3]).unwrap();
    assert_eq!(hex::encode(&f3), p.msg3_frame_hex);
    let (b3, _) = decode_frame(&f3).unwrap();
    let n_pt3 = resp.read_message(b3, &mut pt).unwrap();
    assert_eq!(&pt[..n_pt3], p.pair_claim_json.as_bytes());
    assert_eq!(
        hex::encode(resp.get_remote_static().unwrap()),
        p.initiator_static_pub_hex
    );
    assert_eq!(
        hex::encode(init.get_handshake_hash()),
        p.final_handshake_hash_hex
    );

    let mut init_tx = init.into_transport_mode().unwrap();
    let mut resp_tx = resp.into_transport_mode().unwrap();
    let n4 = resp_tx
        .write_message(p.pair_response_json.as_bytes(), &mut buf)
        .unwrap();
    let f4 = encode_frame(&buf[..n4]).unwrap();
    assert_eq!(hex::encode(&f4), p.pair_response_frame_hex);
    let (b4, _) = decode_frame(&f4).unwrap();
    let n_pt4 = init_tx.read_message(b4, &mut pt).unwrap();
    assert_eq!(&pt[..n_pt4], p.pair_response_json.as_bytes());

    // Session transcript + REKEY
    let s = &v.session_transcript;
    let s_pre = hex::decode(&s.preamble_hex).unwrap();
    assert_eq!(
        Preamble::decode(&s_pre).unwrap(),
        Preamble::v1(Intent::Session)
    );

    let mut s_init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&decode_hex_array::<32>(&s.initiator_static_scalar_hex))
        .prologue(&s_pre)
        .fixed_hfs_seeds_for_testing_only(init_hfs_seeds(
            &s.initiator_ephem_scalar_hex,
            &s.initiator_mlkem768_keygen_seed_hex,
        ))
        .build_initiator()
        .unwrap();
    let mut s_resp = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&decode_hex_array::<32>(&s.responder_static_scalar_hex))
        .prologue(&s_pre)
        .fixed_hfs_seeds_for_testing_only(resp_hfs_seeds(
            &s.responder_ephem_scalar_hex,
            &s.responder_mlkem768_encaps_seed_hex,
        ))
        .build_responder()
        .unwrap();

    let sn1 = s_init.write_message(&[], &mut buf).unwrap();
    let sf1 = encode_frame(&buf[..sn1]).unwrap();
    assert_eq!(hex::encode(&sf1), s.msg1_frame_hex);
    s_resp
        .read_message(decode_frame(&sf1).unwrap().0, &mut pt)
        .unwrap();

    let sn2 = s_resp
        .write_message(s.host_hello_json.as_bytes(), &mut buf)
        .unwrap();
    let sf2 = encode_frame(&buf[..sn2]).unwrap();
    assert_eq!(hex::encode(&sf2), s.msg2_frame_hex);
    let (s_pt2, s_h_pre) = s_init
        .read_msg2_with_pre_payload_hash(decode_frame(&sf2).unwrap().0)
        .unwrap();
    let s_host_hello: HostHello = serde_json::from_slice(&s_pt2).unwrap();
    let presented_static: [u8; 32] = *s_init.get_remote_static().unwrap();
    let s_host_signing = HybridSigningPublicKey::from_b64url(&s_host_hello.signing_pub).unwrap();
    let s_key_proof = b64url_decode(&s_host_hello.key_proof).unwrap();
    verify_host_key_proof(&s_host_signing, &s_h_pre, &presented_static, &s_key_proof).unwrap();
    // Initiator must verify host static pin or rotation before writing msg3.
    let mismatched_static = [0xFF; 32];
    let mismatched_signing = SigningKeypair::from_seed([0xFF; 32]).public_key().clone();
    assert_eq!(
        verify_rotation_chain(
            &mismatched_signing,
            &mismatched_static,
            0,
            &s_host_hello.rotation,
            &presented_static,
            &mismatched_signing,
        ),
        Err(CoreError::RotationEmptyChain)
    );
    assert_eq!(
        hex::encode(s_init.get_handshake_hash()),
        s.post_msg2_handshake_hash_hex
    );

    let sn3 = s_init
        .write_message(s.session_hello_json.as_bytes(), &mut buf)
        .unwrap();
    let sf3 = encode_frame(&buf[..sn3]).unwrap();
    assert_eq!(hex::encode(&sf3), s.msg3_frame_hex);
    s_resp
        .read_message(decode_frame(&sf3).unwrap().0, &mut pt)
        .unwrap();
    assert_eq!(
        hex::encode(s_init.get_handshake_hash()),
        s.final_handshake_hash_hex
    );

    let mut s_init_tx = s_init.into_transport_mode().unwrap();
    let mut s_resp_tx = s_resp.into_transport_mode().unwrap();

    let data_pt = hex::decode(&s.data_inner_hex).unwrap();
    let nd = s_init_tx.write_message(&data_pt, &mut buf).unwrap();
    let df = encode_frame(&buf[..nd]).unwrap();
    assert_eq!(hex::encode(&df), s.data_frame_hex);
    let nd_pt = s_resp_tx
        .read_message(decode_frame(&df).unwrap().0, &mut pt)
        .unwrap();
    assert_eq!(
        decode_inner_frame(&pt[..nd_pt]).unwrap(),
        (InnerFrameType::Data, b"hello tendril".as_slice())
    );

    let rekey_pt = hex::decode(&s.rekey_inner_hex).unwrap();
    let nr = s_init_tx.write_message(&rekey_pt, &mut buf).unwrap();
    let rf = encode_frame(&buf[..nr]).unwrap();
    assert_eq!(hex::encode(&rf), s.rekey_frame_hex);
    s_init_tx.rekey_outgoing().unwrap();
    let nr_pt = s_resp_tx
        .read_message(decode_frame(&rf).unwrap().0, &mut pt)
        .unwrap();
    assert_eq!(
        decode_inner_frame(&pt[..nr_pt]).unwrap(),
        (InnerFrameType::Rekey, [].as_slice())
    );
    s_resp_tx.rekey_incoming().unwrap();

    let post_pt = hex::decode(&s.post_rekey_data_inner_hex).unwrap();
    let np = s_init_tx.write_message(&post_pt, &mut buf).unwrap();
    let pf = encode_frame(&buf[..np]).unwrap();
    assert_eq!(hex::encode(&pf), s.post_rekey_data_frame_hex);
    let np_pt = s_resp_tx
        .read_message(decode_frame(&pf).unwrap().0, &mut pt)
        .unwrap();
    assert_eq!(
        decode_inner_frame(&pt[..np_pt]).unwrap(),
        (InnerFrameType::Data, b"after rekey".as_slice())
    );
}

#[derive(Deserialize)]
struct M2mEnrollmentVector {
    noise_pattern: String,
    preamble_hex: String,
    now_unix: u64,
    anchor_id: String,
    anchor_signing_pub_hex: String,
    responder_host_id: String,
    responder_static_scalar_hex: String,
    responder_static_pub_hex: String,
    responder_ephem_scalar_hex: String,
    responder_mlkem768_encaps_seed_hex: String,
    responder_signing_pub_hex: String,
    initiator_static_scalar_hex: String,
    initiator_static_pub_hex: String,
    initiator_device_id: String,
    initiator_ephem_scalar_hex: String,
    initiator_mlkem768_keygen_seed_hex: String,
    initiator_signing_seed_hex: String,
    initiator_signing_mldsa_seed_hex: String,
    initiator_signing_pub_hex: String,
    token_jcs_json: String,
    token_signed_bytes_hex: String,
    enrollment_token: Grant,
    host_hello_json: String,
    msg1_frame_hex: String,
    msg2_frame_hex: String,
    post_msg2_handshake_hash_hex: String,
    enroll_proof_domain_hex: String,
    enroll_proof_bytes_hex: String,
    enroll_proof_b64url: String,
    pair_claim_json: String,
    msg3_frame_hex: String,
    final_handshake_hash_hex: String,
    pair_response_json: String,
    pair_response_frame_hex: String,
    replayed_response_json: String,
    route_request_claim_json: String,
    route_set_replies: Vec<RouteSetReplyCase>,
}

#[derive(Deserialize)]
struct RouteSetReplyCase {
    name: String,
    seq: u64,
    issued_at: u64,
    routes: Vec<String>,
    route_set_signed_bytes_hex: String,
    route_set_payload_hex: String,
    signer_signing_pub_hex: String,
    pair_response_json: String,
    expect: String,
}

#[test]
fn m2m_enrollment_vectors_match() {
    let raw = fs::read_to_string(vectors_dir().join("m2m_enrollment.json")).unwrap();
    let v: M2mEnrollmentVector = serde_json::from_str(&raw).unwrap();
    assert_eq!(v.noise_pattern, NOISE_PATTERN);

    let pre = hex::decode(&v.preamble_hex).unwrap();
    assert_eq!(Preamble::decode(&pre).unwrap(), Preamble::v1(Intent::Pair));

    let anchor_pub = decode_hybrid_pub(&v.anchor_signing_pub_hex);
    let resp_static_pub = decode_hex_array::<32>(&v.responder_static_pub_hex);
    let resp_signing_pub = decode_hybrid_pub(&v.responder_signing_pub_hex);
    let init_static_pub = decode_hex_array::<32>(&v.initiator_static_pub_hex);
    let init_signing_pub = decode_hybrid_pub(&v.initiator_signing_pub_hex);
    assert_eq!(device_id(&init_static_pub), v.initiator_device_id);
    assert_eq!(device_id(&resp_static_pub), v.responder_host_id);

    let unsigned = v.enrollment_token.unsigned();
    assert_eq!(canonical_json(&unsigned).unwrap(), v.token_jcs_json);
    assert_eq!(
        hex::encode(grant_signed_bytes(&unsigned).unwrap()),
        v.token_signed_bytes_hex
    );
    verify_grant_signature(&v.enrollment_token, &anchor_pub).unwrap();

    // Purpose separation: enrollment tokens must NEVER verify as regular session grants.
    let err = verify_grant_with_chain(
        &v.enrollment_token,
        &v.initiator_device_id,
        &v.anchor_id,
        v.now_unix,
        None,
        |id| (id == v.anchor_id).then(|| anchor_pub.clone()),
    );
    assert!(matches!(err, Err(CoreError::GrantDenied(_))));

    let mut buf = vec![0u8; MAX_FRAME_LEN];
    let mut pt = vec![0u8; MAX_FRAME_LEN];
    let mut init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&decode_hex_array::<32>(&v.initiator_static_scalar_hex))
        .prologue(&pre)
        .fixed_hfs_seeds_for_testing_only(init_hfs_seeds(
            &v.initiator_ephem_scalar_hex,
            &v.initiator_mlkem768_keygen_seed_hex,
        ))
        .build_initiator()
        .unwrap();
    let mut resp = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&decode_hex_array::<32>(&v.responder_static_scalar_hex))
        .prologue(&pre)
        .fixed_hfs_seeds_for_testing_only(resp_hfs_seeds(
            &v.responder_ephem_scalar_hex,
            &v.responder_mlkem768_encaps_seed_hex,
        ))
        .build_responder()
        .unwrap();

    let n1 = init.write_message(&[], &mut buf).unwrap();
    let f1 = encode_frame(&buf[..n1]).unwrap();
    assert_eq!(hex::encode(&f1), v.msg1_frame_hex);
    resp.read_message(decode_frame(&f1).unwrap().0, &mut pt)
        .unwrap();

    let n2 = resp
        .write_message(v.host_hello_json.as_bytes(), &mut buf)
        .unwrap();
    let f2 = encode_frame(&buf[..n2]).unwrap();
    assert_eq!(hex::encode(&f2), v.msg2_frame_hex);
    let (pt2, m2m_h_pre) = init
        .read_msg2_with_pre_payload_hash(decode_frame(&f2).unwrap().0)
        .unwrap();
    assert_eq!(&*pt2, v.host_hello_json.as_bytes());
    let m2m_hello: HostHello = serde_json::from_slice(&pt2).unwrap();
    let m2m_key_proof = b64url_decode(&m2m_hello.key_proof).unwrap();
    verify_host_key_proof(
        &resp_signing_pub,
        &m2m_h_pre,
        &resp_static_pub,
        &m2m_key_proof,
    )
    .unwrap();

    let h: [u8; 32] = *init.get_handshake_hash();
    assert_eq!(hex::encode(h), v.post_msg2_handshake_hash_hex);
    assert_eq!(hex::encode(ENROLL_PROOF_DOMAIN), v.enroll_proof_domain_hex);
    let expected_proof_bytes = enroll_proof_bytes(&h, &init_static_pub, &v.enrollment_token.nonce);
    assert_eq!(hex::encode(&expected_proof_bytes), v.enroll_proof_bytes_hex);
    let proof_sig = b64url_decode(&v.enroll_proof_b64url).unwrap();
    assert_eq!(proof_sig.len(), HYBRID_SIG_LEN);
    verify_enroll_proof(
        &init_signing_pub,
        &h,
        &init_static_pub,
        &v.enrollment_token.nonce,
        &proof_sig,
    )
    .unwrap();

    let n3 = init
        .write_message(v.pair_claim_json.as_bytes(), &mut buf)
        .unwrap();
    let f3 = encode_frame(&buf[..n3]).unwrap();
    assert_eq!(hex::encode(&f3), v.msg3_frame_hex);
    let npt3 = resp
        .read_message(decode_frame(&f3).unwrap().0, &mut pt)
        .unwrap();
    assert_eq!(&pt[..npt3], v.pair_claim_json.as_bytes());
    assert_eq!(
        hex::encode(init.get_handshake_hash()),
        v.final_handshake_hash_hex
    );

    let mut init_tx = init.into_transport_mode().unwrap();
    let mut resp_tx = resp.into_transport_mode().unwrap();
    let n4 = resp_tx
        .write_message(v.pair_response_json.as_bytes(), &mut buf)
        .unwrap();
    let f4 = encode_frame(&buf[..n4]).unwrap();
    assert_eq!(hex::encode(&f4), v.pair_response_frame_hex);
    let npt4 = init_tx
        .read_message(decode_frame(&f4).unwrap().0, &mut pt)
        .unwrap();
    assert_eq!(&pt[..npt4], v.pair_response_json.as_bytes());
    let parsed_resp: PairResponse = serde_json::from_slice(&pt[..npt4]).unwrap();
    assert!(matches!(
        parsed_resp,
        PairResponse::Success { ref status, .. } if status == "active"
    ));

    // Also run the state machines end-to-end with the vector keys to verify replay rejection.
    let mut roster = Roster::new();
    roster
        .add_trust_anchor(v.anchor_id.clone(), anchor_pub)
        .unwrap();
    verify_enrollment_token(
        &v.enrollment_token,
        &v.responder_host_id,
        &resp_signing_pub,
        &v.initiator_device_id,
        v.now_unix,
        &EnrollmentPolicy::enabled_default(),
        &roster,
    )
    .unwrap();

    let init_signing = SigningKeypair::from_seeds(
        decode_hex_array::<32>(&v.initiator_signing_seed_hex),
        decode_hex_array::<32>(&v.initiator_signing_mldsa_seed_hex),
    );
    assert_eq!(init_signing.public_key(), &init_signing_pub);
    let expected_sig = sign_enroll_proof_deterministic(
        &init_signing,
        &h,
        &init_static_pub,
        &v.enrollment_token.nonce,
    )
    .unwrap();
    assert_eq!(b64url_encode(&expected_sig), v.enroll_proof_b64url);

    let (_, na) = verify_enrollment_token(
        &v.enrollment_token,
        &v.responder_host_id,
        &resp_signing_pub,
        &v.initiator_device_id,
        v.now_unix,
        &EnrollmentPolicy::enabled_default(),
        &roster,
    )
    .unwrap();
    roster
        .burn_enrollment_nonce(&v.enrollment_token.nonce, na, v.now_unix)
        .unwrap();
    assert_eq!(
        verify_enrollment_token(
            &v.enrollment_token,
            &v.responder_host_id,
            &resp_signing_pub,
            &v.initiator_device_id,
            v.now_unix,
            &EnrollmentPolicy::enabled_default(),
            &roster,
        ),
        Err(CoreError::EnrollmentTokenReplayed)
    );
    m2m_route_set_replies_match(&v, &resp_static_pub, &resp_signing_pub);
    assert_eq!(
        serde_json::from_str::<PairResponse>(&v.replayed_response_json).unwrap(),
        PairResponse::Error {
            error: "token_replayed".to_string(),
        }
    );
}

#[derive(Deserialize)]
struct BlindedRelayVector {
    mailbox_secret_hex: String,
    unix_secs: u64,
    epoch: u64,
    epoch_signing_seed_hex: String,
    dial_auth_key_hex: String,
    mailbox_id_hex: String,
    mailbox_id_b64url: String,
    relay_host_raw: String,
    relay_host_canonical: String,
    challenge_nonce_hex: String,
    conn_id_hex: String,
    register_signed_bytes_hex: String,
    register_sig_hex: String,
    register_sig_b64url: String,
    dial_mac_input_hex: String,
    dial_token_hex: String,
    dial_token_b64url: String,
    accept_signed_bytes_hex: String,
    accept_sig_hex: String,
    accept_sig_b64url: String,
}

#[derive(Deserialize)]
struct BlindedP2pBoundaryCase {
    unix_secs: u64,
    center_epoch: u64,
    epochs: Vec<u64>,
    current_first_epochs: Vec<u64>,
}

#[derive(Deserialize)]
struct BlindedP2pVector {
    mailbox_secret_hex: String,
    unix_secs: u64,
    epoch: u64,
    info: String,
    epoch_signing_seed_hex: String,
    endpoint_id_hex: String,
    boundary_cases: Vec<BlindedP2pBoundaryCase>,
}

#[derive(Deserialize)]
struct RelayAdmissionVector {
    shared_secret_hex: String,
    op: String,
    dial_op: String,
    accept_op: String,
    relay_host_raw: String,
    relay_host_canonical: String,
    challenge_nonce_hex: String,
    pub_or_target_hex: String,
    hmac_input_hex: String,
    hmac_mac_hex: String,
    hmac_mac_b64url: String,
    dial_hmac_input_hex: String,
    dial_hmac_mac_hex: String,
    accept_hmac_input_hex: String,
    accept_hmac_mac_hex: String,
    ticket_issuer_pub_hex: String,
    ticket_now_unix: u64,
    ticket_jcs_json: String,
    ticket_signed_bytes_hex: String,
    ticket_sig_hex: String,
    ticket: RelayTicket,
    ticket_proof_json: String,
    hmac_proof_json: String,
}

#[derive(Deserialize)]
struct V2ReconnectVector {
    preamble_hex: String,
    initiator_static_scalar_hex: String,
    initiator_static_pub_hex: String,
    initiator_ephem_scalar_hex: String,
    initiator_mlkem768_keygen_seed_hex: String,
    responder_static_scalar_hex: String,
    responder_static_pub_hex: String,
    responder_ephem_scalar_hex: String,
    responder_mlkem768_encaps_seed_hex: String,
    responder_signing_pub_hex: String,
    reconnect_secret_hex: String,
    rendezvous_nonce_hex: String,
    ts_unix: u64,
    ekem_i_hash_hex: String,
    rendezvous_mac_hex: String,
    msg1_payload_hex: String,
    msg1_frame_hex: String,
    host_hello_json: String,
    bucket_len: usize,
    hello_seal_key_hex: String,
    pre_msg2_handshake_hash_hex: String,
    sealed_hello_envelope_hex: String,
    msg2_frame_hex: String,
    post_msg2_handshake_hash_hex: String,
    session_hello_json: String,
    msg3_padded_payload_hex: String,
    msg3_frame_hex: String,
    final_handshake_hash_hex: String,
    padded_data_payload_hex: String,
    padded_inner_hex: String,
    padded_frame_hex: String,
    cover_bucket_len: usize,
    cover_inner_hex: String,
    cover_frame_hex: String,
    exported_reconnect_secret_hex: String,
    exported_mailbox_secret_hex: String,
}

#[derive(Deserialize)]
struct V2PakeArgon2Spec {
    t: u32,
    m_kib: u32,
    p: u32,
    key_len: usize,
}

#[derive(Deserialize)]
struct V2PakeVector {
    preamble_hex: String,
    code: String,
    code_normalized: String,
    channel_salt_hex: String,
    argon2id: V2PakeArgon2Spec,
    master_pake_hex: String,
    pake_prologue_key_hex: String,
    pake_init_key_hex: String,
    pake_hello_key_hex: String,
    pake_confirm_key_hex: String,
    pake_context_tag_hex: String,
    noise_prologue_hex: String,
    initiator_static_scalar_hex: String,
    initiator_static_pub_hex: String,
    initiator_ephem_scalar_hex: String,
    initiator_mlkem768_keygen_seed_hex: String,
    responder_static_scalar_hex: String,
    responder_static_pub_hex: String,
    responder_ephem_scalar_hex: String,
    responder_mlkem768_encaps_seed_hex: String,
    responder_signing_pub_hex: String,
    ekem_i_hash_hex: String,
    init_mac_hex: String,
    msg1_payload_hex: String,
    msg1_frame_hex: String,
    host_hello_json: String,
    msg2_bucket_len: usize,
    pre_msg2_handshake_hash_hex: String,
    sealed_host_hello_hex: String,
    resp_confirm_mac_hex: String,
    msg2_payload_hex: String,
    msg2_frame_hex: String,
    post_msg2_handshake_hash_hex: String,
    pairing_sas: String,
    pair_claim_json: String,
    init_confirm_mac_hex: String,
    msg3_payload_hex: String,
    msg3_frame_hex: String,
    final_handshake_hash_hex: String,
    pair_response_json: String,
    pair_response_payload_hex: String,
    pair_response_frame_hex: String,
    exported_reconnect_secret_hex: String,
    exported_mailbox_secret_hex: String,
}

#[derive(Deserialize)]
struct WireV2Vector {
    noise_pattern: String,
    v2_session_preamble_hex: String,
    v2_pake_pair_preamble_hex: String,
    blinded_relay: BlindedRelayVector,
    blinded_p2p: BlindedP2pVector,
    relay_admission: RelayAdmissionVector,
    v2_reconnect: V2ReconnectVector,
    pake_pairing: V2PakeVector,
}

#[test]
fn wire_v2_vectors_match_byte_for_byte() {
    use sha2::{Digest, Sha256};
    use tendril_core::crypto::hkdf_sha256_32;

    let raw = fs::read_to_string(vectors_dir().join("wire_v2.json")).unwrap();
    let v: WireV2Vector = serde_json::from_str(&raw).unwrap();
    assert_eq!(v.noise_pattern, NOISE_PATTERN);

    let expected_session_pre = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
    let expected_pake_pre = Preamble::v2_pake_pair().encode();
    assert_eq!(hex::encode(expected_session_pre), v.v2_session_preamble_hex);
    assert_eq!(hex::encode(expected_pake_pre), v.v2_pake_pair_preamble_hex);

    // 1. Blinded /v2/relay hourly epoch
    let br = &v.blinded_relay;
    let mailbox_secret = decode_hex_array::<32>(&br.mailbox_secret_hex);
    let epoch = epoch_for_unix(br.unix_secs);
    assert_eq!(epoch, br.epoch);
    let mailbox = derive_epoch_mailbox(&mailbox_secret, epoch);
    assert_eq!(
        hex::encode(mailbox.signing_key().to_bytes()),
        br.epoch_signing_seed_hex
    );
    assert_eq!(hex::encode(mailbox.dial_auth_key()), br.dial_auth_key_hex);
    assert_eq!(hex::encode(mailbox.mailbox_id), br.mailbox_id_hex);
    assert_eq!(b64url_encode(&mailbox.mailbox_id), br.mailbox_id_b64url);
    assert_eq!(
        canonical_relay_host(&br.relay_host_raw).unwrap(),
        br.relay_host_canonical
    );

    let challenge_nonce = decode_hex_array::<32>(&br.challenge_nonce_hex);
    let conn_id = decode_hex_array::<16>(&br.conn_id_hex);
    let reg_bytes =
        v2_relay_register_signed_bytes(&br.relay_host_raw, &challenge_nonce, epoch).unwrap();
    assert_eq!(hex::encode(&reg_bytes), br.register_signed_bytes_hex);
    let reg_sig = sign_v2_relay_register(&mailbox, &br.relay_host_raw, &challenge_nonce).unwrap();
    assert_eq!(hex::encode(reg_sig), br.register_sig_hex);
    assert_eq!(b64url_encode(&reg_sig), br.register_sig_b64url);
    verify_v2_relay_register(
        &mailbox.mailbox_id,
        epoch,
        &br.relay_host_canonical,
        &challenge_nonce,
        &reg_sig,
    )
    .unwrap();

    // Tamper register signature
    let mut bad_reg_sig = reg_sig;
    bad_reg_sig[0] ^= 0x01;
    assert_eq!(
        verify_v2_relay_register(
            &mailbox.mailbox_id,
            epoch,
            &br.relay_host_canonical,
            &challenge_nonce,
            &bad_reg_sig
        ),
        Err(CoreError::InvalidSignature)
    );

    let dial_bytes = v2_relay_dial_signed_bytes(
        &br.relay_host_raw,
        &challenge_nonce,
        &mailbox.mailbox_id,
        &conn_id,
        epoch,
    )
    .unwrap();
    assert_eq!(hex::encode(&dial_bytes), br.dial_mac_input_hex);
    let dial_token =
        sign_v2_relay_dial(&mailbox, &br.relay_host_raw, &challenge_nonce, &conn_id).unwrap();
    assert_eq!(hex::encode(dial_token), br.dial_token_hex);
    assert_eq!(b64url_encode(&dial_token), br.dial_token_b64url);
    verify_v2_relay_dial(
        &mailbox,
        &br.relay_host_canonical,
        &challenge_nonce,
        &conn_id,
        &dial_token,
    )
    .unwrap();
    assert_eq!(
        verify_v2_relay_dial(
            &mailbox,
            "wrong.relay.test",
            &challenge_nonce,
            &conn_id,
            &dial_token
        ),
        Err(CoreError::InvalidSignature)
    );

    let accept_bytes =
        v2_relay_accept_signed_bytes(&br.relay_host_raw, &challenge_nonce, &conn_id, epoch)
            .unwrap();
    assert_eq!(hex::encode(&accept_bytes), br.accept_signed_bytes_hex);
    let accept_sig =
        sign_v2_relay_accept(&mailbox, &br.relay_host_raw, &challenge_nonce, &conn_id).unwrap();
    assert_eq!(hex::encode(accept_sig), br.accept_sig_hex);
    assert_eq!(b64url_encode(&accept_sig), br.accept_sig_b64url);
    verify_v2_relay_accept(
        &mailbox.mailbox_id,
        epoch,
        &br.relay_host_canonical,
        &challenge_nonce,
        &conn_id,
        &accept_sig,
    )
    .unwrap();

    // 1b. Blinded iroh://v2 hourly P2P epoch and +-300 s boundary windows
    let bp = &v.blinded_p2p;
    assert_eq!(bp.info.as_bytes(), P2P_V2_ED25519_INFO);
    let bp_secret = decode_hex_array::<32>(&bp.mailbox_secret_hex);
    let bp_epoch = epoch_for_unix(bp.unix_secs);
    assert_eq!(bp_epoch, bp.epoch);
    let derived_p2p = derive_epoch_p2p_identity(&bp_secret, bp_epoch);
    assert_eq!(
        hex::encode(*derived_p2p.secret_seed()),
        bp.epoch_signing_seed_hex
    );
    assert_eq!(derived_p2p.endpoint_id_hex(), bp.endpoint_id_hex);
    assert_eq!(
        derived_p2p.signing_key().verifying_key().to_bytes(),
        derived_p2p.endpoint_id
    );
    assert_ne!(derived_p2p.endpoint_id, mailbox.mailbox_id);
    for bc in &bp.boundary_cases {
        let win = derive_epoch_p2p_window(&bp_secret, bc.unix_secs);
        assert_eq!(win.center_epoch, bc.center_epoch);
        let got_epochs: Vec<u64> = win.epochs().iter().map(|e| e.epoch).collect();
        let got_cf: Vec<u64> = win.current_first().iter().map(|e| e.epoch).collect();
        assert_eq!(got_epochs, bc.epochs, "unix={}", bc.unix_secs);
        assert_eq!(got_cf, bc.current_first_epochs, "unix={}", bc.unix_secs);
    }

    // 2. Relay admission (Tier 2 + Tier 3)
    let ra = &v.relay_admission;
    let shared_secret = hex::decode(&ra.shared_secret_hex).unwrap();
    let adm_nonce = decode_hex_array::<32>(&ra.challenge_nonce_hex);
    let pub_or_target = decode_hex_array::<32>(&ra.pub_or_target_hex);
    assert_eq!(
        canonical_relay_host(&ra.relay_host_raw).unwrap(),
        ra.relay_host_canonical
    );

    let hmac_in =
        relay_auth_hmac_input(&ra.op, &ra.relay_host_raw, &adm_nonce, &pub_or_target).unwrap();
    assert_eq!(hex::encode(&hmac_in), ra.hmac_input_hex);
    let mac = compute_relay_auth_hmac(
        &shared_secret,
        &ra.op,
        &ra.relay_host_raw,
        &adm_nonce,
        &pub_or_target,
    )
    .unwrap();
    assert_eq!(hex::encode(mac), ra.hmac_mac_hex);
    assert_eq!(
        compute_relay_auth_hmac_b64(
            &shared_secret,
            &ra.op,
            &ra.relay_host_raw,
            &adm_nonce,
            &pub_or_target
        )
        .unwrap(),
        ra.hmac_mac_b64url
    );
    verify_relay_auth_hmac(
        &shared_secret,
        &ra.op,
        &ra.relay_host_canonical,
        &adm_nonce,
        &pub_or_target,
        &ra.hmac_mac_b64url,
    )
    .unwrap();
    assert!(
        verify_relay_auth_hmac(
            &shared_secret,
            &ra.dial_op,
            &ra.relay_host_canonical,
            &adm_nonce,
            &pub_or_target,
            &ra.hmac_mac_b64url
        )
        .is_err()
    );

    let dial_hmac_in =
        relay_auth_hmac_input(&ra.dial_op, &ra.relay_host_raw, &adm_nonce, &pub_or_target).unwrap();
    assert_eq!(hex::encode(&dial_hmac_in), ra.dial_hmac_input_hex);
    assert_eq!(
        hex::encode(
            compute_relay_auth_hmac(
                &shared_secret,
                &ra.dial_op,
                &ra.relay_host_raw,
                &adm_nonce,
                &pub_or_target
            )
            .unwrap()
        ),
        ra.dial_hmac_mac_hex
    );
    let accept_hmac_in = relay_auth_hmac_input(
        &ra.accept_op,
        &ra.relay_host_raw,
        &adm_nonce,
        &pub_or_target,
    )
    .unwrap();
    assert_eq!(hex::encode(&accept_hmac_in), ra.accept_hmac_input_hex);
    assert_eq!(
        hex::encode(
            compute_relay_auth_hmac(
                &shared_secret,
                &ra.accept_op,
                &ra.relay_host_raw,
                &adm_nonce,
                &pub_or_target
            )
            .unwrap()
        ),
        ra.accept_hmac_mac_hex
    );

    assert_eq!(relay_ticket_jcs(&ra.ticket).unwrap(), ra.ticket_jcs_json);
    assert_eq!(
        hex::encode(relay_ticket_signed_bytes(&ra.ticket).unwrap()),
        ra.ticket_signed_bytes_hex
    );
    assert_eq!(
        hex::encode(b64url_decode(&ra.ticket.sig).unwrap()),
        ra.ticket_sig_hex
    );
    let issuer_pub = decode_hex_array::<32>(&ra.ticket_issuer_pub_hex);
    assert_eq!(
        verify_relay_ticket(
            &ra.ticket,
            &[issuer_pub],
            &ra.relay_host_canonical,
            RelayAuthRole::Dial,
            &pub_or_target,
            ra.ticket_now_unix + 60
        ),
        Ok(issuer_pub)
    );
    assert!(
        verify_relay_ticket(
            &ra.ticket,
            &[issuer_pub],
            &ra.relay_host_canonical,
            RelayAuthRole::Register,
            &pub_or_target,
            ra.ticket_now_unix + 60
        )
        .is_err()
    );
    let mut bad_ticket = ra.ticket.clone();
    bad_ticket.relay_host = "other.example.com".to_string();
    assert!(
        verify_relay_ticket(
            &bad_ticket,
            &[issuer_pub],
            "other.example.com",
            RelayAuthRole::Dial,
            &pub_or_target,
            ra.ticket_now_unix + 60
        )
        .is_err()
    );
    assert_eq!(
        serde_json::from_str::<RelayAuthProof>(&ra.hmac_proof_json).unwrap(),
        RelayAuthProof::Hmac {
            mac: ra.hmac_mac_b64url.clone()
        }
    );
    assert_eq!(
        serde_json::from_str::<RelayAuthProof>(&ra.ticket_proof_json).unwrap(),
        RelayAuthProof::Ticket {
            ticket: ra.ticket.clone()
        }
    );

    // 3. Pseudonymous v2 Reconnect
    let rc = &v.v2_reconnect;
    let r_pre = decode_hex_array::<6>(&rc.preamble_hex);
    assert_eq!(r_pre, expected_session_pre);
    let init_static = decode_hex_array::<32>(&rc.initiator_static_scalar_hex);
    let resp_static = decode_hex_array::<32>(&rc.responder_static_scalar_hex);
    assert_eq!(
        hex::encode(x25519_public_from_scalar(&init_static)),
        rc.initiator_static_pub_hex
    );
    let resp_static_pub = x25519_public_from_scalar(&resp_static);
    assert_eq!(hex::encode(resp_static_pub), rc.responder_static_pub_hex);
    assert_eq!(
        hex::encode(
            decode_hybrid_pub(&rc.responder_signing_pub_hex)
                .as_bytes()
                .as_slice()
        ),
        rc.responder_signing_pub_hex
    );

    let reconnect_secret = decode_hex_array::<32>(&rc.reconnect_secret_hex);
    let rendezvous_nonce = decode_hex_array::<16>(&rc.rendezvous_nonce_hex);

    let mut r_init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&init_static)
        .prologue(&r_pre)
        .fixed_hfs_seeds_for_testing_only(init_hfs_seeds(
            &rc.initiator_ephem_scalar_hex,
            &rc.initiator_mlkem768_keygen_seed_hex,
        ))
        .build_initiator()
        .unwrap();
    let mut r_resp = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&resp_static)
        .prologue(&r_pre)
        .fixed_hfs_seeds_for_testing_only(resp_hfs_seeds(
            &rc.responder_ephem_scalar_hex,
            &rc.responder_mlkem768_encaps_seed_hex,
        ))
        .build_responder()
        .unwrap();

    let mut r_payload1 = Vec::new();
    let m1 = r_init
        .write_msg1_with_payload(|e_i_pub, ek_bytes| {
            let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
            assert_eq!(hex::encode(ek_hash), rc.ekem_i_hash_hex);
            let mac = compute_rendezvous_mac(
                &reconnect_secret,
                &r_pre,
                e_i_pub,
                &ek_hash,
                &rendezvous_nonce,
                rc.ts_unix,
            );
            assert_eq!(hex::encode(mac), rc.rendezvous_mac_hex);
            assert!(verify_rendezvous_mac(
                &reconnect_secret,
                &r_pre,
                e_i_pub,
                &ek_hash,
                &rendezvous_nonce,
                rc.ts_unix,
                &mac
            ));
            let mut p = Vec::with_capacity(56);
            p.extend_from_slice(&rendezvous_nonce);
            p.extend_from_slice(&rc.ts_unix.to_be_bytes());
            p.extend_from_slice(&mac);
            r_payload1 = p.clone();
            Ok(p)
        })
        .unwrap();
    assert_eq!(hex::encode(&r_payload1), rc.msg1_payload_hex);
    let f1 = encode_frame(&m1).unwrap();
    assert_eq!(hex::encode(&f1), rc.msg1_frame_hex);
    let dec1 = r_resp
        .read_message_vec(decode_frame(&f1).unwrap().0)
        .unwrap();
    assert_eq!(&*dec1, r_payload1.as_slice());

    let parsed_hello: HostHello = serde_json::from_str(&rc.host_hello_json).unwrap();
    assert_eq!(parsed_hello.proto_version, WIRE_VERSION_V2);
    assert_eq!(rc.bucket_len, V2_MSG2_ENVELOPE_LEN);
    let expected_seal_key = hkdf_sha256_32(
        &reconnect_secret,
        &rendezvous_nonce,
        b"tendril-v2-hello-seal",
    );
    assert_eq!(hex::encode(*expected_seal_key), rc.hello_seal_key_hex);
    let m2 = r_resp
        .write_msg2_with_hash(|h_pre| {
            assert_eq!(hex::encode(h_pre), rc.pre_msg2_handshake_hash_hex);
            let env = seal_v2_hello_envelope(
                &reconnect_secret,
                &rendezvous_nonce,
                h_pre,
                rc.host_hello_json.as_bytes(),
            )?;
            assert_eq!(env.len(), rc.bucket_len);
            assert_eq!(hex::encode(&env), rc.sealed_hello_envelope_hex);
            Ok(env)
        })
        .unwrap();
    let f2 = encode_frame(&m2).unwrap();
    assert_eq!(hex::encode(&f2), rc.msg2_frame_hex);
    let (dec2, init_h_pre) = r_init
        .read_msg2_with_pre_payload_hash(decode_frame(&f2).unwrap().0)
        .unwrap();
    assert_eq!(hex::encode(init_h_pre), rc.pre_msg2_handshake_hash_hex);
    let unsealed_hello =
        unseal_v2_hello_envelope(&reconnect_secret, &rendezvous_nonce, &init_h_pre, &dec2).unwrap();
    assert_eq!(&*unsealed_hello, rc.host_hello_json.as_bytes());
    let rc_signing_pub = decode_hybrid_pub(&rc.responder_signing_pub_hex);
    let rc_key_proof = b64url_decode(&parsed_hello.key_proof).unwrap();
    verify_host_key_proof(
        &rc_signing_pub,
        &init_h_pre,
        &resp_static_pub,
        &rc_key_proof,
    )
    .unwrap();
    assert_eq!(
        hex::encode(r_init.get_handshake_hash()),
        rc.post_msg2_handshake_hash_hex
    );

    // Tamper sealed envelope must fail closed
    let mut bad_env = hex::decode(&rc.sealed_hello_envelope_hex).unwrap();
    bad_env[0] ^= 0x01;
    assert_eq!(
        unseal_v2_hello_envelope(&reconnect_secret, &rendezvous_nonce, &init_h_pre, &bad_env),
        Err(CoreError::HostKeyUnverified)
    );

    let msg3_padded = pad_msg3_payload(rc.session_hello_json.as_bytes()).unwrap();
    assert_eq!(hex::encode(&msg3_padded), rc.msg3_padded_payload_hex);
    let m3 = r_init.write_message_vec(&msg3_padded).unwrap();
    let f3 = encode_frame(&m3).unwrap();
    assert_eq!(hex::encode(&f3), rc.msg3_frame_hex);
    let dec3 = r_resp
        .read_message_vec(decode_frame(&f3).unwrap().0)
        .unwrap();
    assert_eq!(
        unpad_msg3_payload(&dec3).unwrap(),
        rc.session_hello_json.as_bytes()
    );
    assert_eq!(
        hex::encode(r_init.get_handshake_hash()),
        rc.final_handshake_hash_hex
    );

    let mut r_init_tx = r_init.into_transport_mode().unwrap();
    let mut r_resp_tx = r_resp.into_transport_mode().unwrap();
    let (exp_reconn, exp_mbox) = r_init_tx.export_v2_secrets(&resp_static_pub);
    assert_eq!(hex::encode(*exp_reconn), rc.exported_reconnect_secret_hex);
    assert_eq!(hex::encode(*exp_mbox), rc.exported_mailbox_secret_hex);

    let raw_data = hex::decode(&rc.padded_data_payload_hex).unwrap();
    let padded_inner = pad_inner_frame(
        InnerFrameType::Data,
        &raw_data,
        &PaddingPolicy::v2_default(),
    )
    .unwrap();
    assert_eq!(hex::encode(&padded_inner), rc.padded_inner_hex);
    let padded_ct = r_init_tx.write_message_vec(&padded_inner).unwrap();
    let padded_frame = encode_frame(&padded_ct).unwrap();
    assert_eq!(hex::encode(&padded_frame), rc.padded_frame_hex);
    let dec_padded = r_resp_tx
        .read_message_vec(decode_frame(&padded_frame).unwrap().0)
        .unwrap();
    assert_eq!(
        unpad_inner_frame(&dec_padded).unwrap(),
        (InnerFrameType::Data, raw_data)
    );

    let cover_inner = encode_dummy_cover_frame(rc.cover_bucket_len).unwrap();
    assert_eq!(hex::encode(&cover_inner), rc.cover_inner_hex);
    let cover_ct = r_init_tx.write_message_vec(&cover_inner).unwrap();
    let cover_frame = encode_frame(&cover_ct).unwrap();
    assert_eq!(hex::encode(&cover_frame), rc.cover_frame_hex);
    let dec_cover = r_resp_tx
        .read_message_vec(decode_frame(&cover_frame).unwrap().0)
        .unwrap();
    assert_eq!(
        decode_v2_inner_frame(&dec_cover, false).unwrap(),
        V2InnerFrame::DummyCover {
            plaintext_len: rc.cover_bucket_len
        }
    );

    // 4. Hybrid Argon2id PAKE + ML-KEM-768 Pairing
    let pk = &v.pake_pairing;
    let p_pre = decode_hex_array::<6>(&pk.preamble_hex);
    assert_eq!(p_pre, expected_pake_pre);
    assert_eq!(normalize_code(&pk.code), pk.code_normalized);
    assert_eq!(pk.argon2id.m_kib, PAKE_ARGON2_MEMORY_KIB);
    assert_eq!(pk.argon2id.t, PAKE_ARGON2_TIME);
    assert_eq!(pk.argon2id.p, PAKE_ARGON2_PARALLELISM);
    assert_eq!(pk.argon2id.key_len, 32);

    let salt = decode_hex_array::<V2_PAKE_SALT_LEN>(&pk.channel_salt_hex);
    let prod_params = PakeArgon2Params::production();
    let master = derive_pake_master(&pk.code, &salt, prod_params).unwrap();
    assert_eq!(hex::encode(*master), pk.master_pake_hex);
    let pake_keys = derive_pake_keys(&pk.code, &salt, prod_params).unwrap();
    assert_eq!(
        hex::encode(pake_keys.pake_prologue_key),
        pk.pake_prologue_key_hex
    );
    assert_eq!(hex::encode(pake_keys.pake_init_key), pk.pake_init_key_hex);
    assert_eq!(hex::encode(pake_keys.pake_hello_key), pk.pake_hello_key_hex);
    assert_eq!(
        hex::encode(pake_keys.pake_confirm_key),
        pk.pake_confirm_key_hex
    );
    assert_eq!(
        hex::encode(pake_keys.pake_context_tag),
        pk.pake_context_tag_hex
    );
    let prologue = pake_noise_prologue(&pake_keys.pake_context_tag);
    assert_eq!(hex::encode(prologue), pk.noise_prologue_hex);

    let p_init_static = decode_hex_array::<32>(&pk.initiator_static_scalar_hex);
    let p_resp_static = decode_hex_array::<32>(&pk.responder_static_scalar_hex);
    assert_eq!(
        hex::encode(x25519_public_from_scalar(&p_init_static)),
        pk.initiator_static_pub_hex
    );
    let p_resp_static_pub = x25519_public_from_scalar(&p_resp_static);
    assert_eq!(hex::encode(p_resp_static_pub), pk.responder_static_pub_hex);

    let mut p_init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&p_init_static)
        .prologue(&prologue)
        .fixed_hfs_seeds_for_testing_only(init_hfs_seeds(
            &pk.initiator_ephem_scalar_hex,
            &pk.initiator_mlkem768_keygen_seed_hex,
        ))
        .build_initiator()
        .unwrap();
    let mut p_resp = NoiseHfsHandshakeBuilder::new()
        .local_private_key(&p_resp_static)
        .prologue(&prologue)
        .fixed_hfs_seeds_for_testing_only(resp_hfs_seeds(
            &pk.responder_ephem_scalar_hex,
            &pk.responder_mlkem768_encaps_seed_hex,
        ))
        .build_responder()
        .unwrap();

    let pm1 = p_init
        .write_msg1_with_payload(|e_i_pub, ek_bytes| {
            let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
            assert_eq!(hex::encode(ek_hash), pk.ekem_i_hash_hex);
            let mac =
                compute_pake_msg1_mac(&pake_keys.pake_init_key, &p_pre, e_i_pub, &ek_hash, &salt);
            assert_eq!(hex::encode(mac), pk.init_mac_hex);
            let mut out = Vec::with_capacity(48);
            out.extend_from_slice(&salt);
            out.extend_from_slice(&mac);
            assert_eq!(hex::encode(&out), pk.msg1_payload_hex);
            Ok(out)
        })
        .unwrap();
    let pf1 = encode_frame(&pm1).unwrap();
    assert_eq!(hex::encode(&pf1), pk.msg1_frame_hex);
    let pdec1 = p_resp
        .read_message_vec(decode_frame(&pf1).unwrap().0)
        .unwrap();
    assert_eq!(hex::encode(&*pdec1), pk.msg1_payload_hex);

    let msg2_bucket = pake_msg2_bucket_for_hello_len(pk.host_hello_json.len()).unwrap();
    assert_eq!(msg2_bucket, V2_MSG2_ENVELOPE_LEN);
    assert_eq!(msg2_bucket, pk.msg2_bucket_len);
    let pm2 = p_resp
        .write_msg2_with_hash(|h_pre| {
            assert_eq!(hex::encode(h_pre), pk.pre_msg2_handshake_hash_hex);
            let sealed = seal_pake_host_hello(
                &pake_keys.pake_hello_key,
                h_pre,
                pk.host_hello_json.as_bytes(),
            )?;
            assert_eq!(hex::encode(&sealed), pk.sealed_host_hello_hex);
            let rmac = compute_pake_resp_mac(&pake_keys.pake_confirm_key, h_pre, &sealed);
            assert_eq!(hex::encode(rmac), pk.resp_confirm_mac_hex);
            let mut out = vec![0u8; msg2_bucket];
            let slen = u16::try_from(sealed.len()).unwrap();
            out[..2].copy_from_slice(&slen.to_be_bytes());
            out[2..2 + sealed.len()].copy_from_slice(&sealed);
            out[2 + sealed.len()..2 + sealed.len() + 32].copy_from_slice(&rmac);
            assert_eq!(hex::encode(&out), pk.msg2_payload_hex);
            Ok(out)
        })
        .unwrap();
    let pf2 = encode_frame(&pm2).unwrap();
    assert_eq!(hex::encode(&pf2), pk.msg2_frame_hex);
    let (pdec2, p_init_h_pre) = p_init
        .read_msg2_with_pre_payload_hash(decode_frame(&pf2).unwrap().0)
        .unwrap();
    assert_eq!(hex::encode(&*pdec2), pk.msg2_payload_hex);
    assert_eq!(hex::encode(p_init_h_pre), pk.pre_msg2_handshake_hash_hex);
    let sealed_slice = hex::decode(&pk.sealed_host_hello_hex).unwrap();
    let unsealed_pake_hello =
        unseal_pake_host_hello(&pake_keys.pake_hello_key, &p_init_h_pre, &sealed_slice).unwrap();
    assert_eq!(&*unsealed_pake_hello, pk.host_hello_json.as_bytes());
    let pake_hello: HostHello = serde_json::from_slice(&unsealed_pake_hello).unwrap();
    let pake_signing_pub = decode_hybrid_pub(&pk.responder_signing_pub_hex);
    let pake_key_proof = b64url_decode(&pake_hello.key_proof).unwrap();
    verify_host_key_proof(
        &pake_signing_pub,
        &p_init_h_pre,
        &p_resp_static_pub,
        &pake_key_proof,
    )
    .unwrap();
    let post_msg2 = *p_init.get_handshake_hash();
    assert_eq!(hex::encode(post_msg2), pk.post_msg2_handshake_hash_hex);
    assert_eq!(pairing_sas(&post_msg2), pk.pairing_sas);

    // Wrong key fails unseal
    assert_eq!(
        unseal_pake_host_hello(&[0xFF; 32], &p_init_h_pre, &sealed_slice),
        Err(CoreError::PairingAuthFailed)
    );

    let init_confirm_mac = compute_pake_init_mac(
        &pake_keys.pake_confirm_key,
        &post_msg2,
        pk.pair_claim_json.as_bytes(),
    );
    assert_eq!(hex::encode(init_confirm_mac), pk.init_confirm_mac_hex);
    let msg3_payload =
        pad_pake_msg3_payload(&init_confirm_mac, pk.pair_claim_json.as_bytes()).unwrap();
    assert_eq!(hex::encode(&msg3_payload), pk.msg3_payload_hex);
    let (unpadded_mac, unpadded_claim) = unpad_pake_msg3_payload(&msg3_payload).unwrap();
    assert_eq!(unpadded_mac, init_confirm_mac);
    assert_eq!(unpadded_claim, pk.pair_claim_json.as_bytes());

    let pm3 = p_init.write_message_vec(&msg3_payload).unwrap();
    let pf3 = encode_frame(&pm3).unwrap();
    assert_eq!(hex::encode(&pf3), pk.msg3_frame_hex);
    let pdec3 = p_resp
        .read_message_vec(decode_frame(&pf3).unwrap().0)
        .unwrap();
    assert_eq!(&*pdec3, msg3_payload.as_slice());
    assert_eq!(
        hex::encode(p_init.get_handshake_hash()),
        pk.final_handshake_hash_hex
    );

    let mut p_init_tx = p_init.into_transport_mode().unwrap();
    let mut p_resp_tx = p_resp.into_transport_mode().unwrap();
    let (p_exp_reconn, p_exp_mbox) = p_init_tx.export_v2_secrets(&p_resp_static_pub);
    assert_eq!(hex::encode(*p_exp_reconn), pk.exported_reconnect_secret_hex);
    assert_eq!(hex::encode(*p_exp_mbox), pk.exported_mailbox_secret_hex);

    let pr_payload = pad_v2_pair_response(pk.pair_response_json.as_bytes()).unwrap();
    assert_eq!(hex::encode(&pr_payload), pk.pair_response_payload_hex);
    let pr_ct = p_resp_tx.write_message_vec(&pr_payload).unwrap();
    let pr_frame = encode_frame(&pr_ct).unwrap();
    assert_eq!(hex::encode(&pr_frame), pk.pair_response_frame_hex);
    let pdec4 = p_init_tx
        .read_message_vec(decode_frame(&pr_frame).unwrap().0)
        .unwrap();
    assert_eq!(&*pdec4, pr_payload.as_slice());
    assert_eq!(
        unpad_v2_pair_response(&pdec4).unwrap(),
        pk.pair_response_json.as_bytes()
    );
    assert_eq!(
        decode_hybrid_pub(&pk.responder_signing_pub_hex).to_b64url(),
        serde_json::from_str::<HostHello>(&pk.host_hello_json)
            .unwrap()
            .signing_pub
    );
}

mod group_vectors {
    use super::{decode_hex_array, vectors_dir};
    use std::fs;

    use serde_json::Value;
    use tendril_core::crypto::{HybridSigningPublicKey, SigningKeypair};
    use tendril_core::error::CoreError;
    use tendril_core::grants::{Grant, grant_signed_bytes, verify_grant_signature};
    use tendril_core::group::{
        GroupBook, GroupIngestStatus, GroupManifest, GroupSeq, derive_group_mailbox_secret,
        derive_pair_bootstrap, encode_group_rendezvous_frame, group_id_from_root,
        group_manifest_signed_bytes, verify_group_manifest,
    };
    use tendril_core::wire::{InnerFrameType, SessionHello, encode_inner_frame};

    fn error_name(err: &CoreError) -> &'static str {
        match err {
            CoreError::InvalidGroupManifest(_) => "InvalidGroupManifest",
            CoreError::InvalidGroupCapabilityScope(_) => "InvalidGroupCapabilityScope",
            CoreError::GroupSeqRollback { .. } => "GroupSeqRollback",
            CoreError::GroupManifestFork { .. } => "GroupManifestFork",
            CoreError::GroupMemberRevoked(_) => "GroupMemberRevoked",
            CoreError::GroupNotFound(_) => "GroupNotFound",
            CoreError::GroupUnauthorized(_) => "GroupUnauthorized",
            CoreError::GroupManifestTooLarge { .. } => "GroupManifestTooLarge",
            CoreError::GroupWireDowngrade { .. } => "GroupWireDowngrade",
            CoreError::InvalidSignature => "InvalidSignature",
            other => panic!("unexpected error {other:?}"),
        }
    }

    fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
        v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))
    }

    #[test]
    fn groups_vectors_match_core() {
        let text = fs::read_to_string(vectors_dir().join("groups.json")).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        let now = v["now_unix"].as_u64().unwrap();

        assert_eq!(
            hex::decode(str_of(&v, "manifest_domain_hex")).unwrap(),
            b"tendril-group-v1\0"
        );

        for (name, entry) in v["keys"].as_object().unwrap() {
            let seed: [u8; 32] = decode_hex_array(str_of(entry, "signing_seed_hex"));
            let sk = SigningKeypair::from_seed(seed);
            assert_eq!(
                hex::encode(sk.public_bytes()),
                str_of(entry, "signing_pub_hex"),
                "{name}"
            );
            let scalar: [u8; 32] = decode_hex_array(str_of(entry, "static_scalar_hex"));
            let st = tendril_core::crypto::StaticKeypair::from_scalar(scalar);
            assert_eq!(
                hex::encode(st.public_bytes()),
                str_of(entry, "static_pub_hex")
            );
            assert_eq!(st.device_id(), str_of(entry, "device_id"));
        }

        let gid = &v["group_id"];
        let root_pub = HybridSigningPublicKey::from_bytes(
            &hex::decode(str_of(gid, "root_signing_pub_hex")).unwrap(),
        )
        .unwrap();
        assert_eq!(group_id_from_root(&root_pub), str_of(gid, "group_id"));

        let chain = v["chain"].as_array().unwrap();
        let mut book = GroupBook::new();
        let mut parsed = Vec::new();
        for entry in chain {
            let manifest: GroupManifest =
                serde_json::from_value(entry["manifest"].clone()).unwrap();
            let signed = group_manifest_signed_bytes(&manifest.unsigned()).unwrap();
            assert_eq!(hex::encode(&signed), str_of(entry, "signed_bytes_hex"));
            assert_eq!(
                manifest.to_wire_bytes().unwrap().len() as u64,
                entry["wire_len"].as_u64().unwrap()
            );
            let verified = verify_group_manifest(&manifest, now, None).unwrap();
            assert_eq!(verified.signed_bytes(), signed.as_slice());
            book.ingest_group_manifest(&manifest, now, None).unwrap();
            parsed.push(manifest);
        }
        assert!(!parsed[0].signer_signing_pub.is_some());
        assert!(parsed[4].admin_grant.is_some() && parsed[4].signer_signing_pub.is_some());

        let grant: Grant = serde_json::from_value(v["admin_grant"]["grant"].clone()).unwrap();
        assert_eq!(
            hex::encode(grant_signed_bytes(&grant.unsigned()).unwrap()),
            str_of(&v["admin_grant"], "signed_bytes_hex")
        );
        verify_grant_signature(&grant, &root_pub).unwrap();
        assert_eq!(parsed[4].admin_grant.as_ref(), Some(&grant));
        let co_pub =
            HybridSigningPublicKey::from_b64url(parsed[4].signer_signing_pub.as_deref().unwrap())
                .unwrap();
        assert_eq!(
            grant.caps,
            vec![format!(
                "group.admin:{}/{}",
                str_of(gid, "group_id"),
                hex::encode(co_pub.sha256_hash())
            )]
        );

        for case in v["rejections"].as_array().unwrap() {
            let name = str_of(case, "name");
            let manifest: GroupManifest = serde_json::from_value(case["manifest"].clone()).unwrap();
            let mut book = GroupBook::new();
            if let Some(idx) = case["prior_index"].as_u64() {
                for prior in &parsed[..=usize::try_from(idx).unwrap()] {
                    book.ingest_group_manifest(prior, now, None).unwrap();
                }
            }
            let err = book
                .ingest_group_manifest(&manifest, now, None)
                .expect_err(name);
            assert_eq!(
                error_name(&err),
                str_of(case, "expected_error"),
                "{name}: {err:?}"
            );
        }

        for case in v["same_seq_replays"].as_array().unwrap() {
            let name = str_of(case, "name");
            let manifest: GroupManifest = serde_json::from_value(case["manifest"].clone()).unwrap();
            let idx = usize::try_from(case["prior_index"].as_u64().unwrap()).unwrap();
            let mut book = GroupBook::new();
            for prior in &parsed[..=idx] {
                book.ingest_group_manifest(prior, now, None).unwrap();
            }
            let outcome = book
                .ingest_group_manifest(&manifest, now, None)
                .expect(name);
            assert_eq!(outcome.status, GroupIngestStatus::Unchanged, "{name}");
        }

        for case in v["parse_rejections"].as_array().unwrap() {
            let bytes = serde_json::to_vec(&case["manifest"]).unwrap();
            assert!(
                matches!(
                    GroupManifest::from_wire_bytes(&bytes),
                    Err(CoreError::Json(_))
                ),
                "{}",
                str_of(case, "name")
            );
        }
        assert_eq!(v["limits"]["max_seq"].as_u64(), Some((1 << 53) - 1));
        assert_eq!(v["limits"]["max_seq_jump"].as_u64(), Some(1024));

        let pb = &v["pair_bootstrap"];
        let key: [u8; 32] = decode_hex_array(str_of(pb, "group_rendezvous_key_hex"));
        let out = derive_pair_bootstrap(
            &key,
            pb["seq"].as_u64().unwrap(),
            str_of(pb, "id_a"),
            str_of(pb, "id_b"),
        );
        assert_eq!(hex::encode(*out), str_of(pb, "output_hex"));
        let swapped = derive_pair_bootstrap(
            &key,
            pb["seq"].as_u64().unwrap(),
            str_of(pb, "id_b"),
            str_of(pb, "id_a"),
        );
        assert_eq!(*out, *swapped);

        let gm = &v["group_mailbox"];
        let key: [u8; 32] = decode_hex_array(str_of(gm, "group_rendezvous_key_hex"));
        let out = derive_group_mailbox_secret(
            &key,
            gm["seq"].as_u64().unwrap(),
            str_of(gm, "member_device_id"),
        );
        assert_eq!(hex::encode(*out), str_of(gm, "output_hex"));

        let rf = &v["rendezvous_frame"];
        let key: [u8; 32] = decode_hex_array(str_of(rf, "group_rendezvous_key_hex"));
        let frame = encode_group_rendezvous_frame(
            str_of(rf, "group_id"),
            rf["seq"].as_u64().unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(hex::encode(&frame[..]), str_of(rf, "frame_hex"));
        assert_eq!(
            hex::encode(encode_inner_frame(InnerFrameType::GroupRendezvous, &frame[..]).unwrap()),
            str_of(rf, "inner_frame_hex")
        );

        let hello: SessionHello =
            serde_json::from_str(str_of(&v["session_hello_groups"], "json")).unwrap();
        assert_eq!(
            hello.groups,
            Some(vec![
                GroupSeq {
                    group_id: str_of(gid, "group_id").to_string(),
                    seq: 6
                },
                GroupSeq {
                    group_id: "grp_0123456789abcdef".to_string(),
                    seq: 1
                },
            ])
        );
        assert_eq!(
            serde_json::to_string(&hello).unwrap(),
            str_of(&v["session_hello_groups"], "json")
        );
    }
}

mod route_vectors {
    use super::{decode_hex_array, vectors_dir};
    use std::fs;

    use serde_json::Value;
    use tendril_core::crypto::{
        HYBRID_SIG_LEN, HybridSigningPublicKey, SigningKeypair, StaticKeypair,
    };
    use tendril_core::error::CoreError;
    use tendril_core::identity::EndpointIdentity;
    use tendril_core::routes::{ROUTE_SET_DOMAIN, RouteSet};
    use tendril_core::wire::{
        InnerFrameType, SessionHello, decode_inner_frame, encode_inner_frame,
    };

    fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
        v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))
    }

    fn hex_of(v: &Value, key: &str) -> Vec<u8> {
        hex::decode(str_of(v, key)).unwrap()
    }

    #[test]
    fn route_set_vectors_match_byte_for_byte() {
        let text = fs::read_to_string(vectors_dir().join("routes.json")).unwrap();
        let doc: Value = serde_json::from_str(&text).unwrap();
        let v = &doc["route_set"];

        assert_eq!(hex_of(v, "domain_hex"), ROUTE_SET_DOMAIN);
        let id = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(decode_hex_array(str_of(v, "static_scalar_hex"))),
            SigningKeypair::from_seeds(
                decode_hex_array(str_of(v, "signing_seed_hex")),
                decode_hex_array(str_of(v, "signing_mldsa_seed_hex")),
            ),
        );
        assert_eq!(
            hex_of(v, "static_pub_hex"),
            id.static_key().public_bytes().to_vec()
        );
        let signing_pub =
            HybridSigningPublicKey::from_bytes(&hex_of(v, "signing_pub_hex")).unwrap();
        assert_eq!(&signing_pub, id.signing_key().public_key());
        assert_eq!(hex_of(v, "sh_hex"), signing_pub.sha256_hash().to_vec());

        let cases = v["sign_deterministic"].as_array().unwrap();
        assert!(cases.len() >= 2);
        for case in cases {
            let name = str_of(case, "name");
            let routes: Vec<String> = case["routes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap().to_owned())
                .collect();
            let set = RouteSet::sign_deterministic(
                &id,
                case["seq"].as_u64().unwrap(),
                case["issued_at"].as_u64().unwrap(),
                routes.clone(),
            )
            .unwrap();
            let body = hex_of(case, "body_hex");
            let sig = hex_of(case, "sig_hex");
            assert_eq!(sig.len(), HYBRID_SIG_LEN, "{name}");
            let mut signed = ROUTE_SET_DOMAIN.to_vec();
            signed.extend_from_slice(&body);
            assert_eq!(hex_of(case, "signed_bytes_hex"), signed, "{name}");
            assert_eq!(set.signed_bytes(), signed, "{name}");
            let mut payload = body.clone();
            payload.extend_from_slice(&sig);
            assert_eq!(set.encode(), payload, "{name}");

            let decoded = RouteSet::decode(&payload).unwrap();
            assert_eq!(decoded, set, "{name}");
            assert_eq!(decoded.routes, routes, "{name}");
            decoded.verify(&signing_pub).unwrap();

            let inner = encode_inner_frame(InnerFrameType::RouteSet, &payload).unwrap();
            assert_eq!(inner[0], 0x0C);
            let (kind, inner_payload) = decode_inner_frame(&inner).unwrap();
            assert_eq!(kind, InnerFrameType::RouteSet);
            assert_eq!(inner_payload, &payload[..]);
        }

        let rejections = v["decode_rejections"].as_array().unwrap();
        assert!(!rejections.is_empty());
        for case in rejections {
            let mut payload = hex_of(case, "body_hex");
            let filler = usize::try_from(case["zero_filler_len"].as_u64().unwrap()).unwrap();
            payload.resize(payload.len() + filler, 0);
            assert_eq!(
                RouteSet::decode(&payload),
                Err(CoreError::InvalidInnerFramePayload("route set")),
                "{}",
                str_of(case, "name")
            );
        }

        let hello_vec = &doc["session_hello_route_seq"];
        let hello: SessionHello = serde_json::from_str(str_of(hello_vec, "json")).unwrap();
        assert_eq!(hello.route_seq, hello_vec["route_seq"].as_u64());
        assert_eq!(
            serde_json::to_string(&hello).unwrap(),
            str_of(hello_vec, "json")
        );
    }

    #[test]
    fn pairing_route_statement_vector_matches_byte_for_byte() {
        use tendril_core::crypto::b64url_encode;
        use tendril_core::pairing::{
            PAIRING_ROUTES_DOMAIN, PairingUri, RouteCheck, route_statement_input,
            sign_route_statement,
        };

        let text = fs::read_to_string(vectors_dir().join("routes.json")).unwrap();
        let doc: Value = serde_json::from_str(&text).unwrap();
        let keys = &doc["route_set"];
        let id = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(decode_hex_array(str_of(keys, "static_scalar_hex"))),
            SigningKeypair::from_seeds(
                decode_hex_array(str_of(keys, "signing_seed_hex")),
                decode_hex_array(str_of(keys, "signing_mldsa_seed_hex")),
            ),
        );
        let v = &doc["pairing_route_statement"];
        assert_eq!(hex_of(v, "domain_hex"), PAIRING_ROUTES_DOMAIN);
        assert_eq!(
            hex_of(v, "ed25519_pub_hex"),
            id.signing_key().ed25519_public_bytes().to_vec()
        );

        let prefix = str_of(v, "uri_bytes_before_rs");
        let input = route_statement_input(prefix);
        assert_eq!(input, hex_of(v, "rs_input_hex"));
        assert!(input.starts_with(PAIRING_ROUTES_DOMAIN));
        let sig = sign_route_statement(&id, prefix);
        assert_eq!(sig.to_vec(), hex_of(v, "rs_hex"));

        let uri = str_of(v, "uri");
        assert_eq!(uri, format!("{prefix}&rs={}", b64url_encode(&sig)));
        let parsed = PairingUri::parse(uri).unwrap();
        assert_eq!(parsed.try_encode().unwrap(), uri);
        assert_eq!(parsed.route_seq(), v["route_seq"].as_u64());
        let RouteCheck::Verified(statement) =
            parsed.verify_route_statement(id.signing_key().public_key())
        else {
            panic!("vector route statement must verify");
        };
        let hints: Vec<String> = v["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(statement.hints(), hints.as_slice());
        assert_eq!(Some(statement.route_seq()), v["route_seq"].as_u64());
    }

    fn error_code(err: &CoreError) -> &'static str {
        match err {
            CoreError::HostKeyUnverified => "host_key_unverified",
            CoreError::InvalidPairingUri(_) => "invalid_pairing_uri",
            other => panic!("unexpected refusal {other:?}"),
        }
    }

    /// The verdict of a URI-bound v1 initiator (none when the host pin fails) and whether it
    /// wrote `msg3` (from `msg2`, or from `commit_claim` when deferred) or refused.
    fn v1_replay(
        host: &EndpointIdentity,
        binding: &tendril_core::pairing::PairRouteBinding,
        deferred: bool,
    ) -> (
        Option<tendril_core::pairing::PairRouteVerdict>,
        Result<bool, CoreError>,
    ) {
        use tendril_core::pairing::{
            PairAction, PairingCodeKind, PairingConfig, PairingInitiator, PairingManager,
            PairingPathKind, PairingResponder,
        };
        let writes = |actions: &[PairAction]| {
            actions
                .iter()
                .any(|a| matches!(a, PairAction::WriteBytes(b) if !b.is_empty()))
        };
        let bytes = |actions: Vec<PairAction>| -> Vec<u8> {
            actions
                .into_iter()
                .filter_map(|a| match a {
                    PairAction::WriteBytes(b) => Some(b),
                    _ => None,
                })
                .flatten()
                .collect()
        };
        let cli = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x71; 32]),
            SigningKeypair::from_seed([0x72; 32]),
        );
        let mut mgr = PairingManager::new(PairingConfig::default());
        let code = mgr
            .issue_code(PairingCodeKind::Remote3Group, PAIR_NOW)
            .unwrap();
        let mut init = PairingInitiator::new(&cli, "Cli", "cli", &code, None, None)
            .unwrap()
            .with_route_binding(binding.clone());
        if deferred {
            init = init.with_deferred_claim();
        }
        let mut resp = PairingResponder::new(host, PairingPathKind::Remote, None).unwrap();
        let mut roster = tendril_core::roster::Roster::new();
        let m1 = bytes(init.start().unwrap());
        let m2 = bytes(
            resp.feed_bytes(&m1, PAIR_NOW, &mut mgr, &mut roster)
                .unwrap(),
        );
        let result = match init.feed_bytes(&m2) {
            Ok(actions) if deferred => {
                assert!(!writes(&actions), "no msg3 before commit");
                init.commit_claim()
            }
            fed => fed,
        };
        assert_eq!(mgr.live_code_count(PAIR_NOW), 1);
        (init.route_verdict().cloned(), result.map(|a| writes(&a)))
    }

    fn v2_replay(
        host: &EndpointIdentity,
        binding: &tendril_core::pairing::PairRouteBinding,
        deferred: bool,
    ) -> (
        Option<tendril_core::pairing::PairRouteVerdict>,
        Result<bool, CoreError>,
    ) {
        use tendril_core::pairing::{
            PairingCodeKind, PairingConfig, PairingManager, PairingPathKind,
        };
        use tendril_core::v2::{
            PakeArgon2Params, V2PairAction, V2PakePairInitiator, V2PakePairResponder,
        };
        let writes = |actions: &[V2PairAction]| {
            actions
                .iter()
                .any(|a| matches!(a, V2PairAction::WriteBytes(b) if !b.is_empty()))
        };
        let bytes = |actions: Vec<V2PairAction>| -> Vec<u8> {
            actions
                .into_iter()
                .filter_map(|a| match a {
                    V2PairAction::WriteBytes(b) => Some(b),
                    _ => None,
                })
                .flatten()
                .collect()
        };
        let cli = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([0x71; 32]),
            SigningKeypair::from_seed([0x72; 32]),
        );
        let params = PakeArgon2Params::production();
        let mut mgr = PairingManager::new(PairingConfig::default());
        let code = mgr
            .issue_code(PairingCodeKind::Remote3Group, PAIR_NOW)
            .unwrap();
        let mut init = V2PakePairInitiator::new(&cli, "Cli", "cli", &code, None, params)
            .unwrap()
            .with_route_binding(binding.clone());
        if deferred {
            init = init.with_deferred_claim();
        }
        let mut resp = V2PakePairResponder::new(host, PairingPathKind::Remote, params).unwrap();
        let mut roster = tendril_core::roster::Roster::new();
        let m1 = bytes(init.start().unwrap());
        let m2 = bytes(
            resp.feed_bytes(&m1, PAIR_NOW, &mut mgr, &mut roster)
                .unwrap(),
        );
        let result = match init.feed_bytes(&m2) {
            Ok(actions) if deferred => {
                assert!(!writes(&actions), "no msg3 before commit");
                init.commit_claim()
            }
            fed => fed,
        };
        assert_eq!(mgr.live_code_count(PAIR_NOW), 1);
        (init.route_verdict().cloned(), result.map(|a| writes(&a)))
    }

    const PAIR_NOW: u64 = 1_795_564_800;

    #[test]
    fn pairing_route_check_vectors_replay_on_both_wires() {
        use tendril_core::pairing::{PairRouteBinding, PairingUri};

        let text = fs::read_to_string(vectors_dir().join("routes.json")).unwrap();
        let doc: Value = serde_json::from_str(&text).unwrap();
        let keys_of = |v: &Value| {
            (
                StaticKeypair::from_scalar(decode_hex_array(str_of(v, "static_scalar_hex"))),
                SigningKeypair::from_seeds(
                    decode_hex_array(str_of(v, "signing_seed_hex")),
                    decode_hex_array(str_of(v, "signing_mldsa_seed_hex")),
                ),
            )
        };
        let keys = &doc["route_set"];
        let (static_key, signing_key) = keys_of(keys);
        let host = EndpointIdentity::from_keys(static_key, signing_key);
        let v = &doc["pairing_route_check"];
        let (old_static, old_signing) = keys_of(&v["uri_identity"]);
        let mut rotated = EndpointIdentity::from_keys(old_static, old_signing);
        let (static_key, signing_key) = keys_of(keys);
        rotated
            .rotate(
                static_key,
                signing_key,
                v["uri_identity"]["rotated_at"].as_u64().unwrap(),
            )
            .unwrap();
        let key = host.signing_key().public_key();
        assert_eq!(rotated.signing_key().public_key(), key);
        let cases = v["cases"].as_array().unwrap();
        let names: Vec<&str> = cases.iter().map(|c| str_of(c, "name")).collect();
        assert_eq!(
            names,
            [
                "verified",
                "unsigned",
                "route_key_rotated",
                "route_key_rotated_stale_rs",
                "invalid_rs",
                "rp_mismatch",
                "rp_mismatch_and_invalid_rs",
                "operator_key_mismatch",
                "unchained_key",
            ]
        );
        for case in cases {
            let name = str_of(case, "name");
            assert_eq!(
                hex_of(case, "presented_static_pub_hex"),
                host.static_key().public_bytes().to_vec()
            );
            assert_eq!(
                hex_of(case, "presented_ed25519_pub_hex"),
                key.ed25519_bytes().to_vec()
            );
            assert_eq!(
                hex_of(case, "presented_signing_pub_sha256_hex"),
                key.sha256_hash().to_vec()
            );
            let wires: Vec<&str> = case["wires"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| w.as_str().unwrap())
                .collect();
            assert_eq!(wires, ["v1", "v2"], "{name}");
            let responder = match str_of(case, "responder") {
                "uri_key" | "unrelated_key" => &host,
                "rotated_from_uri_key" => &rotated,
                other => panic!("{name}: unknown responder {other}"),
            };
            assert_eq!(
                case["presented_rotation_seq"].as_u64(),
                Some(responder.rotation_chain().len() as u64),
                "{name}"
            );
            let operator = case
                .get("operator_relay_key_hex")
                .and_then(Value::as_str)
                .map(decode_hex_array::<32>);
            let uri = PairingUri::parse(str_of(case, "uri")).unwrap();
            let binding = PairRouteBinding::new(Some(uri), operator).unwrap();
            let pin_ok = case["pin_ok"].as_bool().unwrap();
            let relay_pub_ok = case["relay_pub_ok"].as_bool();
            let route_check = case["route_check"].as_str();
            let commit_error = case["commit_error"].as_str();
            for deferred in [true, false] {
                for (wire, (verdict, result)) in [
                    ("v1", v1_replay(responder, &binding, deferred)),
                    ("v2", v2_replay(responder, &binding, deferred)),
                ] {
                    let at = format!("{name} {wire} deferred={deferred}");
                    assert_eq!(verdict.is_some(), pin_ok, "{at}");
                    if let Some(verdict) = &verdict {
                        assert_eq!(verdict, &binding.verdict(key), "{at}");
                    }
                    assert_eq!(
                        verdict.as_ref().map(|v| v.relay_pub_ok()),
                        relay_pub_ok,
                        "{at}"
                    );
                    assert_eq!(
                        verdict.as_ref().map(|v| v.route_check().as_str()),
                        route_check,
                        "{at}"
                    );
                    match (commit_error, result) {
                        (None, Ok(true)) => {}
                        (Some(code), Err(err)) => assert_eq!(error_code(&err), code, "{at}"),
                        (want, got) => panic!("{at}: want {want:?}, got {got:?}"),
                    }
                }
            }
        }
    }
}

/// `spec/pairing-v1.md` Section 7.5: the route request claim and the reply route set cases.
fn m2m_route_set_replies_match(
    v: &M2mEnrollmentVector,
    resp_static_pub: &[u8; 32],
    resp_signing_pub: &HybridSigningPublicKey,
) {
    let request: PairClaim = serde_json::from_str(&v.route_request_claim_json).unwrap();
    let base: PairClaim = serde_json::from_str(&v.pair_claim_json).unwrap();
    assert_eq!(base.route_seq, None);
    assert_eq!(request.route_seq, Some(0));
    assert_eq!(
        PairClaim {
            route_seq: None,
            ..request
        },
        base
    );

    let names: Vec<&str> = v
        .route_set_replies
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["host_signed", "other_signer"]);
    for case in &v.route_set_replies {
        let resp: PairResponse = serde_json::from_str(&case.pair_response_json).unwrap();
        let PairResponse::Success {
            device_id: dev,
            status,
            host_signing_pub,
            route_set: Some(RouteSetField::Encoded(encoded)),
        } = resp
        else {
            panic!("{}: success reply with route_set", case.name);
        };
        assert_eq!(dev, v.initiator_device_id);
        assert_eq!(status, "active");
        assert_eq!(host_signing_pub, resp_signing_pub.to_b64url());
        let payload = hex::decode(&case.route_set_payload_hex).unwrap();
        assert_eq!(b64url_decode(&encoded).unwrap(), payload, "{}", case.name);

        let set = RouteSet::decode(&payload).unwrap();
        assert_eq!(set.static_pub, *resp_static_pub);
        assert_eq!(set.sh, resp_signing_pub.sha256_hash());
        assert_eq!((set.seq, set.issued_at), (case.seq, case.issued_at));
        assert_eq!(set.routes, case.routes);
        assert_eq!(
            hex::encode(set.signed_bytes()),
            case.route_set_signed_bytes_hex
        );
        let signer = decode_hybrid_pub(&case.signer_signing_pub_hex);
        set.verify(&signer).expect("signed by the named signer");

        let result = verify_enrollment_route_set(&encoded, resp_static_pub, resp_signing_pub);
        match case.expect.as_str() {
            "verified" => {
                assert_eq!(&signer, resp_signing_pub);
                assert_eq!(result, Ok(set));
            }
            "bad_signature" => {
                assert_ne!(&signer, resp_signing_pub);
                assert_eq!(result, Err(EnrollmentRouteReject::BadSignature));
            }
            other => panic!("unknown expectation {other}"),
        }
    }
}

mod refusal {
    use super::*;
    use serde_json::Value;
    use tendril_core::crypto::{StaticKeypair, hkdf_sha256_32};
    use tendril_core::error::RefusalReason;
    use tendril_core::identity::EndpointIdentity;
    use tendril_core::refusal::{RefusalLimiter, RefusalMode};
    use tendril_core::session::{SessionAction, SessionCloseCode, SessionMachine};
    use tendril_core::v2::{
        derive_refusal_seal_key, open_v2_refusal_envelope, seal_v2_refusal_envelope,
    };

    fn load(file: &str, key: &str) -> Value {
        let raw = fs::read_to_string(vectors_dir().join(file)).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        v[key].clone()
    }

    fn s<'a>(v: &'a Value, key: &str) -> &'a str {
        v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))
    }

    fn writes(actions: &[SessionAction]) -> Vec<u8> {
        actions
            .iter()
            .filter_map(|a| match a {
                SessionAction::WriteBytes(b) => Some(b.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    #[test]
    fn session_refusal_v1_replays_through_session_machines() {
        let v = load("handshake.json", "session_refusal_v1");
        let now = v["now_unix"].as_u64().unwrap();
        let init_eph = decode_hex_array::<32>(s(&v, "initiator_ephem_scalar_hex"));
        let resp_eph = decode_hex_array::<32>(s(&v, "responder_ephem_scalar_hex"));
        let init_seeds = NoiseHfsSeeds::from_ephemeral_seed(init_eph);
        let resp_seeds = NoiseHfsSeeds::from_ephemeral_seed(resp_eph);
        let mut keygen = init_seeds.mlkem_d.to_vec();
        keygen.extend_from_slice(&init_seeds.mlkem_z);
        assert_eq!(
            hex::encode(keygen),
            s(&v, "initiator_mlkem768_keygen_seed_hex")
        );
        assert_eq!(
            hex::encode(resp_seeds.mlkem_m),
            s(&v, "responder_mlkem768_encaps_seed_hex")
        );

        let host = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(decode_hex_array(s(&v, "responder_static_scalar_hex"))),
            SigningKeypair::from_seeds(
                decode_hex_array(s(&v, "responder_signing_seed_hex")),
                decode_hex_array(s(&v, "responder_signing_mldsa_seed_hex")),
            ),
        );
        let cli = EndpointIdentity::from_keys(
            StaticKeypair::from_scalar(decode_hex_array(s(&v, "initiator_static_scalar_hex"))),
            SigningKeypair::from_seed([0x01; 32]),
        );
        assert_eq!(cli.device_id(), s(&v, "revoked_device_id"));
        let mut host_roster = Roster::new();
        host_roster
            .record_pending_pair(
                *cli.static_key().public_bytes(),
                None,
                "Phone".into(),
                "ios".into(),
                "sas".into(),
            )
            .unwrap();
        host_roster
            .confirm_peer(&cli.device_id(), Some("sas"))
            .unwrap();
        host_roster
            .revoke_peer_at(&cli.device_id(), true, now)
            .unwrap();
        let mut cli_roster = Roster::new();
        cli_roster
            .insert_pinned_host(
                host.host_id().to_string(),
                "Host".into(),
                *host.static_key().public_bytes(),
                Some(host.signing_key().public_key().clone()),
                0,
                vec![],
            )
            .unwrap();

        let mut init =
            SessionMachine::new_initiator(&cli, host.host_id(), None, None, Some(init_eph))
                .unwrap();
        let mut resp =
            SessionMachine::new_responder_with_refusal(&host, Some(resp_eph), RefusalMode::Enabled)
                .unwrap()
                .with_deterministic_host_key_proof_for_testing_only();
        let mut limiter = RefusalLimiter::new();
        let start = writes(&init.start().unwrap());
        assert_eq!(hex::encode(&start[..6]), s(&v, "preamble_hex"));
        assert_eq!(hex::encode(&start[6..]), s(&v, "msg1_frame_hex"));
        let m2 = writes(
            &resp
                .feed_bytes_with_limiter(&start, now, 1, &mut host_roster, &mut limiter)
                .unwrap(),
        );
        assert_eq!(hex::encode(&m2), s(&v, "msg2_frame_hex"));
        let m3 = writes(&init.feed_bytes(&m2, now, 2, &mut cli_roster).unwrap());
        assert_eq!(hex::encode(&m3), s(&v, "msg3_frame_hex"));
        let refused = resp
            .feed_bytes_with_limiter(&m3, now, 3, &mut host_roster, &mut limiter)
            .unwrap();
        let close = writes(&refused);
        assert_eq!(close.len(), 21);
        assert_eq!(hex::encode(&close), s(&v, "close_frame_hex"));
        assert_eq!(
            refused.last(),
            Some(&SessionAction::Refused {
                peer_device_id: cli.device_id(),
                code: SessionCloseCode::PEER_REVOKED,
            })
        );
        assert_eq!(
            v["close_code"].as_u64(),
            Some(u64::from(SessionCloseCode::PEER_REVOKED))
        );
        assert_eq!(s(&v, "close_inner_hex"), "070fa1");
        assert_eq!(
            init.feed_bytes(&close, now, 4, &mut cli_roster).unwrap(),
            vec![SessionAction::CloseTransport {
                code: SessionCloseCode::PEER_REVOKED,
                reason: String::new(),
            }]
        );
    }

    #[test]
    fn v2_refusal_envelopes_match_byte_for_byte() {
        let v = load("wire_v2.json", "v2_refusal");
        let secret = decode_hex_array::<32>(s(&v, "reconnect_secret_hex"));
        let nonce = decode_hex_array::<16>(s(&v, "rendezvous_nonce_hex"));
        let h_pre = decode_hex_array::<32>(s(&v, "h_pre_hex"));
        let remote = decode_hex_array::<32>(s(&v, "remote_static_pub_hex"));
        let bucket = usize::try_from(v["bucket"].as_u64().unwrap()).unwrap();
        assert_eq!(bucket, tendril_core::v2::V2_MSG2_ENVELOPE_LEN);
        assert_eq!(s(&v, "refusal_seal_info"), "tendril-v2-refusal-seal");
        assert_eq!(
            hex::encode(*derive_refusal_seal_key(&secret, &nonce)),
            s(&v, "refusal_seal_key_hex")
        );
        assert_eq!(
            hex::encode(*hkdf_sha256_32(&secret, &nonce, b"tendril-v2-hello-seal")),
            s(&v, "hello_seal_key_hex")
        );
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 2);
        for case in cases {
            let code = u16::try_from(case["code"].as_u64().unwrap()).unwrap();
            let reason = RefusalReason::from_close_code(code).unwrap();
            let sealed = seal_v2_refusal_envelope(&secret, &nonce, &h_pre, bucket, reason).unwrap();
            assert_eq!(sealed.len(), bucket);
            assert_eq!(hex::encode(&sealed), s(case, "sealed_refusal_hex"));
            assert_eq!(
                open_v2_refusal_envelope(&secret, &nonce, &h_pre, &sealed, &remote),
                Ok(reason)
            );
        }
        let negatives = v["negatives"].as_array().unwrap();
        assert_eq!(negatives.len(), 5);
        for n in negatives {
            let env = hex::decode(s(n, "envelope_hex")).unwrap();
            let got = match s(n, "open_with") {
                "hello" => unseal_v2_hello_envelope(&secret, &nonce, &h_pre, &env).map(|_| ()),
                _ => open_v2_refusal_envelope(&secret, &nonce, &h_pre, &env, &remote).map(|_| ()),
            };
            let code = match got {
                Err(CoreError::HostKeyUnverified) => "host_key_unverified",
                Err(CoreError::ProtocolViolation(_)) => "protocol_violation",
                other => panic!("{}: {other:?}", s(n, "name")),
            };
            assert_eq!(code, s(n, "expected_error"), "{}", s(n, "name"));
        }
    }
}

fn meeting_vectors() -> serde_json::Value {
    let raw = fs::read_to_string(vectors_dir().join("meeting.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn vstr<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))
}

fn vu64(v: &serde_json::Value, key: &str) -> u64 {
    v[key].as_u64().unwrap_or_else(|| panic!("missing {key}"))
}

#[test]
fn meeting_constants_match_vectors() {
    let c = &meeting_vectors()["constants"];
    assert_eq!(vu64(c, "epoch_secs"), MEETING_EPOCH_SECS);
    assert_eq!(vu64(c, "skew_cover_secs"), MEETING_SKEW_COVER_SECS);
    assert_eq!(vu64(c, "max_code_ttl_secs"), MAX_MEETING_CODE_TTL_SECS);
    assert_eq!(vstr(c, "salt_domain_hex"), hex::encode(MEETING_SALT_DOMAIN));
    assert_eq!(vstr(c, "ed25519_info").as_bytes(), MEETING_ED25519_INFO);
    assert_eq!(vstr(c, "preamble_hex"), hex::encode(MEETING_PREAMBLE));
    let a = &c["argon2id"];
    assert_eq!(vu64(a, "t"), u64::from(PAKE_ARGON2_TIME));
    assert_eq!(vu64(a, "m_kib"), u64::from(PAKE_ARGON2_MEMORY_KIB));
    assert_eq!(vu64(a, "p"), u64::from(PAKE_ARGON2_PARALLELISM));
    assert_eq!(vu64(a, "len"), 32);
    assert_eq!(vu64(a, "version"), 19);
}

#[test]
fn meeting_derivations_match_vectors() {
    let v = meeting_vectors();
    let cases = v["derivations"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let mut pubs = std::collections::HashMap::new();
    for d in cases {
        let name = vstr(d, "name");
        let epoch = vu64(d, "epoch");
        let input = vstr(d, "relay_host_input");
        let kind = vstr(d, "relay_host_input_kind");
        let host = match kind {
            "url" => MeetingRelayHost::from_relay_url(input, None).unwrap(),
            "host" => MeetingRelayHost::new(input).unwrap(),
            other => panic!("{name}: input kind {other}"),
        };
        assert_eq!(host.as_str(), vstr(d, "relay_host_canonical"), "{name}");
        assert_eq!(
            normalize_code(vstr(d, "code")),
            vstr(d, "code_normalized"),
            "{name}"
        );
        assert_eq!(
            hex::encode(meeting_salt(&host, epoch)),
            vstr(d, "salt_hex"),
            "{name}"
        );
        let code = MeetingCode::parse_typed(vstr(d, "code")).unwrap();
        let key = meeting_key_for_vectors(&code, &host, epoch).unwrap();
        assert_eq!(hex::encode(*key), vstr(d, "meeting_key_hex"), "{name}");
        let mailbox = derive_meeting_mailbox(&code, &host, epoch).unwrap();
        assert_eq!(mailbox.epoch, epoch, "{name}");
        assert_eq!(
            hex::encode(mailbox.signing_key().to_bytes()),
            vstr(d, "mailbox_seed_hex"),
            "{name}"
        );
        assert_eq!(
            hex::encode(mailbox.mailbox_pub),
            vstr(d, "mailbox_pub_hex"),
            "{name}"
        );
        let helper = match kind {
            "url" => meeting_mailbox_pub_for_url(vstr(d, "code"), input, epoch),
            _ => meeting_mailbox_pub_for_host(vstr(d, "code"), input, epoch),
        };
        assert_eq!(
            hex::encode(helper.unwrap()),
            vstr(d, "mailbox_pub_hex"),
            "{name}"
        );
        pubs.insert(name, vstr(d, "mailbox_pub_hex"));
    }
    assert_eq!(pubs["base"], pubs["url_input"]);
    assert_eq!(pubs["ipv6_uncompressed"], pubs["ipv6_host"]);
    assert_eq!(pubs["idn_url_input"], pubs["idn_a_label"]);
    assert_ne!(pubs["base"], pubs["idn_a_label"]);
}

#[test]
fn meeting_host_rejections_match_vectors() {
    let v = meeting_vectors();
    let cases = v["host_rejections"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        let name = vstr(c, "name");
        let input = vstr(c, "relay_host_input");
        let want = vstr(c, "expected_error");
        let (host, helper) = match vstr(c, "input_kind") {
            "url" => (
                MeetingRelayHost::from_relay_url(input, None),
                meeting_mailbox_pub_for_url("TND-4F9K-22XQ-8N3P", input, 1),
            ),
            _ => (
                MeetingRelayHost::new(input),
                meeting_mailbox_pub_for_host("TND-4F9K-22XQ-8N3P", input, 1),
            ),
        };
        assert_eq!(host.unwrap_err().code(), want, "{name}");
        assert_eq!(helper.unwrap_err().code(), want, "{name}");
    }
}

#[test]
fn meeting_registration_spans_match_vectors() {
    let v = meeting_vectors();
    let cases = v["registration_spans"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for c in cases {
        let name = vstr(c, "name");
        let (issued, expires) = (vu64(c, "issued_at"), vu64(c, "expires_at"));
        assert_eq!(expires, issued + vu64(c, "ttl_secs"), "{name}");
        let got = meeting_registration_epochs(issued, expires);
        if let Some(code) = c.get("expected_error") {
            assert_eq!(got.unwrap_err().code(), code.as_str().unwrap(), "{name}");
            continue;
        }
        let epochs: Vec<u64> = got.unwrap().collect();
        let want = c["epochs"].as_array().unwrap();
        assert_eq!(epochs.len(), want.len(), "{name}");
        for (epoch, w) in epochs.iter().zip(want) {
            assert_eq!(*epoch, vu64(w, "epoch"), "{name}");
            let (nb, na) = meeting_ticket_window(issued, expires, *epoch);
            assert_eq!(nb, vu64(w, "not_before"), "{name}");
            assert_eq!(na, vu64(w, "not_after"), "{name}");
            assert_eq!(
                meeting_close_at(expires, *epoch),
                vu64(w, "close_at"),
                "{name}"
            );
        }
    }
}

#[test]
fn meeting_dial_plans_match_vectors() {
    let v = meeting_vectors();
    let cases = v["dial_plans"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let plan = meeting_dial_plan(vu64(c, "now_unix"));
        let name = vstr(c, "name");
        assert_eq!(plan.first, vu64(c, "first"), "{name}");
        assert_eq!(plan.second, c["second"].as_u64(), "{name}");
    }
}

#[test]
fn meeting_rejections_match_vectors() {
    let v = meeting_vectors();
    let cases = v["rejections"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        let name = vstr(c, "name");
        let code = vstr(c, "code");
        let want = vstr(c, "expected_error");
        assert_eq!(want, "pairing_code_invalid", "{name}");
        assert_eq!(
            MeetingCode::parse_typed(code).unwrap_err().code(),
            want,
            "{name}"
        );
        assert_eq!(
            meeting_mailbox_pub_for_host(code, "relay.example.com", 1)
                .unwrap_err()
                .code(),
            want,
            "{name}"
        );
    }
}

#[test]
fn meeting_ticket_matches_vectors() {
    let v = meeting_vectors();
    let t = &v["meeting_ticket"];
    let issuer =
        ed25519_dalek::SigningKey::from_bytes(&decode_hex_array::<32>(vstr(t, "issuer_seed_hex")));
    assert_eq!(
        hex::encode(issuer.verifying_key().to_bytes()),
        vstr(t, "issuer_pub_hex")
    );
    let host = MeetingRelayHost::new(vstr(t, "relay_host")).unwrap();
    let mailbox_pub = decode_hex_array::<32>(vstr(t, "mailbox_pub_hex"));
    let epoch = vu64(t, "epoch");
    let (issued, expires) = (vu64(t, "issued_at"), vu64(t, "expires_at"));
    let span: Vec<u64> = meeting_registration_epochs(issued, expires)
        .unwrap()
        .collect();
    assert_eq!(span, [epoch]);
    let (not_before, not_after) = meeting_ticket_window(issued, expires, epoch);
    assert_eq!(not_before, vu64(t, "not_before"));
    assert_eq!(not_after, vu64(t, "not_after"));

    let ticket = mint_meeting_ticket(&issuer, &host, &mailbox_pub, not_before, not_after).unwrap();
    assert_eq!(
        serde_json::to_value(&ticket).unwrap(),
        t["ticket"],
        "ticket JSON"
    );
    assert_eq!(relay_ticket_jcs(&ticket).unwrap(), vstr(t, "jcs"));
    assert_eq!(
        hex::encode(relay_ticket_signed_bytes(&ticket).unwrap()),
        vstr(t, "signed_bytes_hex")
    );
    assert_eq!(
        hex::encode(b64url_decode(&ticket.sig).unwrap()),
        vstr(t, "sig_hex")
    );
    let trusted = [issuer.verifying_key().to_bytes()];
    verify_relay_ticket(
        &ticket,
        &trusted,
        host.as_str(),
        RelayAuthRole::Register,
        &mailbox_pub,
        not_before,
    )
    .unwrap();

    let mut forged = ticket.clone();
    forged.not_after += 1;
    assert!(
        verify_relay_ticket(
            &forged,
            &trusted,
            host.as_str(),
            RelayAuthRole::Register,
            &mailbox_pub,
            not_before,
        )
        .is_err()
    );
}

mod groups_v2_vectors {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeMap;
    use tendril_core::grants::canonical_json;
    use tendril_core::group::GroupBook;
    use tendril_core::group_v2::{
        EDGE_BOOTSTRAP_HASH_DOMAIN, EDGE_BOOTSTRAP_INFO_PREFIX, EpochBatch, EpochBatchOutcome,
        GROUP_EDGE_BOOTSTRAP_FRAME_LEN, GROUP_EDGE_MAILBOX_INFO_PREFIX, GenesisAnchor,
        GroupManifestV2, GroupRootV2, GroupSyncSummary, MAX_BUNDLE_CHUNK_PAYLOAD,
        MAX_BUNDLE_CHUNKS, MAX_CATCHUP_EPOCHS, MAX_EDGE_PEERS_TOTAL, MAX_EPOCH_BATCH_LEN,
        MAX_GROUP_SYNC_SUMMARY_LEN, MAX_GROUP_V2_BUNDLE_LEN, MAX_GROUP_V2_MANIFEST_LEN,
        MAX_GROUP_V2_MEMBERS, MAX_GROUP_V2_REVOKED, MAX_GROUP_V2_ROOTS, MAX_GROUP_V2_SEQ,
        MAX_GROUP_V2_SEQ_JUMP, MAX_INFLIGHT_BUNDLES_PER_SESSION, MAX_MANIFEST_V2_VALIDITY_SECS,
        MAX_PENDING_CATCHUPS, MAX_QUORUM_CRL_DEVICES, MAX_QUORUM_CRL_LEN, MAX_QUORUM_CRL_NONCES,
        MAX_QUORUM_GRANT_LEN, MAX_QUORUM_GRANT_VALIDITY_SECS, MAX_ROOT_WEIGHT,
        MAX_SIGS_PER_MANIFEST, MIN_NON_FINAL_CHUNK_LEN, PriorManifestContextV2, ProposalValidation,
        QuorumGrant, QuorumGrantVerifierRole, QuorumRevocationList, RV_KEY_HASH_DOMAIN,
        RecoveryAnchor, derive_edge_bootstrap, derive_genesis_hash,
        derive_group_edge_mailbox_secret, derive_recovery_commitment, edge_bootstrap_hash,
        epoch_hash_from_signed_bytes, evaluate_epoch_overlap_precondition,
        group_id_from_genesis_hash, manifest_v2_signed_bytes, quorum_crl_signed_bytes,
        quorum_grant_signed_bytes, recovery_signed_bytes_from_manifest, rendezvous_key_hash,
        validate_genesis_anchor, validate_recovery_anchor, verify_group_manifest_v2,
        verify_quorum_crl, verify_quorum_grant,
    };

    fn collect_gv2_ids(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                if let Some(id) = map.get("id").and_then(Value::as_str)
                    && id.starts_with("GV2-")
                {
                    out.push(id.to_string());
                }
                for val in map.values() {
                    collect_gv2_ids(val, out);
                }
            }
            Value::Array(items) => {
                for val in items {
                    collect_gv2_ids(val, out);
                }
            }
            _ => {}
        }
    }

    fn load_doc() -> Value {
        let raw = fs::read_to_string(vectors_dir().join("groups_v2.json")).unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    fn err_variant(err: &CoreError) -> &'static str {
        match err {
            CoreError::InvalidGroupManifest(_) => "InvalidGroupManifest",
            CoreError::InvalidGroupCapabilityScope(_) => "InvalidGroupCapabilityScope",
            CoreError::GroupSeqRollback { .. } => "GroupSeqRollback",
            CoreError::GroupManifestFork { .. } => "GroupManifestFork",
            CoreError::GroupMemberRevoked(_) => "GroupMemberRevoked",
            CoreError::GroupNotFound(_) => "GroupNotFound",
            CoreError::GroupUnauthorized(_) => "GroupUnauthorized",
            CoreError::GroupManifestTooLarge { .. } => "GroupManifestTooLarge",
            CoreError::GroupWireDowngrade { .. } => "GroupWireDowngrade",
            CoreError::GroupVersionDowngrade { .. } => "GroupVersionDowngrade",
            CoreError::GroupQuorumInsufficient { .. } => "GroupQuorumInsufficient",
            CoreError::GroupEpochMismatch { .. } => "GroupEpochMismatch",
            CoreError::GroupEpochChainInvalid(_) => "GroupEpochChainInvalid",
            CoreError::GroupEquivocation(_) => "GroupEquivocation",
            CoreError::GroupModeDenied(_) => "GroupModeDenied",
            CoreError::GroupRendezvousMismatch(_) => "GroupRendezvousMismatch",
            CoreError::GroupRecoveryInvalid(_) => "GroupRecoveryInvalid",
            CoreError::GroupBundleTooLarge { .. } => "GroupBundleTooLarge",
            CoreError::GroupBundleTimeout => "GroupBundleTimeout",
            CoreError::InvalidSignature => "InvalidSignature",
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    fn build_ctx(doc: &Value, name: &str) -> PriorManifestContextV2 {
        let ce = &doc["contexts"][name];
        let manifest: GroupManifestV2 = serde_json::from_value(ce["manifest"].clone()).unwrap();
        let refs: BTreeMap<String, String> =
            serde_json::from_value(ce["pinned_root_key_refs"].clone()).unwrap();
        let pubs: BTreeMap<String, HybridSigningPublicKey> = refs
            .into_iter()
            .map(|(dev_id, key_ref)| {
                let pub_hex = vstr(&doc["keys"][&key_ref], "signing_pub_hex");
                (dev_id, decode_hybrid_pub(pub_hex))
            })
            .collect();
        let epoch_hash = decode_hex_array::<32>(vstr(ce, "local_epoch_opening_hash_hex"));
        let recovery_commitment = ce["local_recovery_commitment_hex"]
            .as_str()
            .map(decode_hex_array::<32>);
        PriorManifestContextV2::new(manifest, pubs, epoch_hash, recovery_commitment)
    }

    fn key_static_pub(doc: &Value, label: &str) -> [u8; 32] {
        decode_hex_array::<32>(vstr(&doc["keys"][label], "static_pub_hex"))
    }

    fn key_device_id<'a>(doc: &'a Value, label: &str) -> &'a str {
        vstr(&doc["keys"][label], "device_id")
    }

    #[test]
    fn groups_v2_vectors_match() {
        let doc = load_doc();
        let now = vu64(&doc, "now_unix");

        // Global GV2-* ID uniqueness
        let mut all_ids = Vec::new();
        collect_gv2_ids(&doc, &mut all_ids);
        let mut seen = std::collections::BTreeSet::new();
        for id in &all_ids {
            assert!(seen.insert(id.as_str()), "duplicate GV2 ID: {id}");
        }

        // Domains and limits
        let domains = &doc["domains"];
        assert_eq!(
            vstr(domains, "genesis_hex"),
            hex::encode(b"tendril-group-v2-genesis\0")
        );
        assert_eq!(
            vstr(domains, "manifest_hex"),
            hex::encode(b"tendril-group-v2\0")
        );
        assert_eq!(
            vstr(domains, "recovery_commitment_hex"),
            hex::encode(b"tendril-group-v2-recovery\0")
        );
        assert_eq!(
            vstr(domains, "recovery_exec_hex"),
            hex::encode(b"tendril-group-v2-recovery-exec\0")
        );
        assert_eq!(
            vstr(domains, "grant_hex"),
            hex::encode(b"tendril-grant-v2\0")
        );
        assert_eq!(vstr(domains, "crl_hex"), hex::encode(b"tendril-crl-v2\0"));
        assert_eq!(
            vstr(domains, "rv_key_hash_hex"),
            hex::encode(RV_KEY_HASH_DOMAIN)
        );
        assert_eq!(
            vstr(domains, "edge_bootstrap_hash_hex"),
            hex::encode(EDGE_BOOTSTRAP_HASH_DOMAIN)
        );
        assert_eq!(
            vstr(domains, "edge_bootstrap_info_hex"),
            hex::encode(EDGE_BOOTSTRAP_INFO_PREFIX)
        );
        assert_eq!(
            vstr(domains, "edge_mailbox_info_hex"),
            hex::encode(GROUP_EDGE_MAILBOX_INFO_PREFIX)
        );

        let limits = &doc["limits"];
        assert_eq!(vu64(limits, "max_roots"), MAX_GROUP_V2_ROOTS as u64);
        assert_eq!(vu64(limits, "max_root_weight"), u64::from(MAX_ROOT_WEIGHT));
        assert_eq!(
            vu64(limits, "max_sigs_per_manifest"),
            MAX_SIGS_PER_MANIFEST as u64
        );
        assert_eq!(vu64(limits, "max_members"), MAX_GROUP_V2_MEMBERS as u64);
        assert_eq!(vu64(limits, "max_revoked"), MAX_GROUP_V2_REVOKED as u64);
        assert_eq!(
            vu64(limits, "max_manifest_len"),
            MAX_GROUP_V2_MANIFEST_LEN as u64
        );
        assert_eq!(
            vu64(limits, "max_quorum_grant_len"),
            MAX_QUORUM_GRANT_LEN as u64
        );
        assert_eq!(
            vu64(limits, "max_quorum_crl_len"),
            MAX_QUORUM_CRL_LEN as u64
        );
        assert_eq!(
            vu64(limits, "max_sync_summary_len"),
            MAX_GROUP_SYNC_SUMMARY_LEN as u64
        );
        assert_eq!(
            vu64(limits, "max_bundle_len"),
            MAX_GROUP_V2_BUNDLE_LEN as u64
        );
        assert_eq!(
            vu64(limits, "max_bundle_chunk_payload"),
            MAX_BUNDLE_CHUNK_PAYLOAD as u64
        );
        assert_eq!(vu64(limits, "max_bundle_chunks"), MAX_BUNDLE_CHUNKS as u64);
        assert_eq!(
            vu64(limits, "min_non_final_chunk_len"),
            MIN_NON_FINAL_CHUNK_LEN as u64
        );
        assert_eq!(
            vu64(limits, "max_inflight_bundles"),
            MAX_INFLIGHT_BUNDLES_PER_SESSION as u64
        );
        assert_eq!(
            vu64(limits, "max_epoch_batch_len"),
            MAX_EPOCH_BATCH_LEN as u64
        );
        assert_eq!(
            vu64(limits, "max_pending_catchups"),
            MAX_PENDING_CATCHUPS as u64
        );
        assert_eq!(
            vu64(limits, "max_catchup_epochs"),
            MAX_CATCHUP_EPOCHS as u64
        );
        assert_eq!(vu64(limits, "max_seq"), MAX_GROUP_V2_SEQ);
        assert_eq!(vu64(limits, "max_seq_jump"), MAX_GROUP_V2_SEQ_JUMP);
        assert_eq!(
            vu64(limits, "max_manifest_validity_secs"),
            MAX_MANIFEST_V2_VALIDITY_SECS
        );
        assert_eq!(
            vu64(limits, "max_grant_validity_secs"),
            MAX_QUORUM_GRANT_VALIDITY_SECS
        );
        assert_eq!(
            vu64(limits, "max_crl_devices"),
            MAX_QUORUM_CRL_DEVICES as u64
        );
        assert_eq!(vu64(limits, "max_crl_nonces"), MAX_QUORUM_CRL_NONCES as u64);
        assert_eq!(
            vu64(limits, "max_edge_peers_total"),
            MAX_EDGE_PEERS_TOTAL as u64
        );
        assert_eq!(
            vu64(limits, "frame_0f_len"),
            GROUP_EDGE_BOOTSTRAP_FRAME_LEN as u64
        );

        // Keys
        for (label, k) in doc["keys"].as_object().unwrap() {
            let scalar = decode_hex_array::<32>(vstr(k, "static_scalar_hex"));
            let st_pub = x25519_public_from_scalar(&scalar);
            assert_eq!(hex::encode(st_pub), vstr(k, "static_pub_hex"), "{label}");
            assert_eq!(device_id(&st_pub), vstr(k, "device_id"), "{label}");
        }

        // 1. GV2-GEN-*
        let genesis = doc["genesis"].as_array().unwrap();
        assert_eq!(genesis.len(), 3);
        for g in genesis {
            let id = vstr(g, "id");
            let anchor: GenesisAnchor = serde_json::from_value(g["anchor"].clone()).unwrap();
            validate_genesis_anchor(&anchor).unwrap();
            assert_eq!(canonical_json(&anchor).unwrap(), vstr(g, "jcs"), "{id}");
            let h = derive_genesis_hash(&anchor).unwrap();
            assert_eq!(hex::encode(h), vstr(g, "genesis_hash_hex"), "{id}");
            assert_eq!(b64url_encode(&h), vstr(g, "genesis_hash_b64url"), "{id}");
            assert_eq!(group_id_from_genesis_hash(&h), vstr(g, "group_id"), "{id}");
        }
        assert_ne!(
            vstr(&genesis[0], "genesis_hash_hex"),
            vstr(&genesis[1], "genesis_hash_hex")
        );
        assert_ne!(vstr(&genesis[0], "group_id"), vstr(&genesis[1], "group_id"));

        // 2. GV2-MAN-*
        let manifests = doc["manifests"].as_array().unwrap();
        assert_eq!(manifests.len(), 4);
        for me in manifests {
            let id = vstr(me, "id");
            let m: GroupManifestV2 = serde_json::from_value(me["manifest"].clone()).unwrap();
            let v = verify_group_manifest_v2(&m, now, false, false, None, None).unwrap();
            assert_eq!(
                hex::encode(v.signed_bytes()),
                vstr(me, "signed_bytes_hex"),
                "{id}"
            );
            assert_eq!(
                hex::encode(v.epoch_hash()),
                vstr(me, "epoch_hash_hex"),
                "{id}"
            );
            assert_eq!(
                m.to_wire_bytes().unwrap().len(),
                usize::try_from(vu64(me, "wire_len")).unwrap(),
                "{id}"
            );
        }

        // 3. GV2-EPOCH-*
        let ec = &doc["epoch_chains"];
        let prog = &ec["progressive_chain"];
        let prog_gen = decode_hex_array::<32>(vstr(prog, "genesis_hash_hex"));
        let mut prior: Option<PriorManifestContextV2> = None;
        for (i, me) in prog["epochs"].as_array().unwrap().iter().enumerate() {
            let id = vstr(me, "id");
            let m: GroupManifestV2 = serde_json::from_value(me["manifest"].clone()).unwrap();
            let v = verify_group_manifest_v2(
                &m,
                now + (i as u64) * 10,
                false,
                false,
                Some(&prog_gen),
                prior.as_ref(),
            )
            .unwrap();
            assert_eq!(
                hex::encode(v.signed_bytes()),
                vstr(me, "signed_bytes_hex"),
                "{id}"
            );
            assert_eq!(
                hex::encode(v.epoch_hash()),
                vstr(me, "epoch_hash_hex"),
                "{id}"
            );
            assert_eq!(
                m.to_wire_bytes().unwrap().len(),
                usize::try_from(vu64(me, "wire_len")).unwrap(),
                "{id}"
            );
            prior = Some(PriorManifestContextV2::new(
                v.manifest().clone(),
                v.root_signing_pubs().clone(),
                *v.epoch_hash(),
                None,
            ));
        }

        let ev = &ec["eviction_replacement"];
        let ev_prior = build_ctx(&doc, vstr(ev, "prior_key"));
        let ev_entry = &ev["manifest"];
        let ev_id = vstr(ev_entry, "id");
        let ev_m: GroupManifestV2 = serde_json::from_value(ev_entry["manifest"].clone()).unwrap();
        let ev_v =
            verify_group_manifest_v2(&ev_m, now + 20, false, false, None, Some(&ev_prior)).unwrap();
        assert_eq!(
            hex::encode(ev_v.signed_bytes()),
            vstr(ev_entry, "signed_bytes_hex"),
            "{ev_id}"
        );
        assert_eq!(
            hex::encode(ev_v.epoch_hash()),
            vstr(ev_entry, "epoch_hash_hex"),
            "{ev_id}"
        );
        assert_eq!(
            ev_m.to_wire_bytes().unwrap().len(),
            usize::try_from(vu64(ev_entry, "wire_len")).unwrap(),
            "{ev_id}"
        );

        // Expired intermediate EpochBatch catch-up
        let exp = &ec["expired_intermediate_catchup"];
        let exp_gen = decode_hex_array::<32>(vstr(exp, "genesis_hash_hex"));
        let inter_batch: EpochBatch =
            serde_json::from_value(exp["intermediate_batch"].clone()).unwrap();
        let final_batch: EpochBatch = serde_json::from_value(exp["final_batch"].clone()).unwrap();
        assert!(inter_batch.tip.is_none());
        assert!(final_batch.epoch_manifests.is_empty());
        assert_eq!(inter_batch.group_id, final_batch.group_id);
        let first_exp = &inter_batch.epoch_manifests[0];
        assert_eq!(first_exp.group_id, inter_batch.group_id);
        assert_eq!(
            b64url_encode(&exp_gen),
            first_exp.genesis_hash,
            "GV2-EPOCH-003 genesis_hash"
        );
        for pair in inter_batch.epoch_manifests.windows(2) {
            assert_eq!(pair[1].root_epoch, pair[0].root_epoch + 1);
            assert!(pair[1].seq > pair[0].seq);
            assert!(pair[1].ts >= pair[0].ts);
        }
        let mut book = GroupBook::new();
        book.register_pinned_genesis_hash(exp_gen, None).unwrap();
        let r1_id = key_device_id(&doc, "r1");
        let r1_pub = key_static_pub(&doc, "r1");
        let pending = book
            .ingest_epoch_batch(1, &inter_batch, r1_id, &r1_pub, now, None, None, None)
            .unwrap();
        assert!(matches!(pending, EpochBatchOutcome::CatchupPending { .. }));
        assert!(book.manifest_v2(&inter_batch.group_id).is_none());
        let committed = book
            .ingest_epoch_batch(1, &final_batch, r1_id, &r1_pub, now, None, None, None)
            .unwrap();
        assert!(matches!(committed, EpochBatchOutcome::Committed { .. }));
        let exp_tip = book.manifest_v2(&inter_batch.group_id).unwrap();
        let last_inter = inter_batch.epoch_manifests.last().unwrap();
        assert_eq!(exp_tip.root_epoch, last_inter.root_epoch + 1);
        assert!(exp_tip.seq > last_inter.seq);
        assert!(exp_tip.ts >= last_inter.ts);
        assert_eq!(
            hex::encode(manifest_v2_signed_bytes(&exp_tip.unsigned()).unwrap()),
            vstr(exp, "expected_tip_signed_bytes_hex")
        );

        // Tip skipping > 65_536 seq values (both direct rejection and GroupBook::ingest_epoch_batch)
        let jump = &ec["seq_jump_tip"];
        let jump_prior = build_ctx(&doc, vstr(jump, "prior_key"));
        let jump_batch: EpochBatch = serde_json::from_value(jump["batch"].clone()).unwrap();
        let jump_tip = jump_batch.tip.as_ref().unwrap();
        assert_eq!(
            err_variant(
                &verify_group_manifest_v2(jump_tip, now + 5, false, false, None, Some(&jump_prior))
                    .unwrap_err()
            ),
            "InvalidGroupManifest"
        );
        let jump_v =
            verify_group_manifest_v2(jump_tip, now + 5, false, true, None, Some(&jump_prior))
                .unwrap();
        assert_eq!(
            hex::encode(jump_v.signed_bytes()),
            vstr(jump, "expected_tip_signed_bytes_hex")
        );
        let jump_gen = b64url_decode_array::<32>(&jump_prior.local_manifest.genesis_hash).unwrap();
        let mut jump_book = GroupBook::new();
        jump_book
            .register_pinned_genesis_hash(jump_gen, None)
            .unwrap();
        jump_book
            .ingest_group_manifest_v2(&jump_prior.local_manifest, r1_id, &r1_pub, now, None, None)
            .unwrap();
        assert_eq!(
            err_variant(
                &jump_book
                    .ingest_group_manifest_v2(jump_tip, r1_id, &r1_pub, now + 5, None, None)
                    .unwrap_err()
            ),
            "InvalidGroupManifest"
        );
        let jump_out = jump_book
            .ingest_epoch_batch(3, &jump_batch, r1_id, &r1_pub, now + 5, None, None, None)
            .unwrap();
        assert!(matches!(jump_out, EpochBatchOutcome::Committed { .. }));
        assert_eq!(
            hex::encode(
                manifest_v2_signed_bytes(
                    &jump_book
                        .manifest_v2(&jump_batch.group_id)
                        .unwrap()
                        .unsigned()
                )
                .unwrap()
            ),
            vstr(jump, "expected_tip_signed_bytes_hex")
        );

        // Out-of-band checkpoint onboarding with checkpoint_signing_pubs
        let cp = &ec["checkpoint_onboarding"];
        let cp_gen = decode_hex_array::<32>(vstr(cp, "genesis_hash_hex"));
        let cp_epoch = vu64(cp, "checkpoint_root_epoch");
        let cp_hash = decode_hex_array::<32>(vstr(cp, "checkpoint_epoch_opening_hash_hex"));
        let cp_batch: EpochBatch = serde_json::from_value(cp["batch"].clone()).unwrap();
        assert_eq!(cp_batch.group_id, cp_batch.epoch_manifests[0].group_id);
        assert_eq!(cp_batch.tip.as_ref().unwrap().root_epoch, cp_epoch + 1);
        let mut cp_book = GroupBook::new();
        cp_book
            .register_pinned_genesis_hash(cp_gen, Some((cp_epoch, cp_hash)))
            .unwrap();
        let cp_out = cp_book
            .ingest_epoch_batch(2, &cp_batch, r1_id, &r1_pub, now + 25, None, None, None)
            .unwrap();
        assert!(matches!(cp_out, EpochBatchOutcome::Committed { .. }));
        let cp_tip = cp_book.manifest_v2(&cp_batch.group_id).unwrap();
        assert_eq!(
            hex::encode(manifest_v2_signed_bytes(&cp_tip.unsigned()).unwrap()),
            vstr(cp, "expected_tip_signed_bytes_hex")
        );

        // R12 overlap preconditions
        for oc in ec["overlap_preconditions"].as_array().unwrap() {
            let id = vstr(oc, "id");
            let old_r: Vec<GroupRootV2> = serde_json::from_value(oc["old_roots"].clone()).unwrap();
            let old_t = u16::try_from(vu64(oc, "old_threshold")).unwrap();
            let new_r: Vec<GroupRootV2> = serde_json::from_value(oc["new_roots"].clone()).unwrap();
            let new_t = u16::try_from(vu64(oc, "new_threshold")).unwrap();
            let presign: Vec<String> =
                serde_json::from_value(oc["pre_signed_new_ids"].clone()).unwrap();
            let got = evaluate_epoch_overlap_precondition(&old_r, old_t, &new_r, new_t, &presign)
                .unwrap();
            let exp = &oc["expected"];
            let want = ProposalValidation {
                required_pre_signed_new_weight: u32::try_from(vu64(
                    exp,
                    "required_pre_signed_new_weight",
                ))
                .unwrap(),
                clamped: exp["clamped"].as_bool().unwrap(),
                overlap_new_weight_needed: u32::try_from(vu64(exp, "overlap_new_weight_needed"))
                    .unwrap(),
                critical_overlap_roots: serde_json::from_value(
                    exp["critical_overlap_roots"].clone(),
                )
                .unwrap(),
            };
            assert_eq!(got, want, "{id}");
        }

        // 4. GV2-REC-*
        let ra = &doc["recovery"]["anchor"];
        let rec_anchor: RecoveryAnchor = serde_json::from_value(ra["anchor"].clone()).unwrap();
        validate_recovery_anchor(&rec_anchor).unwrap();
        assert_eq!(canonical_json(&rec_anchor).unwrap(), vstr(ra, "jcs"));
        let rec_commit = derive_recovery_commitment(&rec_anchor).unwrap();
        assert_eq!(hex::encode(rec_commit), vstr(ra, "recovery_commitment_hex"));
        assert_eq!(
            b64url_encode(&rec_commit),
            vstr(ra, "recovery_commitment_b64url")
        );

        let rt = &doc["recovery"]["transition"];
        let rec_prior = build_ctx(&doc, vstr(rt, "prior_key"));
        let rec_m: GroupManifestV2 = serde_json::from_value(rt["manifest"].clone()).unwrap();
        let rec_v =
            verify_group_manifest_v2(&rec_m, now + 15, false, false, None, Some(&rec_prior))
                .unwrap();
        assert_eq!(
            hex::encode(rec_v.signed_bytes()),
            vstr(rt, "manifest_signed_bytes_hex")
        );
        assert_eq!(
            hex::encode(recovery_signed_bytes_from_manifest(rec_v.signed_bytes())),
            vstr(rt, "recovery_signed_bytes_hex")
        );
        assert_eq!(
            hex::encode(epoch_hash_from_signed_bytes(rec_v.signed_bytes())),
            hex::encode(rec_v.epoch_hash())
        );
        let new_ra: RecoveryAnchor =
            serde_json::from_value(rt["new_recovery_anchor"].clone()).unwrap();
        assert_eq!(
            hex::encode(derive_recovery_commitment(&new_ra).unwrap()),
            vstr(rt, "new_recovery_commitment_hex")
        );

        // 5. GV2-GRANT-*, GV2-CRL-*, GV2-SYNC-*
        for gv in doc["grants"].as_array().unwrap() {
            let id = vstr(gv, "id");
            let ctx = build_ctx(&doc, vstr(gv, "target_key"));
            let sub_ref = vstr(gv, "subject_key_ref");
            let sub_id = key_device_id(&doc, sub_ref);
            let sub_pub = key_static_pub(&doc, sub_ref);
            let grant: QuorumGrant = serde_json::from_value(gv["grant"].clone()).unwrap();
            let vg = verify_quorum_grant(
                &grant,
                &ctx.local_manifest,
                &ctx.pinned_root_pubs,
                None,
                QuorumGrantVerifierRole::Hub {
                    authenticated_remote_device_id: sub_id,
                    authenticated_remote_static_pub: &sub_pub,
                },
                now + 10,
            )
            .unwrap();
            assert_eq!(
                hex::encode(vg.signed_bytes()),
                vstr(gv, "signed_bytes_hex"),
                "{id}"
            );
            assert_eq!(
                hex::encode(quorum_grant_signed_bytes(&grant.unsigned()).unwrap()),
                vstr(gv, "signed_bytes_hex"),
                "{id}"
            );
        }

        let crl_v = &doc["crl"];
        let crl_ctx = build_ctx(&doc, vstr(crl_v, "target_key"));
        let crl: QuorumRevocationList = serde_json::from_value(crl_v["crl"].clone()).unwrap();
        let vcrl = verify_quorum_crl(
            &crl,
            &crl_ctx.local_manifest,
            &crl_ctx.pinned_root_pubs,
            None,
            now,
        )
        .unwrap();
        assert_eq!(
            hex::encode(vcrl.signed_bytes()),
            vstr(crl_v, "signed_bytes_hex")
        );
        assert_eq!(
            hex::encode(quorum_crl_signed_bytes(&crl.unsigned()).unwrap()),
            vstr(crl_v, "signed_bytes_hex")
        );

        let sync = &doc["sync_summary"];
        let bare = GroupSyncSummary::from_wire_bytes(vstr(sync, "bare_json").as_bytes()).unwrap();
        assert_eq!(bare.v, 2);
        assert_eq!(bare.group_id, crl_ctx.local_manifest.group_id);
        assert_eq!((bare.root_epoch, bare.seq), (1, 1));
        assert_eq!((bare.crl_epoch, bare.crl_seq), (None, None));
        assert_eq!(
            bare.to_wire_bytes().unwrap(),
            vstr(sync, "bare_json").as_bytes()
        );
        let with_crl =
            GroupSyncSummary::from_wire_bytes(vstr(sync, "with_crl_json").as_bytes()).unwrap();
        assert_eq!(with_crl.v, 2);
        assert_eq!(with_crl.group_id, crl_ctx.local_manifest.group_id);
        assert_eq!((with_crl.root_epoch, with_crl.seq), (1, 1));
        assert_eq!((with_crl.crl_epoch, with_crl.crl_seq), (Some(1), Some(1)));
        assert_eq!(
            with_crl.to_wire_bytes().unwrap(),
            vstr(sync, "with_crl_json").as_bytes()
        );

        // 6. GV2-KDF-*
        for kv in doc["kdf"].as_array().unwrap() {
            let id = vstr(kv, "id");
            match vstr(kv, "kind") {
                "edge_bootstrap" => {
                    let rv_key = decode_hex_array::<32>(vstr(kv, "group_rendezvous_key_hex"));
                    let salt = decode_hex_array::<32>(vstr(kv, "salt_genesis_hash_hex"));
                    let gid = vstr(kv, "group_id");
                    let mut info = EDGE_BOOTSTRAP_INFO_PREFIX.to_vec();
                    info.extend_from_slice(gid.as_bytes());
                    assert_eq!(hex::encode(&info), vstr(kv, "info_hex"), "{id}");
                    let got = derive_edge_bootstrap(&rv_key, &salt, gid).unwrap();
                    assert_eq!(hex::encode(*got), vstr(kv, "output_hex"), "{id}");
                }
                "group_edge_mailbox" => {
                    let edge = decode_hex_array::<32>(vstr(kv, "edge_bootstrap_hex"));
                    let rv_seq = vu64(kv, "rv_seq");
                    let member_id = vstr(kv, "member_device_id");
                    let mut info = GROUP_EDGE_MAILBOX_INFO_PREFIX.to_vec();
                    info.extend_from_slice(member_id.as_bytes());
                    assert_eq!(hex::encode(&info), vstr(kv, "info_hex"), "{id}");
                    let got = derive_group_edge_mailbox_secret(&edge, rv_seq, member_id).unwrap();
                    assert_eq!(hex::encode(*got), vstr(kv, "output_hex"), "{id}");
                }
                "rendezvous_key_hash" => {
                    assert_eq!(
                        hex::encode(RV_KEY_HASH_DOMAIN),
                        vstr(kv, "domain_hex"),
                        "{id}"
                    );
                    let gid = vstr(kv, "group_id");
                    let rv_key = decode_hex_array::<32>(vstr(kv, "group_rendezvous_key_hex"));
                    let got = rendezvous_key_hash(gid, &rv_key).unwrap();
                    assert_eq!(hex::encode(got), vstr(kv, "output_hex"), "{id}");
                    assert_eq!(b64url_encode(&got), vstr(kv, "output_b64url"), "{id}");
                }
                "edge_bootstrap_hash" => {
                    assert_eq!(
                        hex::encode(EDGE_BOOTSTRAP_HASH_DOMAIN),
                        vstr(kv, "domain_hex"),
                        "{id}"
                    );
                    let gid = vstr(kv, "group_id");
                    let edge = decode_hex_array::<32>(vstr(kv, "edge_bootstrap_hex"));
                    let got = edge_bootstrap_hash(gid, &edge).unwrap();
                    assert_eq!(hex::encode(got), vstr(kv, "output_hex"), "{id}");
                    assert_eq!(b64url_encode(&got), vstr(kv, "output_b64url"), "{id}");
                }
                "frame_0f" => {
                    let gid = vstr(kv, "group_id");
                    let rv_seq = vu64(kv, "rv_seq");
                    let edge = decode_hex_array::<32>(vstr(kv, "edge_bootstrap_hex"));
                    let mut frame = Vec::with_capacity(GROUP_EDGE_BOOTSTRAP_FRAME_LEN);
                    frame.extend_from_slice(gid.as_bytes());
                    frame.extend_from_slice(&rv_seq.to_be_bytes());
                    frame.extend_from_slice(&edge);
                    assert_eq!(frame.len(), GROUP_EDGE_BOOTSTRAP_FRAME_LEN, "{id}");
                    assert_eq!(
                        usize::try_from(vu64(kv, "frame_len")).unwrap(),
                        GROUP_EDGE_BOOTSTRAP_FRAME_LEN,
                        "{id}"
                    );
                    assert_eq!(hex::encode(&frame), vstr(kv, "frame_hex"), "{id}");
                }
                other => panic!("{id}: unknown kdf kind {other}"),
            }
        }

        // 7. GV2-NEG-*
        let negatives = doc["negatives"].as_array().unwrap();
        assert_eq!(negatives.len(), 50);
        for neg in negatives {
            let id = vstr(neg, "id");
            let name = vstr(neg, "name");
            let want = vstr(neg, "expected_error");
            let got = match vstr(neg, "kind") {
                "manifest" => {
                    let raw = serde_json::to_vec(&neg["payload"]).unwrap();
                    match GroupManifestV2::from_wire_bytes(&raw) {
                        Err(e) => e,
                        Ok(m) => {
                            let prior = neg["prior_key"].as_str().map(|k| build_ctx(&doc, k));
                            verify_group_manifest_v2(
                                &m,
                                now + 25,
                                false,
                                false,
                                None,
                                prior.as_ref(),
                            )
                            .unwrap_err()
                        }
                    }
                }
                "genesis_anchor" => {
                    match serde_json::from_value::<GenesisAnchor>(neg["payload"].clone()) {
                        Err(e) => CoreError::InvalidGroupManifest(e.to_string()),
                        Ok(a) => validate_genesis_anchor(&a).unwrap_err(),
                    }
                }
                "recovery_anchor" => {
                    match serde_json::from_value::<RecoveryAnchor>(neg["payload"].clone()) {
                        Err(e) => CoreError::InvalidGroupManifest(e.to_string()),
                        Ok(a) => validate_recovery_anchor(&a).unwrap_err(),
                    }
                }
                "grant" => {
                    let raw = serde_json::to_vec(&neg["payload"]).unwrap();
                    match QuorumGrant::from_wire_bytes(&raw) {
                        Err(e) => e,
                        Ok(grant) => {
                            let ctx = build_ctx(&doc, vstr(neg, "target_key"));
                            let sub_id = vstr(neg, "subject_device_id");
                            let sub_pub =
                                decode_hex_array::<32>(vstr(neg, "subject_static_pub_hex"));
                            verify_quorum_grant(
                                &grant,
                                &ctx.local_manifest,
                                &ctx.pinned_root_pubs,
                                None,
                                QuorumGrantVerifierRole::Hub {
                                    authenticated_remote_device_id: sub_id,
                                    authenticated_remote_static_pub: &sub_pub,
                                },
                                now + 10,
                            )
                            .unwrap_err()
                        }
                    }
                }
                "crl" => {
                    let raw = serde_json::to_vec(&neg["payload"]).unwrap();
                    match QuorumRevocationList::from_wire_bytes(&raw) {
                        Err(e) => e,
                        Ok(crl) => {
                            let ctx = build_ctx(&doc, vstr(neg, "target_key"));
                            let active = neg.get("active_crl").map(|v| {
                                let active_raw = serde_json::to_vec(v).unwrap();
                                QuorumRevocationList::from_wire_bytes(&active_raw).unwrap()
                            });
                            verify_quorum_crl(
                                &crl,
                                &ctx.local_manifest,
                                &ctx.pinned_root_pubs,
                                active.as_ref(),
                                now,
                            )
                            .unwrap_err()
                        }
                    }
                }
                "sync_summary" => {
                    GroupSyncSummary::from_wire_bytes(vstr(neg, "raw_json").as_bytes()).unwrap_err()
                }
                other => panic!("{id}: unknown negative kind {other}"),
            };
            assert_eq!(err_variant(&got), want, "{id} ({name}): {got:?}");
        }

        // 8. Parametric oversize byte-limit and count-bound negatives (kept out of JSON fixture)
        let man_ctx = build_ctx(&doc, "man_2");
        let base_man_val = doc["contexts"]["man_2"]["manifest"].clone();
        let base_man: GroupManifestV2 = serde_json::from_value(base_man_val.clone()).unwrap();
        let base_grant_val = doc["grants"][0]["grant"].clone();
        let base_crl_val = doc["crl"]["crl"].clone();

        // Manifest > MAX_GROUP_V2_MANIFEST_LEN (exact +1 byte compact JSON)
        let mut big_man_val = base_man_val.clone();
        let base_man_len = serde_json::to_vec(&big_man_val).unwrap().len();
        let man_name_len = big_man_val["name"].as_str().unwrap().len();
        let man_pad_len = MAX_GROUP_V2_MANIFEST_LEN + 1 - base_man_len + man_name_len;
        big_man_val["name"] = Value::String("a".repeat(man_pad_len));
        let big_man_bytes = serde_json::to_vec(&big_man_val).unwrap();
        assert_eq!(big_man_bytes.len(), MAX_GROUP_V2_MANIFEST_LEN + 1);
        assert_eq!(
            err_variant(&GroupManifestV2::from_wire_bytes(&big_man_bytes).unwrap_err()),
            "GroupManifestTooLarge"
        );

        // Grant > MAX_QUORUM_GRANT_LEN (exact +1 byte compact JSON)
        let mut big_grant_val = base_grant_val;
        let base_grant_len = serde_json::to_vec(&big_grant_val).unwrap().len();
        let grant_nonce_len = big_grant_val["nonce"].as_str().unwrap().len();
        let grant_pad_len = MAX_QUORUM_GRANT_LEN + 1 - base_grant_len + grant_nonce_len;
        big_grant_val["nonce"] = Value::String("a".repeat(grant_pad_len));
        let big_grant_bytes = serde_json::to_vec(&big_grant_val).unwrap();
        assert_eq!(big_grant_bytes.len(), MAX_QUORUM_GRANT_LEN + 1);
        assert_eq!(
            err_variant(&QuorumGrant::from_wire_bytes(&big_grant_bytes).unwrap_err()),
            "GroupBundleTooLarge"
        );

        // CRL > MAX_QUORUM_CRL_LEN (exact +1 byte compact JSON)
        let mut big_crl_val = base_crl_val;
        let base_crl_len = serde_json::to_vec(&big_crl_val).unwrap().len();
        let crl_first_len = big_crl_val["revoked_devices"][0].as_str().unwrap().len();
        let crl_pad_len = MAX_QUORUM_CRL_LEN + 1 - base_crl_len + crl_first_len;
        big_crl_val["revoked_devices"][0] = Value::String("a".repeat(crl_pad_len));
        let big_crl_bytes = serde_json::to_vec(&big_crl_val).unwrap();
        assert_eq!(big_crl_bytes.len(), MAX_QUORUM_CRL_LEN + 1);
        assert_eq!(
            err_variant(&QuorumRevocationList::from_wire_bytes(&big_crl_bytes).unwrap_err()),
            "GroupBundleTooLarge"
        );

        // members = 257 (> MAX_GROUP_V2_MEMBERS)
        let mut many_members_man = base_man.clone();
        let template_member = base_man.members[3].clone();
        many_members_man.members = (0..=MAX_GROUP_V2_MEMBERS)
            .map(|_| template_member.clone())
            .collect();
        assert!(many_members_man.to_wire_bytes().unwrap().len() <= MAX_GROUP_V2_MANIFEST_LEN);
        assert_eq!(
            err_variant(
                &verify_group_manifest_v2(&many_members_man, now, false, false, None, None)
                    .unwrap_err()
            ),
            "InvalidGroupManifest"
        );

        // revoked = 1025 (> MAX_GROUP_V2_REVOKED)
        let mut many_revoked_man = base_man;
        many_revoked_man.revoked_members = (0..=MAX_GROUP_V2_REVOKED)
            .map(|i| format!("dev_{i:016x}"))
            .collect();
        assert!(many_revoked_man.to_wire_bytes().unwrap().len() <= MAX_GROUP_V2_MANIFEST_LEN);
        assert_eq!(
            err_variant(
                &verify_group_manifest_v2(&many_revoked_man, now, false, false, None, None)
                    .unwrap_err()
            ),
            "InvalidGroupManifest"
        );

        // batch = 17 (> MAX_EPOCH_BATCH_LEN)
        let mut over_batch_book = GroupBook::new();
        let man_gen = b64url_decode_array::<32>(&man_ctx.local_manifest.genesis_hash).unwrap();
        over_batch_book
            .register_pinned_genesis_hash(man_gen, None)
            .unwrap();
        let over_batch = EpochBatch {
            v: 2,
            group_id: man_ctx.local_manifest.group_id.clone(),
            epoch_manifests: (0..=MAX_EPOCH_BATCH_LEN)
                .map(|_| man_ctx.local_manifest.clone())
                .collect(),
            checkpoint_signing_pubs: None,
            tip: None,
            quorum_grant: None,
        };
        assert!(over_batch.to_wire_bytes().unwrap().len() <= MAX_GROUP_V2_BUNDLE_LEN);
        assert_eq!(
            err_variant(
                &over_batch_book
                    .ingest_epoch_batch(1, &over_batch, r1_id, &r1_pub, now, None, None, None)
                    .unwrap_err()
            ),
            "InvalidGroupManifest"
        );
    }
}

fn stream_vectors() -> serde_json::Value {
    let raw = fs::read_to_string(vectors_dir().join("stream.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn cases<'a>(v: &'a serde_json::Value, key: &str) -> &'a [serde_json::Value] {
    let list = v[key].as_array().unwrap();
    assert!(!list.is_empty(), "{key}");
    list
}

fn stream_pattern(from: usize, len: usize) -> Vec<u8> {
    (from..from + len).map(|i| (i % 251) as u8).collect()
}

/// `hex`, then `len` pattern bytes from position `from`.
fn stream_payload(head: &str, from: usize, len: usize) -> Vec<u8> {
    let mut payload = hex::decode(head).unwrap();
    payload.extend(stream_pattern(from, len));
    payload
}

#[test]
fn stream_frames_match_vectors() {
    let v = stream_vectors();
    let c = &v["constants"];
    assert_eq!(
        vstr(c, "capability"),
        tendril_core::wire::UPGRADE_CAP_STREAM_V1
    );
    assert_eq!(vu64(c, "min_window"), u64::from(MIN_STREAM_WINDOW));
    assert_eq!(vu64(c, "max_window"), u64::from(MAX_STREAM_WINDOW));
    assert_eq!(vu64(c, "default_window"), u64::from(DEFAULT_STREAM_WINDOW));
    assert_eq!(vu64(c, "max_chunk"), MAX_STREAM_CHUNK as u64);
    for case in cases(&v, "frames") {
        let payload = hex::decode(vstr(case, "payload_hex")).unwrap();
        let frame = match vstr(case, "type") {
            "open" => StreamFrame::Open {
                window: vu64(case, "value").try_into().unwrap(),
            },
            "bytes" => StreamFrame::Bytes(&payload[1..]),
            "ack" => StreamFrame::Ack {
                seq: vu64(case, "value"),
            },
            "fin" => StreamFrame::Fin,
            "reset" => StreamFrame::Reset(ResetCode::from_wire(
                vu64(case, "value").try_into().unwrap(),
            )),
            other => panic!("unknown type {other}"),
        };
        assert_eq!(StreamFrame::decode(&payload), Ok(frame));
        let mut encoded = Vec::new();
        frame.encode_into(&mut encoded);
        assert_eq!(encoded, payload, "{}", vstr(case, "name"));
    }
    for case in cases(&v, "decode_rejections") {
        let len = vu64(case, "pattern_len") as usize;
        let payload = stream_payload(vstr(case, "hex"), 0, len);
        assert!(
            matches!(StreamFrame::decode(&payload), Err(StreamError::Protocol(_))),
            "{}",
            vstr(case, "name")
        );
    }
    for case in cases(&v, "v2_padding") {
        let payload = stream_payload("02", 0, vu64(case, "data_len") as usize);
        let policy = PaddingPolicy::v2_default();
        let padded = pad_inner_frame(InnerFrameType::Data, &payload, &policy).unwrap();
        assert_eq!(padded.len() as u64, vu64(case, "padded_len"));
    }
}

/// Sends every `SessionHello` over raw Noise to a real Wire v1 responder.
#[test]
fn stream_hellos_match_vectors() {
    use tendril_core::crypto::StaticKeypair;
    use tendril_core::identity::EndpointIdentity;
    use tendril_core::session::{SessionAction, SessionCloseCode, SessionMachine};
    let writes = |actions: &[SessionAction]| -> Vec<u8> {
        actions
            .iter()
            .filter_map(|a| match a {
                SessionAction::WriteBytes(b) => Some(b.as_slice()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .concat()
    };
    let seq = |from: u8| -> [u8; 32] { std::array::from_fn(|i| from + i as u8) };
    let host = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar(seq(0x40)),
        SigningKeypair::from_seed(seq(0x60)),
    );
    // The key behind the `device_id` of every case.
    let client = StaticKeypair::from_scalar(seq(0x20));
    let now = 1_795_564_800;
    for case in cases(&stream_vectors(), "hellos") {
        let name = vstr(case, "name");
        let hello = &case["session_hello"];
        let device_id = vstr(hello, "device_id");
        let mut roster = Roster::new();
        roster
            .record_pending_pair(
                *client.public_bytes(),
                None,
                "Phone".into(),
                "ios".into(),
                "sas".into(),
            )
            .unwrap();
        roster.confirm_peer(device_id, Some("sas")).unwrap();
        let offer: Vec<String> = serde_json::from_value(case["host_upgrade"].clone()).unwrap();
        let mut resp = SessionMachine::new_responder(&host, None)
            .unwrap()
            .with_upgrade_caps(offer)
            .unwrap();
        let preamble = Preamble::v1(Intent::Session).encode();
        let mut raw = NoiseHfsHandshakeBuilder::new()
            .local_private_key(client.secret_bytes())
            .prologue(&preamble)
            .build_initiator()
            .unwrap();
        let mut start = preamble.to_vec();
        start.extend(encode_frame(&raw.write_message_vec(&[]).unwrap()).unwrap());
        let msg2 = writes(&resp.feed_bytes(&start, now, 1, &mut roster).unwrap());
        raw.read_message_vec(decode_frame(&msg2).unwrap().0)
            .unwrap();
        let hello = serde_json::to_vec(hello).unwrap();
        let msg3 = encode_frame(&raw.write_message_vec(&hello).unwrap()).unwrap();
        let answer = resp.feed_bytes(&msg3, now, 2, &mut roster).unwrap();
        let wire = writes(&answer);
        let got = if resp.is_established() {
            assert!(wire.is_empty(), "{name}");
            if resp.stream_mode() {
                "stream"
            } else {
                "messages"
            }
        } else {
            let mut raw = raw.into_transport_mode().unwrap();
            let close = raw
                .read_message_vec(decode_frame(&wire).unwrap().0)
                .unwrap();
            let (kind, payload) = decode_inner_frame(&close).unwrap();
            assert_eq!(kind, InnerFrameType::Close, "{name}");
            let code = SessionCloseCode::PROTOCOL_ERROR.to_be_bytes();
            assert_eq!(payload[..2], code, "{name}");
            "close_1002"
        };
        assert_eq!(got, vstr(case, "result"), "{name}");
    }
}

#[test]
fn stream_transcripts_match_vectors() {
    for case in cases(&stream_vectors(), "transcripts") {
        let name = vstr(case, "name");
        let mut stream = ByteStream::new(ByteStreamConfig {
            window: vu64(case, "window").try_into().unwrap(),
            max_send_window: vu64(case, "max_send_window").try_into().unwrap(),
            ..ByteStreamConfig::default()
        })
        .unwrap();
        let (mut written, mut read) = (0, 0);
        for (i, step) in cases(case, "steps").iter().enumerate() {
            let len = step["len"].as_u64().unwrap_or(0) as usize;
            let from = step["pattern_from"].as_u64().unwrap_or(0) as usize;
            let payload = || stream_payload(vstr(step, "hex"), from, len);
            match vstr(step, "op") {
                "write" => {
                    assert_eq!(stream.write(&stream_pattern(written, len)), Ok(len));
                    written += len;
                }
                "shutdown" => stream.shutdown_write(),
                "send" => {
                    let mut frame = Vec::new();
                    assert!(stream.poll_transmit(&mut frame), "{name} step {i}");
                    assert!(frame == payload(), "{name} step {i}");
                }
                "idle" => assert!(!stream.poll_transmit(&mut Vec::new()), "{name} step {i}"),
                "recv" => {
                    let got = match stream.on_payload(&payload()) {
                        Ok(()) => "ok",
                        Err(StreamError::Protocol(_)) => "protocol",
                        Err(err) => err.code(),
                    };
                    assert_eq!(got, vstr(step, "result"), "{name} step {i}");
                }
                "read" => {
                    let mut buf = vec![0; len.max(1)];
                    let want = match vstr(step, "result") {
                        "data" => Ok(ReadOutcome::Data(len)),
                        "pending" => Ok(ReadOutcome::Pending),
                        "eof" => Ok(ReadOutcome::Eof),
                        "error" => Err(StreamError::Reset),
                        other => panic!("unknown result {other}"),
                    };
                    assert_eq!(stream.read(&mut buf), want, "{name} step {i}");
                    assert!(buf[..len] == stream_pattern(read, len));
                    read += len;
                }
                "done" => assert_eq!(stream.is_done(), vstr(step, "result") == "yes"),
                other => panic!("unknown op {other}"),
            }
        }
    }
}

#[derive(Deserialize)]
struct ShareConstantsVector {
    share_rv_info: String,
    share_claim_info: String,
    share_relay_info: String,
    share_p2p_info: String,
    share_routes_domain_hex: String,
    share_claim_mac_domain_hex: String,
    share_key_proof_domain_hex: String,
    max_share_uri_len: usize,
    max_share_wrapper_len: usize,
    max_active_shares: usize,
}

#[derive(Deserialize)]
struct ShareSidCase {
    name: String,
    sid: String,
    sid_bytes_hex: String,
    valid: bool,
    expected_error: String,
}

#[derive(Deserialize)]
struct ShareSubkeyCase {
    name: String,
    sid: String,
    sid_bytes_hex: String,
    sk_hex: String,
    transport_seed_hex: String,
    rendezvous_key_hex: String,
    claim_key_hex: String,
    relay_seed_hex: String,
    relay_pub_hex: String,
    p2p_seed_hex: String,
}

#[derive(Deserialize)]
struct ShareUriCase {
    name: String,
    input: String,
    extracted_uri: String,
    canonical_uri: String,
    uri_bytes_before_rs: String,
    host: String,
    sid: String,
    sk_hex: String,
    k_hex: String,
    sh_hex: String,
    id: String,
    seq: Option<u64>,
    aud: String,
    sub_hex: String,
    rp_hex: String,
    ep: Vec<String>,
    exp: Option<u64>,
    rq: u64,
    ed25519_seed_hex: String,
    ed25519_pub_hex: String,
    rs_input_hex: String,
    rs_hex: String,
}

#[derive(Deserialize)]
struct ShareUriRejectionCase {
    name: String,
    input: String,
    expected_error: String,
}

#[derive(Deserialize)]
struct ShareRotatedRsCase {
    name: String,
    uri: String,
    issuance_signing_seed_hex: String,
    issuance_signing_mldsa_seed_hex: String,
    issuance_signing_pub_hex: String,
    rotated_signing_seed_hex: String,
    rotated_signing_mldsa_seed_hex: String,
    rotated_signing_pub_hex: String,
    rotated_static_pub_hex: String,
    rotation_record: RotationRecord,
    expect_valid: bool,
}

#[derive(Deserialize)]
struct ShareClaimCase {
    name: String,
    sid: String,
    sid_bytes_hex: String,
    sk_hex: String,
    h_post_msg2_hex: String,
    peer_static_pub_hex: String,
    claim_key_hex: String,
    proof_input_hex: String,
    proof_hex: String,
    proof_b64url: String,
    peer_signing_seed_hex: String,
    peer_signing_mldsa_seed_hex: String,
    peer_signing_pub_hex: String,
    key_proof_input_hex: String,
    key_proof_hex: String,
    key_proof_b64url: String,
    claim_json: String,
}

#[derive(Deserialize)]
struct ShareVector {
    constants: ShareConstantsVector,
    sid_cases: Vec<ShareSidCase>,
    subkeys: Vec<ShareSubkeyCase>,
    uris: Vec<ShareUriCase>,
    uri_rejections: Vec<ShareUriRejectionCase>,
    rotated_rs_checks: Vec<ShareRotatedRsCase>,
    share_claims: Vec<ShareClaimCase>,
}

#[test]
fn share_vectors_match() {
    let raw = fs::read_to_string(vectors_dir().join("share.json")).unwrap();
    let v: ShareVector = serde_json::from_str(&raw).unwrap();

    // 1. Constants.
    assert_eq!(v.constants.share_rv_info.as_bytes(), SHARE_RV_INFO);
    assert_eq!(v.constants.share_claim_info.as_bytes(), SHARE_CLAIM_INFO);
    assert_eq!(v.constants.share_relay_info.as_bytes(), SHARE_RELAY_INFO);
    assert_eq!(v.constants.share_p2p_info.as_bytes(), SHARE_P2P_INFO);
    assert_eq!(
        v.constants.share_routes_domain_hex,
        hex::encode(SHARE_ROUTES_DOMAIN)
    );
    assert_eq!(
        v.constants.share_claim_mac_domain_hex,
        hex::encode(SHARE_CLAIM_MAC_DOMAIN)
    );
    assert_eq!(
        v.constants.share_key_proof_domain_hex,
        hex::encode(SHARE_KEY_PROOF_DOMAIN)
    );
    assert_eq!(v.constants.max_share_uri_len, MAX_SHARE_URI_LEN);
    assert_eq!(v.constants.max_share_wrapper_len, MAX_SHARE_URI_WRAPPER_LEN);
    assert_eq!(v.constants.max_active_shares, MAX_ACTIVE_SHARES);

    // 2. Share ID validation cases.
    assert_eq!(v.sid_cases.len(), 8);
    for case in &v.sid_cases {
        let res = parse_share_id(&case.sid);
        if case.valid {
            let bytes = res.unwrap_or_else(|e| panic!("{}: unexpected err {e}", case.name));
            assert_eq!(hex::encode(bytes), case.sid_bytes_hex, "{}", case.name);
        } else {
            let err = res.expect_err(&case.name);
            assert_eq!(err.code(), case.expected_error, "{}", case.name);
        }
    }

    // 3. Derived subkeys.
    assert_eq!(v.subkeys.len(), 2);
    for case in &v.subkeys {
        let sid_bytes = parse_share_id(&case.sid).expect(&case.name);
        assert_eq!(hex::encode(sid_bytes), case.sid_bytes_hex, "{}", case.name);
        let sk: [u8; 32] = decode_hex_array(&case.sk_hex);
        let transport_seed: [u8; 32] = decode_hex_array(&case.transport_seed_hex);
        let rv_key = derive_share_rendezvous_key(&sk, &sid_bytes);
        let claim_key = derive_share_claim_key(&sk, &sid_bytes);
        let relay_kp = derive_share_relay_keypair(&transport_seed, &sid_bytes);
        let p2p_seed = derive_share_p2p_seed(&transport_seed, &sid_bytes);
        assert_eq!(
            hex::encode(*rv_key),
            case.rendezvous_key_hex,
            "{}",
            case.name
        );
        assert_eq!(hex::encode(*claim_key), case.claim_key_hex, "{}", case.name);
        assert_eq!(
            hex::encode(relay_kp.to_bytes()),
            case.relay_seed_hex,
            "{}",
            case.name
        );
        assert_eq!(
            hex::encode(relay_kp.verifying_key().to_bytes()),
            case.relay_pub_hex,
            "{}",
            case.name
        );
        assert_eq!(hex::encode(*p2p_seed), case.p2p_seed_hex, "{}", case.name);
    }

    // 4. Share URIs and route statement signatures.
    assert_eq!(v.uris.len(), 8);
    for case in &v.uris {
        let parsed = ShareUri::parse(&case.input).expect(&case.name);
        assert_eq!(parsed.encode(), case.extracted_uri, "{}", case.name);
        assert_eq!(parsed.encode(), case.canonical_uri, "{}", case.name);
        assert_eq!(
            parsed.signed_prefix(),
            case.uri_bytes_before_rs,
            "{}",
            case.name
        );
        assert_eq!(parsed.host_name, case.host, "{}", case.name);
        assert_eq!(parsed.sid, case.sid, "{}", case.name);
        assert_eq!(hex::encode(parsed.sk()), case.sk_hex, "{}", case.name);
        assert_eq!(
            hex::encode(parsed.host_static_pub),
            case.k_hex,
            "{}",
            case.name
        );
        assert_eq!(
            hex::encode(parsed.host_signing_pub_hash),
            case.sh_hex,
            "{}",
            case.name
        );
        assert_eq!(
            parsed.host_id.as_deref().unwrap_or(""),
            case.id,
            "{}",
            case.name
        );
        assert_eq!(parsed.rotation_seq, case.seq, "{}", case.name);
        assert_eq!(parsed.audience.as_str(), case.aud, "{}", case.name);
        let actual_sub_hex = match parsed.audience {
            ShareUriAudience::Any | ShareUriAudience::Claim => String::new(),
            ShareUriAudience::Device { static_pub } => hex::encode(static_pub),
            ShareUriAudience::Anchor { signing_pub_hash } => hex::encode(signing_pub_hash),
        };
        assert_eq!(actual_sub_hex, case.sub_hex, "{}", case.name);
        assert_eq!(
            parsed.relay_pub.map(hex::encode).unwrap_or_default(),
            case.rp_hex,
            "{}",
            case.name
        );
        assert_eq!(parsed.endpoints, case.ep, "{}", case.name);
        assert_eq!(parsed.expires_at, case.exp, "{}", case.name);
        assert_eq!(parsed.route_seq, case.rq, "{}", case.name);

        let rs_input = share_route_statement_input(parsed.signed_prefix());
        assert_eq!(hex::encode(&rs_input), case.rs_input_hex, "{}", case.name);
        assert_eq!(
            hex::encode(parsed.route_sig()),
            case.rs_hex,
            "{}",
            case.name
        );

        let redacted: serde_json::Value =
            serde_json::from_str(&parsed.to_redacted_json().expect(&case.name)).expect(&case.name);
        assert!(redacted.get("sk").is_none(), "{}: sk leaked", case.name);

        let ed_seed: [u8; 32] = decode_hex_array(&case.ed25519_seed_hex);
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let ed_vk = ed_sk.verifying_key();
        assert_eq!(
            hex::encode(ed_vk.to_bytes()),
            case.ed25519_pub_hex,
            "{}",
            case.name
        );
        let sig = ed25519_dalek::Signature::from_bytes(parsed.route_sig());
        ed_vk.verify_strict(&rs_input, &sig).expect(&case.name);
    }

    // 5. URI rejection cases.
    assert_eq!(v.uri_rejections.len(), 19);
    for case in &v.uri_rejections {
        let err = ShareUri::parse(&case.input).expect_err(&case.name);
        assert_eq!(err.code(), case.expected_error, "{}", case.name);
    }

    // 6. Rotated host chain-anchored `rs` checks.
    assert_eq!(v.rotated_rs_checks.len(), 2);
    for case in &v.rotated_rs_checks {
        let uri = ShareUri::parse(&case.uri).expect(&case.name);
        let issuance_signing = SigningKeypair::from_seeds(
            decode_hex_array::<32>(&case.issuance_signing_seed_hex),
            decode_hex_array::<32>(&case.issuance_signing_mldsa_seed_hex),
        );
        assert_eq!(
            hex::encode(issuance_signing.public_bytes()),
            case.issuance_signing_pub_hex,
            "{}",
            case.name
        );
        let rotated_signing = SigningKeypair::from_seeds(
            decode_hex_array::<32>(&case.rotated_signing_seed_hex),
            decode_hex_array::<32>(&case.rotated_signing_mldsa_seed_hex),
        );
        assert_eq!(
            hex::encode(rotated_signing.public_bytes()),
            case.rotated_signing_pub_hex,
            "{}",
            case.name
        );
        let rotated_static_pub: [u8; 32] = decode_hex_array(&case.rotated_static_pub_hex);
        let res = uri.verify_route_statement_with_chain(
            uri.host_id.as_deref().expect(&case.name),
            &rotated_static_pub,
            rotated_signing.public_key(),
            std::slice::from_ref(&case.rotation_record),
        );
        if case.expect_valid {
            assert_eq!(res, Ok(1), "{}", case.name);
        } else {
            assert!(
                matches!(res, Err(CoreError::InvalidShareUri(_))),
                "{}: expected InvalidShareUri, got {res:?}",
                case.name
            );
        }
    }

    // 7. ShareClaim proof, key_proof, and wire JSON roundtrip.
    assert_eq!(v.share_claims.len(), 2);
    for case in &v.share_claims {
        let sid_bytes = parse_share_id(&case.sid).expect(&case.name);
        assert_eq!(hex::encode(sid_bytes), case.sid_bytes_hex, "{}", case.name);
        let sk: [u8; 32] = decode_hex_array(&case.sk_hex);
        let h_post_msg2: [u8; 32] = decode_hex_array(&case.h_post_msg2_hex);
        let peer_static_pub: [u8; 32] = decode_hex_array(&case.peer_static_pub_hex);

        let claim_key = derive_share_claim_key(&sk, &sid_bytes);
        assert_eq!(hex::encode(*claim_key), case.claim_key_hex, "{}", case.name);

        let proof_input = share_claim_mac_input(&h_post_msg2, &peer_static_pub, &case.sid);
        assert_eq!(
            hex::encode(&proof_input),
            case.proof_input_hex,
            "{}",
            case.name
        );
        let proof = share_claim_mac(&claim_key, &h_post_msg2, &peer_static_pub, &case.sid);
        assert_eq!(hex::encode(proof), case.proof_hex, "{}", case.name);
        assert_eq!(b64url_encode(&proof), case.proof_b64url, "{}", case.name);
        assert!(
            verify_share_claim_mac(
                &claim_key,
                &h_post_msg2,
                &peer_static_pub,
                &case.sid,
                &proof
            ),
            "{}",
            case.name
        );

        let peer_signing = SigningKeypair::from_seeds(
            decode_hex_array::<32>(&case.peer_signing_seed_hex),
            decode_hex_array::<32>(&case.peer_signing_mldsa_seed_hex),
        );
        assert_eq!(
            hex::encode(peer_signing.public_bytes()),
            case.peer_signing_pub_hex,
            "{}",
            case.name
        );
        let key_proof_input = share_key_proof_bytes(&h_post_msg2, &peer_static_pub, &case.sid);
        assert_eq!(
            hex::encode(&key_proof_input),
            case.key_proof_input_hex,
            "{}",
            case.name
        );
        let key_proof = sign_share_key_proof_deterministic(
            &peer_signing,
            &h_post_msg2,
            &peer_static_pub,
            &case.sid,
        )
        .expect(&case.name);
        assert_eq!(hex::encode(&key_proof), case.key_proof_hex, "{}", case.name);
        assert_eq!(
            b64url_encode(&key_proof),
            case.key_proof_b64url,
            "{}",
            case.name
        );
        verify_share_key_proof(
            peer_signing.public_key(),
            &h_post_msg2,
            &peer_static_pub,
            &case.sid,
            &key_proof,
        )
        .expect(&case.name);

        let parsed_claim: ShareClaim = serde_json::from_str(&case.claim_json).expect(&case.name);
        parsed_claim.validate().expect(&case.name);
        let reencoded = serde_json::to_string(&parsed_claim).expect(&case.name);
        assert!(!reencoded.contains("null"), "{}", case.name);
        assert_eq!(reencoded, case.claim_json, "{}", case.name);
    }
}
