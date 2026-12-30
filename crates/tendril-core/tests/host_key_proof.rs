//! Integration tests for mandatory `HostHello.key_proof`, `RotationRecord.new_sig`,
//! Wire v2 `8192`-byte `msg2` envelope uniformity, and single-frame rotation chain bounds.

use tendril_core::crypto::{
    ED25519_SIG_LEN, SigningKeypair, StaticKeypair, b64url_decode, b64url_encode,
};
use tendril_core::error::CoreError;
use tendril_core::identity::{
    EndpointIdentity, RotationRecord, rotation_new_signed_bytes, sign_host_key_proof,
    sign_rotation, verify_rotation_chain, verify_rotation_record,
};
use tendril_core::noise::{MSG1_LEN, NoiseHfsHandshakeBuilder};
use tendril_core::pairing::{
    PairAction, PairingCodeKind, PairingConfig, PairingInitiator, PairingManager, PairingPathKind,
    sign_pair_key_proof,
};
use tendril_core::refusal::{RefusalLimiter, RefusalMode, RefusalReplayCache};
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::session::{SessionAction, SessionMachine};
use tendril_core::v2::{
    PakeArgon2Params, RendezvousReplayCache, V2_MSG2_ENVELOPE_LEN, V2PairAction,
    V2PakePairInitiator, V2PakePairResponder, V2RefusalCaches, V2SessionAction, V2SessionInitiator,
    V2SessionResponder, compute_pake_resp_mac, derive_pake_keys, pake_msg2_bucket_for_hello_len,
    pake_noise_prologue, seal_pake_host_hello, seal_v2_hello_envelope,
};
use tendril_core::wire::{
    HostHello, Intent, MAX_FRAME_LEN, PREAMBLE_FLAG_NONE, Preamble, WIRE_VERSION_V2, decode_frame,
    encode_frame,
};

const NOW_UNIX: u64 = 1_795_564_800;

fn mk_identity(seed: u8, host_id: &str) -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([seed; 32]),
        SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]),
    )
    .try_with_host_id(host_id)
    .expect("valid host_id")
}

fn pair_writes(actions: &[PairAction]) -> Vec<u8> {
    actions
        .iter()
        .filter_map(|a| match a {
            PairAction::WriteBytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

fn session_writes(actions: &[SessionAction]) -> Vec<u8> {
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

fn v2_session_writes(actions: &[V2SessionAction]) -> Vec<u8> {
    actions
        .iter()
        .filter_map(|a| match a {
            V2SessionAction::WriteBytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

fn v2_pair_writes(actions: &[V2PairAction]) -> Vec<u8> {
    actions
        .iter()
        .filter_map(|a| match a {
            V2PairAction::WriteBytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

#[derive(Clone, Copy)]
enum ProofTamper {
    /// Dishonest host claims victim's `signing_pub` and signs `key_proof` with its own key.
    WrongSigningKey,
    /// Valid victim `key_proof` replayed from a different `h_pre`.
    ReplayedTranscript,
    /// Valid victim `key_proof` bound to victim's static key instead of responder's static key.
    WrongStaticKey,
    /// Victim's `sign_pair_key_proof` (client domain) reflected into `HostHello.key_proof`.
    CrossDomainReflection,
    /// Ed25519 half of `key_proof` bit-flipped.
    CorruptEd25519,
    /// ML-DSA-65 half of `key_proof` bit-flipped.
    CorruptMlDsa,
    /// Malformed non-base64url `key_proof`.
    MalformedB64,
    /// Legacy 0.7 `HostHello` JSON omitting `key_proof`.
    MissingField,
}

fn build_tampered_host_hello_json(
    proto_version: u8,
    responder_host_id: &str,
    responder_static_pub: &[u8; 32],
    attacker_signing: &SigningKeypair,
    victim: &EndpointIdentity,
    h_pre: &[u8; 32],
    tamper: ProofTamper,
) -> Vec<u8> {
    if matches!(tamper, ProofTamper::MissingField) {
        return serde_json::to_vec(&serde_json::json!({
            "host_id": responder_host_id,
            "proto_version": proto_version,
            "signing_pub": victim.signing_key().public_key().to_b64url(),
        }))
        .unwrap();
    }

    let key_proof = match tamper {
        ProofTamper::WrongSigningKey => {
            let sig = sign_host_key_proof(attacker_signing, h_pre, responder_static_pub).unwrap();
            b64url_encode(&sig)
        }
        ProofTamper::ReplayedTranscript => {
            let mut other_h = *h_pre;
            other_h[0] ^= 0x01;
            let sig =
                sign_host_key_proof(victim.signing_key(), &other_h, responder_static_pub).unwrap();
            b64url_encode(&sig)
        }
        ProofTamper::WrongStaticKey => {
            let sig = sign_host_key_proof(
                victim.signing_key(),
                h_pre,
                victim.static_key().public_bytes(),
            )
            .unwrap();
            b64url_encode(&sig)
        }
        ProofTamper::CrossDomainReflection => {
            let sig =
                sign_pair_key_proof(victim.signing_key(), h_pre, responder_static_pub).unwrap();
            b64url_encode(&sig)
        }
        ProofTamper::CorruptEd25519 => {
            let mut sig =
                sign_host_key_proof(victim.signing_key(), h_pre, responder_static_pub).unwrap();
            sig[0] ^= 0x01;
            b64url_encode(&sig)
        }
        ProofTamper::CorruptMlDsa => {
            let mut sig =
                sign_host_key_proof(victim.signing_key(), h_pre, responder_static_pub).unwrap();
            sig[ED25519_SIG_LEN + 9] ^= 0x01;
            b64url_encode(&sig)
        }
        ProofTamper::MalformedB64 => "***not-b64url***".to_string(),
        ProofTamper::MissingField => unreachable!(),
    };

    serde_json::to_vec(&HostHello {
        host_id: responder_host_id.to_string(),
        proto_version,
        signing_pub: victim.signing_key().public_key().to_b64url(),
        key_proof,
        rotation: vec![],
        upgrade: vec![],
    })
    .unwrap()
}

fn assert_tamper_error(tamper: ProofTamper, err: CoreError) {
    match tamper {
        ProofTamper::MissingField => assert!(matches!(err, CoreError::Json(_)), "got {err:?}"),
        ProofTamper::MalformedB64 => assert_eq!(
            err,
            CoreError::ProtocolViolation("invalid key_proof in HostHello")
        ),
        _ => assert_eq!(err, CoreError::InvalidSignature),
    }
}

const ALL_TAMPERS: [ProofTamper; 8] = [
    ProofTamper::WrongSigningKey,
    ProofTamper::ReplayedTranscript,
    ProofTamper::WrongStaticKey,
    ProofTamper::CrossDomainReflection,
    ProofTamper::CorruptEd25519,
    ProofTamper::CorruptMlDsa,
    ProofTamper::MalformedB64,
    ProofTamper::MissingField,
];

#[test]
fn v1_pair_rejects_dishonest_forged_replayed_and_reflected_host_key_proof() {
    let client = mk_identity(0x11, "client-v1");
    let attacker = mk_identity(0x12, "attacker-host");
    let victim = mk_identity(0x13, "victim-host");
    let mut mgr = PairingManager::new(PairingConfig::default());
    let code = mgr
        .issue_code(PairingCodeKind::Lan2Group, NOW_UNIX)
        .unwrap();
    let preamble = Preamble::v1(Intent::Pair).encode();

    for tamper in ALL_TAMPERS {
        let mut init = PairingInitiator::new(&client, "Client", "cli", &code, None, None).unwrap();
        let m1 = pair_writes(&init.start().unwrap());
        let mut raw_resp = NoiseHfsHandshakeBuilder::new()
            .local_private_key(attacker.static_key().secret_bytes())
            .prologue(&preamble)
            .build_responder()
            .unwrap();
        raw_resp
            .read_message_vec(decode_frame(&m1[6..]).unwrap().0)
            .unwrap();
        let msg2 = raw_resp
            .write_msg2_with_hash(|h_pre| {
                Ok(build_tampered_host_hello_json(
                    1,
                    attacker.host_id(),
                    attacker.static_key().public_bytes(),
                    attacker.signing_key(),
                    &victim,
                    h_pre,
                    tamper,
                ))
            })
            .unwrap();

        let err = init
            .feed_bytes(&encode_frame(&msg2).unwrap())
            .expect_err("dishonest HostHello must fail at msg2");
        assert_tamper_error(tamper, err);
    }
}

#[test]
fn v1_session_rejects_dishonest_forged_replayed_and_reflected_host_key_proof() {
    let client = mk_identity(0x21, "client-s1");
    let attacker = mk_identity(0x22, "shared-host");
    let victim = mk_identity(0x23, "shared-host");
    let preamble = Preamble::v1(Intent::Session).encode();

    for tamper in ALL_TAMPERS {
        let mut client_roster = Roster::new();
        client_roster
            .insert_pinned_host(
                attacker.host_id().to_string(),
                "Host".into(),
                *attacker.static_key().public_bytes(),
                Some(victim.signing_key().public_key().clone()),
                0,
                vec![],
            )
            .unwrap();

        let mut init =
            SessionMachine::new_initiator(&client, attacker.host_id(), None, None, None).unwrap();
        let m1 = session_writes(&init.start().unwrap());
        let mut raw_resp = NoiseHfsHandshakeBuilder::new()
            .local_private_key(attacker.static_key().secret_bytes())
            .prologue(&preamble)
            .build_responder()
            .unwrap();
        raw_resp
            .read_message_vec(decode_frame(&m1[6..]).unwrap().0)
            .unwrap();
        let msg2 = raw_resp
            .write_msg2_with_hash(|h_pre| {
                Ok(build_tampered_host_hello_json(
                    1,
                    attacker.host_id(),
                    attacker.static_key().public_bytes(),
                    attacker.signing_key(),
                    &victim,
                    h_pre,
                    tamper,
                ))
            })
            .unwrap();

        let err = init
            .feed_bytes(
                &encode_frame(&msg2).unwrap(),
                NOW_UNIX,
                10,
                &mut client_roster,
            )
            .expect_err("dishonest v1 session HostHello must fail at msg2");
        assert_tamper_error(tamper, err);
        assert!(init.is_closed());
        assert!(init.presented_rotation().is_empty());
    }
}

#[test]
fn v2_session_rejects_dishonest_forged_replayed_and_reflected_host_key_proof() {
    let client = mk_identity(0x31, "client-s2");
    let attacker = mk_identity(0x32, "v2-host");
    let victim = mk_identity(0x33, "v2-host");
    let reconnect_secret = [0x66u8; 32];
    let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();

    for tamper in ALL_TAMPERS {
        let mut client_roster = Roster::new();
        client_roster
            .insert_pinned_host(
                attacker.host_id().to_string(),
                "Host".into(),
                *attacker.static_key().public_bytes(),
                Some(victim.signing_key().public_key().clone()),
                0,
                vec![],
            )
            .unwrap();
        client_roster
            .upgrade_peer_to_v2(
                attacker.host_id(),
                V2PeerSecrets::new(reconnect_secret, [0x77; 32]),
            )
            .unwrap();

        let mut init =
            V2SessionInitiator::new(&client, attacker.host_id(), reconnect_secret, None, None)
                .unwrap();
        let w1 = v2_session_writes(&init.start(NOW_UNIX).unwrap());
        let (msg1_body, _) = decode_frame(&w1[6..]).unwrap();
        let mut r_nonce = [0u8; 16];
        r_nonce.copy_from_slice(&msg1_body[MSG1_LEN..MSG1_LEN + 16]);

        let mut raw_resp = NoiseHfsHandshakeBuilder::new()
            .local_private_key(attacker.static_key().secret_bytes())
            .prologue(&preamble)
            .build_responder()
            .unwrap();
        raw_resp.read_message_vec(msg1_body).unwrap();
        let msg2 = raw_resp
            .write_msg2_with_hash(|h_pre| {
                let hello_json = build_tampered_host_hello_json(
                    WIRE_VERSION_V2,
                    attacker.host_id(),
                    attacker.static_key().public_bytes(),
                    attacker.signing_key(),
                    &victim,
                    h_pre,
                    tamper,
                );
                seal_v2_hello_envelope(&reconnect_secret, &r_nonce, h_pre, &hello_json)
            })
            .unwrap();

        let err = init
            .feed_bytes(
                &encode_frame(&msg2).unwrap(),
                NOW_UNIX,
                10,
                &mut client_roster,
            )
            .expect_err("dishonest v2 session HostHello must fail at msg2");
        assert_tamper_error(tamper, err);
        assert!(init.is_closed());
        assert!(init.presented_rotation().is_empty());
    }
}

#[test]
fn v2_pake_pair_rejects_dishonest_forged_replayed_and_reflected_host_key_proof() {
    let client = mk_identity(0x41, "client-p2");
    let attacker = mk_identity(0x42, "pake-attacker");
    let victim = mk_identity(0x43, "pake-victim");
    let mut mgr = PairingManager::new(PairingConfig::default());
    let code = mgr
        .issue_code(PairingCodeKind::Lan2Group, NOW_UNIX)
        .unwrap();
    let params = PakeArgon2Params::for_testing_only();

    for tamper in ALL_TAMPERS {
        let mut init =
            V2PakePairInitiator::new(&client, "Client", "cli", &code, None, params).unwrap();
        let w1 = v2_pair_writes(&init.start().unwrap());
        let (msg1_body, _) = decode_frame(&w1[6..]).unwrap();
        let salt_start = msg1_body.len() - 48;
        let salt: [u8; 16] = msg1_body[salt_start..salt_start + 16].try_into().unwrap();
        let keys = derive_pake_keys(&code, &salt, params).unwrap();
        let prologue = pake_noise_prologue(&keys.pake_context_tag);

        let mut raw_resp = NoiseHfsHandshakeBuilder::new()
            .local_private_key(attacker.static_key().secret_bytes())
            .prologue(&prologue)
            .build_responder()
            .unwrap();
        raw_resp.read_message_vec(msg1_body).unwrap();
        let msg2 = raw_resp
            .write_msg2_with_hash(|h_pre| {
                let hello_json = build_tampered_host_hello_json(
                    WIRE_VERSION_V2,
                    attacker.host_id(),
                    attacker.static_key().public_bytes(),
                    attacker.signing_key(),
                    &victim,
                    h_pre,
                    tamper,
                );
                let bucket_len = pake_msg2_bucket_for_hello_len(hello_json.len())?;
                let sealed = seal_pake_host_hello(&keys.pake_hello_key, h_pre, &hello_json)?;
                let mac = compute_pake_resp_mac(&keys.pake_confirm_key, h_pre, &sealed);
                let mut pl = Vec::with_capacity(bucket_len);
                pl.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                pl.extend_from_slice(&sealed);
                pl.extend_from_slice(&mac);
                pl.resize(bucket_len, 0);
                Ok(pl)
            })
            .unwrap();

        let err = init
            .feed_bytes(&encode_frame(&msg2).unwrap())
            .expect_err("dishonest v2 PAKE HostHello must fail at msg2");
        assert_tamper_error(tamper, err);
    }
}

#[test]
fn rotation_record_new_sig_rejects_missing_wrong_key_and_cross_domain_replay() {
    let old_sk = SigningKeypair::from_seed([0x51; 32]);
    let old_stat = *StaticKeypair::from_scalar([0x52; 32]).public_bytes();
    let new_sk = SigningKeypair::from_seed([0x53; 32]);
    let new_stat = *StaticKeypair::from_scalar([0x54; 32]).public_bytes();
    let victim_sk = SigningKeypair::from_seed([0x55; 32]);

    let valid = sign_rotation(1, &old_sk, &new_sk, &new_stat, NOW_UNIX).unwrap();
    verify_rotation_record(&valid).unwrap();
    assert_eq!(
        verify_rotation_chain(
            old_sk.public_key(),
            &old_stat,
            0,
            std::slice::from_ref(&valid),
            &new_stat,
            new_sk.public_key(),
        )
        .unwrap(),
        1
    );

    // Missing new_sig fails JSON deserialization.
    let mut legacy_json = serde_json::to_value(&valid).unwrap();
    legacy_json.as_object_mut().unwrap().remove("new_sig");
    assert!(serde_json::from_value::<RotationRecord>(legacy_json).is_err());

    // Dishonest host rotating to victim's signing_pub without victim's signing secret fails.
    let new_payload = rotation_new_signed_bytes(
        1,
        old_sk.public_key(),
        victim_sk.public_key(),
        &new_stat,
        NOW_UNIX,
    );
    let mut forged = sign_rotation(1, &old_sk, &victim_sk, &new_stat, NOW_UNIX).unwrap();
    forged.new_sig = b64url_encode(&old_sk.sign(&new_payload).unwrap());
    assert_eq!(
        verify_rotation_record(&forged),
        Err(CoreError::InvalidSignature)
    );
    assert_eq!(
        verify_rotation_chain(
            old_sk.public_key(),
            &old_stat,
            0,
            &[forged],
            &new_stat,
            victim_sk.public_key(),
        ),
        Err(CoreError::InvalidSignature)
    );

    // Replaying prev_signing's sig into new_sig fails even if prev_signing == new_signing.
    let mut replayed = sign_rotation(1, &old_sk, &old_sk, &new_stat, NOW_UNIX).unwrap();
    replayed.new_sig = replayed.sig.clone();
    assert_eq!(
        verify_rotation_record(&replayed),
        Err(CoreError::InvalidSignature)
    );

    // Corrupting either half of new_sig fails.
    for flip_idx in [0usize, ED25519_SIG_LEN + 15] {
        let mut bad = valid.clone();
        let mut raw = b64url_decode(&bad.new_sig).unwrap();
        raw[flip_idx] ^= 0x80;
        bad.new_sig = b64url_encode(&raw);
        assert_eq!(
            verify_rotation_record(&bad),
            Err(CoreError::InvalidSignature)
        );
    }
}

#[test]
fn v2_msg2_real_decoy_and_refusal_envelopes_match_8192_bucket() {
    assert_eq!(V2_MSG2_ENVELOPE_LEN, 8192);

    let host = mk_identity(0x61, "v2-bucket-host");
    let active_cli = mk_identity(0x62, "active-cli");
    let revoked_cli = mk_identity(0x63, "revoked-cli");
    let active_secret = [0x64u8; 32];
    let revoked_secret = [0x65u8; 32];

    let mut host_roster = Roster::new();
    for (cli, sec, revoke) in [
        (&active_cli, active_secret, false),
        (&revoked_cli, revoked_secret, true),
    ] {
        host_roster
            .record_pending_pair(
                *cli.static_key().public_bytes(),
                Some(cli.signing_key().public_key().clone()),
                "Cli".into(),
                "cli".into(),
                "sas".into(),
            )
            .unwrap();
        host_roster
            .confirm_peer(&cli.device_id(), Some("sas"))
            .unwrap();
        host_roster
            .upgrade_peer_to_v2(&cli.device_id(), V2PeerSecrets::new(sec, [0x77; 32]))
            .unwrap();
        if revoke {
            host_roster
                .revoke_peer_at(&cli.device_id(), true, NOW_UNIX)
                .unwrap();
        }
    }

    let mut replay_cache = RendezvousReplayCache::new();
    let mut refusal_replay = RefusalReplayCache::new();
    let mut limiter = RefusalLimiter::new();

    let mut lens = Vec::new();
    let mut refused_counts = Vec::new();
    for (cli, secret) in [
        (&active_cli, active_secret),
        (&active_cli, [0x99u8; 32]),
        (&revoked_cli, revoked_secret),
    ] {
        let mut init = V2SessionInitiator::new(cli, host.host_id(), secret, None, None).unwrap();
        let w1 = v2_session_writes(&init.start(NOW_UNIX).unwrap());
        let mut resp = V2SessionResponder::new_with_refusal(&host, RefusalMode::Enabled).unwrap();
        let actions = resp
            .feed_bytes_with_caches(
                &w1,
                NOW_UNIX,
                10,
                &mut host_roster,
                &mut replay_cache,
                V2RefusalCaches {
                    replay: &mut refusal_replay,
                    limiter: &mut limiter,
                },
            )
            .unwrap();
        refused_counts.push(
            actions
                .iter()
                .filter(|a| matches!(a, V2SessionAction::Refused { at_msg2: true, .. }))
                .count(),
        );
        let w2 = v2_session_writes(&actions);
        let (body2, _) = decode_frame(&w2).unwrap();
        // Noise_XXhfs msg2 fixed overhead is 1200 B; payload envelope must be exact 8192 B.
        assert_eq!(body2.len() - 1200, V2_MSG2_ENVELOPE_LEN);
        lens.push(w2.len());
    }
    assert_eq!(refused_counts, [0, 0, 1], "genuine, decoy, refusal");
    assert_eq!(
        lens[0], lens[1],
        "genuine and decoy msg2 lengths must match"
    );
    assert_eq!(
        lens[0], lens[2],
        "genuine and refusal msg2 lengths must match"
    );

    // Wire v2 PAKE: genuine and wrong-code decoy msg2 also share exact 8192 B payload length.
    let mut mgr = PairingManager::new(PairingConfig::default());
    let live_code = mgr
        .issue_code_with_entropy(PairingCodeKind::Lan2Group, NOW_UNIX, &[0x42; 32])
        .unwrap();
    let wrong_code = if live_code == "TND-ZZZZ-ZZZZ" {
        "TND-2222-2222".to_string()
    } else {
        "TND-ZZZZ-ZZZZ".to_string()
    };
    let params = PakeArgon2Params::for_testing_only();
    let mut pake_lens = Vec::new();
    for (idx, code) in [&live_code, &wrong_code].iter().enumerate() {
        let mut init =
            V2PakePairInitiator::new(&active_cli, "Cli", "cli", *code, None, params).unwrap();
        let w1 = v2_pair_writes(&init.start().unwrap());
        let mut resp = V2PakePairResponder::new(&host, PairingPathKind::Lan, params).unwrap();
        let actions = resp
            .feed_bytes(&w1, NOW_UNIX, &mut mgr, &mut host_roster)
            .unwrap();
        let w2 = v2_pair_writes(&actions);
        let (body2, _) = decode_frame(&w2).unwrap();
        assert_eq!(body2.len() - 1200, V2_MSG2_ENVELOPE_LEN);
        if idx == 0 {
            assert!(
                init.feed_bytes(&w2).is_ok(),
                "genuine PAKE msg2 must verify"
            );
        } else {
            assert_eq!(
                init.feed_bytes(&w2),
                Err(CoreError::PairingAuthFailed),
                "wrong-code decoy PAKE msg2 must fail auth"
            );
        }
        pake_lens.push(w2.len());
    }
    assert_eq!(
        pake_lens[0], pake_lens[1],
        "PAKE genuine and decoy msg2 lengths must match"
    );
}

#[test]
fn rotation_chain_three_links_fit_and_four_links_fail_frame_too_large() {
    let mut host = mk_identity(0x70, "rot-bound-host");
    let client = mk_identity(0x71, "rot-bound-cli");
    let orig_static = *host.static_key().public_bytes();
    let orig_signing = host.signing_key().public_key().clone();
    let secret = [0x88u8; 32];

    for i in 1u8..=3 {
        host.rotate(
            StaticKeypair::from_scalar([0x71 + i * 2; 32]),
            SigningKeypair::from_seed([0x72 + i * 2; 32]),
            NOW_UNIX + u64::from(i) * 60,
        )
        .unwrap();
    }
    assert_eq!(host.rotation_chain().len(), 3);

    // 3-link chain fits on Wire v1 session.
    let mut host_roster_v1 = Roster::new();
    host_roster_v1
        .record_pending_pair(
            *client.static_key().public_bytes(),
            Some(client.signing_key().public_key().clone()),
            "Cli".into(),
            "cli".into(),
            "sas".into(),
        )
        .unwrap();
    host_roster_v1
        .confirm_peer(&client.device_id(), Some("sas"))
        .unwrap();
    let mut cli_roster_v1 = Roster::new();
    cli_roster_v1
        .insert_pinned_host(
            host.host_id().to_string(),
            "Host".into(),
            orig_static,
            Some(orig_signing.clone()),
            0,
            vec![],
        )
        .unwrap();
    let mut init_v1 =
        SessionMachine::new_initiator(&client, host.host_id(), None, None, None).unwrap();
    let mut resp_v1 = SessionMachine::new_responder(&host, None).unwrap();
    let m1 = session_writes(&init_v1.start().unwrap());
    let m2 = session_writes(
        &resp_v1
            .feed_bytes(&m1, NOW_UNIX, 1, &mut host_roster_v1)
            .unwrap(),
    );
    let (body2_v1, _) = decode_frame(&m2).unwrap();
    assert!(body2_v1.len() <= MAX_FRAME_LEN);
    let m3 = session_writes(
        &init_v1
            .feed_bytes(&m2, NOW_UNIX, 2, &mut cli_roster_v1)
            .unwrap(),
    );
    resp_v1
        .feed_bytes(&m3, NOW_UNIX, 3, &mut host_roster_v1)
        .unwrap();
    assert!(init_v1.is_established() && resp_v1.is_established());
    assert_eq!(init_v1.applied_rotation().len(), 3);

    // 3-link chain fits inside Wire v2 63488-byte max handshake bucket.
    let mut host_roster_v2 = host_roster_v1.clone();
    host_roster_v2
        .upgrade_peer_to_v2(&client.device_id(), V2PeerSecrets::new(secret, [0x79; 32]))
        .unwrap();
    let mut cli_roster_v2 = Roster::new();
    cli_roster_v2
        .insert_pinned_host(
            host.host_id().to_string(),
            "Host".into(),
            orig_static,
            Some(orig_signing.clone()),
            0,
            vec![],
        )
        .unwrap();
    cli_roster_v2
        .upgrade_peer_to_v2(host.host_id(), V2PeerSecrets::new(secret, [0x79; 32]))
        .unwrap();
    let mut init_v2 = V2SessionInitiator::new(&client, host.host_id(), secret, None, None).unwrap();
    let mut resp_v2 = V2SessionResponder::new(&host).unwrap();
    let vm1 = v2_session_writes(&init_v2.start(NOW_UNIX).unwrap());
    let vm2 = v2_session_writes(
        &resp_v2
            .feed_bytes(&vm1, NOW_UNIX, 1, &mut host_roster_v2)
            .unwrap(),
    );
    let (body2_v2, _) = decode_frame(&vm2).unwrap();
    assert_eq!(body2_v2.len() - 1200, 63_488);
    assert!(body2_v2.len() <= MAX_FRAME_LEN);
    let vm3 = v2_session_writes(
        &init_v2
            .feed_bytes(&vm2, NOW_UNIX, 2, &mut cli_roster_v2)
            .unwrap(),
    );
    resp_v2
        .feed_bytes(&vm3, NOW_UNIX, 3, &mut host_roster_v2)
        .unwrap();
    assert!(init_v2.is_established() && resp_v2.is_established());
    assert_eq!(init_v2.applied_rotation().len(), 3);

    // 4-link chain still verifies offline, but exceeds single-frame msg2 ceiling on both v1 and v2.
    host.rotate(
        StaticKeypair::from_scalar([0x99; 32]),
        SigningKeypair::from_seed([0x9A; 32]),
        NOW_UNIX + 240,
    )
    .unwrap();
    assert_eq!(host.rotation_chain().len(), 4);
    assert_eq!(
        verify_rotation_chain(
            &orig_signing,
            &orig_static,
            0,
            host.rotation_chain(),
            host.static_key().public_bytes(),
            host.signing_key().public_key(),
        )
        .unwrap(),
        4
    );

    let mut init_v1_over =
        SessionMachine::new_initiator(&client, host.host_id(), None, None, None).unwrap();
    let mut resp_v1_over = SessionMachine::new_responder(&host, None).unwrap();
    let om1 = session_writes(&init_v1_over.start().unwrap());
    assert!(matches!(
        resp_v1_over.feed_bytes(&om1, NOW_UNIX, 1, &mut host_roster_v1),
        Err(CoreError::FrameTooLarge { .. })
    ));

    let mut init_v2_over =
        V2SessionInitiator::new(&client, host.host_id(), secret, None, None).unwrap();
    let mut resp_v2_over = V2SessionResponder::new(&host).unwrap();
    let ovm1 = v2_session_writes(&init_v2_over.start(NOW_UNIX).unwrap());
    assert!(matches!(
        resp_v2_over.feed_bytes(&ovm1, NOW_UNIX, 1, &mut host_roster_v2),
        Err(CoreError::FrameTooLarge { .. })
    ));
}
