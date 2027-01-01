//! Generates `spec/vectors/share.json`: deterministic test vectors for revocable share links
//! (`tendril://share`, ADR-0008).

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use tendril_core::crypto::{HYBRID_SIG_LEN, SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::identity::{EndpointIdentity, sign_rotation_deterministic};
use tendril_core::share::{
    MAX_ACTIVE_SHARES, MAX_SHARE_URI_LEN, MAX_SHARE_URI_WRAPPER_LEN, SHARE_CLAIM_INFO,
    SHARE_CLAIM_MAC_DOMAIN, SHARE_EXPIRY_SKEW_SECS, SHARE_KEY_PROOF_DOMAIN, SHARE_P2P_INFO,
    SHARE_RELAY_INFO, SHARE_ROUTES_DOMAIN, SHARE_RV_INFO, ShareAudience, ShareClaim,
    ShareCreateParams, ShareTable, ShareUri, ShareUriAudience, build_signed_share_uri,
    derive_share_claim_key, derive_share_p2p_seed, derive_share_relay_keypair,
    derive_share_rendezvous_key, parse_share_id, share_claim_mac, share_claim_mac_input,
    share_key_proof_bytes, share_route_statement_input, sign_share_key_proof_deterministic,
    sign_share_route_statement, verify_share_claim_mac, verify_share_key_proof,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const NOW_UNIX: u64 = 1_795_564_800;
const TTL_SECS: u64 = 3_600;
const SID_BASE: &str = "shr_0102030405060708";
const SK_BASE: [u8; 32] = [0x11; 32];
const TRANSPORT_SEED_BASE: [u8; 32] = [0x22; 32];
const H_POST_MSG2: [u8; 32] = [0xA5; 32];

fn mk_identity(static_seed: u8, ed_seed: u8, mldsa_seed: u8, host_id: &str) -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([static_seed; 32]),
        SigningKeypair::from_seeds([ed_seed; 32], [mldsa_seed; 32]),
    )
    .try_with_host_id(host_id)
    .expect("valid host_id")
}

fn uri_sub_hex(aud: ShareUriAudience) -> String {
    match aud {
        ShareUriAudience::Any | ShareUriAudience::Claim => String::new(),
        ShareUriAudience::Device { static_pub } => hex::encode(static_pub),
        ShareUriAudience::Anchor { signing_pub_hash } => hex::encode(signing_pub_hash),
    }
}

fn uri_vector_from_parsed(
    name: &str,
    input: &str,
    host: &EndpointIdentity,
    parsed: &ShareUri,
) -> Result<Value> {
    let extracted_uri = parsed.encode();
    let final_seq = parsed.verify_route_statement_with_chain(
        host.host_id(),
        host.static_key().public_bytes(),
        host.signing_key().public_key(),
        host.rotation_chain(),
    )?;
    assert_eq!(final_seq, host.rotation_seq());

    let redacted: Value = serde_json::from_str(&parsed.to_redacted_json()?)?;
    assert!(redacted.get("sk").is_none(), "redacted JSON must omit sk");

    let rs_input = share_route_statement_input(parsed.signed_prefix());
    Ok(json!({
        "name": name,
        "input": input,
        "extracted_uri": extracted_uri,
        "canonical_uri": parsed.encode(),
        "uri_bytes_before_rs": parsed.signed_prefix(),
        "host": parsed.host_name,
        "sid": parsed.sid,
        "sk_hex": hex::encode(parsed.sk()),
        "k_hex": hex::encode(parsed.host_static_pub),
        "sh_hex": hex::encode(parsed.host_signing_pub_hash),
        "id": parsed.host_id.clone().unwrap_or_default(),
        "seq": parsed.rotation_seq,
        "aud": parsed.audience.as_str(),
        "sub_hex": uri_sub_hex(parsed.audience),
        "rp_hex": parsed.relay_pub.map(hex::encode).unwrap_or_default(),
        "ep": parsed.endpoints,
        "exp": parsed.expires_at,
        "rq": parsed.route_seq,
        "ed25519_seed_hex": hex::encode(host.signing_key().seed_bytes()),
        "ed25519_pub_hex": hex::encode(host.signing_key().ed25519_public_bytes()),
        "rs_input_hex": hex::encode(rs_input),
        "rs_hex": hex::encode(parsed.route_sig()),
    }))
}

#[allow(clippy::too_many_arguments)]
fn build_uri_vector(
    name: &str,
    host: &EndpointIdentity,
    sid: &str,
    sk: [u8; 32],
    transport_seed: [u8; 32],
    audience: ShareAudience,
    ttl_secs: Option<u64>,
    endpoints: &[String],
    route_seq: u64,
) -> Result<(String, ShareUri, Value)> {
    let mut table = ShareTable::new();
    let entry = table
        .create_share_with_secrets(
            sid.to_owned(),
            sk,
            transport_seed,
            ShareCreateParams {
                label: Some(format!("share-{name}")),
                audience,
                caps: vec!["fs.read:/public/*".to_owned()],
                ttl_secs,
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )?
        .clone();

    let issued = build_signed_share_uri(host, &entry, "Studio Mac", endpoints, route_seq)?;
    let parsed = ShareUri::parse(&issued.uri)?;
    let value = uri_vector_from_parsed(name, &issued.uri, host, &parsed)?;
    Ok((issued.uri, parsed, value))
}

fn subkey_vector(name: &str, sid: &str, sk: [u8; 32], transport_seed: [u8; 32]) -> Result<Value> {
    let sid_bytes = parse_share_id(sid)?;
    let rv_key = derive_share_rendezvous_key(&sk, &sid_bytes);
    let claim_key = derive_share_claim_key(&sk, &sid_bytes);
    let relay_kp = derive_share_relay_keypair(&transport_seed, &sid_bytes);
    let relay_pub = relay_kp.verifying_key().to_bytes();
    let p2p_seed = derive_share_p2p_seed(&transport_seed, &sid_bytes);

    Ok(json!({
        "name": name,
        "sid": sid,
        "sid_bytes_hex": hex::encode(sid_bytes),
        "sk_hex": hex::encode(sk),
        "transport_seed_hex": hex::encode(transport_seed),
        "rendezvous_key_hex": hex::encode(*rv_key),
        "claim_key_hex": hex::encode(*claim_key),
        "relay_seed_hex": hex::encode(relay_kp.to_bytes()),
        "relay_pub_hex": hex::encode(relay_pub),
        "p2p_seed_hex": hex::encode(*p2p_seed),
    }))
}

#[allow(clippy::too_many_arguments)]
fn share_claim_vector(
    name: &str,
    sid: &str,
    sk: [u8; 32],
    h_post_msg2: [u8; 32],
    peer_static_seed: [u8; 32],
    peer_ed_seed: [u8; 32],
    peer_mldsa_seed: [u8; 32],
    claim_name: Option<&str>,
) -> Result<Value> {
    let sid_bytes = parse_share_id(sid)?;
    let claim_key = derive_share_claim_key(&sk, &sid_bytes);
    let peer_static = StaticKeypair::from_scalar(peer_static_seed);
    let peer_signing = SigningKeypair::from_seeds(peer_ed_seed, peer_mldsa_seed);

    let proof_input = share_claim_mac_input(&h_post_msg2, peer_static.public_bytes(), sid);
    let proof = share_claim_mac(&claim_key, &h_post_msg2, peer_static.public_bytes(), sid);
    assert!(verify_share_claim_mac(
        &claim_key,
        &h_post_msg2,
        peer_static.public_bytes(),
        sid,
        &proof
    ));
    let proof_b64url = b64url_encode(&proof);

    let key_proof_input = share_key_proof_bytes(&h_post_msg2, peer_static.public_bytes(), sid);
    let key_proof = sign_share_key_proof_deterministic(
        &peer_signing,
        &h_post_msg2,
        peer_static.public_bytes(),
        sid,
    )?;
    assert_eq!(key_proof.len(), HYBRID_SIG_LEN);
    verify_share_key_proof(
        peer_signing.public_key(),
        &h_post_msg2,
        peer_static.public_bytes(),
        sid,
        &key_proof,
    )?;
    let key_proof_b64url = b64url_encode(&key_proof);

    let claim = ShareClaim {
        sid: sid.to_owned(),
        proof: proof_b64url.clone(),
        name: claim_name.map(str::to_owned),
        signing_pub: Some(peer_signing.public_key().to_b64url()),
        key_proof: Some(key_proof_b64url.clone()),
        anchor_grant: None,
    };
    claim.validate()?;
    let claim_json = serde_json::to_string(&claim)?;
    assert!(
        !claim_json.contains("null"),
        "claim_json must omit null optional fields"
    );
    let roundtrip: ShareClaim = serde_json::from_str(&claim_json)?;
    assert_eq!(roundtrip, claim);

    Ok(json!({
        "name": name,
        "sid": sid,
        "sid_bytes_hex": hex::encode(sid_bytes),
        "sk_hex": hex::encode(sk),
        "h_post_msg2_hex": hex::encode(h_post_msg2),
        "peer_static_pub_hex": hex::encode(peer_static.public_bytes()),
        "claim_key_hex": hex::encode(*claim_key),
        "proof_input_hex": hex::encode(proof_input),
        "proof_hex": hex::encode(proof),
        "proof_b64url": proof_b64url,
        "peer_signing_seed_hex": hex::encode(peer_ed_seed),
        "peer_signing_mldsa_seed_hex": hex::encode(peer_mldsa_seed),
        "peer_signing_pub_hex": hex::encode(peer_signing.public_bytes()),
        "key_proof_input_hex": hex::encode(key_proof_input),
        "key_proof_hex": hex::encode(key_proof),
        "key_proof_b64url": key_proof_b64url,
        "claim_json": claim_json,
    }))
}

fn sign_raw_uri(host: &EndpointIdentity, prefix: &str) -> String {
    let sig = sign_share_route_statement(host, prefix);
    format!("{prefix}&rs={}", b64url_encode(&sig))
}

fn main() -> Result<()> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");

    // 1. Share ID validation vectors.
    let raw_sid_cases: [(&str, &str, bool); 8] = [
        ("valid_zero", "shr_0000000000000000", true),
        ("valid_base", SID_BASE, true),
        ("valid_hex_letters", "shr_a1b2c3d4e5f60789", true),
        ("invalid_uppercase_hex", "shr_010203040506070A", false),
        ("invalid_wrong_prefix", "dev_0102030405060708", false),
        ("invalid_too_short", "shr_01020304050607", false),
        ("invalid_too_long", "shr_010203040506070809", false),
        ("invalid_non_hex", "shr_010203040506070g", false),
    ];
    let mut sid_cases = Vec::with_capacity(raw_sid_cases.len());
    for (name, sid, expect_valid) in raw_sid_cases {
        match parse_share_id(sid) {
            Ok(bytes) => {
                assert!(expect_valid, "sid case {name} unexpectedly succeeded");
                sid_cases.push(json!({
                    "name": name,
                    "sid": sid,
                    "sid_bytes_hex": hex::encode(bytes),
                    "valid": true,
                    "expected_error": "",
                }));
            }
            Err(err) => {
                assert!(!expect_valid, "sid case {name} unexpectedly failed: {err}");
                sid_cases.push(json!({
                    "name": name,
                    "sid": sid,
                    "sid_bytes_hex": "",
                    "valid": false,
                    "expected_error": err.code(),
                }));
            }
        }
    }

    // 2. HKDF subkey derivation vectors.
    let subkeys = vec![
        subkey_vector("base", SID_BASE, SK_BASE, TRANSPORT_SEED_BASE)?,
        subkey_vector(
            "distinct_sid",
            "shr_ffeeddccbbaa9988",
            SK_BASE,
            TRANSPORT_SEED_BASE,
        )?,
    ];

    // 3. Canonical signed ShareUri vectors (any, wrappers, direct-only, seq>0, claim, device, anchor).
    let host = mk_identity(0x41, 0x51, 0x61, "host-share-01");
    let target_device = StaticKeypair::from_scalar([0x71; 32]);
    let anchor_signer = SigningKeypair::from_seeds([0x81; 32], [0x82; 32]);
    let endpoints = vec![
        "direct:198.51.100.10:4433".to_owned(),
        "wss://relay.example.com/v1/relay".to_owned(),
    ];

    let (any_uri_str, any_parsed, any_vec) = build_uri_vector(
        "any",
        &host,
        SID_BASE,
        SK_BASE,
        TRANSPORT_SEED_BASE,
        ShareAudience::Any,
        Some(TTL_SECS),
        &endpoints,
        1,
    )?;
    // Verify pre-dial clock-skew grace window (60 s).
    any_parsed.check_not_expired_for_dial(NOW_UNIX + TTL_SECS + SHARE_EXPIRY_SKEW_SECS)?;
    assert_eq!(
        any_parsed
            .check_not_expired_for_dial(NOW_UNIX + TTL_SECS + SHARE_EXPIRY_SKEW_SECS + 1)
            .expect_err("past skew must fail")
            .code(),
        "share_expired"
    );

    let https_wrapper = format!("https://share.example.com/open?lang=en#{any_uri_str}");
    let https_parsed = ShareUri::parse(&https_wrapper)?;
    let any_https_wrapper_vec =
        uri_vector_from_parsed("any_https_wrapper", &https_wrapper, &host, &https_parsed)?;

    let hash_wrapper = format!("#{any_uri_str}");
    let hash_parsed = ShareUri::parse(&hash_wrapper)?;
    let any_hash_wrapper_vec =
        uri_vector_from_parsed("any_hash_wrapper", &hash_wrapper, &host, &hash_parsed)?;

    let (_, _, any_direct_only_vec) = build_uri_vector(
        "any_direct_only_no_exp",
        &host,
        "shr_090a0b0c0d0e0f10",
        [0x15; 32],
        [0x26; 32],
        ShareAudience::Any,
        None,
        &["direct:198.51.100.10:4433".to_owned()],
        1,
    )?;

    let (_, _, claim_vec) = build_uri_vector(
        "claim",
        &host,
        "shr_1112131415161718",
        [0x12; 32],
        [0x23; 32],
        ShareAudience::Claim { max_devices: 4 },
        Some(TTL_SECS),
        &endpoints,
        2,
    )?;

    let (_, _, device_vec) = build_uri_vector(
        "device",
        &host,
        "shr_2122232425262728",
        [0x13; 32],
        [0x24; 32],
        ShareAudience::Device {
            static_pub: *target_device.public_bytes(),
        },
        Some(TTL_SECS),
        &endpoints,
        3,
    )?;

    let (_, _, anchor_vec) = build_uri_vector(
        "anchor",
        &host,
        "shr_3132333435363738",
        [0x14; 32],
        [0x25; 32],
        ShareAudience::Anchor {
            signing_pub_hash: anchor_signer.signing_pub_hash(),
        },
        Some(TTL_SECS),
        &endpoints,
        4,
    )?;

    // Rotated host fixtures (used for seq > 0 URI vector and rotated_rs_checks).
    let rot_host_v0 = mk_identity(0x91, 0x92, 0x93, "host-rot-01");
    let rot_static_v1 = StaticKeypair::from_scalar([0x94; 32]);
    let rot_signing_v1 = SigningKeypair::from_seeds([0x95; 32], [0x96; 32]);
    let rot_record = sign_rotation_deterministic(
        1,
        rot_host_v0.signing_key(),
        &rot_signing_v1,
        rot_static_v1.public_bytes(),
        NOW_UNIX + 60,
    )?;
    let rot_host_v1 = EndpointIdentity::from_persisted(
        rot_host_v0.host_id().to_owned(),
        rot_static_v1.clone(),
        rot_signing_v1.clone(),
        vec![rot_record.clone()],
        1,
    )?;

    let (_, _, any_with_seq_vec) = build_uri_vector(
        "any_with_seq",
        &rot_host_v1,
        "shr_4142434445464748",
        [0x16; 32],
        [0x27; 32],
        ShareAudience::Any,
        Some(TTL_SECS),
        &endpoints,
        5,
    )?;

    // 4. URI parse rejection vectors (all rejected by ShareUri::parse with invalid_share_uri).
    let valid_rp = derive_share_relay_keypair(&TRANSPORT_SEED_BASE, &parse_share_id(SID_BASE)?)
        .verifying_key()
        .to_bytes();
    let sk_b64 = b64url_encode(&SK_BASE);
    let k_b64 = b64url_encode(host.static_key().public_bytes());
    let sh_b64 = b64url_encode(&host.signing_key().signing_pub_hash());
    let valid_rp_b64 = b64url_encode(&valid_rp);

    let mut rp_small_order_identity = [0u8; 32];
    rp_small_order_identity[0] = 0x01;
    let mut rp_off_curve = [0u8; 32];
    rp_off_curve[0] = 0x02;

    let long_hints_csv = (1..=6)
        .map(|i| {
            format!(
                "wss%3A%2F%2Frelay0{i}.example.com%2Fv1%2Frelay%2F{}",
                "a".repeat(120)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let extracted_over_1024 = sign_raw_uri(
        &host,
        &format!(
            "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&rp={valid_rp_b64}&ep={long_hints_csv}&rq=1"
        ),
    );
    assert!(extracted_over_1024.len() > MAX_SHARE_URI_LEN);
    assert!(extracted_over_1024.len() <= MAX_SHARE_URI_WRAPPER_LEN);

    let uri_rejection_cases: Vec<(&str, String, &str)> = vec![
        (
            "wrapper_raw_sk_leak",
            format!("https://share.example.com/open?sk=leaked#{any_uri_str}"),
            "invalid_share_uri",
        ),
        (
            "wrapper_pct_encoded_sk_leak",
            format!("https://share.example.com/open?q=sk%3Dleaked#{any_uri_str}"),
            "invalid_share_uri",
        ),
        (
            "wrapper_scheme_leak_before_hash",
            format!("https://share.example.com/open?u=tendril%3A%2F%2Fshare#{any_uri_str}"),
            "invalid_share_uri",
        ),
        (
            "wrapper_exceeds_2048_bytes",
            format!(
                "https://share.example.com/{}#{any_uri_str}",
                "a".repeat(2048)
            ),
            "invalid_share_uri",
        ),
        (
            "extracted_exceeds_1024_bytes",
            extracted_over_1024,
            "invalid_share_uri",
        ),
        (
            "param_out_of_canonical_order",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&sid={SID_BASE}&host=Studio%20Mac&sk={sk_b64}&k={k_b64}&sh={sh_b64}&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "duplicate_param",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "unsigned_missing_rs",
            any_parsed.signed_prefix().to_owned(),
            "invalid_share_uri",
        ),
        (
            "missing_rq",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "v2_relay_hint_forbidden",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&ep=wss%3A%2F%2Frelay.example.com%2Fv2%2Frelay&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "dot_segment_v2_relay_hint_forbidden",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&rp={valid_rp_b64}&ep=wss%3A%2F%2Frelay.example.com%2Fx%2F..%2Fv2%2Frelay&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "v2_p2p_hint_forbidden",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&ep=iroh%3A%2F%2Fv2&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "ipc_hint_forbidden",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&ep=unix%3A%2F%2F%2Ftmp%2Ft.sock&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "rp_small_order_identity",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&rp={}&ep=wss%3A%2F%2Frelay.example.com%2Fv1%2Frelay&rq=1",
                    b64url_encode(&rp_small_order_identity)
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "rp_off_curve",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&rp={}&ep=wss%3A%2F%2Frelay.example.com%2Fv1%2Frelay&rq=1",
                    b64url_encode(&rp_off_curve)
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "rp_without_v1_relay_hint",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&rp={valid_rp_b64}&ep=direct%3A198.51.100.10%3A4433&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "v1_relay_hint_without_rp",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&ep=wss%3A%2F%2Frelay.example.com%2Fv1%2Frelay&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "exp_zero_invalid",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&exp=0&rq=1"
                ),
            ),
            "invalid_share_uri",
        ),
        (
            "sub_forbidden_on_any",
            sign_raw_uri(
                &host,
                &format!(
                    "tendril://share?v=1&host=Studio%20Mac&sid={SID_BASE}&sk={sk_b64}&k={k_b64}&sh={sh_b64}&sub={}&rq=1",
                    b64url_encode(target_device.public_bytes())
                ),
            ),
            "invalid_share_uri",
        ),
    ];

    let mut uri_rejections = Vec::with_capacity(uri_rejection_cases.len());
    for (name, input, expected_error) in uri_rejection_cases {
        let actual_err = ShareUri::parse(&input).expect_err("expected ShareUri::parse rejection");
        assert_eq!(
            actual_err.code(),
            expected_error,
            "rejection vector {name} mismatch"
        );
        uri_rejections.push(json!({
            "name": name,
            "input": input,
            "expected_error": expected_error,
        }));
    }

    // 5. Rotated-host chain-anchored `rs` verification vectors.
    let mut rot_table = ShareTable::new();
    let rot_entry = rot_table
        .create_share_with_secrets(
            "shr_a1a2a3a4a5a6a7a8".to_owned(),
            [0x33; 32],
            [0x44; 32],
            ShareCreateParams {
                label: Some("rotated-share".to_owned()),
                audience: ShareAudience::Any,
                caps: vec!["fs.read:/shared/*".to_owned()],
                ttl_secs: Some(TTL_SECS),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )?
        .clone();
    let rot_issued = build_signed_share_uri(
        &rot_host_v0,
        &rot_entry,
        "Rotated Host",
        &["direct:198.51.100.20:4433".to_owned()],
        1,
    )?;
    let rot_final_seq = rot_issued.parsed.verify_route_statement_with_chain(
        rot_host_v0.host_id(),
        rot_static_v1.public_bytes(),
        rot_signing_v1.public_key(),
        std::slice::from_ref(&rot_record),
    )?;
    assert_eq!(rot_final_seq, 1);

    let forged_rot_sig =
        sign_share_route_statement(&rot_host_v1, rot_issued.parsed.signed_prefix());
    let forged_rot_uri = format!(
        "{}&rs={}",
        rot_issued.parsed.signed_prefix(),
        b64url_encode(&forged_rot_sig)
    );
    let forged_rot_parsed = ShareUri::parse(&forged_rot_uri)?;
    assert!(
        forged_rot_parsed
            .verify_route_statement_with_chain(
                rot_host_v0.host_id(),
                rot_static_v1.public_bytes(),
                rot_signing_v1.public_key(),
                std::slice::from_ref(&rot_record),
            )
            .is_err()
    );

    let rot_record_json = serde_json::to_value(&rot_record)?;
    let rotated_rs_checks = vec![
        json!({
            "name": "valid_issuance_key_after_rotation",
            "uri": rot_issued.uri,
            "issuance_signing_seed_hex": hex::encode(rot_host_v0.signing_key().seed_bytes()),
            "issuance_signing_mldsa_seed_hex": hex::encode(rot_host_v0.signing_key().mldsa_seed_bytes()),
            "issuance_signing_pub_hex": hex::encode(rot_host_v0.signing_key().public_bytes()),
            "rotated_signing_seed_hex": hex::encode(rot_signing_v1.seed_bytes()),
            "rotated_signing_mldsa_seed_hex": hex::encode(rot_signing_v1.mldsa_seed_bytes()),
            "rotated_signing_pub_hex": hex::encode(rot_signing_v1.public_bytes()),
            "rotated_static_pub_hex": hex::encode(rot_static_v1.public_bytes()),
            "rotation_record": rot_record_json.clone(),
            "expect_valid": true,
        }),
        json!({
            "name": "reject_forged_by_rotated_key",
            "uri": forged_rot_uri,
            "issuance_signing_seed_hex": hex::encode(rot_host_v0.signing_key().seed_bytes()),
            "issuance_signing_mldsa_seed_hex": hex::encode(rot_host_v0.signing_key().mldsa_seed_bytes()),
            "issuance_signing_pub_hex": hex::encode(rot_host_v0.signing_key().public_bytes()),
            "rotated_signing_seed_hex": hex::encode(rot_signing_v1.seed_bytes()),
            "rotated_signing_mldsa_seed_hex": hex::encode(rot_signing_v1.mldsa_seed_bytes()),
            "rotated_signing_pub_hex": hex::encode(rot_signing_v1.public_bytes()),
            "rotated_static_pub_hex": hex::encode(rot_static_v1.public_bytes()),
            "rotation_record": rot_record_json,
            "expect_valid": false,
        }),
    ];

    // 6. ShareClaim proof + key_proof + wire JSON vectors.
    let share_claims = vec![
        share_claim_vector(
            "claim_with_name",
            SID_BASE,
            SK_BASE,
            H_POST_MSG2,
            [0xB1; 32],
            [0xC1; 32],
            [0xC2; 32],
            Some("Guest Laptop"),
        )?,
        share_claim_vector(
            "claim_anonymous",
            "shr_1112131415161718",
            [0x12; 32],
            [0x5A; 32],
            [0xB2; 32],
            [0xC3; 32],
            [0xC4; 32],
            None,
        )?,
    ];

    let doc = json!({
        "constants": {
            "share_rv_info": std::str::from_utf8(SHARE_RV_INFO)?,
            "share_claim_info": std::str::from_utf8(SHARE_CLAIM_INFO)?,
            "share_relay_info": std::str::from_utf8(SHARE_RELAY_INFO)?,
            "share_p2p_info": std::str::from_utf8(SHARE_P2P_INFO)?,
            "share_routes_domain_hex": hex::encode(SHARE_ROUTES_DOMAIN),
            "share_claim_mac_domain_hex": hex::encode(SHARE_CLAIM_MAC_DOMAIN),
            "share_key_proof_domain_hex": hex::encode(SHARE_KEY_PROOF_DOMAIN),
            "max_share_uri_len": MAX_SHARE_URI_LEN,
            "max_share_wrapper_len": MAX_SHARE_URI_WRAPPER_LEN,
            "max_active_shares": MAX_ACTIVE_SHARES,
        },
        "sid_cases": sid_cases,
        "subkeys": subkeys,
        "uris": [
            any_vec,
            any_https_wrapper_vec,
            any_hash_wrapper_vec,
            any_direct_only_vec,
            any_with_seq_vec,
            claim_vec,
            device_vec,
            anchor_vec,
        ],
        "uri_rejections": uri_rejections,
        "rotated_rs_checks": rotated_rs_checks,
        "share_claims": share_claims,
    });

    let mut text = serde_json::to_string_pretty(&doc)?;
    text.push('\n');
    fs::write(dir.join("share.json"), text)?;
    Ok(())
}
