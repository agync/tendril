//! Integration tests for revocable public and scoped share links (`tendril://share`, ADR-0008).

use sha2::{Digest, Sha256};

use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::grants::{Grant, GrantUnsigned, RevocationListUnsigned, sign_crl, sign_grant};
use tendril_core::group::{GroupManifestUnsigned, GroupMember, sign_group_manifest};
use tendril_core::group_v2::{GroupBundleKind, GroupEdgeBootstrapFrame};
use tendril_core::identity::EndpointIdentity;
use tendril_core::noise::NoiseHfsHandshakeBuilder;
use tendril_core::refusal::RefusalMode;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::session::{SessionAction, SessionCloseCode, SessionMachine, SessionPeer};
use tendril_core::share::{
    MAX_ACTIVE_SHARES, MAX_DEDICATED_SHARE_P2P, MAX_SHARE_URI_LEN, SHARE_EXPIRY_SKEW_SECS,
    ShareAudience, ShareClaim, ShareConnectOptions, ShareCreateParams, ShareP2pMode, ShareTable,
    ShareUri, ShareUriAudience, build_signed_share_uri, derive_share_claim_key,
    derive_share_p2p_seed, derive_share_relay_keypair, derive_share_rendezvous_key,
    generate_share_id, parse_share_id, share_claim_mac, sign_share_route_statement,
    validate_share_caps,
};
use tendril_core::stream::{ByteStream, ByteStreamConfig, StreamFrame};
use tendril_core::v2::{
    PaddingPolicy, RendezvousReplayCache, V2SessionAction, V2SessionInitiator, V2SessionResponder,
    compute_rendezvous_mac, pad_inner_frame, pad_msg3_payload, unseal_v2_hello_envelope,
};
use tendril_core::wire::{
    InnerFrameType, Intent, PREAMBLE_FLAG_NONE, PathUpgradeMsg, Preamble, SessionHello,
    UPGRADE_CAP_STREAM_V1, UPGRADE_CAP_WEBRTC_V1, decode_frame, encode_frame,
};

const NOW_UNIX: u64 = 1_795_564_800; // 2026-11-25T00:00:00Z
const NOW_MS: u64 = 100_000;

fn mk_identity(seed: u8, host_id: &str) -> EndpointIdentity {
    EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([seed; 32]),
        SigningKeypair::from_seed([seed.wrapping_add(0x40); 32]),
    )
    .try_with_host_id(host_id)
    .expect("valid host_id")
}

fn v1_wire(actions: &[SessionAction]) -> Vec<u8> {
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

fn v2_wire(actions: &[V2SessionAction]) -> Vec<u8> {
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

fn empty_session_hello(device_id: String) -> SessionHello {
    SessionHello {
        device_id,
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

fn establish_share(
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    uri: ShareUri,
    options: ShareConnectOptions,
    host_roster: &mut Roster,
    host_upgrade_caps: Vec<String>,
    now_unix: u64,
) -> (V2SessionInitiator, V2SessionResponder, Roster) {
    let mut client_roster = Roster::new();
    let mut init = V2SessionInitiator::new_share(client, uri, options, now_unix).unwrap();
    let mut resp = V2SessionResponder::new(host)
        .unwrap()
        .with_upgrade_caps(host_upgrade_caps)
        .unwrap();

    let m1 = v2_wire(&init.start(now_unix).unwrap());
    let m2 = v2_wire(&resp.feed_bytes(&m1, now_unix, NOW_MS, host_roster).unwrap());
    let m3 = v2_wire(
        &init
            .feed_bytes(&m2, now_unix, NOW_MS, &mut client_roster)
            .unwrap(),
    );
    let resp_actions = resp.feed_bytes(&m3, now_unix, NOW_MS, host_roster).unwrap();
    assert!(
        resp_actions
            .iter()
            .any(|a| matches!(a, V2SessionAction::Established { .. }))
    );
    assert!(init.is_established());
    assert!(resp.is_established());
    (init, resp, client_roster)
}

fn mk_anchor_grant(
    anchor_sk: &SigningKeypair,
    issuer: &str,
    subject: &str,
    caps: Vec<&str>,
    not_after: &str,
    nonce: &str,
    delegated_from: Vec<Grant>,
) -> Grant {
    sign_grant(
        GrantUnsigned {
            v: 1,
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            caps: caps.into_iter().map(str::to_owned).collect(),
            not_before: "2026-11-24T00:00:00Z".to_owned(),
            not_after: not_after.to_owned(),
            nonce: nonce.to_owned(),
            delegated_from,
            uses: None,
            machine: None,
        },
        anchor_sk,
    )
    .unwrap()
}

#[test]
fn share_id_and_hkdf_subkey_separation() {
    let sid = generate_share_id().unwrap();
    assert_eq!(sid.len(), 20);
    assert!(sid.starts_with("shr_"));
    let parsed = parse_share_id(&sid).unwrap();
    assert_eq!(format!("shr_{}", hex::encode(parsed)), sid);

    for bad in [
        "",
        "shr_",
        "shr_0123456789abcde",
        "shr_0123456789abcdef0",
        "shr_0123456789ABCDEF",
        "grp_0123456789abcdef",
        "shr_0123456789abcdeg",
    ] {
        assert!(
            matches!(parse_share_id(bad), Err(CoreError::InvalidShareUri(_))),
            "expected invalid share id for {bad:?}"
        );
    }

    let sk = [0x11u8; 32];
    let seed = [0x22u8; 32];
    let sid_bytes = parse_share_id("shr_0102030405060708").unwrap();
    let other_sid = parse_share_id("shr_0102030405060709").unwrap();

    let rv = derive_share_rendezvous_key(&sk, &sid_bytes);
    let claim = derive_share_claim_key(&sk, &sid_bytes);
    let relay = derive_share_relay_keypair(&seed, &sid_bytes);
    let p2p = derive_share_p2p_seed(&seed, &sid_bytes);

    assert_ne!(*rv, *claim);
    assert_ne!(*rv, relay.to_bytes());
    assert_ne!(*claim, *p2p);
    assert_ne!(relay.to_bytes(), *p2p);
    assert_ne!(*rv, *derive_share_rendezvous_key(&sk, &other_sid));
    assert_ne!(
        relay.verifying_key().to_bytes(),
        derive_share_relay_keypair(&seed, &other_sid)
            .verifying_key()
            .to_bytes()
    );
}

#[test]
fn share_uri_parse_encode_wrapper_order_expiry_and_mandatory_rs() {
    let host = mk_identity(0x10, "host-uri-01");
    let target_dev = StaticKeypair::from_scalar([0x20; 32]);
    let anchor_sk = SigningKeypair::from_seed([0x30; 32]);
    let endpoints = vec![
        "direct:198.51.100.10:4433".to_owned(),
        "wss://relay.example.com/v1/relay".to_owned(),
    ];

    let audiences = [
        ("shr_0102030405060701", ShareAudience::Any),
        (
            "shr_0102030405060702",
            ShareAudience::Claim { max_devices: 3 },
        ),
        (
            "shr_0102030405060703",
            ShareAudience::Device {
                static_pub: *target_dev.public_bytes(),
            },
        ),
        (
            "shr_0102030405060704",
            ShareAudience::Anchor {
                signing_pub_hash: anchor_sk.signing_pub_hash(),
            },
        ),
    ];

    let mut table = ShareTable::new();
    let mut any_uri_str = String::new();
    for (idx, (sid, aud)) in audiences.into_iter().enumerate() {
        let entry = table
            .create_share_with_secrets(
                sid.to_owned(),
                [0x40 + idx as u8; 32],
                [0x50 + idx as u8; 32],
                ShareCreateParams {
                    label: Some("demo".to_owned()),
                    audience: aud,
                    caps: vec!["fs.read:/public/*".to_owned()],
                    ttl_secs: Some(3600),
                    max_concurrent: None,
                    p2p_active: false,
                },
                NOW_UNIX,
            )
            .unwrap()
            .clone();
        let issued =
            build_signed_share_uri(&host, &entry, "Studio Mac", &endpoints, (idx + 1) as u64)
                .unwrap();
        assert!(issued.uri_len <= MAX_SHARE_URI_LEN);
        assert_eq!(issued.parsed.audience, ShareUriAudience::from(aud));
        assert_eq!(issued.parsed.relay_pub, Some(entry.relay_pub().unwrap()));
        assert_eq!(issued.parsed.encode(), issued.uri);

        // Redacted JSON and Debug must never expose `sk`.
        let sk_b64 = b64url_encode(entry.sk());
        let redacted_json = issued.parsed.to_redacted_json().unwrap();
        assert!(!redacted_json.contains("\"sk\""));
        assert!(!redacted_json.contains(&sk_b64));
        let dbg = format!("{:?}", issued.parsed);
        assert!(!dbg.contains(&sk_b64));
        assert!(dbg.contains("<redacted>"));

        if matches!(aud, ShareAudience::Any) {
            assert!(!issued.uri.contains("&aud="));
            any_uri_str = issued.uri;
        }
    }

    // Explicit `aud=any` is accepted on parse when properly signed.
    let aud_any_prefix = format!(
        "tendril://share?v=1&host=Studio&sid=shr_0102030405060799&sk={}&k={}&sh={}&aud=any&rq=1",
        b64url_encode(&[0x61; 32]),
        b64url_encode(host.static_key().public_bytes()),
        b64url_encode(&host.signing_key().signing_pub_hash()),
    );
    let aud_any_sig = sign_share_route_statement(&host, &aud_any_prefix);
    let aud_any_uri = format!("{aud_any_prefix}&rs={}", b64url_encode(&aud_any_sig));
    assert_eq!(
        ShareUri::parse(&aud_any_uri).unwrap().audience,
        ShareUriAudience::Any
    );

    // Valid wrappers.
    assert_eq!(
        ShareUri::parse(&format!(
            "https://share.example.com/open?lang=en#{any_uri_str}"
        ))
        .unwrap()
        .sid,
        "shr_0102030405060701"
    );
    assert_eq!(
        ShareUri::parse(&format!("#{any_uri_str}")).unwrap().sid,
        "shr_0102030405060701"
    );

    // Wrapper leak checks (raw, case-folded, and single-pass percent-decoded).
    for leaked in [
        format!("https://share.example.com/?sk=123#{any_uri_str}"),
        format!("HTTPS://share.example.com/?SK=123#{any_uri_str}"),
        format!("https://share.example.com/?q=sk%3D123#{any_uri_str}"),
        format!("https://share.example.com/?u=tendril://share#{any_uri_str}"),
        format!("https://share.example.com/?u=TENDRIL%3A%2F%2FSHARE#{any_uri_str}"),
        format!(
            "https://share.example.com/{}#{any_uri_str}",
            "a".repeat(2048)
        ),
    ] {
        assert!(
            matches!(ShareUri::parse(&leaked), Err(CoreError::InvalidShareUri(_))),
            "expected wrapper rejection for {leaked}"
        );
    }

    // Unsigned URI (missing rs) rejected.
    let without_rs = any_uri_str.rsplit_once("&rs=").unwrap().0;
    assert!(matches!(
        ShareUri::parse(without_rs),
        Err(CoreError::InvalidShareUri(_))
    ));

    // Out-of-order params rejected even with valid signature.
    let bad_order_prefix = format!(
        "tendril://share?v=1&sid=shr_0102030405060701&host=Studio&sk={}&k={}&sh={}&rq=1",
        b64url_encode(&[0x40; 32]),
        b64url_encode(host.static_key().public_bytes()),
        b64url_encode(&host.signing_key().signing_pub_hash()),
    );
    let bad_order_sig = sign_share_route_statement(&host, &bad_order_prefix);
    assert!(matches!(
        ShareUri::parse(&format!(
            "{bad_order_prefix}&rs={}",
            b64url_encode(&bad_order_sig)
        )),
        Err(CoreError::InvalidShareUri(_))
    ));

    // Forbidden hints (/v2/relay, iroh://v2, local:, unix://) rejected.
    for bad_ep in [
        "wss%3A%2F%2Frelay.example.com%2Fv2%2Frelay",
        "iroh%3A%2F%2Fv2",
        "p2p%3Airoh%3A%2F%2Fv2",
        "local%3A%2Ftmp%2Ftendril.sock",
        "unix%3A%2F%2F%2Ftmp%2Ftendril.sock",
    ] {
        let p = format!(
            "tendril://share?v=1&host=Studio&sid=shr_0102030405060701&sk={}&k={}&sh={}&ep={bad_ep}&rq=1",
            b64url_encode(&[0x40; 32]),
            b64url_encode(host.static_key().public_bytes()),
            b64url_encode(&host.signing_key().signing_pub_hash()),
        );
        let s = sign_share_route_statement(&host, &p);
        assert!(
            matches!(
                ShareUri::parse(&format!("{p}&rs={}", b64url_encode(&s))),
                Err(CoreError::InvalidShareUri(_))
            ),
            "expected forbidden hint rejection for {bad_ep}"
        );
    }

    // Pre-dial expiry skew boundary (exp + 60 allowed, exp + 61 fails ShareExpired).
    let parsed_any = ShareUri::parse(&any_uri_str).unwrap();
    let exp = parsed_any.expires_at.unwrap();
    assert!(parsed_any.check_not_expired_for_dial(exp).is_ok());
    assert!(
        parsed_any
            .check_not_expired_for_dial(exp + SHARE_EXPIRY_SKEW_SECS)
            .is_ok()
    );
    assert_eq!(
        parsed_any.check_not_expired_for_dial(exp + SHARE_EXPIRY_SKEW_SECS + 1),
        Err(CoreError::ShareExpired)
    );
}

#[test]
fn share_uri_size_trim_drops_rp_and_fails_closed_when_zero_survive() {
    let host = mk_identity(0x11, "host-trim-01");
    let mut table = ShareTable::new();
    let entry = table
        .create_share_with_secrets(
            "shr_1020304050607080".to_owned(),
            [0x19; 32],
            [0x29; 32],
            ShareCreateParams {
                label: None,
                audience: ShareAudience::Any,
                caps: vec!["fs.read:/public/*".to_owned()],
                ttl_secs: Some(3600),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();

    // Three high-ranked direct hints (~188 B encoded each, total ~940 B <= 1024 B) plus two long
    // lower-ranked /v1/relay hints: adding either relay hint plus rp exceeds 1024 B, so trimming
    // pops both relay hints and automatically drops `rp` once zero relay hints remain.
    let direct_1 = format!("direct:{}.example.com:4433", "d1".repeat(80));
    let direct_2 = format!("direct:{}.example.com:4433", "d2".repeat(80));
    let direct_3 = format!("direct:{}.example.com:4433", "d3".repeat(80));
    let long_relay_1 = format!("wss://{}.example.com/v1/relay", "r1".repeat(80));
    let long_relay_2 = format!("wss://{}.example.com/v1/relay", "r2".repeat(80));
    let issued = build_signed_share_uri(
        &host,
        &entry,
        "Studio Mac",
        &[
            direct_1.clone(),
            direct_2.clone(),
            direct_3.clone(),
            long_relay_1,
            long_relay_2,
        ],
        1,
    )
    .unwrap();
    assert!(issued.uri_len <= MAX_SHARE_URI_LEN);
    assert_eq!(issued.parsed.endpoints, vec![direct_1, direct_2, direct_3]);
    assert_eq!(issued.parsed.relay_pub, None);
    assert_eq!(
        issued
            .dropped
            .iter()
            .filter(|d| d.reason == "size_cap")
            .count(),
        2
    );
    issued
        .parsed
        .verify_route_statement_with_chain(
            host.host_id(),
            host.static_key().public_bytes(),
            host.signing_key().public_key(),
            host.rotation_chain(),
        )
        .unwrap();

    // Caller supplied hints, all invalid -> 0 survive -> fails closed.
    assert!(matches!(
        build_signed_share_uri(
            &host,
            &entry,
            "Studio Mac",
            &[
                "wss://relay.example.com/v2/relay".to_owned(),
                "iroh://v2".to_owned(),
                "unix:///tmp/a.sock".to_owned(),
            ],
            1,
        ),
        Err(CoreError::InvalidShareUri(_))
    ));

    // Caller supplied empty hints -> allowed, ep and rp omitted.
    let empty_issued = build_signed_share_uri(&host, &entry, "Studio Mac", &[], 1).unwrap();
    assert!(empty_issued.parsed.endpoints.is_empty());
    assert!(empty_issued.parsed.relay_pub.is_none());
}

#[test]
fn share_uri_chain_anchored_rs_across_host_rotation() {
    let mut host = mk_identity(0x12, "host-rot-test");
    let mut table = ShareTable::new();
    let entry = table
        .create_share_with_secrets(
            "shr_aa11bb22cc33dd44".to_owned(),
            [0x31; 32],
            [0x32; 32],
            ShareCreateParams {
                label: None,
                audience: ShareAudience::Any,
                caps: vec!["fs.read:/docs/*".to_owned()],
                ttl_secs: Some(7200),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();

    let uri_v0 = build_signed_share_uri(
        &host,
        &entry,
        "Host V0",
        &["direct:198.51.100.42:4433".to_owned()],
        1,
    )
    .unwrap();

    // Rotate once (seq=1).
    let stat1 = StaticKeypair::from_scalar([0x13; 32]);
    let sig1 = SigningKeypair::from_seed([0x53; 32]);
    host.rotate(stat1, sig1, NOW_UNIX + 10).unwrap();

    assert_eq!(
        uri_v0
            .parsed
            .verify_route_statement_with_chain(
                host.host_id(),
                host.static_key().public_bytes(),
                host.signing_key().public_key(),
                host.rotation_chain(),
            )
            .unwrap(),
        1
    );

    // Issue another URI at seq=1, then rotate again to seq=2: full chain [seq=1, seq=2] must
    // still anchor `rs` to seq=1's signing key (`rec[1].prev_signing_pub`), not seq=0 or seq=2.
    let uri_v1 = build_signed_share_uri(
        &host,
        &entry,
        "Host V1",
        &["direct:198.51.100.43:4433".to_owned()],
        2,
    )
    .unwrap();
    assert_eq!(uri_v1.parsed.rotation_seq, Some(1));

    let stat2 = StaticKeypair::from_scalar([0x14; 32]);
    let sig2 = SigningKeypair::from_seed([0x54; 32]);
    host.rotate(stat2, sig2, NOW_UNIX + 20).unwrap();

    assert_eq!(
        uri_v0
            .parsed
            .verify_route_statement_with_chain(
                host.host_id(),
                host.static_key().public_bytes(),
                host.signing_key().public_key(),
                host.rotation_chain(),
            )
            .unwrap(),
        2
    );
    assert_eq!(
        uri_v1
            .parsed
            .verify_route_statement_with_chain(
                host.host_id(),
                host.static_key().public_bytes(),
                host.signing_key().public_key(),
                host.rotation_chain(),
            )
            .unwrap(),
        2
    );

    // Tampering `rs` to be signed by the rotated key instead of the issuance key MUST fail.
    let forged_sig = sign_share_route_statement(&host, uri_v0.parsed.signed_prefix());
    let forged_uri = ShareUri::parse(&format!(
        "{}&rs={}",
        uri_v0.parsed.signed_prefix(),
        b64url_encode(&forged_sig)
    ))
    .unwrap();
    assert!(matches!(
        forged_uri.verify_route_statement_with_chain(
            host.host_id(),
            host.static_key().public_bytes(),
            host.signing_key().public_key(),
            host.rotation_chain(),
        ),
        Err(CoreError::InvalidShareUri(_))
    ));
}

#[test]
fn share_table_caps_p2p_modes_revision_admits_as_and_serde_roundtrip() {
    let mut table = ShareTable::new();
    for bad_caps in [
        vec![],
        vec!["session.open".to_owned()],
        vec!["pair.confirm".to_owned()],
        vec!["pair.mint".to_owned()],
        vec!["roster.read".to_owned()],
        vec!["group.sync".to_owned()],
        vec!["share.redeem".to_owned()],
        vec!["share.redeem:shr_0102030405060708".to_owned()],
    ] {
        assert!(
            matches!(
                validate_share_caps(&bad_caps),
                Err(CoreError::ShareCapabilityDisallowed(_))
            ),
            "expected disallowed caps for {bad_caps:?}"
        );
    }

    // First 8 active P2P shares get Dedicated; 9th gets GuestShared and persists guest_p2p_seed.
    let mut guest_sid = String::new();
    for i in 0..=MAX_DEDICATED_SHARE_P2P {
        let sid = format!("shr_{i:016x}");
        let entry = table
            .create_share_with_secrets(
                sid.clone(),
                [i as u8 + 1; 32],
                [i as u8 + 100; 32],
                ShareCreateParams {
                    label: Some(format!("s{i}")),
                    audience: ShareAudience::Any,
                    caps: vec!["fs.read:/pub/*".to_owned()],
                    ttl_secs: Some(3600),
                    max_concurrent: None,
                    p2p_active: true,
                },
                NOW_UNIX,
            )
            .unwrap();
        if i < MAX_DEDICATED_SHARE_P2P {
            assert_eq!(entry.p2p_mode, ShareP2pMode::Dedicated);
        } else {
            assert_eq!(entry.p2p_mode, ShareP2pMode::GuestShared);
            guest_sid = sid;
        }
    }
    assert!(table.guest_p2p_seed().is_some());
    table.withdraw_share(&guest_sid).unwrap();
    assert!(
        table.guest_p2p_seed().is_none(),
        "guest_p2p_seed must be cleared when last GuestShared share is withdrawn"
    );

    // Fill to MAX_ACTIVE_SHARES = 64, verify 65th hits ShareLimitReached, then expiry prune frees room.
    let mut capped = ShareTable::new();
    for i in 0..MAX_ACTIVE_SHARES {
        capped
            .create_share_with_secrets(
                format!("shr_{i:016x}"),
                [0x11; 32],
                [0x22; 32],
                ShareCreateParams {
                    label: None,
                    audience: ShareAudience::Any,
                    caps: vec!["fs.read:/a".to_owned()],
                    ttl_secs: Some(10),
                    max_concurrent: None,
                    p2p_active: false,
                },
                NOW_UNIX,
            )
            .unwrap();
    }
    assert_eq!(
        capped
            .create_share_with_secrets(
                "shr_ffffffffffffffff".to_owned(),
                [0x11; 32],
                [0x22; 32],
                ShareCreateParams {
                    label: None,
                    audience: ShareAudience::Any,
                    caps: vec!["fs.read:/a".to_owned()],
                    ttl_secs: Some(10),
                    max_concurrent: None,
                    p2p_active: false,
                },
                NOW_UNIX,
            )
            .unwrap_err(),
        CoreError::ShareLimitReached
    );
    // At NOW_UNIX + 10, all 64 expired and are pruned before creation.
    assert!(
        capped
            .create_share_with_secrets(
                "shr_ffffffffffffffff".to_owned(),
                [0x11; 32],
                [0x22; 32],
                ShareCreateParams {
                    label: None,
                    audience: ShareAudience::Any,
                    caps: vec!["fs.read:/a".to_owned()],
                    ttl_secs: Some(60),
                    max_concurrent: None,
                    p2p_active: false,
                },
                NOW_UNIX + 10,
            )
            .is_ok()
    );

    // Roster revision + adopt_revision + serde roundtrip.
    let mut roster = Roster::new();
    let empty_json = serde_json::to_string(&roster).unwrap();
    assert!(!empty_json.contains("\"shares\""));

    let rev0 = roster.revision();
    let sid = roster
        .shares_mut()
        .create_share(
            ShareCreateParams {
                label: Some("public".to_owned()),
                audience: ShareAudience::Any,
                caps: vec!["fs.read:/public/*".to_owned()],
                ttl_secs: Some(300),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .sid
        .clone();
    let rev1 = roster.revision();
    assert!(rev1 > rev0);

    // Reloaded identical roster adopts previous revision.
    let serialized = serde_json::to_string(&roster).unwrap();
    let mut reloaded: Roster = serde_json::from_str(&serialized).unwrap();
    assert!(reloaded.adopt_revision(&roster));
    assert_eq!(reloaded.revision(), rev1);

    // After withdrawing share, adopt_revision MUST return false (no revision rewind!).
    let mut withdrawn = reloaded.clone();
    withdrawn.shares_mut().withdraw_share(&sid).unwrap();
    assert!(!withdrawn.adopt_revision(&reloaded));
    assert!(withdrawn.revision() > rev1);
}

#[test]
fn v2_share_handshake_any_audience_and_authorization() {
    let host = mk_identity(0x21, "host-any");
    let client = mk_identity(0x22, "client-any");
    let mut host_roster = Roster::new();
    let entry = host_roster
        .shares_mut()
        .create_share_with_secrets(
            "shr_1111222233334444".to_owned(),
            [0x61; 32],
            [0x62; 32],
            ShareCreateParams {
                label: Some("photos".to_owned()),
                audience: ShareAudience::Any,
                caps: vec!["fs.read:/photos/*".to_owned()],
                ttl_secs: Some(600),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();
    let issued = build_signed_share_uri(&host, &entry, "Host", &[], 1).unwrap();

    let (mut init, mut resp, mut client_roster) = establish_share(
        &host,
        &client,
        issued.parsed,
        ShareConnectOptions {
            name: Some("Guest Phone".to_owned()),
            ..Default::default()
        },
        &mut host_roster,
        Vec::new(),
        NOW_UNIX,
    );

    // Neither roster gains a paired peer entry.
    assert_eq!(host_roster.entries().count(), 0);
    assert_eq!(client_roster.entries().count(), 0);
    assert!(init.is_share_session());
    assert!(resp.is_share_session());
    assert_eq!(resp.matched_share_sid(), Some("shr_1111222233334444"));
    assert_eq!(resp.share_expires_at(), Some(NOW_UNIX + 600));
    assert!(resp.exported_v2_secrets().is_none());
    assert!(init.exported_v2_secrets().is_none());

    // AppData flows bidirectionally.
    let wire_c2h = v2_wire(&init.seal_data(b"hello host", NOW_MS).unwrap());
    let host_ev = resp
        .feed_bytes(&wire_c2h, NOW_UNIX, NOW_MS, &mut host_roster)
        .unwrap();
    assert_eq!(
        host_ev,
        vec![V2SessionAction::AppData(b"hello host".to_vec())]
    );

    let wire_h2c = v2_wire(&resp.seal_data(b"hello guest", NOW_MS).unwrap());
    let cli_ev = init
        .feed_bytes(&wire_h2c, NOW_UNIX, NOW_MS, &mut client_roster)
        .unwrap();
    assert_eq!(
        cli_ev,
        vec![V2SessionAction::AppData(b"hello guest".to_vec())]
    );

    // Capability and path authorization + AuditEvent.
    let (ok_path, audit_ok) =
        resp.authorize_path("fs.read", "/photos/2026/a.jpg", NOW_UNIX, &host_roster);
    assert!(ok_path.is_ok());
    assert!(audit_ok.allow);
    let (deny_sibling, audit_deny) = resp.authorize_path(
        "fs.read",
        "/photos_private/secret.jpg",
        NOW_UNIX,
        &host_roster,
    );
    assert!(matches!(deny_sibling, Err(CoreError::GrantDenied(_))));
    assert!(!audit_deny.allow);
    let (deny_trav, _) =
        resp.authorize_path("fs.read", "/photos/../etc/passwd", NOW_UNIX, &host_roster);
    assert!(matches!(deny_trav, Err(CoreError::InvalidCapability(_))));

    // SessionPeer inactive_close_code is 1008 POLICY_VIOLATION.
    let peer = resp.session_peer().unwrap();
    assert_eq!(
        peer.inactive_close_code(&host_roster, NOW_UNIX, RefusalMode::Enabled),
        SessionCloseCode::POLICY_VIOLATION
    );

    // Expiry fails check_peer_active and authorize.
    assert_eq!(
        resp.check_peer_active(NOW_UNIX + 600, &host_roster),
        Err(CoreError::ShareExpired)
    );
    assert_eq!(
        resp.authorize_path("fs.read", "/photos/a.jpg", NOW_UNIX + 600, &host_roster)
            .0,
        Err(CoreError::ShareExpired)
    );

    // Withdrawal cuts active session immediately.
    host_roster
        .shares_mut()
        .withdraw_share("shr_1111222233334444")
        .unwrap();
    assert!(matches!(
        resp.tick(NOW_UNIX, NOW_MS + 1000, &host_roster),
        Err(CoreError::ShareNotFound(_))
    ));
    assert!(resp.is_closed());
}

#[test]
fn v2_share_handshake_claim_audience_cap_kick_and_reconnect_checks() {
    let host = mk_identity(0x31, "host-claim");
    let dev_a = mk_identity(0x32, "dev-a");
    let dev_b = mk_identity(0x33, "dev-b");
    let dev_c = mk_identity(0x34, "dev-c");

    let mut host_roster = Roster::new();
    let sid = "shr_5555666677778888";
    let entry = host_roster
        .shares_mut()
        .create_share_with_secrets(
            sid.to_owned(),
            [0x71; 32],
            [0x72; 32],
            ShareCreateParams {
                label: Some("team".to_owned()),
                audience: ShareAudience::Claim { max_devices: 2 },
                caps: vec!["chat.send".to_owned()],
                ttl_secs: Some(3600),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();
    let issued = build_signed_share_uri(&host, &entry, "Host", &[], 1).unwrap();

    // Device A claims slot 1.
    let (_, mut resp_a, _) = establish_share(
        &host,
        &dev_a,
        issued.parsed.clone(),
        ShareConnectOptions {
            name: Some("Alice".to_owned()),
            ..Default::default()
        },
        &mut host_roster,
        Vec::new(),
        NOW_UNIX,
    );
    let (pend_sid, pend_dev) = resp_a.take_pending_claimed_device().unwrap();
    assert_eq!(pend_sid, sid);
    assert_eq!(pend_dev.device_id, dev_a.device_id());
    assert_eq!(pend_dev.name.as_deref(), Some("Alice"));

    // Device A reconnects cleanly (idempotent, no second pending slot).
    let (_, resp_a2, _) = establish_share(
        &host,
        &dev_a,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        &mut host_roster,
        Vec::new(),
        NOW_UNIX + 1,
    );
    assert!(resp_a2.pending_claimed_device().is_none());

    // Device A trying to reconnect with same static key but a DIFFERENT signing key MUST fail.
    let dev_a_swapped_signing = EndpointIdentity::from_keys(
        dev_a.static_key().clone(),
        SigningKeypair::from_seed([0xEE; 32]),
    );
    let mut init_swap = V2SessionInitiator::new_share(
        &dev_a_swapped_signing,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        NOW_UNIX + 2,
    )
    .unwrap();
    let mut resp_swap = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init_swap.start(NOW_UNIX + 2).unwrap());
    let m2 = v2_wire(
        &resp_swap
            .feed_bytes(&m1, NOW_UNIX + 2, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let mut tmp_roster = Roster::new();
    let m3 = v2_wire(
        &init_swap
            .feed_bytes(&m2, NOW_UNIX + 2, NOW_MS, &mut tmp_roster)
            .unwrap(),
    );
    assert!(matches!(
        resp_swap.feed_bytes(&m3, NOW_UNIX + 2, NOW_MS, &mut host_roster),
        Err(CoreError::ProtocolViolation(_))
    ));

    // Device B claims slot 2.
    let (_, resp_b, _) = establish_share(
        &host,
        &dev_b,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        &mut host_roster,
        Vec::new(),
        NOW_UNIX + 3,
    );
    assert!(resp_b.pending_claimed_device().is_some());

    // Device C rejected with ShareClaimLimitReached.
    let mut init_c = V2SessionInitiator::new_share(
        &dev_c,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        NOW_UNIX + 4,
    )
    .unwrap();
    let mut resp_c = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init_c.start(NOW_UNIX + 4).unwrap());
    let m2 = v2_wire(
        &resp_c
            .feed_bytes(&m1, NOW_UNIX + 4, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_c
            .feed_bytes(&m2, NOW_UNIX + 4, NOW_MS, &mut tmp_roster)
            .unwrap(),
    );
    assert_eq!(
        resp_c.feed_bytes(&m3, NOW_UNIX + 4, NOW_MS, &mut host_roster),
        Err(CoreError::ShareClaimLimitReached)
    );

    // Kick Device A:
    host_roster
        .shares_mut()
        .kick_share_device(sid, &dev_a.device_id())
        .unwrap();

    // Live session for Device A fails admission immediately with ShareDeviceKicked.
    assert_eq!(
        resp_a.check_peer_active(NOW_UNIX + 5, &host_roster),
        Err(CoreError::ShareDeviceKicked)
    );
    // Live session for Device B stays active.
    assert!(resp_b.check_peer_active(NOW_UNIX + 5, &host_roster).is_ok());

    // Reconnecting Device A fails ShareDeviceKicked.
    let mut init_a_kicked = V2SessionInitiator::new_share(
        &dev_a,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        NOW_UNIX + 6,
    )
    .unwrap();
    let mut resp_ak = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init_a_kicked.start(NOW_UNIX + 6).unwrap());
    let m2 = v2_wire(
        &resp_ak
            .feed_bytes(&m1, NOW_UNIX + 6, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_a_kicked
            .feed_bytes(&m2, NOW_UNIX + 6, NOW_MS, &mut tmp_roster)
            .unwrap(),
    );
    assert_eq!(
        resp_ak.feed_bytes(&m3, NOW_UNIX + 6, NOW_MS, &mut host_roster),
        Err(CoreError::ShareDeviceKicked)
    );

    // Device A's kicked signing key on a FRESH static key ALSO fails ShareDeviceKicked (cannot reclaim slot!).
    let dev_a_fresh_static = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x99; 32]),
        dev_a.signing_key().clone(),
    );
    let mut init_a_reclaim = V2SessionInitiator::new_share(
        &dev_a_fresh_static,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        NOW_UNIX + 7,
    )
    .unwrap();
    let mut resp_ar = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init_a_reclaim.start(NOW_UNIX + 7).unwrap());
    let m2 = v2_wire(
        &resp_ar
            .feed_bytes(&m1, NOW_UNIX + 7, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_a_reclaim
            .feed_bytes(&m2, NOW_UNIX + 7, NOW_MS, &mut tmp_roster)
            .unwrap(),
    );
    assert_eq!(
        resp_ar.feed_bytes(&m3, NOW_UNIX + 7, NOW_MS, &mut host_roster),
        Err(CoreError::ShareDeviceKicked)
    );

    // Kicked slot STILL stays counted against max_devices=2, so Device C STILL fails ShareClaimLimitReached.
    let mut init_c2 = V2SessionInitiator::new_share(
        &dev_c,
        issued.parsed,
        ShareConnectOptions::default(),
        NOW_UNIX + 8,
    )
    .unwrap();
    let mut resp_c2 = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init_c2.start(NOW_UNIX + 8).unwrap());
    let m2 = v2_wire(
        &resp_c2
            .feed_bytes(&m1, NOW_UNIX + 8, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_c2
            .feed_bytes(&m2, NOW_UNIX + 8, NOW_MS, &mut tmp_roster)
            .unwrap(),
    );
    assert_eq!(
        resp_c2.feed_bytes(&m3, NOW_UNIX + 8, NOW_MS, &mut host_roster),
        Err(CoreError::ShareClaimLimitReached)
    );
}

#[test]
fn v2_share_handshake_device_audience() {
    let host = mk_identity(0x41, "host-dev");
    let allowed = mk_identity(0x42, "dev-ok");
    let intruder = mk_identity(0x43, "dev-nope");
    let mut host_roster = Roster::new();
    let entry = host_roster
        .shares_mut()
        .create_share_with_secrets(
            "shr_deadbeefcafebabe".to_owned(),
            [0x81; 32],
            [0x82; 32],
            ShareCreateParams {
                label: None,
                audience: ShareAudience::Device {
                    static_pub: *allowed.static_key().public_bytes(),
                },
                caps: vec!["fs.read:/box/*".to_owned()],
                ttl_secs: Some(3600),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();
    let issued = build_signed_share_uri(&host, &entry, "Host", &[], 1).unwrap();

    // Allowed device connects.
    let (_, resp, _) = establish_share(
        &host,
        &allowed,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        &mut host_roster,
        Vec::new(),
        NOW_UNIX,
    );
    assert!(resp.is_established());

    // Wrong static key fails HostKeyUnverified.
    let mut init_bad = V2SessionInitiator::new_share(
        &intruder,
        issued.parsed,
        ShareConnectOptions::default(),
        NOW_UNIX + 1,
    )
    .unwrap();
    let mut resp_bad = V2SessionResponder::new(&host).unwrap();
    let mut tmp = Roster::new();
    let m1 = v2_wire(&init_bad.start(NOW_UNIX + 1).unwrap());
    let m2 = v2_wire(
        &resp_bad
            .feed_bytes(&m1, NOW_UNIX + 1, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_bad
            .feed_bytes(&m2, NOW_UNIX + 1, NOW_MS, &mut tmp)
            .unwrap(),
    );
    assert_eq!(
        resp_bad.feed_bytes(&m3, NOW_UNIX + 1, NOW_MS, &mut host_roster),
        Err(CoreError::HostKeyUnverified)
    );
}

#[test]
fn v2_share_handshake_anchor_audience_foreign_crl_and_revoked_anchor() {
    let host = mk_identity(0x51, "host-anchor");
    let guest = mk_identity(0x52, "guest-anchor");
    let anchor_sk = SigningKeypair::from_seed([0x53; 32]);
    let foreign_sk = SigningKeypair::from_seed([0x54; 32]);
    let sid = "shr_9999aaaabbbbcccc";

    let mut host_roster = Roster::new();
    let entry = host_roster
        .shares_mut()
        .create_share_with_secrets(
            sid.to_owned(),
            [0x91; 32],
            [0x92; 32],
            ShareCreateParams {
                label: Some("org-share".to_owned()),
                audience: ShareAudience::Anchor {
                    signing_pub_hash: anchor_sk.signing_pub_hash(),
                },
                caps: vec!["api.read".to_owned()],
                ttl_secs: Some(7200),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();
    let issued = build_signed_share_uri(&host, &entry, "Org Host", &[], 1).unwrap();

    // Foreign-CRL defense: ingest a CRL under issuer "corp-anchor" signed by a DIFFERENT key
    // trying to revoke `guest`. It MUST be ignored when verifying grants from `anchor_sk`.
    let foreign_crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: "corp-anchor".to_owned(),
            seq: 99,
            revoked_devices: vec![guest.device_id()],
            revoked_nonces: vec!["nc_scoped".to_owned()],
            ts: "2026-11-25T00:00:00Z".to_owned(),
        },
        &foreign_sk,
    )
    .unwrap();
    host_roster
        .ingest_received_crl(foreign_crl, "corp-anchor", foreign_sk.public_key())
        .unwrap();

    // Scoped `share.redeem:<sid>` direct grant succeeds despite foreign CRL!
    let scoped_grant = mk_anchor_grant(
        &anchor_sk,
        "corp-anchor",
        &guest.device_id(),
        vec![&format!("share.redeem:{sid}")],
        "2026-11-25T01:00:00Z", // NOW_UNIX + 3600 < share.not_after (NOW_UNIX + 7200)
        "nc_scoped",
        vec![],
    );
    let (_, resp, _) = establish_share(
        &host,
        &guest,
        issued.parsed.clone(),
        ShareConnectOptions {
            anchor_signing_pub: Some(anchor_sk.public_key().clone()),
            anchor_grant: Some(scoped_grant),
            ..Default::default()
        },
        &mut host_roster,
        Vec::new(),
        NOW_UNIX,
    );
    // Effective expiry is min(share.not_after, grant.not_after) = NOW_UNIX + 3600.
    assert_eq!(resp.share_expires_at(), Some(NOW_UNIX + 3600));
    assert!(resp.authorize("api.read", NOW_UNIX, &host_roster).0.is_ok());

    // Wrong sid in share.redeem:<other_sid> fails GrantDenied.
    let wrong_sid_grant = mk_anchor_grant(
        &anchor_sk,
        "corp-anchor",
        &guest.device_id(),
        vec!["share.redeem:shr_0000000000000000"],
        "2026-11-25T01:00:00Z",
        "nc_wrong_sid",
        vec![],
    );
    let mut init_ws = V2SessionInitiator::new_share(
        &guest,
        issued.parsed.clone(),
        ShareConnectOptions {
            anchor_signing_pub: Some(anchor_sk.public_key().clone()),
            anchor_grant: Some(wrong_sid_grant),
            ..Default::default()
        },
        NOW_UNIX + 1,
    )
    .unwrap();
    let mut resp_ws = V2SessionResponder::new(&host).unwrap();
    let mut tmp = Roster::new();
    let m1 = v2_wire(&init_ws.start(NOW_UNIX + 1).unwrap());
    let m2 = v2_wire(
        &resp_ws
            .feed_bytes(&m1, NOW_UNIX + 1, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_ws
            .feed_bytes(&m2, NOW_UNIX + 1, NOW_MS, &mut tmp)
            .unwrap(),
    );
    assert!(matches!(
        resp_ws.feed_bytes(&m3, NOW_UNIX + 1, NOW_MS, &mut host_roster),
        Err(CoreError::GrantDenied(_))
    ));

    // Delegated grant fails DelegationDenied.
    let parent = mk_anchor_grant(
        &anchor_sk,
        "corp-anchor",
        "delegate-1",
        vec!["pair.mint", "share.redeem"],
        "2026-11-25T02:00:00Z",
        "nc_parent",
        vec![],
    );
    let delegated = mk_anchor_grant(
        &foreign_sk,
        "delegate-1",
        &guest.device_id(),
        vec!["share.redeem"],
        "2026-11-25T01:00:00Z",
        "nc_child",
        vec![parent],
    );
    let mut init_del = V2SessionInitiator::new_share(
        &guest,
        issued.parsed.clone(),
        ShareConnectOptions {
            anchor_signing_pub: Some(anchor_sk.public_key().clone()),
            anchor_grant: Some(delegated),
            ..Default::default()
        },
        NOW_UNIX + 2,
    )
    .unwrap();
    let mut resp_del = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init_del.start(NOW_UNIX + 2).unwrap());
    let m2 = v2_wire(
        &resp_del
            .feed_bytes(&m1, NOW_UNIX + 2, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_del
            .feed_bytes(&m2, NOW_UNIX + 2, NOW_MS, &mut tmp)
            .unwrap(),
    );
    assert!(matches!(
        resp_del.feed_bytes(&m3, NOW_UNIX + 2, NOW_MS, &mut host_roster),
        Err(CoreError::DelegationDenied(_))
    ));

    // Real anchor CRL revoking a grant nonce IS honored (unlike foreign CRLs).
    let mut crl_roster = Roster::new();
    crl_roster
        .shares_mut()
        .create_share_with_secrets(
            sid.to_owned(),
            [0x91; 32],
            [0x92; 32],
            ShareCreateParams {
                label: Some("org-share".to_owned()),
                audience: ShareAudience::Anchor {
                    signing_pub_hash: anchor_sk.signing_pub_hash(),
                },
                caps: vec!["api.read".to_owned()],
                ttl_secs: Some(7200),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap();
    let real_anchor_crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: "corp-anchor".to_owned(),
            seq: 1,
            revoked_devices: vec![],
            revoked_nonces: vec!["nc_crl_revoked".to_owned()],
            ts: "2026-11-25T00:00:00Z".to_owned(),
        },
        &anchor_sk,
    )
    .unwrap();
    crl_roster
        .ingest_received_crl(real_anchor_crl, "corp-anchor", anchor_sk.public_key())
        .unwrap();
    let revoked_nonce_grant = mk_anchor_grant(
        &anchor_sk,
        "corp-anchor",
        &guest.device_id(),
        vec!["share.redeem"],
        "2026-11-25T01:00:00Z",
        "nc_crl_revoked",
        vec![],
    );
    let mut init_crl = V2SessionInitiator::new_share(
        &guest,
        issued.parsed.clone(),
        ShareConnectOptions {
            anchor_signing_pub: Some(anchor_sk.public_key().clone()),
            anchor_grant: Some(revoked_nonce_grant),
            ..Default::default()
        },
        NOW_UNIX + 3,
    )
    .unwrap();
    let mut resp_crl = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init_crl.start(NOW_UNIX + 3).unwrap());
    let m2 = v2_wire(
        &resp_crl
            .feed_bytes(&m1, NOW_UNIX + 3, NOW_MS, &mut crl_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_crl
            .feed_bytes(&m2, NOW_UNIX + 3, NOW_MS, &mut tmp)
            .unwrap(),
    );
    assert!(matches!(
        resp_crl.feed_bytes(&m3, NOW_UNIX + 3, NOW_MS, &mut crl_roster),
        Err(CoreError::GrantDenied(_))
    ));

    // Revoking a TrustAnchor sharing `anchor_sk.public_key()` cuts both live and new sessions.
    host_roster
        .add_trust_anchor("corp-anchor-rec".to_owned(), anchor_sk.public_key().clone())
        .unwrap();
    host_roster.revoke_trust_anchor("corp-anchor-rec").unwrap();
    assert!(matches!(
        resp.check_peer_active(NOW_UNIX + 3, &host_roster),
        Err(CoreError::PeerRevoked(_))
    ));

    let broad_grant = mk_anchor_grant(
        &anchor_sk,
        "corp-anchor",
        &guest.device_id(),
        vec!["share.redeem"],
        "2026-11-25T01:00:00Z",
        "nc_broad",
        vec![],
    );
    let mut init_rev = V2SessionInitiator::new_share(
        &guest,
        issued.parsed,
        ShareConnectOptions {
            anchor_signing_pub: Some(anchor_sk.public_key().clone()),
            anchor_grant: Some(broad_grant),
            ..Default::default()
        },
        NOW_UNIX + 4,
    )
    .unwrap();
    let mut resp_rev = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init_rev.start(NOW_UNIX + 4).unwrap());
    let m2 = v2_wire(
        &resp_rev
            .feed_bytes(&m1, NOW_UNIX + 4, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let m3 = v2_wire(
        &init_rev
            .feed_bytes(&m2, NOW_UNIX + 4, NOW_MS, &mut tmp)
            .unwrap(),
    );
    assert!(matches!(
        resp_rev.feed_bytes(&m3, NOW_UNIX + 4, NOW_MS, &mut host_roster),
        Err(CoreError::PeerRevoked(_))
    ));
}

#[test]
fn v2_share_handshake_after_host_rotation() {
    let mut host = mk_identity(0x61, "host-rot-hs");
    let client = mk_identity(0x62, "cli-rot-hs");
    let mut host_roster = Roster::new();
    let entry = host_roster
        .shares_mut()
        .create_share_with_secrets(
            "shr_fedcba9876543210".to_owned(),
            [0xA1; 32],
            [0xA2; 32],
            ShareCreateParams {
                label: None,
                audience: ShareAudience::Any,
                caps: vec!["fs.read:/pub/*".to_owned()],
                ttl_secs: Some(3600),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();
    let issued = build_signed_share_uri(&host, &entry, "Host", &[], 1).unwrap();

    // Rotate host keys AFTER issuing the ShareUri.
    host.rotate(
        StaticKeypair::from_scalar([0x63; 32]),
        SigningKeypair::from_seed([0xA3; 32]),
        NOW_UNIX + 5,
    )
    .unwrap();

    let (init, resp, _) = establish_share(
        &host,
        &client,
        issued.parsed,
        ShareConnectOptions::default(),
        &mut host_roster,
        Vec::new(),
        NOW_UNIX + 10,
    );
    assert_eq!(init.applied_rotation().len(), 1);
    assert!(resp.is_established());
}

#[test]
fn wire_v1_rejects_share_claim_and_v2_enforces_share_claim_symmetry() {
    let host = mk_identity(0x71, "host-sym");
    let client = mk_identity(0x72, "cli-sym");
    let mut host_roster = Roster::new();
    host_roster
        .record_pending_pair(
            *client.static_key().public_bytes(),
            Some(client.signing_key().public_key().clone()),
            "cli".to_owned(),
            "cli".to_owned(),
            "abcd".to_owned(),
        )
        .unwrap();
    host_roster
        .confirm_peer(&client.device_id(), Some("abcd"))
        .unwrap();
    let paired_secret = [0xD1; 32];
    host_roster
        .upgrade_peer_to_v2(
            &client.device_id(),
            V2PeerSecrets::new(paired_secret, [0xD2; 32]),
        )
        .unwrap();

    let dummy_claim = ShareClaim {
        sid: "shr_0102030405060708".to_owned(),
        proof: b64url_encode(&[0x55; 32]),
        name: None,
        signing_pub: None,
        key_proof: None,
        anchor_grant: None,
    };

    // 1. Wire v1 responder rejects share_claim.is_some() with ProtocolViolation.
    {
        let preamble = Preamble::v1(Intent::Session).encode();
        let mut raw_init = NoiseHfsHandshakeBuilder::new()
            .local_private_key(client.static_key().secret_bytes())
            .prologue(&preamble)
            .build_initiator()
            .unwrap();
        let msg1 = raw_init.write_message_vec(&[]).unwrap();
        let mut w1 = preamble.to_vec();
        w1.extend_from_slice(&encode_frame(&msg1).unwrap());
        let mut resp = SessionMachine::new_responder(&host, None).unwrap();
        let m2 = v1_wire(
            &resp
                .feed_bytes(&w1, NOW_UNIX, NOW_MS, &mut host_roster)
                .unwrap(),
        );
        raw_init
            .read_message_vec(decode_frame(&m2).unwrap().0)
            .unwrap();
        let hello = SessionHello {
            share_claim: Some(dummy_claim.clone()),
            ..empty_session_hello(client.device_id())
        };
        let msg3 = raw_init
            .write_message_vec(&serde_json::to_vec(&hello).unwrap())
            .unwrap();
        assert_eq!(
            resp.feed_bytes(
                &encode_frame(&msg3).unwrap(),
                NOW_UNIX,
                NOW_MS,
                &mut host_roster
            ),
            Err(CoreError::ProtocolViolation(
                "share_claim is disallowed on Wire v1 sessions"
            ))
        );
    }

    // 2. Wire v2 paired msg1 + share_claim: Some(...) fails ProtocolViolation.
    {
        let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
        let mut raw_init = NoiseHfsHandshakeBuilder::new()
            .local_private_key(client.static_key().secret_bytes())
            .prologue(&preamble)
            .build_initiator()
            .unwrap();
        let nonce = [0x15; 16];
        let msg1 = raw_init
            .write_msg1_with_payload(|e_pub, ek_bytes| {
                let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
                let mac = compute_rendezvous_mac(
                    &paired_secret,
                    &preamble,
                    e_pub,
                    &ek_hash,
                    &nonce,
                    NOW_UNIX,
                );
                Ok([&nonce[..], &NOW_UNIX.to_be_bytes(), &mac].concat())
            })
            .unwrap();
        let mut w1 = preamble.to_vec();
        w1.extend_from_slice(&encode_frame(&msg1).unwrap());
        let mut resp = V2SessionResponder::new(&host).unwrap();
        let m2 = v2_wire(
            &resp
                .feed_bytes(&w1, NOW_UNIX, NOW_MS, &mut host_roster)
                .unwrap(),
        );
        let (env, h_pre) = raw_init
            .read_msg2_with_pre_payload_hash(decode_frame(&m2).unwrap().0)
            .unwrap();
        unseal_v2_hello_envelope(&paired_secret, &nonce, &h_pre, &env).unwrap();
        let hello = SessionHello {
            share_claim: Some(dummy_claim),
            ..empty_session_hello(client.device_id())
        };
        let msg3 = raw_init
            .write_message_vec(&pad_msg3_payload(&serde_json::to_vec(&hello).unwrap()).unwrap())
            .unwrap();
        assert_eq!(
            resp.feed_bytes(
                &encode_frame(&msg3).unwrap(),
                NOW_UNIX,
                NOW_MS,
                &mut host_roster
            ),
            Err(CoreError::ProtocolViolation(
                "share_claim presence must match share msg1 rendezvous"
            ))
        );
    }

    // 3. Wire v2 share msg1 + share_claim: None fails ProtocolViolation.
    {
        let sid = "shr_0102030405060708";
        let sk = [0xE1; 32];
        host_roster
            .shares_mut()
            .create_share_with_secrets(
                sid.to_owned(),
                sk,
                [0xE2; 32],
                ShareCreateParams {
                    label: None,
                    audience: ShareAudience::Any,
                    caps: vec!["fs.read:/x".to_owned()],
                    ttl_secs: Some(600),
                    max_concurrent: None,
                    p2p_active: false,
                },
                NOW_UNIX,
            )
            .unwrap();
        let rv_key = derive_share_rendezvous_key(&sk, &parse_share_id(sid).unwrap());
        let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
        let mut raw_init = NoiseHfsHandshakeBuilder::new()
            .local_private_key(client.static_key().secret_bytes())
            .prologue(&preamble)
            .build_initiator()
            .unwrap();
        let nonce = [0x16; 16];
        let msg1 = raw_init
            .write_msg1_with_payload(|e_pub, ek_bytes| {
                let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
                let mac =
                    compute_rendezvous_mac(&rv_key, &preamble, e_pub, &ek_hash, &nonce, NOW_UNIX);
                Ok([&nonce[..], &NOW_UNIX.to_be_bytes(), &mac].concat())
            })
            .unwrap();
        let mut w1 = preamble.to_vec();
        w1.extend_from_slice(&encode_frame(&msg1).unwrap());
        let mut resp = V2SessionResponder::new(&host).unwrap();
        let m2 = v2_wire(
            &resp
                .feed_bytes(&w1, NOW_UNIX, NOW_MS, &mut host_roster)
                .unwrap(),
        );
        let (env, h_pre) = raw_init
            .read_msg2_with_pre_payload_hash(decode_frame(&m2).unwrap().0)
            .unwrap();
        unseal_v2_hello_envelope(&rv_key, &nonce, &h_pre, &env).unwrap();
        let hello = empty_session_hello(client.device_id());
        let msg3 = raw_init
            .write_message_vec(&pad_msg3_payload(&serde_json::to_vec(&hello).unwrap()).unwrap())
            .unwrap();
        assert_eq!(
            resp.feed_bytes(
                &encode_frame(&msg3).unwrap(),
                NOW_UNIX,
                NOW_MS,
                &mut host_roster
            ),
            Err(CoreError::ProtocolViolation(
                "share_claim presence must match share msg1 rendezvous"
            ))
        );
    }
}

#[test]
fn v2_share_bilateral_frame_gate_and_stream_mode() {
    let host = mk_identity(0x81, "host-gate");
    let client = mk_identity(0x82, "cli-gate");
    let mut host_roster = Roster::new();
    let sid = "shr_abcd1234abcd1234";
    let sk = [0xF1; 32];
    let entry = host_roster
        .shares_mut()
        .create_share_with_secrets(
            sid.to_owned(),
            sk,
            [0xF2; 32],
            ShareCreateParams {
                label: None,
                audience: ShareAudience::Any,
                caps: vec!["stream.open".to_owned()],
                ttl_secs: Some(600),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();
    let issued = build_signed_share_uri(&host, &entry, "Host", &[], 1).unwrap();

    // Host advertises BOTH webrtc/v1 and stream/v1; share initiator sees both in HostHello
    // (indistinguishable from paired msg2) and negotiates ONLY stream/v1.
    let (mut init, mut resp, client_roster) = establish_share(
        &host,
        &client,
        issued.parsed.clone(),
        ShareConnectOptions {
            stream: true,
            ..Default::default()
        },
        &mut host_roster,
        vec![
            UPGRADE_CAP_WEBRTC_V1.to_owned(),
            UPGRADE_CAP_STREAM_V1.to_owned(),
        ],
        NOW_UNIX,
    );
    assert_eq!(
        init.peer_upgrade_caps(),
        &[UPGRADE_CAP_WEBRTC_V1, UPGRADE_CAP_STREAM_V1]
    );
    assert!(init.stream_mode());
    assert!(resp.stream_mode());
    assert!(init.negotiated_upgrade_caps().is_empty());
    assert!(resp.negotiated_upgrade_caps().is_empty());

    // Outbound forbidden frames fail closed with ProtocolViolation on BOTH sides.
    let dummy_grant = mk_anchor_grant(
        host.signing_key(),
        host.host_id(),
        &client.device_id(),
        vec!["fs.read:/x"],
        "2026-12-01T00:00:00Z",
        "nc_1",
        vec![],
    );
    let dummy_crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: host.host_id().to_owned(),
            seq: 1,
            revoked_devices: vec![],
            revoked_nonces: vec![],
            ts: "2026-11-25T00:00:00Z".to_owned(),
        },
        host.signing_key(),
    )
    .unwrap();
    let dummy_manifest = sign_group_manifest(
        GroupManifestUnsigned {
            v: 1,
            group_id: "grp_0102030405060708".to_owned(),
            name: "test".to_owned(),
            seq: 1,
            min_wire_version: 2,
            ts: "2026-11-25T00:00:00Z".to_owned(),
            expires_at: "2026-12-25T00:00:00Z".to_owned(),
            root_signing_pub: host.signing_key().public_key().to_b64url(),
            signer_device_id: host.device_id(),
            signer_signing_pub: None,
            admin_grant: None,
            members: vec![GroupMember::new(
                host.static_key().public_bytes(),
                "host",
                host.signing_key().public_key(),
                vec![],
                vec![],
            )],
            revoked_members: vec![],
        },
        host.signing_key(),
    )
    .unwrap();
    let dummy_upgrade = PathUpgradeMsg::Offer {
        upgrade_id: 1,
        protocol: UPGRADE_CAP_WEBRTC_V1.to_owned(),
        sdp: "v=0".to_owned(),
    };
    let dummy_boot = GroupEdgeBootstrapFrame::new("grp_0102030405060708", 1, [0x44; 32]).unwrap();

    assert!(matches!(
        resp.deliver_grant(&dummy_grant, NOW_UNIX, NOW_MS, &host_roster),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp.seal_grant(&dummy_grant, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp.seal_revocation(&dummy_crl, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp.seal_group_manifest(&dummy_manifest, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp.seal_group_rendezvous(&[0u8; 60], NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp.send_route_set(&[0u8; 10], NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp.send_path_upgrade(&dummy_upgrade, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp.seal_group_bundle(GroupBundleKind::ManifestV2, b"{}", NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp.seal_group_edge_bootstrap(&dummy_boot, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));

    assert!(matches!(
        init.seal_grant(&dummy_grant, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        init.seal_revocation(&dummy_crl, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        init.seal_group_manifest(&dummy_manifest, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        init.seal_group_rendezvous(&[0u8; 60], NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        init.send_path_upgrade(&dummy_upgrade, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        init.seal_group_bundle(GroupBundleKind::ManifestV2, b"{}", NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        init.seal_group_edge_bootstrap(&dummy_boot, NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));

    // Stream frame works while live, then fails with CLOSE 1008 when share expires.
    let (mut init_sealed, _) = init.into_sealed_parts().unwrap();
    let (mut resp_sealed, mut resp_intake) = resp.into_sealed_parts().unwrap();
    assert!(init_sealed.is_share_session());
    assert!(resp_sealed.is_share_session());

    let mut open = Vec::new();
    StreamFrame::Open { window: 65_536 }.encode_into(&mut open);
    let init_peer = SessionPeer::ShareHost {
        expires_at: Some(NOW_UNIX + 600),
    };
    let (_, out) = init_sealed
        .seal_stream_frame(&open, init_peer, &client_roster, NOW_UNIX, NOW_MS)
        .unwrap();
    let decoded = resp_sealed.unseal(&out.ciphertext).unwrap();
    let tendril_core::v2::V2InnerFrame::Frame {
        kind: InnerFrameType::Data,
        payload,
    } = decoded
    else {
        panic!("expected Data stream frame");
    };
    let auth = tendril_core::share::ShareSessionAuth {
        sid: sid.to_owned(),
        peer_static_pub: *client.static_key().public_bytes(),
        peer_device_id: client.device_id(),
        peer_name: None,
        peer_signing_pub: None,
        anchor_signing_pub: None,
        anchor_grant: None,
        expires_at: Some(NOW_UNIX + 600),
    };
    resp_sealed.receive_stream_data(
        &mut resp_intake,
        payload.to_vec(),
        SessionPeer::Share(&auth),
        &host_roster,
        NOW_UNIX,
    );
    let mut stream = ByteStream::new(ByteStreamConfig::default()).unwrap();
    resp_sealed
        .attach_stream(&mut resp_intake, &mut stream)
        .unwrap();
    resp_sealed
        .drain_stream(&mut resp_intake, &mut stream)
        .unwrap();
    assert_eq!(resp_sealed.pending_close(), None);

    // At NOW_UNIX + 600 (expired), sealing or receiving stream data records CLOSE 1008.
    let mut data_frame = Vec::new();
    StreamFrame::Bytes(b"late").encode_into(&mut data_frame);
    resp_sealed.receive_stream_data(
        &mut resp_intake,
        data_frame,
        SessionPeer::Share(&auth),
        &host_roster,
        NOW_UNIX + 600,
    );
    assert_eq!(
        resp_sealed.pending_close().map(|c| c.code),
        Some(SessionCloseCode::POLICY_VIOLATION)
    );

    // Also verify SealedSession::seal rejects forbidden frames on share sessions directly.
    assert!(matches!(
        init_sealed.seal(InnerFrameType::Grant, b"{}", NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));
    assert!(matches!(
        resp_sealed.seal(InnerFrameType::Revocation, b"{}", NOW_MS),
        Err(CoreError::ProtocolViolation(_))
    ));

    // Inbound 0x02 GRANT injected over raw NoiseTransport into a share responder fails ProtocolViolation.
    let rv_key = derive_share_rendezvous_key(&sk, &parse_share_id(sid).unwrap());
    let claim_key = derive_share_claim_key(&sk, &parse_share_id(sid).unwrap());
    let preamble = Preamble::v2(Intent::Session, PREAMBLE_FLAG_NONE).encode();
    let mut raw_init = NoiseHfsHandshakeBuilder::new()
        .local_private_key(client.static_key().secret_bytes())
        .prologue(&preamble)
        .build_initiator()
        .unwrap();
    let nonce = [0x77; 16];
    let msg1 = raw_init
        .write_msg1_with_payload(|e_pub, ek_bytes| {
            let ek_hash: [u8; 32] = Sha256::digest(ek_bytes).into();
            let mac = compute_rendezvous_mac(&rv_key, &preamble, e_pub, &ek_hash, &nonce, NOW_UNIX);
            Ok([&nonce[..], &NOW_UNIX.to_be_bytes(), &mac].concat())
        })
        .unwrap();
    let mut w1 = preamble.to_vec();
    w1.extend_from_slice(&encode_frame(&msg1).unwrap());
    let mut raw_resp = V2SessionResponder::new(&host).unwrap();
    let m2 = v2_wire(
        &raw_resp
            .feed_bytes(&w1, NOW_UNIX, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let (env, h_pre) = raw_init
        .read_msg2_with_pre_payload_hash(decode_frame(&m2).unwrap().0)
        .unwrap();
    let h_post = *raw_init.get_handshake_hash();
    unseal_v2_hello_envelope(&rv_key, &nonce, &h_pre, &env).unwrap();
    let proof = share_claim_mac(&claim_key, &h_post, client.static_key().public_bytes(), sid);
    let hello = SessionHello {
        share_claim: Some(ShareClaim {
            sid: sid.to_owned(),
            proof: b64url_encode(&proof),
            name: None,
            signing_pub: None,
            key_proof: None,
            anchor_grant: None,
        }),
        ..empty_session_hello(client.device_id())
    };
    let msg3 = raw_init
        .write_message_vec(&pad_msg3_payload(&serde_json::to_vec(&hello).unwrap()).unwrap())
        .unwrap();
    raw_resp
        .feed_bytes(
            &encode_frame(&msg3).unwrap(),
            NOW_UNIX,
            NOW_MS,
            &mut host_roster,
        )
        .unwrap();
    let mut raw_tx = raw_init.into_transport_mode().unwrap();
    let grant_json = serde_json::to_vec(&dummy_grant).unwrap();
    let padded_grant = pad_inner_frame(
        InnerFrameType::Grant,
        &grant_json,
        &PaddingPolicy::v2_default(),
    )
    .unwrap();
    let wire_grant = encode_frame(&raw_tx.write_message_vec(&padded_grant).unwrap()).unwrap();
    assert_eq!(
        raw_resp.feed_bytes(&wire_grant, NOW_UNIX, NOW_MS, &mut host_roster),
        Err(CoreError::ProtocolViolation(
            "frame disallowed on share session"
        ))
    );
    assert!(raw_resp.is_closed());
    // Ensure client_roster remained empty throughout.
    assert_eq!(client_roster.entries().count(), 0);
}

#[test]
fn expired_or_withdrawn_share_msg1_returns_indistinguishable_decoy() {
    let host = mk_identity(0x91, "host-decoy");
    let client = mk_identity(0x92, "cli-decoy");
    let mut host_roster = Roster::new();
    let sid = "shr_0011223344556677";
    let entry = host_roster
        .shares_mut()
        .create_share_with_secrets(
            sid.to_owned(),
            [0xC1; 32],
            [0xC2; 32],
            ShareCreateParams {
                label: None,
                audience: ShareAudience::Any,
                caps: vec!["fs.read:/pub/*".to_owned()],
                ttl_secs: Some(60),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();
    let issued = build_signed_share_uri(&host, &entry, "Host", &[], 1).unwrap();

    // Live handshake produces a bucketed msg2 length.
    let mut init_live = V2SessionInitiator::new_share(
        &client,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        NOW_UNIX,
    )
    .unwrap();
    let mut resp_live = V2SessionResponder::new(&host).unwrap();
    let mut cache = RendezvousReplayCache::new();
    let m1_live = v2_wire(&init_live.start(NOW_UNIX).unwrap());
    let m2_live = v2_wire(
        &resp_live
            .feed_bytes_with_replay_cache(&m1_live, NOW_UNIX, NOW_MS, &mut host_roster, &mut cache)
            .unwrap(),
    );

    // At NOW_UNIX + 60, share is expired on host (within client's 60 s skew grace so client still dials):
    // host MUST reply with a same-sized decoy msg2 and zero Refused action!
    let mut init_exp = V2SessionInitiator::new_share(
        &client,
        issued.parsed.clone(),
        ShareConnectOptions::default(),
        NOW_UNIX + 60,
    )
    .unwrap();
    let mut resp_exp = V2SessionResponder::new_with_refusal(&host, RefusalMode::Enabled).unwrap();
    let m1_exp = v2_wire(&init_exp.start(NOW_UNIX + 60).unwrap());
    let exp_actions = resp_exp
        .feed_bytes_with_replay_cache(&m1_exp, NOW_UNIX + 60, NOW_MS, &mut host_roster, &mut cache)
        .unwrap();
    assert!(
        !exp_actions
            .iter()
            .any(|a| matches!(a, V2SessionAction::Refused { .. }))
    );
    let m2_exp = v2_wire(&exp_actions);
    assert_eq!(m2_exp.len(), m2_live.len());
    let mut client_roster = Roster::new();
    assert_eq!(
        init_exp.feed_bytes(&m2_exp, NOW_UNIX + 60, NOW_MS, &mut client_roster),
        Err(CoreError::HostKeyUnverified)
    );

    // Withdrawn share also returns same-sized decoy.
    host_roster.shares_mut().withdraw_share(sid).unwrap();
    let mut init_w = V2SessionInitiator::new_share(
        &client,
        issued.parsed,
        ShareConnectOptions::default(),
        NOW_UNIX,
    )
    .unwrap();
    let mut resp_w = V2SessionResponder::new(&host).unwrap();
    let m1_w = v2_wire(&init_w.start(NOW_UNIX).unwrap());
    let m2_w = v2_wire(
        &resp_w
            .feed_bytes_with_replay_cache(&m1_w, NOW_UNIX, NOW_MS, &mut host_roster, &mut cache)
            .unwrap(),
    );
    assert_eq!(m2_w.len(), m2_live.len());
    assert_eq!(
        init_w.feed_bytes(&m2_w, NOW_UNIX, NOW_MS, &mut client_roster),
        Err(CoreError::HostKeyUnverified)
    );
}

#[test]
fn v2_share_initiator_rejects_tampered_rs_with_invalid_share_uri() {
    let host = mk_identity(0xA1, "host-rs-tamper");
    let forger = mk_identity(0xA2, "forger-rs-tamper");
    let client = mk_identity(0xA3, "client-rs-tamper");
    let mut host_roster = Roster::new();
    let sid = "shr_0102030405060799";
    let entry = host_roster
        .shares_mut()
        .create_share_with_secrets(
            sid.to_owned(),
            [0x61; 32],
            [0x62; 32],
            ShareCreateParams {
                label: Some("tamper-rs".to_owned()),
                audience: ShareAudience::Any,
                caps: vec!["fs.read:/pub/*".to_owned()],
                ttl_secs: Some(3600),
                max_concurrent: None,
                p2p_active: false,
            },
            NOW_UNIX,
        )
        .unwrap()
        .clone();

    let issued = build_signed_share_uri(
        &host,
        &entry,
        "Host Tamper",
        &["direct:198.51.100.77:4433".to_owned()],
        1,
    )
    .unwrap();
    let forged_sig = sign_share_route_statement(&forger, issued.parsed.signed_prefix());
    let forged_uri = ShareUri::parse(&format!(
        "{}&rs={}",
        issued.parsed.signed_prefix(),
        b64url_encode(&forged_sig)
    ))
    .unwrap();

    let mut init = V2SessionInitiator::new_share(
        &client,
        forged_uri,
        ShareConnectOptions::default(),
        NOW_UNIX,
    )
    .unwrap();
    let mut resp = V2SessionResponder::new(&host).unwrap();
    let m1 = v2_wire(&init.start(NOW_UNIX).unwrap());
    let m2 = v2_wire(
        &resp
            .feed_bytes(&m1, NOW_UNIX, NOW_MS, &mut host_roster)
            .unwrap(),
    );
    let mut client_roster = Roster::new();
    assert!(matches!(
        init.feed_bytes(&m2, NOW_UNIX, NOW_MS, &mut client_roster),
        Err(CoreError::InvalidShareUri(_))
    ));
}
