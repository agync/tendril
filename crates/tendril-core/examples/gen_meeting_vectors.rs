//! Generates `spec/vectors/meeting.json`: meeting mailbox derivation, epoch arithmetic,
//! code rejections and a delegated meeting ticket.

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

use tendril_core::crypto::{b64url_decode, normalize_code};
use tendril_core::meeting::{
    MAX_MEETING_CODE_TTL_SECS, MEETING_ED25519_INFO, MEETING_EPOCH_SECS, MEETING_PREAMBLE,
    MEETING_SALT_DOMAIN, MEETING_SKEW_COVER_SECS, MeetingCode, MeetingRelayHost,
    derive_meeting_mailbox, meeting_close_at, meeting_dial_plan, meeting_key_for_vectors,
    meeting_registration_epochs, meeting_salt, meeting_ticket_window, mint_meeting_ticket,
};
use tendril_core::relay_auth::{relay_ticket_jcs, relay_ticket_signed_bytes};
use tendril_core::v2::{PAKE_ARGON2_MEMORY_KIB, PAKE_ARGON2_PARALLELISM, PAKE_ARGON2_TIME};

const CODE: &str = "TND-4F9K-22XQ-8N3P";
const HOST: &str = "relay.example.com";
const BASE_EPOCH: u64 = 2_000_000;
const ISSUER_SEED: [u8; 32] = [0x71; 32];

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn derivation(
    name: &str,
    code: &str,
    input_kind: &str,
    host_input: &str,
    host: &MeetingRelayHost,
    epoch: u64,
) -> Result<Value> {
    let typed = MeetingCode::parse_typed(code)?;
    let key = meeting_key_for_vectors(&typed, host, epoch)?;
    let mailbox = derive_meeting_mailbox(&typed, host, epoch)?;
    Ok(json!({
        "name": name,
        "code": code,
        "code_normalized": normalize_code(code),
        "relay_host_input_kind": input_kind,
        "relay_host_input": host_input,
        "relay_host_canonical": host.as_str(),
        "epoch": epoch,
        "salt_hex": hex::encode(meeting_salt(host, epoch)),
        "meeting_key_hex": hex::encode(*key),
        "mailbox_seed_hex": hex::encode(mailbox.signing_key().to_bytes()),
        "mailbox_pub_hex": hex::encode(mailbox.mailbox_pub),
    }))
}

fn derivations() -> Result<Vec<Value>> {
    let host = MeetingRelayHost::new(HOST)?;
    let url = "wss://Relay.Example.COM.:8443/v1/relay";
    let from_url = MeetingRelayHost::from_relay_url(url, None)?;
    let net = MeetingRelayHost::new("relay.example.net")?;
    let v4 = MeetingRelayHost::new("192.0.2.10")?;
    let v6 = MeetingRelayHost::new("[2001:db8::1]")?;
    let v6_long = MeetingRelayHost::new("[2001:DB8:0:0::1]")?;
    let idn_url = "wss://B\u{fc}cher.example:8443/v1/relay";
    let idn = MeetingRelayHost::from_relay_url(idn_url, None)?;
    let a_label = MeetingRelayHost::new("xn--bcher-kva.example")?;
    let c = CODE;
    let e = BASE_EPOCH;
    Ok(vec![
        derivation("base", c, "host", HOST, &host, e)?,
        derivation("next_epoch", c, "host", HOST, &host, e + 1)?,
        derivation("other_host", c, "host", "relay.example.net", &net, e)?,
        derivation("url_input", c, "url", url, &from_url, e)?,
        derivation("epoch_zero", c, "host", HOST, &host, 0)?,
        derivation("ipv4_host", c, "host", "192.0.2.10", &v4, e)?,
        derivation("ipv6_host", c, "host", "[2001:db8::1]", &v6, e)?,
        derivation(
            "ipv6_uncompressed",
            c,
            "host",
            "[2001:DB8:0:0::1]",
            &v6_long,
            e,
        )?,
        derivation("idn_url_input", c, "url", idn_url, &idn, e)?,
        derivation(
            "idn_a_label",
            c,
            "host",
            "xn--bcher-kva.example",
            &a_label,
            e,
        )?,
    ])
}

fn host_rejections() -> Vec<Value> {
    [
        ("u_label_host", "host", "b\u{fc}cher.example"),
        ("host_with_port", "host", "relay.example.com:8443"),
        ("host_with_path", "host", "relay.example.com/v1/relay"),
        ("host_with_userinfo", "host", "user@relay.example.com"),
        ("host_is_url", "host", "wss://relay.example.com/v1/relay"),
        ("empty_host", "host", ""),
        ("ipv6_unbracketed", "host", "2001:db8::1"),
        ("ipv6_unbracketed_uppercase", "host", "2001:DB8:0:0::1"),
        ("https_scheme", "url", "https://relay.example.com/v1/relay"),
        (
            "url_userinfo",
            "url",
            "wss://user:pw@relay.example.com/v1/relay",
        ),
        ("url_empty_authority", "url", "wss:///v1/relay"),
        (
            "url_without_slashes",
            "url",
            "wss:relay.example.com/v1/relay",
        ),
        ("url_is_bare_host", "url", "relay.example.com"),
    ]
    .into_iter()
    .map(|(name, kind, input)| {
        json!({
            "name": name,
            "input_kind": kind,
            "relay_host_input": input,
            "expected_error": "invalid_pairing_uri",
        })
    })
    .collect()
}

fn span_case(name: &str, issued_at: u64, ttl: u64) -> Value {
    let expires_at = issued_at + ttl;
    match meeting_registration_epochs(issued_at, expires_at) {
        Ok(span) => {
            let epochs: Vec<Value> = span
                .map(|epoch| {
                    let (not_before, not_after) =
                        meeting_ticket_window(issued_at, expires_at, epoch);
                    json!({
                        "epoch": epoch,
                        "not_before": not_before,
                        "not_after": not_after,
                        "close_at": meeting_close_at(expires_at, epoch),
                    })
                })
                .collect();
            json!({
                "name": name,
                "issued_at": issued_at,
                "ttl_secs": ttl,
                "expires_at": expires_at,
                "epochs": epochs,
            })
        }
        Err(err) => json!({
            "name": name,
            "issued_at": issued_at,
            "ttl_secs": ttl,
            "expires_at": expires_at,
            "expected_error": err.code(),
        }),
    }
}

fn dial_case(name: &str, now_unix: u64) -> Value {
    let plan = meeting_dial_plan(now_unix);
    json!({
        "name": name,
        "now_unix": now_unix,
        "first": plan.first,
        "second": plan.second,
    })
}

fn rejections() -> Vec<Value> {
    [
        ("lan_two_group", "TND-4F9K-22XQ"),
        ("lowercase", "tnd-4f9k-22xq-8n3p"),
        ("mixed_case", "TND-4f9K-22XQ-8N3P"),
        ("digit_zero", "TND-4F9K-22XQ-0N3P"),
        ("digit_one", "TND-4F9K-22XQ-1N3P"),
        ("letter_i", "TND-4F9K-22XQ-IN3P"),
        ("letter_l", "TND-4F9K-22XQ-LN3P"),
        ("letter_o", "TND-4F9K-22XQ-ON3P"),
        ("passphrase", "correct horse battery staple"),
        ("four_groups", "TND-4F9K-22XQ-8N3P-7777"),
        ("no_dashes", "TND4F9K22XQ8N3P"),
        ("short_group", "TND-4F9K-22XQ-8N3"),
        ("leading_space", " TND-4F9K-22XQ-8N3P"),
        ("empty", ""),
    ]
    .into_iter()
    .map(|(name, code)| {
        json!({ "name": name, "code": code, "expected_error": "pairing_code_invalid" })
    })
    .collect()
}

fn meeting_ticket() -> Result<Value> {
    let host = MeetingRelayHost::new(HOST)?;
    let code = MeetingCode::parse_typed(CODE)?;
    let mailbox = derive_meeting_mailbox(&code, &host, BASE_EPOCH)?;
    let issuer = SigningKey::from_bytes(&ISSUER_SEED);
    let issued_at = BASE_EPOCH * MEETING_EPOCH_SECS + 200;
    let expires_at = issued_at + 300;
    let (not_before, not_after) = meeting_ticket_window(issued_at, expires_at, BASE_EPOCH);
    let ticket = mint_meeting_ticket(&issuer, &host, &mailbox.mailbox_pub, not_before, not_after)?;
    Ok(json!({
        "issuer_seed_hex": hex::encode(ISSUER_SEED),
        "issuer_pub_hex": hex::encode(issuer.verifying_key().to_bytes()),
        "relay_host": HOST,
        "epoch": BASE_EPOCH,
        "mailbox_pub_hex": hex::encode(mailbox.mailbox_pub),
        "issued_at": issued_at,
        "expires_at": expires_at,
        "not_before": not_before,
        "not_after": not_after,
        "ticket": serde_json::to_value(&ticket)?,
        "jcs": relay_ticket_jcs(&ticket)?,
        "signed_bytes_hex": hex::encode(relay_ticket_signed_bytes(&ticket)?),
        "sig_hex": hex::encode(b64url_decode(&ticket.sig)?),
    }))
}

fn main() -> Result<()> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
    let k900 = BASE_EPOCH * MEETING_EPOCH_SECS;

    let spans = vec![
        span_case("ttl900_at_epoch_start", k900, 900),
        span_case("ttl900_skew_edge_low", k900 + 119, 900),
        span_case("ttl900_boundary_low", k900 + 120, 900),
        span_case("ttl900_mid_epoch", k900 + 779, 900),
        span_case("ttl900_boundary_high", k900 + 780, 900),
        span_case("ttl300_one_epoch", k900 + 200, 300),
        span_case("ttl900_saturating_start", 60, 900),
        span_case("ttl1_before_skew", 119, 1),
        span_case("ttl901_refused", k900, MAX_MEETING_CODE_TTL_SECS + 1),
        span_case("ttl0_refused", k900, 0),
        span_case("top_of_range_valid", u64::MAX - 2_000, 900),
        span_case("top_epoch_registered", u64::MAX - 1_000, 880),
        span_case("top_of_range_overflow_refused", u64::MAX - 10, 10),
    ];

    let dials = vec![
        dial_case("epoch_start", k900),
        dial_case("first_half_end", k900 + 449),
        dial_case("second_half_start", k900 + 450),
        dial_case("epoch_end", k900 + 899),
        dial_case("clock_zero", 0),
        dial_case("epoch_zero_first_half", 449),
        dial_case("epoch_zero_second_half", 450),
        dial_case("u64_max", u64::MAX),
        dial_case(
            "top_epoch_second_half",
            (u64::MAX / MEETING_EPOCH_SECS - 1) * MEETING_EPOCH_SECS + 899,
        ),
    ];

    let doc = json!({
        "constants": {
            "epoch_secs": MEETING_EPOCH_SECS,
            "skew_cover_secs": MEETING_SKEW_COVER_SECS,
            "max_code_ttl_secs": MAX_MEETING_CODE_TTL_SECS,
            "salt_domain_hex": hex::encode(MEETING_SALT_DOMAIN),
            "ed25519_info": std::str::from_utf8(MEETING_ED25519_INFO)?,
            "preamble_hex": hex::encode(MEETING_PREAMBLE),
            "argon2id": {
                "t": PAKE_ARGON2_TIME,
                "m_kib": PAKE_ARGON2_MEMORY_KIB,
                "p": PAKE_ARGON2_PARALLELISM,
                "len": 32,
                "version": 19,
            },
        },
        "derivations": derivations()?,
        "registration_spans": spans,
        "dial_plans": dials,
        "rejections": rejections(),
        "host_rejections": host_rejections(),
        "meeting_ticket": meeting_ticket()?,
    });

    let mut text = serde_json::to_string_pretty(&doc)?;
    text.push('\n');
    fs::write(dir.join("meeting.json"), text)?;
    Ok(())
}
