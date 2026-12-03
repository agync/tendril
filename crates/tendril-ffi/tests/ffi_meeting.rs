//! Meeting mailboxes through the C ABI: open, wait, close, pair, the vector helpers and the
//! stable error codes (`spec/pairing-v1.md` Section 8, ADR 0006).

use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::time::{Duration, Instant};

use serde_json::Value;
use tendril_core::crypto::b64url_decode_array;
use tendril_ffi::{
    TENDRIL_ERR_INVALID_ARG, TENDRIL_ERR_PROTOCOL, TENDRIL_OK, TENDRIL_WOULD_BLOCK,
    TendrilEndpoint, tendril_endpoint_close, tendril_endpoint_confirm_peer,
    tendril_endpoint_export_roster_json, tendril_endpoint_free, tendril_endpoint_info_json,
    tendril_endpoint_meeting_close, tendril_endpoint_meeting_open, tendril_endpoint_meeting_wait,
    tendril_endpoint_new, tendril_endpoint_pair_meeting, tendril_last_error,
    tendril_last_error_code, tendril_meeting_mailbox_pub, tendril_meeting_mailbox_pub_for_url,
    tendril_string_free,
};
use tendril_relay::server::MeetingTicketConfig;
use tendril_relay::{RelayAuthScope, RelayConfig, RelayHandle, RelayServer};

const RELAY_HOST: &str = "localhost";

fn cs(s: &str) -> CString {
    CString::new(s).expect("no interior NUL")
}

unsafe fn take_cstr(p: *mut c_char) -> String {
    assert!(!p.is_null());
    let s = unsafe { CStr::from_ptr(p) }
        .to_str()
        .expect("utf8")
        .to_owned();
    unsafe { tendril_string_free(p) };
    s
}

fn read_buf(f: impl FnOnce(*mut c_char, usize) -> i32) -> String {
    let mut buf = vec![0u8; 4096];
    f(buf.as_mut_ptr().cast::<c_char>(), buf.len());
    unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) }
        .to_string_lossy()
        .into_owned()
}

fn last_err() -> String {
    read_buf(|b, n| unsafe { tendril_last_error(b, n) })
}

fn last_code() -> String {
    read_buf(|b, n| unsafe { tendril_last_error_code(b, n) })
}

struct Ep(*mut TendrilEndpoint);

impl Ep {
    fn new() -> Ep {
        let ep = unsafe { tendril_endpoint_new(ptr::null(), ptr::null()) };
        assert!(!ep.is_null(), "{}", last_err());
        Ep(ep)
    }

    fn info(&self) -> Value {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_info_json(self.0, &raw mut out) },
            TENDRIL_OK
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn issuer_pub(&self) -> [u8; 32] {
        b64url_decode_array(self.info()["relay_pub"].as_str().unwrap()).unwrap()
    }

    fn roster(&self) -> Value {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_export_roster_json(self.0, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).unwrap()
    }

    fn open(&self, url: &str, options: Option<&str>) -> Result<Value, (i32, String)> {
        let url = cs(url);
        let options = options.map(cs);
        let mut out = ptr::null_mut();
        let rc = unsafe {
            tendril_endpoint_meeting_open(
                self.0,
                url.as_ptr(),
                options.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                &raw mut out,
            )
        };
        if rc == TENDRIL_OK {
            Ok(serde_json::from_str(&unsafe { take_cstr(out) }).unwrap())
        } else {
            assert!(out.is_null());
            Err((rc, last_code()))
        }
    }

    fn wait(&self, id: &str, timeout_ms: u64) -> Result<Value, (i32, String)> {
        let id = cs(id);
        let mut out = ptr::null_mut();
        let rc =
            unsafe { tendril_endpoint_meeting_wait(self.0, id.as_ptr(), timeout_ms, &raw mut out) };
        if rc == TENDRIL_OK {
            Ok(serde_json::from_str(&unsafe { take_cstr(out) }).unwrap())
        } else {
            assert!(out.is_null());
            Err((rc, last_code()))
        }
    }

    fn close_endpoint(&self) -> i32 {
        unsafe { tendril_endpoint_close(self.0) }
    }

    fn close(&self, id: &str) -> i32 {
        let id = cs(id);
        unsafe { tendril_endpoint_meeting_close(self.0, id.as_ptr()) }
    }

    fn pair(&self, url: &str, code: &str, options: Option<&str>) -> Result<Value, (i32, String)> {
        let url = cs(url);
        let code = cs(code);
        let options = options.map(cs);
        let mut out = ptr::null_mut();
        let rc = unsafe {
            tendril_endpoint_pair_meeting(
                self.0,
                url.as_ptr(),
                code.as_ptr(),
                options.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                &raw mut out,
            )
        };
        if rc == TENDRIL_OK {
            Ok(serde_json::from_str(&unsafe { take_cstr(out) }).unwrap())
        } else {
            assert!(out.is_null());
            Err((rc, last_code()))
        }
    }

    fn confirm(&self, peer: &str, sas: Option<&str>) -> i32 {
        let peer = cs(peer);
        let sas = sas.map(cs);
        unsafe {
            tendril_endpoint_confirm_peer(
                self.0,
                peer.as_ptr(),
                sas.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            )
        }
    }
}

// The C ABI allows concurrent calls on one endpoint.
unsafe impl Sync for Ep {}

impl Drop for Ep {
    fn drop(&mut self) {
        unsafe { tendril_endpoint_free(self.0) };
    }
}

struct Relay {
    rt: tokio::runtime::Runtime,
    handle: Option<RelayHandle>,
}

impl Relay {
    fn start(config: RelayConfig) -> Relay {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let handle = rt.block_on(async {
            RelayServer::bind(RelayConfig {
                host: RELAY_HOST.to_owned(),
                ..config
            })
            .await
            .expect("bind relay")
            .spawn()
        });
        Relay {
            rt,
            handle: Some(handle),
        }
    }

    fn meeting(issuer: [u8; 32]) -> Relay {
        Relay::start(RelayConfig {
            allowed_mailboxes: vec![issuer],
            auth_scope: RelayAuthScope::RegisterOnly,
            meeting: Some(MeetingTicketConfig::default()),
            ..RelayConfig::default()
        })
    }

    fn url(&self) -> String {
        self.handle.as_ref().unwrap().ws_url()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        drop(self.handle.take());
        let _ = &self.rt;
    }
}

fn with_host(extra: &str) -> String {
    format!(r#"{{"expected_host":"{RELAY_HOST}"{extra}}}"#)
}

fn mailbox_pub(
    code: &str,
    host: &str,
    epoch: u64,
    for_url: bool,
) -> Result<[u8; 32], (i32, String)> {
    let code = cs(code);
    let host = cs(host);
    let mut out = [0u8; 32];
    let rc = unsafe {
        if for_url {
            tendril_meeting_mailbox_pub_for_url(
                code.as_ptr(),
                host.as_ptr(),
                epoch,
                out.as_mut_ptr(),
            )
        } else {
            tendril_meeting_mailbox_pub(code.as_ptr(), host.as_ptr(), epoch, out.as_mut_ptr())
        }
    };
    if rc == TENDRIL_OK {
        Ok(out)
    } else {
        Err((rc, last_code()))
    }
}

fn hex32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex byte");
    }
    out
}

#[test]
fn b1_vector_helpers_replay_derivations_and_rejections() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../spec/vectors/meeting.json")).unwrap();

    for case in vectors["derivations"].as_array().unwrap() {
        let for_url = case["relay_host_input_kind"].as_str() == Some("url");
        let got = mailbox_pub(
            case["code"].as_str().unwrap(),
            case["relay_host_input"].as_str().unwrap(),
            case["epoch"].as_u64().unwrap(),
            for_url,
        )
        .unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(
            got,
            hex32(case["mailbox_pub_hex"].as_str().unwrap()),
            "{}",
            case["name"]
        );
    }

    for case in vectors["rejections"].as_array().unwrap() {
        for for_url in [false, true] {
            let err = mailbox_pub(
                case["code"].as_str().unwrap(),
                "relay.example.com",
                2_000_000,
                for_url,
            )
            .unwrap_err();
            assert_eq!(err.0, TENDRIL_ERR_INVALID_ARG, "{}", case["name"]);
            assert_eq!(err.1, "pairing_code_invalid", "{}", case["name"]);
        }
    }

    for case in vectors["host_rejections"].as_array().unwrap() {
        let for_url = case["input_kind"].as_str() == Some("url");
        let err = mailbox_pub(
            "TND-4F9K-22XQ-8N3P",
            case["relay_host_input"].as_str().unwrap(),
            2_000_000,
            for_url,
        )
        .unwrap_err();
        assert_eq!(err.0, TENDRIL_ERR_PROTOCOL, "{}", case["name"]);
        assert_eq!(
            err.1,
            case["expected_error"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn b1_vector_helpers_refuse_null_arguments() {
    let code = cs("TND-4F9K-22XQ-8N3P");
    let host = cs("relay.example.com");
    let mut out = [0u8; 32];
    assert_eq!(
        unsafe { tendril_meeting_mailbox_pub(ptr::null(), host.as_ptr(), 1, out.as_mut_ptr()) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe { tendril_meeting_mailbox_pub(code.as_ptr(), ptr::null(), 1, out.as_mut_ptr()) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe { tendril_meeting_mailbox_pub(code.as_ptr(), host.as_ptr(), 1, ptr::null_mut()) },
        TENDRIL_ERR_INVALID_ARG
    );
}

#[test]
fn b2_open_pair_wait_paired_and_confirm_needs_sas() {
    let host = Ep::new();
    let client = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());

    let opened = host
        .open(&relay.url(), Some(&with_host("")))
        .unwrap_or_else(|e| panic!("open: {e:?} {}", last_err()));
    let id = opened["meeting_id"].as_str().unwrap().to_owned();
    let code = opened["code"].as_str().unwrap().to_owned();
    assert_eq!(id.len(), 32);
    assert!(code.starts_with("TND-"));
    assert_eq!(opened["admission"], "ticket");
    let issued = opened["issued_at"].as_u64().unwrap();
    assert_eq!(opened["expires_at"].as_u64().unwrap() - issued, 900);
    assert!(!opened["epochs"].as_array().unwrap().is_empty());
    assert!(opened.get("mailbox_sk").is_none() && opened.get("seed").is_none());

    let (rc, _) = host.wait(&id, 100).unwrap_err();
    assert_eq!(rc, TENDRIL_WOULD_BLOCK, "nothing has paired yet");

    let paired = client
        .pair(
            &relay.url(),
            &code,
            Some(&with_host(r#","name":"phone","kind":"mobile""#)),
        )
        .unwrap_or_else(|e| panic!("pair: {e:?} {}", last_err()));
    assert_eq!(paired["state"], "pending");
    assert_eq!(paired["host_id"], host.info()["host_id"]);
    let sas = paired["sas"].as_str().unwrap().to_owned();

    let event = host
        .wait(&id, 20_000)
        .unwrap_or_else(|e| panic!("wait: {e:?} {}", last_err()));
    assert_eq!(event["event"], "paired");
    assert_eq!(event["sas"], sas);
    let peer = event["peer_id"].as_str().unwrap().to_owned();
    assert_eq!(peer, client.info()["device_id"].as_str().unwrap());

    assert_ne!(
        host.confirm(&peer, None),
        TENDRIL_OK,
        "a meeting peer needs the SAS"
    );
    assert_ne!(
        client.confirm(paired["host_device_id"].as_str().unwrap(), None),
        TENDRIL_OK
    );
    assert_eq!(
        host.confirm(&peer, Some(&sas)),
        TENDRIL_OK,
        "{}",
        last_err()
    );

    assert_eq!(host.roster()["entries"][&peer]["state"], "active");

    assert_eq!(host.close(&id), TENDRIL_OK);
    let (rc, code) = host.wait(&id, 100).unwrap_err();
    assert_eq!(
        (rc, code.as_str()),
        (TENDRIL_ERR_PROTOCOL, "meeting_not_found")
    );
    assert_eq!(host.close(&id), TENDRIL_OK, "closing twice is a no-op");
}

#[test]
fn b2_paired_meeting_reports_expired_after_paired() {
    let host = Ep::new();
    let client = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());
    let opened = host
        .open(&relay.url(), Some(&with_host(r#","ttl_secs":2"#)))
        .unwrap();
    let id = opened["meeting_id"].as_str().unwrap().to_owned();
    assert_eq!(
        opened["expires_at"].as_u64().unwrap() - opened["issued_at"].as_u64().unwrap(),
        2
    );
    client
        .pair(
            &relay.url(),
            opened["code"].as_str().unwrap(),
            Some(&with_host("")),
        )
        .unwrap();
    assert_eq!(host.wait(&id, 20_000).unwrap()["event"], "paired");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match host.wait(&id, 1_000) {
            Ok(event) => {
                assert_eq!(event["event"], "expired");
                break;
            }
            Err((rc, _)) if rc == TENDRIL_WOULD_BLOCK && Instant::now() < deadline => {}
            Err(e) => panic!("wait: {e:?}"),
        }
    }
    let (_, code) = host.wait(&id, 100).unwrap_err();
    assert_eq!(code, "meeting_not_found");
}

#[test]
fn b2_relay_without_the_feature_gives_relay_unsupported() {
    let host = Ep::new();
    let relay = Relay::start(RelayConfig {
        allowed_mailboxes: vec![host.issuer_pub()],
        auth_scope: RelayAuthScope::RegisterOnly,
        ..RelayConfig::default()
    });
    let err = host.open(&relay.url(), Some(&with_host(""))).unwrap_err();
    assert_eq!(err.0, TENDRIL_ERR_PROTOCOL);
    assert_eq!(err.1, "meeting_relay_unsupported");
    assert!(!last_err().is_empty());
}

#[test]
fn b2_open_relay_admission_and_require_relay_admission() {
    let host = Ep::new();
    let relay = Relay::start(RelayConfig::default());

    let opened = host.open(&relay.url(), Some(&with_host(""))).unwrap();
    assert_eq!(opened["admission"], "open");
    assert_eq!(
        host.close(opened["meeting_id"].as_str().unwrap()),
        TENDRIL_OK
    );

    let err = host
        .open(
            &relay.url(),
            Some(&with_host(r#","require_relay_admission":true"#)),
        )
        .unwrap_err();
    assert_eq!(err.0, TENDRIL_ERR_PROTOCOL);
    assert_eq!(err.1, "meeting_admission_required");
}

#[test]
fn b2_dedicated_issuer_seed_signs_the_tickets() {
    let host = Ep::new();
    let seed = [7u8; 32];
    let issuer = *tendril_core::crypto::SigningKeypair::from_seed(seed).ed25519_public_bytes();
    let relay = Relay::meeting(issuer);
    let seed_b64 = tendril_core::crypto::b64url_encode(&seed);

    let err = host.open(&relay.url(), Some(&with_host(""))).unwrap_err();
    assert_eq!(
        err.1, "meeting_relay_unsupported",
        "the identity key is not allowlisted"
    );

    let opened = host
        .open(
            &relay.url(),
            Some(&with_host(&format!(r#","issuer_seed_b64":"{seed_b64}""#))),
        )
        .unwrap_or_else(|e| panic!("open: {e:?} {}", last_err()));
    assert_eq!(opened["admission"], "ticket");
}

#[test]
fn b2_argument_errors_are_typed() {
    let host = Ep::new();
    let client = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());

    assert_eq!(
        host.open(&relay.url(), Some("{not json")).unwrap_err().0,
        TENDRIL_ERR_INVALID_ARG
    );
    assert_eq!(
        host.open(&relay.url(), Some(r#"{"surprise":1}"#))
            .unwrap_err()
            .0,
        TENDRIL_ERR_INVALID_ARG
    );
    for ttl in [0, 901] {
        assert_eq!(
            host.open(&relay.url(), Some(&format!(r#"{{"ttl_secs":{ttl}}}"#)))
                .unwrap_err()
                .0,
            TENDRIL_ERR_INVALID_ARG,
            "ttl {ttl}"
        );
    }
    assert_eq!(
        host.open(&relay.url(), Some(r#"{"issuer_seed_b64":"AAAA"}"#))
            .unwrap_err()
            .0,
        TENDRIL_ERR_INVALID_ARG
    );

    let err = host
        .open("wss://example.invalid/v2/relay", None)
        .unwrap_err();
    assert_eq!(
        (err.0, err.1.as_str()),
        (TENDRIL_ERR_PROTOCOL, "invalid_pairing_uri")
    );

    let err = client
        .pair(&relay.url(), "TND-4F9K-22XQ", None)
        .unwrap_err();
    assert_eq!(
        (err.0, err.1.as_str()),
        (TENDRIL_ERR_INVALID_ARG, "pairing_code_invalid")
    );

    let err = client
        .pair("wss://example.invalid/v2/relay", "TND-4F9K-22XQ-8N3P", None)
        .unwrap_err();
    assert_eq!(
        (err.0, err.1.as_str()),
        (TENDRIL_ERR_PROTOCOL, "invalid_pairing_uri")
    );

    let err = host.wait("not-an-id", 10).unwrap_err();
    assert_eq!(err.0, TENDRIL_ERR_INVALID_ARG);
    let err = host
        .wait("00000000000000000000000000000000", 10)
        .unwrap_err();
    assert_eq!(
        (err.0, err.1.as_str()),
        (TENDRIL_ERR_PROTOCOL, "meeting_not_found")
    );
    assert_eq!(host.close("not-an-id"), TENDRIL_ERR_INVALID_ARG);
    assert_eq!(host.close("00000000000000000000000000000000"), TENDRIL_OK);

    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe {
            tendril_endpoint_meeting_open(ptr::null_mut(), ptr::null(), ptr::null(), &raw mut out)
        },
        TENDRIL_ERR_INVALID_ARG
    );
}

#[test]
fn b2_wrong_code_is_meeting_not_found() {
    let host = Ep::new();
    let client = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());
    let opened = host.open(&relay.url(), Some(&with_host(""))).unwrap();
    let real = opened["code"].as_str().unwrap();
    let other = if real == "TND-4F9K-22XQ-8N3P" {
        "TND-7777-7777-7777"
    } else {
        "TND-4F9K-22XQ-8N3P"
    };
    let err = client
        .pair(&relay.url(), other, Some(&with_host("")))
        .unwrap_err();
    assert_eq!(
        (err.0, err.1.as_str()),
        (TENDRIL_ERR_PROTOCOL, "meeting_not_found")
    );
    assert!(
        client.roster()["entries"]
            .as_object()
            .is_none_or(|p| p.is_empty())
    );
}

#[test]
fn b2_expired_meetings_are_reaped_and_the_cap_holds() {
    let host = Ep::new();
    let relay = Relay::start(RelayConfig {
        allowed_mailboxes: vec![host.issuer_pub()],
        auth_scope: RelayAuthScope::RegisterOnly,
        meeting: Some(MeetingTicketConfig {
            issuer_live_quota: 400,
            issuer_window_admits: 400,
            ..MeetingTicketConfig::default()
        }),
        max_active_per_ip: 400,
        ip_burst_capacity: 400,
        ..RelayConfig::default()
    });

    let short = host
        .open(&relay.url(), Some(&with_host(r#","ttl_secs":4"#)))
        .unwrap();
    let expires_at = short["expires_at"].as_u64().unwrap();
    for i in 0..31 {
        host.open(&relay.url(), Some(&with_host("")))
            .unwrap_or_else(|e| panic!("open {i}: {e:?} {}", last_err()));
    }
    let full = host.open(&relay.url(), Some(&with_host(""))).unwrap_err();
    assert_eq!(
        (full.0, full.1.as_str()),
        (TENDRIL_ERR_PROTOCOL, "meeting_quota_exhausted"),
        "32 open meetings fill the endpoint"
    );

    let reaped_after = expires_at + 11;
    while std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        < reaped_after
    {
        std::thread::sleep(Duration::from_millis(200));
    }
    host.open(&relay.url(), Some(&with_host("")))
        .expect("the expired meeting no longer holds a slot");
    let (_, code) = host
        .wait(short["meeting_id"].as_str().unwrap(), 10)
        .unwrap_err();
    assert_eq!(code, "meeting_not_found", "the expired meeting was dropped");
}

#[test]
fn b2_null_arguments_are_refused() {
    let ep = Ep::new();
    let id = cs("00000000000000000000000000000000");
    let url = cs("ws://127.0.0.1:9/v1/relay");
    let code = cs("TND-4F9K-22XQ-8N3P");
    let mut out = ptr::null_mut();

    unsafe {
        assert_eq!(
            tendril_endpoint_meeting_wait(ptr::null_mut(), id.as_ptr(), 1, &raw mut out),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_meeting_wait(ep.0, ptr::null(), 1, &raw mut out),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_meeting_wait(ep.0, id.as_ptr(), 1, ptr::null_mut()),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_meeting_close(ptr::null_mut(), id.as_ptr()),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_meeting_close(ep.0, ptr::null()),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_pair_meeting(
                ptr::null_mut(),
                url.as_ptr(),
                code.as_ptr(),
                ptr::null(),
                &raw mut out
            ),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_pair_meeting(
                ep.0,
                ptr::null(),
                code.as_ptr(),
                ptr::null(),
                &raw mut out
            ),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_pair_meeting(
                ep.0,
                url.as_ptr(),
                ptr::null(),
                ptr::null(),
                &raw mut out
            ),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_pair_meeting(
                ep.0,
                url.as_ptr(),
                code.as_ptr(),
                ptr::null(),
                ptr::null_mut()
            ),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_meeting_open(ep.0, ptr::null(), ptr::null(), &raw mut out),
            TENDRIL_ERR_INVALID_ARG
        );
        assert_eq!(
            tendril_endpoint_meeting_open(ep.0, url.as_ptr(), ptr::null(), ptr::null_mut()),
            TENDRIL_ERR_INVALID_ARG
        );
    }
    assert!(out.is_null());
}

#[test]
fn b2_wait_timeout_leaves_the_error_code_untyped() {
    let host = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());
    let opened = host.open(&relay.url(), Some(&with_host(""))).unwrap();
    let (rc, code) = host
        .wait(opened["meeting_id"].as_str().unwrap(), 50)
        .unwrap_err();
    assert_eq!((rc, code.as_str()), (TENDRIL_WOULD_BLOCK, ""));
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn b2_reaper_keeps_an_unread_paired_event() {
    let host = Ep::new();
    let client = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());
    let opened = host
        .open(&relay.url(), Some(&with_host(r#","ttl_secs":4"#)))
        .unwrap();
    let id = opened["meeting_id"].as_str().unwrap().to_owned();
    let paired = client
        .pair(
            &relay.url(),
            opened["code"].as_str().unwrap(),
            Some(&with_host("")),
        )
        .unwrap();

    let reaped_after = opened["expires_at"].as_u64().unwrap() + 11;
    while unix_now() < reaped_after {
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::scope(|scope| {
        scope.spawn(|| {
            host.open(&relay.url(), Some(&with_host("")))
                .expect("an open from another thread reaps idle meetings");
        });
    });

    let event = host
        .wait(&id, 1_000)
        .expect("the paired event survives the reaper");
    assert_eq!(event["event"], "paired");
    assert_eq!(event["sas"], paired["sas"]);
    assert_eq!(host.wait(&id, 1_000).unwrap()["event"], "expired");
    let (_, code) = host.wait(&id, 10).unwrap_err();
    assert_eq!(code, "meeting_not_found");
}

#[test]
fn b2_a_meeting_being_waited_on_survives_a_concurrent_open() {
    let host = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());
    let opened = host.open(&relay.url(), Some(&with_host(""))).unwrap();
    let id = opened["meeting_id"].as_str().unwrap().to_owned();
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| host.wait(&id, 3_000));
        for _ in 0..2 {
            host.open(&relay.url(), Some(&with_host("")))
                .expect("a concurrent open");
        }
        let (rc, code) = waiter.join().unwrap().unwrap_err();
        assert_eq!((rc, code.as_str()), (TENDRIL_WOULD_BLOCK, ""));
    });
    let (rc, _) = host.wait(&id, 50).unwrap_err();
    assert_eq!(rc, TENDRIL_WOULD_BLOCK, "the meeting is still held");
}

/// Runs `wake` while a 30 s wait is parked on a meeting, and returns how long the wait took and
/// what it returned.
fn parked_wait_woken_by(
    host: &Ep,
    id: &str,
    wake: impl FnOnce() + Send,
) -> (Duration, Result<Value, (i32, String)>) {
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            let started = Instant::now();
            let result = host.wait(id, 30_000);
            (started.elapsed(), result)
        });
        std::thread::sleep(Duration::from_millis(500));
        wake();
        waiter.join().unwrap()
    })
}

#[test]
fn b2_closing_a_meeting_wakes_a_parked_wait() {
    let host = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());
    let opened = host.open(&relay.url(), Some(&with_host(""))).unwrap();
    let id = opened["meeting_id"].as_str().unwrap().to_owned();

    let (took, result) = parked_wait_woken_by(&host, &id, || {
        assert_eq!(host.close(&id), TENDRIL_OK);
    });
    assert!(took < Duration::from_secs(5), "the wait slept for {took:?}");
    let (rc, code) = result.unwrap_err();
    assert_eq!(
        (rc, code.as_str()),
        (TENDRIL_ERR_PROTOCOL, "meeting_not_found")
    );
}

#[test]
fn b2_closing_the_endpoint_wakes_a_parked_wait() {
    let host = Ep::new();
    let relay = Relay::meeting(host.issuer_pub());
    let opened = host.open(&relay.url(), Some(&with_host(""))).unwrap();
    let id = opened["meeting_id"].as_str().unwrap().to_owned();

    let (took, result) = parked_wait_woken_by(&host, &id, || {
        assert_eq!(host.close_endpoint(), TENDRIL_OK);
    });
    assert!(took < Duration::from_secs(5), "the wait slept for {took:?}");
    let (rc, code) = result.unwrap_err();
    assert_eq!(
        (rc, code.as_str()),
        (TENDRIL_ERR_PROTOCOL, "meeting_not_found")
    );
}
