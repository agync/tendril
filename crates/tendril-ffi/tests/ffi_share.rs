//! Revocable public and scoped share links through the C ABI (`ADR-0008`, `spec/share-v1.md`).

mod common;

use std::ffi::{CStr, CString, c_char};
use std::path::Path;
use std::ptr;

use serde_json::Value;
use tempfile::TempDir;
use tendril_core::crypto::b64url_decode;
use tendril_ffi::{
    TENDRIL_EOF, TENDRIL_ERR_INVALID_ARG, TENDRIL_ERR_NOT_FOUND, TENDRIL_ERR_PROTOCOL,
    TENDRIL_ERR_REFUSED, TENDRIL_OK, TendrilEndpoint, TendrilSession, tendril_endpoint_close,
    tendril_endpoint_export_roster_json, tendril_endpoint_free, tendril_endpoint_info_json,
    tendril_endpoint_issue_share_uri, tendril_endpoint_kick_share_device,
    tendril_endpoint_list_shares_json, tendril_endpoint_new, tendril_endpoint_serve_direct,
    tendril_endpoint_serve_relay, tendril_endpoint_withdraw_share, tendril_last_error,
    tendril_last_error_code, tendril_parse_share_uri_json, tendril_session_accept_v2,
    tendril_session_authorize, tendril_session_authorize_path, tendril_session_close,
    tendril_session_connect_share, tendril_session_free, tendril_session_grant,
    tendril_session_peer_id, tendril_session_poll_event, tendril_session_send_data,
    tendril_string_free,
};
use tendril_relay::{RelayConfig, RelayHandle, RelayServer};

const RELAY_HOST: &str = "127.0.0.1";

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

unsafe impl Sync for Ep {}

impl Ep {
    fn new() -> Self {
        let ep = unsafe { tendril_endpoint_new(ptr::null(), ptr::null()) };
        assert!(!ep.is_null(), "{}", last_err());
        Self(ep)
    }

    fn in_dir(dir: &Path, host_id: &str) -> Self {
        let dir_c = cs(dir.to_str().expect("utf8 dir"));
        let host_c = cs(host_id);
        let ep = unsafe { tendril_endpoint_new(dir_c.as_ptr(), host_c.as_ptr()) };
        assert!(!ep.is_null(), "{}", last_err());
        Self(ep)
    }

    fn info(&self) -> Value {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_info_json(self.0, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).expect("info json")
    }

    fn roster(&self) -> Value {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_export_roster_json(self.0, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        serde_json::from_str(&unsafe { take_cstr(out) }).expect("roster json")
    }

    fn serve_direct(&self) -> String {
        let addr = cs("127.0.0.1:0");
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_serve_direct(self.0, addr.as_ptr(), &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        unsafe { take_cstr(out) }
    }

    fn serve_relay(&self, url: &str, expected_host: &str) -> String {
        let url_c = cs(url);
        let host_c = cs(expected_host);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                tendril_endpoint_serve_relay(self.0, url_c.as_ptr(), host_c.as_ptr(), &raw mut out)
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        unsafe { take_cstr(out) }
    }

    fn issue_share(&self, options_json: &str) -> Result<Value, (i32, String)> {
        let opts = cs(options_json);
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_endpoint_issue_share_uri(self.0, opts.as_ptr(), &raw mut out) };
        if rc == TENDRIL_OK {
            Ok(serde_json::from_str(&unsafe { take_cstr(out) }).expect("issued share json"))
        } else {
            assert!(out.is_null());
            Err((rc, last_code()))
        }
    }

    fn list_shares_raw(&self) -> String {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_list_shares_json(self.0, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        unsafe { take_cstr(out) }
    }

    fn list_shares(&self) -> Value {
        serde_json::from_str(&self.list_shares_raw()).expect("shares json")
    }

    fn withdraw_share(&self, sid: &str) -> Result<(), (i32, String)> {
        let sid_c = cs(sid);
        let rc = unsafe { tendril_endpoint_withdraw_share(self.0, sid_c.as_ptr()) };
        if rc == TENDRIL_OK {
            Ok(())
        } else {
            Err((rc, last_code()))
        }
    }

    fn kick_share_device(&self, sid: &str, device_id: &str) -> Result<(), (i32, String)> {
        let sid_c = cs(sid);
        let dev_c = cs(device_id);
        let rc =
            unsafe { tendril_endpoint_kick_share_device(self.0, sid_c.as_ptr(), dev_c.as_ptr()) };
        if rc == TENDRIL_OK {
            Ok(())
        } else {
            Err((rc, last_code()))
        }
    }

    fn accept_v2(&self, timeout_ms: u64) -> Option<Sess> {
        let p = unsafe { tendril_session_accept_v2(self.0, timeout_ms) };
        if p.is_null() { None } else { Some(Sess(p)) }
    }

    fn connect_share(&self, uri: &str, options_json: Option<&str>) -> Result<Sess, String> {
        let uri_c = cs(uri);
        let opts_c = options_json.map(cs);
        let p = unsafe {
            tendril_session_connect_share(
                self.0,
                uri_c.as_ptr(),
                opts_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            )
        };
        if p.is_null() {
            Err(last_code())
        } else {
            Ok(Sess(p))
        }
    }

    fn close(&self) -> i32 {
        unsafe { tendril_endpoint_close(self.0) }
    }
}

impl Drop for Ep {
    fn drop(&mut self) {
        unsafe { tendril_endpoint_free(self.0) };
    }
}

struct Sess(*mut TendrilSession);

unsafe impl Send for Sess {}
unsafe impl Sync for Sess {}

impl Sess {
    fn peer_id(&self) -> String {
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_session_peer_id(self.0, &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        unsafe { take_cstr(out) }
    }

    fn send_data(&self, bytes: &[u8]) -> i32 {
        unsafe { tendril_session_send_data(self.0, bytes.as_ptr(), bytes.len()) }
    }

    fn poll_event(&self, timeout_ms: u64) -> (i32, Option<Value>) {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_session_poll_event(self.0, timeout_ms, &raw mut out) };
        if rc == TENDRIL_OK {
            let val = serde_json::from_str(&unsafe { take_cstr(out) }).expect("event json");
            (rc, Some(val))
        } else {
            (rc, None)
        }
    }

    fn authorize(&self, cap: &str) -> bool {
        let cap_c = cs(cap);
        let mut allowed = 0u8;
        assert_eq!(
            unsafe { tendril_session_authorize(self.0, cap_c.as_ptr(), &raw mut allowed) },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        allowed == 1
    }

    fn authorize_path(&self, action: &str, path: &str) -> bool {
        let act_c = cs(action);
        let path_c = cs(path);
        let mut allowed = 0u8;
        assert_eq!(
            unsafe {
                tendril_session_authorize_path(
                    self.0,
                    act_c.as_ptr(),
                    path_c.as_ptr(),
                    &raw mut allowed,
                )
            },
            TENDRIL_OK,
            "{}",
            last_err()
        );
        allowed == 1
    }

    fn close(&self, code: u16, reason: &str) -> i32 {
        let reason_c = cs(reason);
        unsafe { tendril_session_close(self.0, code, reason_c.as_ptr()) }
    }
}

impl Drop for Sess {
    fn drop(&mut self) {
        unsafe { tendril_session_free(self.0) };
    }
}

fn assert_share_connect_cut(res: Result<Sess, String>) {
    match res {
        Err(_) => {}
        Ok(sess) => {
            let (rc, ev) = sess.poll_event(5_000);
            if let Some(ev) = ev {
                assert_eq!(ev["event"], "closed", "expected closed event, got {ev}");
            } else {
                assert!(
                    rc == TENDRIL_EOF || rc < 0,
                    "expected immediate cutoff after rejected msg3, got rc={rc}"
                );
            }
        }
    }
}

fn parse_share_uri(uri: &str) -> Result<(String, Value), (i32, String)> {
    let uri_c = cs(uri);
    let mut out = ptr::null_mut();
    let rc = unsafe { tendril_parse_share_uri_json(uri_c.as_ptr(), &raw mut out) };
    if rc == TENDRIL_OK {
        let raw = unsafe { take_cstr(out) };
        let val = serde_json::from_str(&raw).expect("redacted uri json");
        Ok((raw, val))
    } else {
        assert!(out.is_null());
        Err((rc, last_code()))
    }
}

struct Relay {
    rt: tokio::runtime::Runtime,
    handle: Option<RelayHandle>,
}

impl Relay {
    fn start() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("relay runtime");
        let handle = rt.block_on(async {
            RelayServer::bind(RelayConfig {
                host: RELAY_HOST.to_owned(),
                ..RelayConfig::default()
            })
            .await
            .expect("bind relay")
            .spawn()
        });
        Self {
            rt,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        self.handle.as_ref().expect("relay handle").ws_url()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        drop(self.handle.take());
        let _ = &self.rt;
    }
}

#[test]
fn parse_share_uri_json_omits_sk_accepts_wrappers_and_rejects_invalid() {
    let host = Ep::new();
    let direct = host.serve_direct();
    let issued = host
        .issue_share(
            r#"{"caps":["fs.read:/pub/*"],"label":"public","ttl_secs":3600,"advertise_local":true}"#,
        )
        .expect("issue share");
    let uri = issued["uri"].as_str().expect("uri");
    let sk_param = uri
        .split('&')
        .find_map(|p| p.strip_prefix("sk="))
        .expect("sk in issued uri");

    for candidate in [
        uri.to_owned(),
        format!("#{uri}"),
        format!("https://share.example/open#{uri}"),
    ] {
        let (raw, parsed) = parse_share_uri(&candidate).expect("parse valid share uri");
        assert!(parsed.get("sk").is_none(), "sk must be omitted: {parsed}");
        assert!(!raw.contains(sk_param), "sk value leaked in raw json");
        assert_eq!(parsed["v"], 1);
        assert_eq!(parsed["sid"], issued["share_id"]);
        assert_eq!(parsed["aud"], "any");
        assert!(parsed["sub"].is_null());
        assert_eq!(parsed["ep"], serde_json::json!([direct]));
        assert_eq!(parsed["exp"], issued["expires_at"]);
        assert_eq!(parsed["rq"], issued["route_seq"]);
        assert_eq!(parsed["rs"].as_str().expect("rs").len(), 86);
    }

    // Unsigned URI (strip &rs=...) must fail with invalid_share_uri.
    let unsigned = uri.rsplit_once("&rs=").expect("rs suffix").0;
    let err = parse_share_uri(unsigned).unwrap_err();
    assert_eq!(err, (TENDRIL_ERR_INVALID_ARG, "invalid_share_uri".into()));

    // Wrapper leaking sk= before '#' must fail closed.
    let leaked_wrapper = format!("https://share.example/open?sk=leak#{uri}");
    let err = parse_share_uri(&leaked_wrapper).unwrap_err();
    assert_eq!(err, (TENDRIL_ERR_INVALID_ARG, "invalid_share_uri".into()));

    let err = parse_share_uri("not-a-share-uri").unwrap_err();
    assert_eq!(err, (TENDRIL_ERR_INVALID_ARG, "invalid_share_uri".into()));

    // Null pointer guards.
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_parse_share_uri_json(ptr::null(), &raw mut out) },
        TENDRIL_ERR_INVALID_ARG
    );
    assert!(out.is_null());
    let valid_c = cs(uri);
    assert_eq!(
        unsafe { tendril_parse_share_uri_json(valid_c.as_ptr(), ptr::null_mut()) },
        TENDRIL_ERR_INVALID_ARG
    );
}

#[test]
fn issue_list_withdraw_kick_error_mapping_and_secret_redaction() {
    let host = Ep::new();

    for bad_cap in [
        r#"{"caps":["pair.confirm"]}"#,
        r#"{"caps":["share.redeem"]}"#,
        r#"{"caps":["share.redeem:shr_0000000000000000"]}"#,
        r#"{"caps":["session.open"]}"#,
        r#"{"caps":["roster.read"]}"#,
        r#"{"caps":["group.admin"]}"#,
        r#"{"caps":[]}"#,
    ] {
        let err = host.issue_share(bad_cap).unwrap_err();
        assert_eq!(
            err,
            (
                TENDRIL_ERR_INVALID_ARG,
                "share_capability_disallowed".into()
            ),
            "bad_cap={bad_cap}"
        );
    }

    // Unknown field in options_json rejected by deny_unknown_fields.
    let err = host
        .issue_share(r#"{"caps":["chat.send"],"bogus":true}"#)
        .unwrap_err();
    assert_eq!(err.0, TENDRIL_ERR_INVALID_ARG);

    // Invalid audience and missing subject_b64 rejected with invalid_share_uri.
    assert_eq!(
        host.issue_share(r#"{"caps":["chat.send"],"audience":"device"}"#)
            .unwrap_err(),
        (TENDRIL_ERR_INVALID_ARG, "invalid_share_uri".into())
    );
    assert_eq!(
        host.issue_share(r#"{"caps":["chat.send"],"audience":"anchor"}"#)
            .unwrap_err(),
        (TENDRIL_ERR_INVALID_ARG, "invalid_share_uri".into())
    );

    // Valid issuance and redacted listing.
    let issued = host
        .issue_share(r#"{"caps":["chat.send"],"label":"support","ttl_secs":null}"#)
        .expect("issue permanent share");
    let sid = issued["share_id"].as_str().expect("share_id").to_owned();
    assert!(sid.starts_with("shr_"));
    assert_eq!(issued["audience"], "any");
    assert!(issued["expires_at"].is_null());

    let list_raw = host.list_shares_raw();
    assert!(!list_raw.contains("\"sk\""));
    assert!(!list_raw.contains("transport_seed"));
    let shares: Value = serde_json::from_str(&list_raw).expect("list json");
    let arr = shares.as_array().expect("shares array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["share_id"], sid);
    assert_eq!(arr[0]["label"], "support");
    assert_eq!(arr[0]["audience"], "any");
    assert_eq!(arr[0]["caps"], serde_json::json!(["chat.send"]));
    assert_eq!(arr[0]["p2p_mode"], "none");
    assert_eq!(arr[0]["claimed_devices"], serde_json::json!([]));

    // Unknown share id returns TENDRIL_ERR_NOT_FOUND + share_not_found.
    assert_eq!(
        host.withdraw_share("shr_0000000000000000").unwrap_err(),
        (TENDRIL_ERR_NOT_FOUND, "share_not_found".into())
    );
    assert_eq!(
        host.kick_share_device("shr_0000000000000000", "dev-1")
            .unwrap_err(),
        (TENDRIL_ERR_NOT_FOUND, "share_not_found".into())
    );
    assert_eq!(
        host.kick_share_device(&sid, "dev-missing").unwrap_err(),
        (TENDRIL_ERR_NOT_FOUND, "peer_not_found".into())
    );

    // Withdraw succeeds and removes the share.
    host.withdraw_share(&sid).expect("withdraw share");
    assert_eq!(host.list_shares(), serde_json::json!([]));
    assert_eq!(
        host.withdraw_share(&sid).unwrap_err(),
        (TENDRIL_ERR_NOT_FOUND, "share_not_found".into())
    );
}

#[test]
fn any_share_loopback_exchange_authorize_and_withdrawal_cutoff() {
    let host = Ep::new();
    let guest = Ep::new();
    let _direct = host.serve_direct();

    let issued = host
        .issue_share(
            r#"{"caps":["fs.read:/pub/*"],"label":"pub-files","ttl_secs":3600,"advertise_local":true}"#,
        )
        .expect("issue any share");
    let sid = issued["share_id"].as_str().expect("sid").to_owned();
    let wrapped_uri = format!(
        "https://share.example/view#{}",
        issued["uri"].as_str().unwrap()
    );

    let (host_sess, guest_sess) = common::while_blocked(
        || host.close(),
        || host.accept_v2(10_000).expect("host accept share"),
        || {
            guest
                .connect_share(&wrapped_uri, None)
                .expect("guest connect share")
        },
    );

    // Default `any` share uses an ephemeral identity and leaves guest's roster untouched.
    assert_ne!(
        host_sess.peer_id(),
        guest.info()["device_id"].as_str().unwrap()
    );
    assert!(
        guest.roster()["entries"]
            .as_object()
            .expect("entries object")
            .is_empty(),
        "connect_share must never mutate caller roster"
    );

    // Capability checks evaluate against the share's capabilities.
    assert!(host_sess.authorize("fs.read:/pub/doc.txt"));
    assert!(!host_sess.authorize("fs.write:/pub/doc.txt"));
    assert!(host_sess.authorize_path("fs.read", "/pub/doc.txt"));
    assert!(!host_sess.authorize_path("fs.read", "/etc/passwd"));

    // Dynamic grant delivery is forbidden on share sessions.
    let caps_c = cs(r#"["fs.write:/pub/*"]"#);
    let mut grant_out = ptr::null_mut();
    let grant_rc =
        unsafe { tendril_session_grant(host_sess.0, caps_c.as_ptr(), 60, &raw mut grant_out) };
    assert_eq!(grant_rc, TENDRIL_ERR_PROTOCOL);
    assert_eq!(last_code(), "protocol_violation");
    assert!(grant_out.is_null());

    // Bidirectional encrypted app data exchange.
    assert_eq!(guest_sess.send_data(b"hello-from-guest"), TENDRIL_OK);
    let (rc, ev) = host_sess.poll_event(5_000);
    assert_eq!(rc, TENDRIL_OK, "{}", last_err());
    let ev = ev.expect("host data event");
    assert_eq!(ev["event"], "data");
    assert_eq!(
        b64url_decode(ev["data_b64"].as_str().unwrap()).unwrap(),
        b"hello-from-guest"
    );

    assert_eq!(host_sess.send_data(b"hello-from-host"), TENDRIL_OK);
    let (rc, ev) = guest_sess.poll_event(5_000);
    assert_eq!(rc, TENDRIL_OK, "{}", last_err());
    let ev = ev.expect("guest data event");
    assert_eq!(ev["event"], "data");
    assert_eq!(
        b64url_decode(ev["data_b64"].as_str().unwrap()).unwrap(),
        b"hello-from-host"
    );

    // Withdraw the share while the session is open: authorization denies and sends cut with 1008.
    host.withdraw_share(&sid).expect("withdraw live share");
    assert!(!host_sess.authorize("fs.read:/pub/doc.txt"));
    assert_eq!(
        host_sess.send_data(b"after-withdraw"),
        TENDRIL_ERR_NOT_FOUND
    );
    assert_eq!(last_code(), "share_not_found");
    let (g_rc, g_ev) = guest_sess.poll_event(5_000);
    if let Some(ev) = g_ev {
        assert_eq!(ev["event"], "closed");
        assert_eq!(ev["code"], 1008);
    } else {
        assert!(g_rc == TENDRIL_EOF || g_rc < 0, "unexpected rc={g_rc}");
    }
    drop(host_sess);
    drop(guest_sess);

    // Subsequent dial with the withdrawn URI must fail.
    let (host_re_accept, guest_re_connect) = common::while_blocked(
        || host.close(),
        || host.accept_v2(3_000),
        || guest.connect_share(&wrapped_uri, None),
    );
    assert!(host_re_accept.is_none());
    assert!(guest_re_connect.is_err());
}

#[test]
fn claim_share_records_device_kicks_active_session_and_blocks_reclaim() {
    let host_dir = TempDir::new().expect("host tempdir");
    let host = Ep::in_dir(host_dir.path(), "claim-host");
    let visitor1 = Ep::new();
    let visitor2 = Ep::new();
    let _direct = host.serve_direct();

    let issued = host
        .issue_share(
            r#"{"caps":["chat.send"],"label":"single-seat","audience":"claim","max_devices":1,"advertise_local":true}"#,
        )
        .expect("issue claim share");
    let sid = issued["share_id"].as_str().expect("sid").to_owned();
    let uri = issued["uri"].as_str().expect("uri").to_owned();

    let (host_sess, guest_sess) = common::while_blocked(
        || host.close(),
        || host.accept_v2(10_000).expect("host accept claim"),
        || {
            visitor1
                .connect_share(&uri, Some(r#"{"name":"tablet"}"#))
                .expect("visitor1 connect claim")
        },
    );

    // Default `claim` share uses visitor1's persistent identity.
    let v1_id = visitor1.info()["device_id"].as_str().unwrap().to_owned();
    assert_eq!(host_sess.peer_id(), v1_id);
    assert!(
        visitor1.roster()["entries"]
            .as_object()
            .expect("entries")
            .is_empty()
    );

    // Claimed device appears in list_shares with name and kicked == false.
    let listed = host.list_shares();
    let claimed = listed[0]["claimed_devices"].as_array().expect("claimed");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0]["device_id"], v1_id);
    assert_eq!(claimed[0]["name"], "tablet");
    assert_eq!(claimed[0]["kicked"], false);

    // Kick visitor1: marks kicked == true and cuts the live session with ShareDeviceKicked.
    host.kick_share_device(&sid, &v1_id).expect("kick visitor1");
    let listed_after = host.list_shares();
    assert_eq!(listed_after[0]["claimed_devices"][0]["kicked"], true);

    assert_eq!(host_sess.send_data(b"after-kick"), TENDRIL_ERR_REFUSED);
    assert_eq!(last_code(), "share_device_kicked");
    let (g_rc, g_ev) = guest_sess.poll_event(5_000);
    if let Some(ev) = g_ev {
        assert_eq!(ev["event"], "closed");
        assert_eq!(ev["code"], 1008);
    } else {
        assert!(g_rc == TENDRIL_EOF || g_rc < 0, "unexpected rc={g_rc}");
    }
    drop(host_sess);
    drop(guest_sess);

    // Visitor 1 reconnect must fail or be cut immediately on msg3 (kicked).
    let (h_re, v1_re) = common::while_blocked(
        || host.close(),
        || host.accept_v2(3_000),
        || visitor1.connect_share(&uri, None),
    );
    assert!(h_re.is_none());
    assert_share_connect_cut(v1_re);

    // Visitor 2 must also fail or be cut immediately on msg3 (kicked slot stays counted against max_devices = 1).
    let (h_v2, v2_conn) = common::while_blocked(
        || host.close(),
        || host.accept_v2(3_000),
        || visitor2.connect_share(&uri, None),
    );
    assert!(h_v2.is_none());
    assert_share_connect_cut(v2_conn);
}

#[test]
fn relay_share_persists_and_rehydrates_on_endpoint_restart() {
    let relay = Relay::start();
    let host_dir = TempDir::new().expect("host tempdir");
    let guest = Ep::new();

    let (sid, uri) = {
        let host = Ep::in_dir(host_dir.path(), "relay-host");
        let _relay_ep = host.serve_relay(&relay.url(), RELAY_HOST);
        let issued = host
            .issue_share(r#"{"caps":["chat.send"],"label":"relay-share"}"#)
            .expect("issue relay share");
        let uri = issued["uri"].as_str().expect("uri").to_owned();
        let sid = issued["share_id"].as_str().expect("sid").to_owned();
        let (_, parsed) = parse_share_uri(&uri).expect("parse relay share uri");
        assert_ne!(
            parsed["rp"].as_str().expect("rp"),
            host.info()["relay_pub"].as_str().expect("host relay_pub"),
            "share relay mailbox pub must be isolated from host identity"
        );
        assert_eq!(host.close(), TENDRIL_OK);
        (sid, uri)
    };

    // Reopen the host from disk and call serve_relay: stored share rehydrates automatically.
    let host2 = Ep::in_dir(host_dir.path(), "relay-host");
    let _relay_ep2 = host2.serve_relay(&relay.url(), RELAY_HOST);

    let (host_sess, guest_sess) = common::while_blocked(
        || host2.close(),
        || host2.accept_v2(10_000).expect("host accept over relay"),
        || {
            guest
                .connect_share(&uri, None)
                .expect("guest connect over relay")
        },
    );

    assert_eq!(guest_sess.send_data(b"via-rehydrated-relay"), TENDRIL_OK);
    let (rc, ev) = host_sess.poll_event(5_000);
    assert_eq!(rc, TENDRIL_OK, "{}", last_err());
    let ev = ev.expect("relay data event");
    assert_eq!(
        b64url_decode(ev["data_b64"].as_str().unwrap()).unwrap(),
        b"via-rehydrated-relay"
    );
    let _ = guest_sess.close(1000, "done");
    drop(host_sess);
    drop(guest_sess);

    host2.withdraw_share(&sid).expect("withdraw relay share");
    assert_eq!(host2.close(), TENDRIL_OK);
}
