//! Pairing through the C ABI: stable failure codes, an accept call that outlives bad
//! attempts, and repeat confirm of a pinned host.

use std::ffi::{CStr, CString, c_char};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::ptr;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;
use tendril_core::crypto::b64url_decode;
use tendril_ffi::{
    TENDRIL_ERR_CLOSED, TENDRIL_ERR_INTERNAL, TENDRIL_ERR_INVALID_ARG, TENDRIL_ERR_PROTOCOL,
    TENDRIL_OK, TENDRIL_WOULD_BLOCK, TendrilEndpoint, tendril_endpoint_add_trust_anchor,
    tendril_endpoint_close, tendril_endpoint_confirm_peer, tendril_endpoint_enroll_initiate,
    tendril_endpoint_export_roster_json, tendril_endpoint_free, tendril_endpoint_info_json,
    tendril_endpoint_issue_code, tendril_endpoint_issue_pairing_uri,
    tendril_endpoint_mint_enrollment_token, tendril_endpoint_new, tendril_endpoint_pair_accept,
    tendril_endpoint_pair_initiate, tendril_endpoint_pair_uri, tendril_endpoint_pair_v2_accept,
    tendril_endpoint_pair_v2_initiate, tendril_endpoint_pair_v2_uri,
    tendril_endpoint_revoke_trust_anchor, tendril_endpoint_serve_direct, tendril_last_error,
    tendril_last_error_code, tendril_string_free,
};

fn cs(s: &str) -> CString {
    CString::new(s).expect("no interior NUL")
}

fn take(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null());
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("utf8")
        .to_owned();
    unsafe { tendril_string_free(ptr) };
    s
}

fn thread_text(read: unsafe extern "C" fn(*mut c_char, usize) -> i32) -> String {
    let mut buf = [0 as c_char; 512];
    unsafe { read(buf.as_mut_ptr(), buf.len()) };
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .expect("utf8")
        .to_owned()
}

fn last_error() -> String {
    thread_text(tendril_last_error)
}

fn last_code() -> String {
    thread_text(tendril_last_error_code)
}

struct Ep(*mut TendrilEndpoint);

impl Drop for Ep {
    fn drop(&mut self) {
        unsafe { tendril_endpoint_free(self.0) };
    }
}

fn endpoint(dir: &TempDir, name: &str) -> Ep {
    let path = cs(dir.path().to_str().expect("path"));
    let name = cs(name);
    let ep = Ep(unsafe { tendril_endpoint_new(path.as_ptr(), name.as_ptr()) });
    assert!(!ep.0.is_null(), "{}", last_error());
    ep
}

fn json(rc: i32, out: *mut c_char) -> Value {
    assert_eq!(rc, TENDRIL_OK, "{} ({})", last_error(), last_code());
    serde_json::from_str(&take(out)).expect("json")
}

struct Host {
    ep: Ep,
    addr: String,
    dir: TempDir,
}

fn host(name: &str) -> Host {
    let dir = TempDir::new().expect("dir");
    let ep = endpoint(&dir, name);
    let bind = cs("127.0.0.1:0");
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { tendril_endpoint_serve_direct(ep.0, bind.as_ptr(), &raw mut out) },
        TENDRIL_OK,
        "{}",
        last_error()
    );
    Host {
        ep,
        addr: take(out),
        dir,
    }
}

impl Host {
    fn code(&self) -> String {
        let kind = cs("remote");
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { tendril_endpoint_issue_code(self.ep.0, kind.as_ptr(), &raw mut out) },
            TENDRIL_OK,
            "{}",
            last_error()
        );
        take(out)
    }

    fn uri(&self) -> String {
        let mut out = ptr::null_mut();
        let rc =
            unsafe { tendril_endpoint_issue_pairing_uri(self.ep.0, ptr::null(), &raw mut out) };
        json(rc, out)["uri"].as_str().expect("uri").to_owned()
    }

    fn socket(&self) -> &str {
        self.addr.strip_prefix("direct:").unwrap_or(&self.addr)
    }

    /// Runs one accept call on its own thread.
    fn accept(&self, v2: bool, timeout_ms: u64) -> Accepting<'_> {
        let ep = self.ep.0 as usize;
        let thread = thread::spawn(move || {
            let ep = ep as *mut TendrilEndpoint;
            let started = Instant::now();
            let mut out = ptr::null_mut();
            let rc = unsafe {
                if v2 {
                    tendril_endpoint_pair_v2_accept(ep, timeout_ms, &raw mut out)
                } else {
                    tendril_endpoint_pair_accept(ep, timeout_ms, &raw mut out)
                }
            };
            Accepted {
                rc,
                code: last_code(),
                error: last_error(),
                value: (rc == TENDRIL_OK).then(|| json(rc, out)),
                took: started.elapsed(),
            }
        });
        Accepting {
            host: self,
            thread: Some(thread),
        }
    }
}

/// One accept call on its own thread. The borrow keeps the host alive until the call is joined,
/// and dropping this first, as a failing test does, closes the endpoint so it returns at once.
struct Accepting<'a> {
    host: &'a Host,
    thread: Option<JoinHandle<Accepted>>,
}

impl Accepting<'_> {
    fn join(mut self) -> thread::Result<Accepted> {
        self.thread.take().expect("accept thread").join()
    }
}

impl Drop for Accepting<'_> {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            unsafe { tendril_endpoint_close(self.host.ep.0) };
            let _ = thread.join();
        }
    }
}

#[derive(Debug)]
struct Accepted {
    rc: i32,
    code: String,
    error: String,
    value: Option<Value>,
    took: Duration,
}

struct Attempt {
    rc: i32,
    code: String,
    value: Option<Value>,
}

fn initiate(client: &Ep, addr: &str, code: &str, v2: bool) -> Attempt {
    let addr = cs(addr);
    let code = cs(code);
    let mut out = ptr::null_mut();
    let rc = unsafe {
        if v2 {
            tendril_endpoint_pair_v2_initiate(
                client.0,
                addr.as_ptr(),
                ptr::null(),
                code.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                &raw mut out,
            )
        } else {
            tendril_endpoint_pair_initiate(
                client.0,
                addr.as_ptr(),
                ptr::null(),
                code.as_ptr(),
                ptr::null(),
                ptr::null(),
                &raw mut out,
            )
        }
    };
    Attempt {
        rc,
        code: last_code(),
        value: (rc == TENDRIL_OK).then(|| json(rc, out)),
    }
}

fn confirm(ep: &Ep, peer: &str, sas: Option<&str>) -> (i32, String) {
    let peer = cs(peer);
    let sas = sas.map(cs);
    let rc = unsafe {
        tendril_endpoint_confirm_peer(
            ep.0,
            peer.as_ptr(),
            sas.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        )
    };
    (rc, last_code())
}

fn entry(ep: &Ep, peer: &str) -> Value {
    let mut out = ptr::null_mut();
    let rc = unsafe { tendril_endpoint_export_roster_json(ep.0, &raw mut out) };
    let roster = json(rc, out);
    let in_entries = roster["entries"].get(peer).cloned();
    in_entries.unwrap_or_else(|| {
        roster["pending_hosts"]
            .as_array()
            .and_then(|claims| claims.iter().find(|c| c["device_id"] == peer).cloned())
            .unwrap_or_else(|| panic!("no entry {peer}: {roster}"))
    })
}

fn wrong_code(good: &str) -> String {
    let other = if good == "TND-AAAA-AAAA-AAAA" {
        "TND-BBBB-BBBB-BBBB"
    } else {
        "TND-AAAA-AAAA-AAAA"
    };
    other.to_owned()
}

/// Every pinned completion path reachable through the C ABI.
#[derive(Debug, Clone, Copy)]
enum Pinned {
    UriV1,
    UriV2,
    JsonV2,
}

fn pair_pinned(host: &Host, client: &Ep, how: Pinned) -> Value {
    let v2 = !matches!(how, Pinned::UriV1);
    let accept = host.accept(v2, 10_000);
    let mut out = ptr::null_mut();
    let res = match how {
        Pinned::UriV1 | Pinned::UriV2 => {
            let uri = cs(&host.uri());
            let rc = unsafe {
                if v2 {
                    tendril_endpoint_pair_v2_uri(
                        client.0,
                        uri.as_ptr(),
                        ptr::null(),
                        ptr::null(),
                        ptr::null(),
                        &raw mut out,
                    )
                } else {
                    tendril_endpoint_pair_uri(
                        client.0,
                        uri.as_ptr(),
                        ptr::null(),
                        ptr::null(),
                        ptr::null(),
                        &raw mut out,
                    )
                }
            };
            json(rc, out)
        }
        Pinned::JsonV2 => {
            let info_rc = unsafe { tendril_endpoint_info_json(host.ep.0, &raw mut out) };
            let info = json(info_rc, out);
            let pin = cs(&serde_json::json!({
                "host_id": info["host_id"],
                "static_pub_b64": info["static_pub"],
                "signing_pin_b64": info["signing_pub"],
                "rotation_seq": 0,
                "min_wire_version": 2
            })
            .to_string());
            let addr = cs(&host.addr);
            let code = cs(&host.code());
            let mut out = ptr::null_mut();
            let rc = unsafe {
                tendril_endpoint_pair_v2_initiate(
                    client.0,
                    addr.as_ptr(),
                    ptr::null(),
                    code.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    pin.as_ptr(),
                    &raw mut out,
                )
            };
            json(rc, out)
        }
    };
    let accepted = accept.join().expect("accept thread");
    assert_eq!(accepted.rc, TENDRIL_OK, "{accepted:?}");
    assert_eq!(res["host_confirmed"], true, "{res}");
    res
}

#[test]
fn repeat_confirm_of_a_pinned_host_takes_the_pairing_sas() {
    for how in [Pinned::UriV1, Pinned::UriV2, Pinned::JsonV2] {
        let host = host("pinned-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "pinned-client");
        let res = pair_pinned(&host, &client, how);
        let id = res["host_id"].as_str().expect("host_id");
        let sas = res["sas"].as_str().expect("sas");

        let check = |client: &Ep, label: &str| {
            assert_eq!(
                confirm(client, id, Some(sas)),
                (TENDRIL_OK, String::new()),
                "{how:?} {label}"
            );
            assert_eq!(
                confirm(client, id, Some("0000 0000 0000 0000")),
                (TENDRIL_ERR_PROTOCOL, "pairing_sas_mismatch".to_owned()),
                "{how:?} {label}"
            );
            assert_eq!(
                confirm(client, id, None),
                (TENDRIL_OK, String::new()),
                "{how:?} {label}"
            );
            assert_eq!(entry(client, id)["state"], "active", "{how:?} {label}");
        };
        check(&client, "live");
        drop(client);
        check(&endpoint(&client_dir, "pinned-client"), "reopened");
    }
}

#[test]
fn a_pending_entry_reports_why_the_sas_was_refused() {
    let host = host("sas-host");
    let client_dir = TempDir::new().expect("dir");
    let client = endpoint(&client_dir, "sas-client");
    let accept = host.accept(false, 10_000);
    let code = host.code();
    let res = initiate(&client, &host.addr, &code, false)
        .value
        .expect("paired");
    let accepted = accept.join().expect("accept thread");
    let device = accepted.value.expect("accepted")["device_id"]
        .as_str()
        .expect("device_id")
        .to_owned();
    let host_id = res["host_id"].as_str().expect("host_id");

    for (ep, peer) in [(&host.ep, device.as_str()), (&client, host_id)] {
        assert_eq!(
            confirm(ep, peer, Some("0000 0000 0000 0000")),
            (TENDRIL_ERR_PROTOCOL, "pairing_sas_mismatch".to_owned())
        );
        assert_eq!(
            confirm(ep, peer, None),
            (TENDRIL_ERR_PROTOCOL, "pairing_sas_required".to_owned())
        );
        assert_eq!(entry(ep, peer)["state"], "pending");
    }
    assert_eq!(
        confirm(&client, "nobody", Some("x")),
        (TENDRIL_ERR_PROTOCOL, "peer_not_found".to_owned())
    );
}

#[test]
fn one_accept_call_survives_a_wrong_code() {
    for v2 in [false, true] {
        let host = host("retry-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "retry-client");
        let code = host.code();
        let accept = host.accept(v2, 15_000);

        let wrong = initiate(&client, &host.addr, &wrong_code(&code), v2);
        assert_eq!(wrong.rc, TENDRIL_ERR_PROTOCOL);
        assert_eq!(wrong.code, "pairing_auth_failed", "v2={v2}");
        let good = initiate(&client, &host.addr, &code, v2);
        assert_eq!(good.rc, TENDRIL_OK, "v2={v2}: {}", good.code);

        let accepted = accept.join().expect("accept thread");
        assert_eq!(accepted.rc, TENDRIL_OK, "v2={v2}: {accepted:?}");
        assert_eq!(
            accepted.value.expect("accepted")["sas"],
            good.value.expect("paired")["sas"]
        );
    }
}

#[test]
fn an_accept_call_reads_the_enrollment_policy_for_each_attempt() {
    let host = host("policy-host");
    let client_dir = TempDir::new().expect("dir");
    let client = endpoint(&client_dir, "policy-client");
    let info = |ep: &Ep| {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_endpoint_info_json(ep.0, &raw mut out) };
        json(rc, out)
    };
    let code = host.code();
    let accept = host.accept(false, 15_000);
    // An answered attempt shows that the call is waiting, with enrollment still off.
    let wrong = initiate(&client, &host.addr, &wrong_code(&code), false);
    assert_eq!(wrong.code, "pairing_auth_failed");

    let host_info = info(&host.ep);
    let host_id = cs(host_info["host_id"].as_str().expect("host id"));
    let subject = cs(info(&client)["device_id"].as_str().expect("device id"));
    let mut out = ptr::null_mut();
    let rc = unsafe {
        tendril_endpoint_mint_enrollment_token(
            host.ep.0,
            host_id.as_ptr(),
            subject.as_ptr(),
            900,
            &raw mut out,
        )
    };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    let token = cs(&take(out));

    let static_pub = b64url_decode(host_info["static_pub"].as_str().expect("static")).expect("b64");
    let signing_pub =
        b64url_decode(host_info["signing_pub"].as_str().expect("signing")).expect("b64");
    let (addr, name, kind) = (cs(&host.addr), cs("worker"), cs("machine"));
    let mut out = ptr::null_mut();
    let rc = unsafe {
        tendril_endpoint_enroll_initiate(
            client.0,
            addr.as_ptr(),
            ptr::null(),
            host_id.as_ptr(),
            static_pub.as_ptr(),
            signing_pub.as_ptr(),
            signing_pub.len(),
            0,
            token.as_ptr(),
            name.as_ptr(),
            kind.as_ptr(),
            &raw mut out,
        )
    };
    assert_eq!(json(rc, out)["status"], "active");

    let accepted = accept.join().expect("accept thread");
    assert_eq!(accepted.value.expect("accepted")["status"], "active");
}

fn info(ep: &Ep) -> Value {
    let mut out = ptr::null_mut();
    let rc = unsafe { tendril_endpoint_info_json(ep.0, &raw mut out) };
    json(rc, out)
}

/// Spends the code's five guesses: each is refused and the call is still answering.
fn guess_wrong(host: &Host, client: &Ep, code: &str, times: usize) {
    for _ in 0..times {
        let wrong = initiate(client, &host.addr, &wrong_code(code), false);
        assert_eq!(wrong.code, "pairing_auth_failed");
    }
}

#[test]
fn burned_codes_end_a_call_once_enrollment_is_turned_off() {
    let host = host("off-host");
    let anchor_dir = TempDir::new().expect("dir");
    let anchor = endpoint(&anchor_dir, "off-anchor");
    let client_dir = TempDir::new().expect("dir");
    let client = endpoint(&client_dir, "off-client");
    let anchor_info = info(&anchor);
    let anchor_id = cs(anchor_info["host_id"].as_str().expect("anchor id"));
    let anchor_pub =
        b64url_decode(anchor_info["signing_pub"].as_str().expect("signing")).expect("b64");
    let rc = unsafe {
        tendril_endpoint_add_trust_anchor(
            host.ep.0,
            anchor_id.as_ptr(),
            anchor_pub.as_ptr(),
            anchor_pub.len(),
        )
    };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());

    let code = host.code();
    let accept = host.accept(false, 20_000);
    guess_wrong(&host, &client, &code, 1);
    let rc = unsafe { tendril_endpoint_revoke_trust_anchor(host.ep.0, anchor_id.as_ptr()) };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    guess_wrong(&host, &client, &code, 4);

    let accepted = accept.join().expect("accept thread");
    assert_eq!(accepted.code, "pairing_code_burned", "{accepted:?}");
    assert!(accepted.took < Duration::from_secs(15), "{accepted:?}");
}

#[test]
fn burned_codes_keep_a_call_once_enrollment_is_turned_on() {
    let host = host("on-host");
    let client_dir = TempDir::new().expect("dir");
    let client = endpoint(&client_dir, "on-client");
    let code = host.code();
    let accept = host.accept(false, 12_000);
    guess_wrong(&host, &client, &code, 1);
    // Minting a token turns enrollment on.
    let host_id = cs(info(&host.ep)["host_id"].as_str().expect("host id"));
    let mut out = ptr::null_mut();
    let rc = unsafe {
        tendril_endpoint_mint_enrollment_token(
            host.ep.0,
            host_id.as_ptr(),
            ptr::null(),
            900,
            &raw mut out,
        )
    };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    take(out);
    guess_wrong(&host, &client, &code, 4);

    let accepted = accept.join().expect("accept thread");
    assert_eq!(accepted.rc, TENDRIL_WOULD_BLOCK, "{accepted:?}");
}

#[test]
fn codes_burned_over_wire_v1_do_not_end_a_wire_v2_call() {
    let host = host("both-host");
    let client_dir = TempDir::new().expect("dir");
    let client = endpoint(&client_dir, "both-client");
    let code = host.code();
    let second = host.accept(true, 30_000);
    // An answered attempt shows that the Wire v2 call is waiting before any code is burned.
    let early = initiate(&client, &host.addr, &wrong_code(&code), true);
    assert_eq!(early.code, "pairing_auth_failed");
    let first = host.accept(false, 20_000);
    guess_wrong(&host, &client, &code, 5);
    let burned = first.join().expect("accept thread");
    assert_eq!(burned.code, "pairing_code_burned", "{burned:?}");

    let late = initiate(&client, &host.addr, &wrong_code(&code), true);
    assert_eq!(late.code, "pairing_auth_failed");
    // Time for that call to look at the codes before there is a live one again.
    thread::sleep(Duration::from_millis(500));
    let paired = initiate(&client, &host.addr, &host.code(), true);
    assert_eq!(paired.rc, TENDRIL_OK, "{}", paired.code);
    let accepted = second.join().expect("accept thread");
    assert_eq!(accepted.rc, TENDRIL_OK, "{accepted:?}");
}

/// The state directory turns read-only, so the store fails on write and not on read.
#[cfg(unix)]
#[test]
fn a_store_that_cannot_write_ends_an_accept_call_as_storage() {
    use std::os::unix::fs::PermissionsExt;

    for v2 in [false, true] {
        let host = host("readonly-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "readonly-client");
        let code = host.code();
        let accept = host.accept(v2, 30_000);
        let wrong = initiate(&client, &host.addr, &wrong_code(&code), v2);
        assert_eq!(wrong.code, "pairing_auth_failed");
        let mode = |bits| {
            std::fs::set_permissions(host.dir.path(), std::fs::Permissions::from_mode(bits))
                .expect("mode");
        };
        mode(0o500);
        // A privileged user writes anyway, and there is nothing to see.
        if std::fs::write(host.dir.path().join("probe"), b"").is_ok() {
            mode(0o700);
            return;
        }
        let _ = initiate(&client, &host.addr, &code, v2);
        let accepted = accept.join().expect("accept thread");
        mode(0o700);

        assert_eq!(accepted.rc, TENDRIL_ERR_INTERNAL, "v2={v2}: {accepted:?}");
        assert_eq!(accepted.code, "storage", "v2={v2}: {accepted:?}");

        // The claim was accepted before it failed to be stored: the code is spent.
        let accept = host.accept(v2, 3_000);
        let again = initiate(&client, &host.addr, &code, v2);
        assert_eq!(again.code, "pairing_auth_failed", "v2={v2}");
        let _ = accept.join().expect("accept thread");
    }
}

#[test]
fn a_storage_failure_ends_an_accept_call_at_once() {
    for v2 in [false, true] {
        let host = host("broken-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "broken-client");
        let code = host.code();
        let accept = host.accept(v2, 30_000);
        std::fs::write(host.dir.path().join("roster.json"), "not a roster").expect("write");
        let _ = initiate(&client, &host.addr, &code, v2);

        let accepted = accept.join().expect("accept thread");
        assert_eq!(accepted.rc, TENDRIL_ERR_INTERNAL, "v2={v2}: {accepted:?}");
        assert_eq!(accepted.code, "storage", "v2={v2}: {accepted:?}");
        assert!(accepted.took < Duration::from_secs(20), "{accepted:?}");
    }
}

#[test]
fn closing_the_endpoint_ends_an_accept_call_at_once() {
    for v2 in [false, true] {
        let host = host("closing-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "closing-client");
        let code = host.code();
        let accept = host.accept(v2, 30_000);
        // An answered attempt shows that the call is waiting.
        let wrong = initiate(&client, &host.addr, &wrong_code(&code), v2);
        assert_eq!(wrong.code, "pairing_auth_failed");
        assert_eq!(unsafe { tendril_endpoint_close(host.ep.0) }, TENDRIL_OK);

        let accepted = accept.join().expect("accept thread");
        assert_eq!(accepted.rc, TENDRIL_ERR_CLOSED, "v2={v2}: {accepted:?}");
        assert!(accepted.took < Duration::from_secs(20), "{accepted:?}");
    }
}

#[test]
fn the_uri_code_option_takes_a_code_as_typed() {
    for v2 in [false, true] {
        let host = host("typed-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "typed-client");
        let uri = host.uri();
        let code = uri
            .split(['?', '&'])
            .find_map(|p| p.strip_prefix("code="))
            .expect("code");
        let typed = code.to_ascii_lowercase().replace('-', "");
        let accept = host.accept(v2, 20_000);
        let (uri, options) = (
            cs(&uri),
            cs(&serde_json::json!({ "code": typed }).to_string()),
        );
        let mut out = ptr::null_mut();
        let rc = unsafe {
            let call = if v2 {
                tendril_endpoint_pair_v2_uri
            } else {
                tendril_endpoint_pair_uri
            };
            call(
                client.0,
                uri.as_ptr(),
                ptr::null(),
                ptr::null(),
                options.as_ptr(),
                &raw mut out,
            )
        };
        let paired = json(rc, out);
        // The routes of the URI are saved: the code still matches the signed one.
        assert!(paired["routes_reason"].is_null(), "v2={v2}: {paired}");
        assert_eq!(accept.join().expect("accept thread").rc, TENDRIL_OK);
    }
}

#[test]
fn one_accept_call_survives_garbage_connections() {
    for v2 in [false, true] {
        let host = host("garbage-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "garbage-client");
        let code = host.code();
        let accept = host.accept(v2, 15_000);

        // A foreign request, then a pair preamble followed by junk and a hang-up.
        let mut stray = TcpStream::connect(host.socket()).expect("connect");
        stray.write_all(b"GET / HTTP/1.1\r\n\r\n").expect("write");
        drop(stray);
        let mut junk = TcpStream::connect(host.socket()).expect("connect");
        let preamble: &[u8] = if v2 {
            b"TND\x02\x02\x01"
        } else {
            b"TND\x01\x02\x00"
        };
        junk.write_all(preamble).expect("write");
        junk.write_all(b"GET / HTTP/1.1\r\n\r\n").expect("write");
        junk.shutdown(std::net::Shutdown::Write).expect("shutdown");
        let mut drain = Vec::new();
        junk.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let _ = junk.read_to_end(&mut drain);

        let good = initiate(&client, &host.addr, &code, v2);
        assert_eq!(good.rc, TENDRIL_OK, "v2={v2}: {}", good.code);
        let accepted = accept.join().expect("accept thread");
        assert_eq!(accepted.rc, TENDRIL_OK, "v2={v2}: {accepted:?}");
    }
}

#[test]
fn five_wrong_codes_burn_and_end_the_accept_call() {
    let host = host("burn-host");
    let client_dir = TempDir::new().expect("dir");
    let client = endpoint(&client_dir, "burn-client");
    let code = host.code();
    let accept = host.accept(false, 30_000);

    for attempt in 1..=5 {
        let wrong = initiate(&client, &host.addr, &wrong_code(&code), false);
        assert_eq!(wrong.code, "pairing_auth_failed", "attempt {attempt}");
    }
    let accepted = accept.join().expect("accept thread");
    assert_eq!(accepted.rc, TENDRIL_ERR_PROTOCOL, "{}", accepted.error);
    assert_eq!(accepted.code, "pairing_code_burned", "{accepted:?}");
    assert!(accepted.took < Duration::from_secs(25), "{accepted:?}");

    // The budget is the same as before: the right code is dead.
    let accept = host.accept(false, 1_000);
    let late = initiate(&client, &host.addr, &code, false);
    assert_eq!(late.code, "pairing_auth_failed");
    let accepted = accept.join().expect("accept thread");
    assert_eq!(accepted.rc, TENDRIL_WOULD_BLOCK, "{accepted:?}");
    assert_eq!(accepted.code, "", "{accepted:?}");
}

#[test]
fn wrong_and_used_codes_give_one_client_code() {
    for v2 in [false, true] {
        let host = host("uniform-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "uniform-client");
        let code = host.code();

        let accept = host.accept(v2, 15_000);
        let wrong = initiate(&client, &host.addr, &wrong_code(&code), v2);
        assert_eq!(initiate(&client, &host.addr, &code, v2).rc, TENDRIL_OK);
        accept.join().expect("accept thread");

        let accept = host.accept(v2, 2_000);
        let used = initiate(&client, &host.addr, &code, v2);
        accept.join().expect("accept thread");

        assert_eq!(
            (wrong.rc, wrong.code.as_str()),
            (TENDRIL_ERR_PROTOCOL, "pairing_auth_failed"),
            "v2={v2}"
        );
        assert_eq!(
            (used.rc, used.code.as_str()),
            (wrong.rc, wrong.code.as_str()),
            "v2={v2}"
        );
    }
}

#[test]
fn a_malformed_code_fails_before_any_dial() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = format!("direct:{}", listener.local_addr().expect("addr"));
    let client_dir = TempDir::new().expect("dir");
    let client = endpoint(&client_dir, "typo-client");

    for bad in [
        "",
        "TND-AAAA",
        "0000-0000",
        "TND-AAAA-AAAA-AA!A",
        "hello world",
    ] {
        for v2 in [false, true] {
            let got = initiate(&client, &addr, bad, v2);
            assert_eq!(
                (got.rc, got.code.as_str()),
                (TENDRIL_ERR_INVALID_ARG, "pairing_code_invalid"),
                "{bad:?} v2={v2}"
            );
        }
    }
    // Only a foreign probe may have connected: none of these carried a Tendril preamble.
    while let Ok((mut stream, _)) = listener.accept() {
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        let mut head = [0u8; 3];
        if stream.read_exact(&mut head).is_ok() {
            assert_ne!(&head, b"TND", "a malformed code was dialed");
        }
    }
}

#[test]
fn typed_forms_of_a_code_still_pair() {
    for v2 in [false, true] {
        let host = host("typed-host");
        let client_dir = TempDir::new().expect("dir");
        let client = endpoint(&client_dir, "typed-client");
        let typed = host.code().replace('-', "").to_ascii_lowercase();
        let accept = host.accept(v2, 15_000);
        let got = initiate(&client, &host.addr, &typed, v2);
        assert_eq!(got.rc, TENDRIL_OK, "v2={v2}: {}", got.code);
        assert_eq!(accept.join().expect("accept thread").rc, TENDRIL_OK);
    }
}
