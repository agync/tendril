//! The accept calls of the C ABI serve their peers side by side: a slow handshake delays nobody
//! else.

use std::ffi::{CStr, CString, c_char};
use std::io::Write;
use std::net::TcpStream;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;
use tendril_ffi::{
    TENDRIL_OK, TendrilEndpoint, TendrilSession, tendril_endpoint_close,
    tendril_endpoint_confirm_peer, tendril_endpoint_free, tendril_endpoint_info_json,
    tendril_endpoint_issue_pairing_uri, tendril_endpoint_new, tendril_endpoint_pair_accept,
    tendril_endpoint_pair_uri, tendril_endpoint_pair_v2_accept, tendril_endpoint_pair_v2_uri,
    tendril_endpoint_serve_direct, tendril_last_error, tendril_session_accept,
    tendril_session_accept_v2, tendril_session_connect, tendril_session_connect_v2,
    tendril_session_free, tendril_string_free,
};

mod common;

use common::while_blocked;

/// The longest an honest client may take while others stall. A handshake that stalls takes 10 s
/// to time out.
const PROMPT: Duration = Duration::from_secs(4);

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

fn last_error() -> String {
    let mut buf = [0 as c_char; 512];
    unsafe { tendril_last_error(buf.as_mut_ptr(), buf.len()) };
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .expect("utf8")
        .to_owned()
}

/// Runs a call that writes one JSON string.
fn json(call: impl FnOnce(*mut *mut c_char) -> i32) -> Result<Value, String> {
    let mut out = ptr::null_mut();
    if call(&raw mut out) != TENDRIL_OK {
        return Err(last_error());
    }
    Ok(serde_json::from_str(&take(out)).expect("json"))
}

struct Ep {
    ptr: *mut TendrilEndpoint,
    _dir: TempDir,
}

unsafe impl Sync for Ep {}

impl Drop for Ep {
    fn drop(&mut self) {
        unsafe { tendril_endpoint_free(self.ptr) };
    }
}

impl Ep {
    fn new(name: &str) -> Self {
        let dir = TempDir::new().expect("dir");
        let path = cs(dir.path().to_str().expect("path"));
        let name = cs(name);
        let ptr = unsafe { tendril_endpoint_new(path.as_ptr(), name.as_ptr()) };
        assert!(!ptr.is_null(), "{}", last_error());
        Self { ptr, _dir: dir }
    }

    fn close(&self) {
        unsafe { tendril_endpoint_close(self.ptr) };
    }

    fn info(&self) -> Value {
        json(|out| unsafe { tendril_endpoint_info_json(self.ptr, out) }).expect("info")
    }

    fn pair_accept(&self, wire: u8, timeout_ms: u64) -> Result<Value, String> {
        json(|out| unsafe {
            if wire == 2 {
                tendril_endpoint_pair_v2_accept(self.ptr, timeout_ms, out)
            } else {
                tendril_endpoint_pair_accept(self.ptr, timeout_ms, out)
            }
        })
    }

    fn accept(&self, wire: u8, timeout_ms: u64) -> Result<Sess, String> {
        let sess = unsafe {
            if wire == 2 {
                tendril_session_accept_v2(self.ptr, timeout_ms)
            } else {
                tendril_session_accept(self.ptr, timeout_ms)
            }
        };
        if sess.is_null() {
            return Err(last_error());
        }
        Ok(Sess(sess))
    }

    fn pair_uri(&self, wire: u8, uri: &str) -> Result<Value, String> {
        let uri = cs(uri);
        let pair = if wire == 2 {
            tendril_endpoint_pair_v2_uri
        } else {
            tendril_endpoint_pair_uri
        };
        json(|out| unsafe {
            pair(
                self.ptr,
                uri.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                out,
            )
        })
    }

    fn connect(&self, wire: u8, host: &Host) -> Result<Sess, String> {
        let (addr, target) = (cs(&host.addr), cs(&host.id));
        let connect = if wire == 2 {
            tendril_session_connect_v2
        } else {
            tendril_session_connect
        };
        let sess = unsafe {
            connect(
                self.ptr,
                addr.as_ptr(),
                ptr::null(),
                target.as_ptr(),
                ptr::null(),
            )
        };
        if sess.is_null() {
            return Err(last_error());
        }
        Ok(Sess(sess))
    }
}

struct Sess(*mut TendrilSession);

unsafe impl Send for Sess {}

impl Drop for Sess {
    fn drop(&mut self) {
        unsafe { tendril_session_free(self.0) };
    }
}

struct Host {
    ep: Ep,
    addr: String,
    id: String,
}

impl Host {
    fn new() -> Self {
        let ep = Ep::new("accept-host");
        let bind = cs("127.0.0.1:0");
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_endpoint_serve_direct(ep.ptr, bind.as_ptr(), &raw mut out) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        let id = ep.info()["host_id"].as_str().expect("host id").to_owned();
        Self {
            ep,
            addr: take(out),
            id,
        }
    }

    fn uri(&self) -> String {
        json(|out| unsafe { tendril_endpoint_issue_pairing_uri(self.ep.ptr, ptr::null(), out) })
            .expect("uri")["uri"]
            .as_str()
            .expect("uri")
            .to_owned()
    }

    /// Pairs `client` and confirms it.
    fn pair(&self, client: &Ep, wire: u8) {
        let uri = self.uri();
        let (accepted, paired) = while_blocked(
            || self.ep.close(),
            || self.ep.pair_accept(wire, 20_000),
            || client.pair_uri(wire, &uri),
        );
        paired.expect("client pairs");
        let accepted = accepted.expect("host pairs");
        let field = |name: &str| cs(accepted[name].as_str().expect(name));
        let rc = unsafe {
            tendril_endpoint_confirm_peer(
                self.ep.ptr,
                field("device_id").as_ptr(),
                field("sas").as_ptr(),
            )
        };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
    }

    /// Opens a connection that sends `hello` and then nothing.
    fn stall(&self, hello: &[u8]) -> TcpStream {
        let addr = self.addr.strip_prefix("direct:").unwrap_or(&self.addr);
        let mut stream = TcpStream::connect(addr).expect("connect");
        stream.write_all(hello).expect("hello");
        stream
    }

    fn stalled_peers(&self, wire: u8, pairing: bool) -> Vec<TcpStream> {
        let hello = [
            b'T',
            b'N',
            b'D',
            wire,
            if pairing { 2 } else { 1 },
            u8::from(pairing && wire == 2),
        ];
        let peers = (0..4).map(|_| self.stall(&hello)).collect();
        // They are first in line.
        thread::sleep(Duration::from_millis(300));
        peers
    }
}

fn a_stalled_peer_does_not_delay_a_session(wire: u8) {
    let host = Host::new();
    let client = Ep::new("accept-client");
    host.pair(&client, wire);
    let _stalled = host.stalled_peers(wire, false);
    let (accepted, (connected, took)) = while_blocked(
        || host.ep.close(),
        || host.ep.accept(wire, 20_000),
        || {
            let started = Instant::now();
            (client.connect(wire, &host), started.elapsed())
        },
    );
    assert!(took < PROMPT, "the client waited {took:?}");
    connected.map(drop).expect("client connects");
    accepted.map(drop).expect("host accepts");
}

fn a_stalled_peer_does_not_delay_a_pairing(wire: u8) {
    let host = Host::new();
    let client = Ep::new("accept-client");
    let uri = host.uri();
    let _stalled = host.stalled_peers(wire, true);
    let (accepted, (paired, took)) = while_blocked(
        || host.ep.close(),
        || host.ep.pair_accept(wire, 20_000),
        || {
            let started = Instant::now();
            (client.pair_uri(wire, &uri), started.elapsed())
        },
    );
    assert!(took < PROMPT, "the client waited {took:?}");
    paired.expect("client pairs");
    assert_eq!(
        accepted.expect("host pairs")["device_id"],
        client.info()["device_id"]
    );
}

#[test]
fn a_stalled_peer_does_not_delay_a_v1_session() {
    a_stalled_peer_does_not_delay_a_session(1);
}

#[test]
fn a_stalled_peer_does_not_delay_a_v2_session() {
    a_stalled_peer_does_not_delay_a_session(2);
}

#[test]
fn a_stalled_peer_does_not_delay_a_v1_pairing() {
    a_stalled_peer_does_not_delay_a_pairing(1);
}

#[test]
fn a_stalled_peer_does_not_delay_a_v2_pairing() {
    a_stalled_peer_does_not_delay_a_pairing(2);
}

#[test]
fn a_failed_session_handshake_reaches_the_accept_call() {
    for wire in [1, 2] {
        let host = Host::new();
        let mut hello = vec![b'T', b'N', b'D', wire, 1, 0];
        // A frame of the length the host expects first, with nothing valid in it.
        hello.extend([0, 1, 0]);
        let _peer = host.stall(&hello);
        let started = Instant::now();
        let err = host.ep.accept(wire, 20_000).map(drop).expect_err("refused");
        assert!(started.elapsed() < PROMPT, "wire {wire}");
        assert!(
            !err.contains("timed out") && !err.contains("closed"),
            "wire {wire}: {err}"
        );
        // It is told once.
        let err = host.ep.accept(wire, 0).map(drop).expect_err("nobody");
        assert!(err.starts_with("timed out accepting"), "wire {wire}: {err}");
    }
}

#[test]
fn close_wakes_an_accept_call_in_the_middle_of_a_handshake() {
    for (wire, pairing) in [(1, false), (2, false), (1, true), (2, true)] {
        let host = Host::new();
        let _stalled = host.stalled_peers(wire, pairing);
        let (err, took) = thread::scope(|s| {
            let call = s.spawn(|| {
                if pairing {
                    host.ep.pair_accept(wire, 20_000).map(drop)
                } else {
                    host.ep.accept(wire, 20_000).map(drop)
                }
            });
            thread::sleep(Duration::from_millis(300));
            let started = Instant::now();
            host.ep.close();
            (call.join().expect("call"), started.elapsed())
        });
        assert_eq!(err.expect_err("closed"), "listener closed");
        assert!(took < Duration::from_secs(2), "it took {took:?}");
    }
}
