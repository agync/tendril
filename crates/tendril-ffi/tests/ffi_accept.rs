//! The accept calls of the C ABI serve their peers side by side: a slow handshake delays nobody
//! else.

use std::ffi::{CStr, CString, c_char};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::ptr;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;
use tendril_ffi::{
    TENDRIL_OK, TendrilEndpoint, TendrilSession, tendril_endpoint_close,
    tendril_endpoint_confirm_peer, tendril_endpoint_free, tendril_endpoint_info_json,
    tendril_endpoint_issue_code, tendril_endpoint_issue_pairing_uri, tendril_endpoint_new,
    tendril_endpoint_pair_accept, tendril_endpoint_pair_initiate, tendril_endpoint_pair_uri,
    tendril_endpoint_pair_v2_accept, tendril_endpoint_pair_v2_initiate,
    tendril_endpoint_pair_v2_uri, tendril_endpoint_peer_routes, tendril_endpoint_revoke_peer,
    tendril_endpoint_serve_direct, tendril_last_error, tendril_last_error_code,
    tendril_session_accept, tendril_session_accept_v2, tendril_session_connect,
    tendril_session_connect_v2, tendril_session_free, tendril_session_peer_id,
    tendril_session_poll_event, tendril_session_send_data, tendril_string_free,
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

fn last_code() -> String {
    let mut buf = [0 as c_char; 64];
    unsafe { tendril_last_error_code(buf.as_mut_ptr(), buf.len()) };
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
    dir: TempDir,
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
        Self { ptr, dir }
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

    fn pair_code(&self, wire: u8, addr: &str, code: &str) -> Result<Value, String> {
        let (addr, code, name) = (cs(addr), cs(code), cs("client"));
        let (addr, code, name) = (addr.as_ptr(), code.as_ptr(), name.as_ptr());
        let none = ptr::null();
        json(|out| unsafe {
            if wire == 2 {
                tendril_endpoint_pair_v2_initiate(self.ptr, addr, none, code, name, name, none, out)
            } else {
                tendril_endpoint_pair_initiate(self.ptr, addr, none, code, name, name, out)
            }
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

impl Sess {
    fn peer(&self) -> String {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_session_peer_id(self.0, &raw mut out) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        take(out)
    }

    fn send(&self, data: &[u8]) -> bool {
        let rc = unsafe { tendril_session_send_data(self.0, data.as_ptr(), data.len()) };
        rc == TENDRIL_OK
    }

    /// The next event, or `None` on an error or after 5 s.
    fn event(&self) -> Option<String> {
        let poll = |out| unsafe { tendril_session_poll_event(self.0, 5_000, out) };
        let event = json(poll).ok()?;
        Some(event["event"].as_str()?.to_owned())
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

    fn code(&self) -> String {
        let mut out = ptr::null_mut();
        let kind = cs("lan");
        let rc = unsafe { tendril_endpoint_issue_code(self.ep.ptr, kind.as_ptr(), &raw mut out) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_error());
        take(out)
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

/// A TCP hop to `addr` for one client. It reports when the client answers the host's first reply,
/// and holds that answer until it is told to go on.
fn claim_gate(addr: &str) -> (String, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let target = addr.strip_prefix("direct:").unwrap_or(addr).to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let via = listener.local_addr().expect("addr").to_string();
    let (holds, held) = mpsc::channel();
    let (release, released) = mpsc::channel();
    thread::spawn(move || {
        let (mut client, _) = listener.accept().expect("client");
        let mut host = TcpStream::connect(target).expect("host");
        let (mut from_host, mut to_client) =
            (host.try_clone().unwrap(), client.try_clone().unwrap());
        let (replied, reply) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = [0; 65536];
            while let Ok(n @ 1..) = from_host.read(&mut buf) {
                let _ = replied.send(());
                let _ = to_client.write_all(&buf[..n]);
            }
            let _ = to_client.shutdown(Shutdown::Both);
        });
        let mut buf = [0; 65536];
        let mut open = false;
        while let Ok(n @ 1..) = client.read(&mut buf) {
            if !open && reply.try_recv().is_ok() {
                let _ = holds.send(());
                let _ = released.recv();
                open = true;
            }
            let _ = host.write_all(&buf[..n]);
        }
        let _ = host.shutdown(Shutdown::Both);
    });
    (via, held, release)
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

fn a_peer_revoked_while_its_session_waits(wire: u8) {
    let host = Host::new();
    let clients: Vec<_> = (0..3).map(|_| Ep::new("accept-client")).collect();
    for client in &clients {
        host.pair(client, wire);
    }
    let ids: Vec<_> = clients
        .iter()
        .map(|client| client.info()["device_id"].as_str().expect("id").to_owned())
        .collect();

    // One accept call serves all three and returns the first; the other two sessions wait.
    let (first, sessions) = thread::scope(|s| {
        let host = &host;
        let connects: Vec<_> = clients
            .iter()
            .map(|client| {
                s.spawn(move || {
                    let session = client.connect(wire, host).expect("connects");
                    assert!(session.send(b"hello"), "{}", last_error());
                    session
                })
            })
            .collect();
        thread::sleep(Duration::from_millis(500));
        let first = host.ep.accept(wire, 20_000).expect("first").peer();
        let sessions: Vec<_> = connects.into_iter().map(|c| c.join().unwrap()).collect();
        (first, sessions)
    });
    thread::sleep(Duration::from_millis(300));
    let mut waiting = (0..3).filter(|i| ids[*i] != first);
    let (revoked, healthy) = (waiting.next().unwrap(), waiting.next().unwrap());
    let id = cs(&ids[revoked]);
    let rc = unsafe { tendril_endpoint_revoke_peer(host.ep.ptr, id.as_ptr()) };
    assert_eq!(rc, TENDRIL_OK, "{}", last_error());

    // Both are answered without another handshake, in either order.
    let accepted = [(); 2].map(|()| host.ep.accept(wire, 5_000));
    let mut healthy_accepted = false;
    for session in accepted.iter().flatten() {
        if session.peer() == ids[healthy] {
            healthy_accepted = true;
            assert_eq!(session.event().as_deref(), Some("data"));
            assert!(session.send(b"welcome"), "{}", last_error());
        } else {
            assert_eq!(session.peer(), ids[revoked]);
            assert!(!session.send(b"secret"));
            assert_ne!(session.event().as_deref(), Some("data"));
        }
    }
    let errors: Vec<_> = accepted.iter().filter_map(|a| a.as_ref().err()).collect();
    assert!(healthy_accepted, "{errors:?}");

    assert_eq!(sessions[healthy].event().as_deref(), Some("data"));
    assert_ne!(sessions[revoked].event().as_deref(), Some("data"));
    let id = cs(&host.id);
    let last_route_set = |client: &Ep| {
        json(|out| unsafe { tendril_endpoint_peer_routes(client.ptr, id.as_ptr(), out) })
            .expect("routes")["last_route_set"]
            .clone()
    };
    assert_eq!(last_route_set(&clients[healthy])["outcome"], "applied");
    assert_eq!(last_route_set(&clients[revoked]), Value::Null);
}

#[test]
fn a_peer_revoked_while_its_v1_session_waits_gets_nothing() {
    a_peer_revoked_while_its_session_waits(1);
}

#[test]
fn a_peer_revoked_while_its_v2_session_waits_gets_nothing() {
    a_peer_revoked_while_its_session_waits(2);
}

/// The pairing of a handshake that an earlier call began is stored; the store then fails.
#[test]
fn a_store_that_fails_is_reported_for_an_earlier_handshake() {
    for wire in [1, 2] {
        let host = Host::new();
        let (via, held, release) = claim_gate(&host.addr);
        let clients = [Ep::new("later-client"), Ep::new("later-client")];
        let codes = [host.code(), host.code()];
        thread::scope(|s| {
            let first = s.spawn(|| host.ep.pair_accept(wire, 20_000));
            let later = s.spawn(|| clients[0].pair_code(wire, &via, &codes[0]));
            held.recv_timeout(Duration::from_secs(10)).expect("held");
            // The call returns with this pairing; the held one finishes after it.
            clients[1]
                .pair_code(wire, &host.addr, &codes[1])
                .expect("pairs");
            first.join().unwrap().expect("accepts");
            release.send(()).unwrap();
            later.join().unwrap().expect("pairs later");
        });

        let roster = host.ep.dir.path().join("roster.json");
        std::fs::write(roster, "not a roster").expect("write");
        let err = host
            .ep
            .pair_accept(wire, 5_000)
            .expect_err("the store fails");
        assert_eq!(last_code(), "storage", "wire {wire}: {err}");
    }
}
