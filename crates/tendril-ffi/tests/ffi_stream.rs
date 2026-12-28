//! Byte streams through the C ABI, used from several threads as the bindings do.

mod common;

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use common::while_blocked;
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use tempfile::TempDir;
use tendril_core::crypto::{ED25519_SIG_LEN, SigningKeypair};
use tendril_ffi::*;

const WIRES: [u8; 2] = [1, 2];
const FOREVER: u64 = u64::MAX;
/// Longer than anything takes on a busy machine.
const LONG: u64 = 60_000;
/// What a call that is ended may take, far below [`LONG`].
const SOON: Duration = Duration::from_secs(10);

const CLOSED: i32 = TENDRIL_ERR_CLOSED;
const REFUSED: i32 = TENDRIL_ERR_REFUSED;
const INVALID: i32 = TENDRIL_ERR_INVALID_ARG;

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn read_buf(f: unsafe extern "C" fn(*mut c_char, usize) -> i32) -> String {
    let mut buf = vec![0u8; 1024];
    unsafe {
        f(buf.as_mut_ptr().cast(), buf.len());
        CStr::from_ptr(buf.as_ptr().cast())
            .to_string_lossy()
            .into_owned()
    }
}

fn last_err() -> String {
    read_buf(tendril_last_error)
}

fn last_code() -> String {
    read_buf(tendril_last_error_code)
}

/// The JSON a call returned.
fn json_of(rc: i32, out: *mut c_char) -> Value {
    assert_eq!(rc, TENDRIL_OK, "{}", last_err());
    let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
    unsafe { tendril_string_free(out) };
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

/// A result code with its machine code.
type Outcome = (i32, String);

fn outcome(rc: i32) -> Outcome {
    let code = if rc < 0 { last_code() } else { String::new() };
    (rc, code)
}

fn is(rc: i32, code: &str) -> Outcome {
    (rc, code.to_owned())
}

/// Tells other threads when the thread of a call waits in it.
#[derive(Default)]
struct Caller(OnceLock<PathBuf>);

impl Caller {
    fn run<T>(&self, call: impl FnOnce() -> T) -> T {
        let thread = fs::read_link("/proc/thread-self").unwrap_or_default();
        let stat = PathBuf::from("/proc").join(thread).join("stat");
        self.0.set(stat).expect("one call");
        call()
    }

    /// Returns when the call waits or is over. Without `/proc`: when it is about to start.
    fn waits(&self) {
        let deadline = Instant::now() + Duration::from_millis(LONG);
        let sleeps = || {
            let stat = fs::read_to_string(self.0.get()?).unwrap_or_default();
            let state = stat.rsplit(") ").next()?;
            Some(!state.starts_with('R'))
        };
        while sleeps() != Some(true) {
            assert!(Instant::now() < deadline, "the call does not wait");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

struct Ep(*mut TendrilEndpoint);
unsafe impl Send for Ep {}
unsafe impl Sync for Ep {}

impl Ep {
    fn new(dir: &std::path::Path, signer: Option<&TendrilMlDsa65Signer>) -> Self {
        let dir = cs(dir.to_str().unwrap());
        let ep = unsafe {
            match signer {
                None => tendril_endpoint_new(dir.as_ptr(), ptr::null()),
                Some(signer) => tendril_endpoint_new_sealed_with_options(
                    dir.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    signer,
                ),
            }
        };
        assert!(!ep.is_null(), "{}", last_err());
        Self(ep)
    }

    fn info(&self, key: &str) -> String {
        let mut out = ptr::null_mut();
        let info = json_of(
            unsafe { tendril_endpoint_info_json(self.0, &raw mut out) },
            out,
        );
        info[key].as_str().unwrap().to_owned()
    }

    fn configure(&self, config: &Value) -> Outcome {
        let config = cs(&config.to_string());
        outcome(unsafe { tendril_endpoint_configure_transports_json(self.0, config.as_ptr()) })
    }

    fn revoke(&self, peer: &str) {
        let peer = cs(peer);
        let rc = unsafe { tendril_endpoint_revoke_peer(self.0, peer.as_ptr()) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_err());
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
    fn open(&self, options: &Value, timeout_ms: u64) -> Result<Stream, Outcome> {
        let options = cs(&options.to_string());
        self.open_raw(options.as_ptr(), timeout_ms)
    }

    fn open_raw(&self, options: *const c_char, timeout_ms: u64) -> Result<Stream, Outcome> {
        let mut out = ptr::dangling_mut();
        let rc = unsafe { tendril_session_open_stream(self.0, options, timeout_ms, &raw mut out) };
        if rc == TENDRIL_OK {
            Ok(Stream(out))
        } else {
            let failed = outcome(rc);
            assert!(out.is_null(), "a failed open leaves *out: {failed:?}");
            Err(failed)
        }
    }

    fn send(&self, data: &[u8]) -> Outcome {
        outcome(unsafe { tendril_session_send_data(self.0, data.as_ptr(), data.len()) })
    }

    fn grant(&self, caps: &[&str]) {
        let caps = cs(&json!(caps).to_string());
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_session_grant(self.0, caps.as_ptr(), 600, &raw mut out) };
        json_of(rc, out);
    }

    fn is_stream(&self) -> i32 {
        unsafe { tendril_session_is_stream(self.0) }
    }

    fn shutdown(&self) {
        assert_eq!(unsafe { tendril_session_shutdown(self.0) }, TENDRIL_OK);
    }

    fn close(&self) {
        let rc = unsafe { tendril_session_close(self.0, 1000, cs("done").as_ptr()) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_err());
    }

    /// The next event, or the result code of a poll that gives none.
    fn event(&self) -> Result<Value, i32> {
        let mut out = ptr::null_mut();
        let rc = unsafe { tendril_session_poll_event(self.0, LONG, &raw mut out) };
        if rc == TENDRIL_OK {
            Ok(json_of(rc, out))
        } else {
            Err(rc)
        }
    }

    /// The names of the events that are left, up to the end of the session.
    fn events_to_end(&self) -> Vec<String> {
        let mut names = Vec::new();
        loop {
            match self.event() {
                Ok(event) => names.push(event["event"].as_str().unwrap().to_owned()),
                Err(rc) => {
                    assert_eq!(rc, TENDRIL_EOF, "after {names:?}");
                    return names;
                }
            }
        }
    }

    /// Skips the events before the one that is named.
    fn event_named(&self, name: &str) -> Value {
        loop {
            let event = self.event().unwrap_or_else(|rc| panic!("{rc}, no {name}"));
            if event["event"] == name {
                return event;
            }
        }
    }
}

impl Drop for Sess {
    fn drop(&mut self) {
        unsafe { tendril_session_free(self.0) };
    }
}

struct Stream(*mut TendrilStream);
unsafe impl Send for Stream {}
unsafe impl Sync for Stream {}

impl Stream {
    fn read(&self, cap: usize, timeout_ms: u64) -> (Outcome, Vec<u8>) {
        let mut buf = vec![0u8; cap];
        let mut n = usize::MAX;
        let rc =
            unsafe { tendril_stream_read(self.0, buf.as_mut_ptr(), cap, timeout_ms, &raw mut n) };
        let outcome = outcome(rc);
        assert_eq!(
            rc == TENDRIL_OK,
            n > 0 || cap == 0,
            "{outcome:?} with {n} bytes"
        );
        buf.truncate(n);
        (outcome, buf)
    }

    /// A read that must give bytes.
    fn bytes(&self, cap: usize) -> Vec<u8> {
        let (outcome, bytes) = self.read(cap, LONG);
        assert_eq!(outcome, is(TENDRIL_OK, ""));
        bytes
    }

    /// A read that must give none.
    fn no_bytes(&self, timeout_ms: u64) -> Outcome {
        let (outcome, bytes) = self.read(64, timeout_ms);
        assert!(bytes.is_empty(), "{outcome:?} with {bytes:?}");
        outcome
    }

    /// Reads until a read gives no bytes, and returns how that one ended.
    fn rest(&self) -> (Vec<u8>, Outcome) {
        let mut all = Vec::new();
        loop {
            let (outcome, bytes) = self.read(65_536, LONG);
            if outcome.0 != TENDRIL_OK {
                return (all, outcome);
            }
            all.extend(bytes);
        }
    }

    fn to_end(&self) -> Vec<u8> {
        let (all, end) = self.rest();
        assert_eq!(end, is(TENDRIL_EOF, ""), "after {} bytes", all.len());
        all
    }

    fn write(&self, data: &[u8], timeout_ms: u64) -> (Outcome, usize) {
        let mut n = usize::MAX;
        let rc = unsafe {
            tendril_stream_write(self.0, data.as_ptr(), data.len(), timeout_ms, &raw mut n)
        };
        let outcome = outcome(rc);
        assert!(n <= data.len(), "{outcome:?} with {n} bytes");
        assert!(rc != TENDRIL_OK || n == data.len(), "OK with {n} bytes");
        (outcome, n)
    }

    fn write_all(&self, data: &[u8]) {
        assert_eq!(self.write(data, LONG).0, is(TENDRIL_OK, ""));
    }

    fn shutdown_write(&self) -> Outcome {
        outcome(unsafe { tendril_stream_shutdown_write(self.0) })
    }

    fn close(&self, linger_ms: u64) -> Outcome {
        outcome(unsafe { tendril_stream_close(self.0, linger_ms) })
    }

    fn abort(&self) {
        assert_eq!(unsafe { tendril_stream_abort(self.0) }, TENDRIL_OK);
    }

    fn cancel(&self, which: i32) -> Outcome {
        outcome(unsafe { tendril_stream_cancel(self.0, which) })
    }

    fn cancel_read(&self) {
        assert_eq!(self.cancel(TENDRIL_STREAM_CANCEL_READ).0, TENDRIL_OK);
    }

    fn cancel_write(&self) {
        assert_eq!(self.cancel(TENDRIL_STREAM_CANCEL_WRITE).0, TENDRIL_OK);
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        unsafe { tendril_stream_free(self.0) };
    }
}

/// A paired host and client. The host accepts streams, and the client's grant allows `fs.read`.
struct World {
    host: Ep,
    client: Ep,
    host_id: String,
    client_id: String,
    endpoint: String,
    grant: Value,
    wire: u8,
    tmp: TempDir,
}

impl World {
    fn new(wire: u8) -> Self {
        Self::with_client_signer(wire, None)
    }

    fn with_client_signer(wire: u8, signer: Option<&TendrilMlDsa65Signer>) -> Self {
        let tmp = TempDir::new().unwrap();
        let host = Ep::new(&tmp.path().join("host"), None);
        let client = Ep::new(&tmp.path().join("client"), signer);
        let mut out = ptr::null_mut();
        let listen = cs("127.0.0.1:0");
        let rc = unsafe { tendril_endpoint_serve_direct(host.0, listen.as_ptr(), &raw mut out) };
        let endpoint = json_of(rc, out).as_str().unwrap().to_owned();
        let rc = unsafe { tendril_endpoint_issue_pairing_uri(host.0, ptr::null(), &raw mut out) };
        let uri = cs(json_of(rc, out)["uri"].as_str().unwrap());

        let (accept, pair): (
            unsafe extern "C" fn(_, _, _) -> _,
            unsafe extern "C" fn(_, _, _, _, _, _) -> _,
        ) = if wire == 2 {
            (
                tendril_endpoint_pair_v2_accept,
                tendril_endpoint_pair_v2_uri,
            )
        } else {
            (tendril_endpoint_pair_accept, tendril_endpoint_pair_uri)
        };
        let null = ptr::null::<c_char>();
        let (paired, ()) = while_blocked(
            || unsafe { tendril_endpoint_close(host.0) },
            || {
                let host = &host;
                let mut out = ptr::null_mut();
                json_of(unsafe { accept(host.0, LONG, &raw mut out) }, out)
            },
            || {
                let mut out = ptr::null_mut();
                let rc = unsafe { pair(client.0, uri.as_ptr(), null, null, null, &raw mut out) };
                json_of(rc, out);
            },
        );
        let client_id = paired["device_id"].as_str().unwrap().to_owned();
        let peer = cs(&client_id);
        let sas = cs(paired["sas"].as_str().unwrap());
        let rc = unsafe { tendril_endpoint_confirm_peer(host.0, peer.as_ptr(), sas.as_ptr()) };
        assert_eq!(rc, TENDRIL_OK, "{}", last_err());
        let caps = cs(r#"["fs.read"]"#);
        let rc = unsafe {
            tendril_endpoint_mint_grant(host.0, peer.as_ptr(), caps.as_ptr(), 3600, &raw mut out)
        };
        let grant = json_of(rc, out);
        assert_eq!(
            host.configure(&json!({"accept_streams": true})).0,
            TENDRIL_OK
        );
        Self {
            host_id: host.info("host_id"),
            host,
            client,
            client_id,
            endpoint,
            grant,
            wire,
            tmp,
        }
    }

    fn accept(&self, timeout_ms: u64) -> Option<Sess> {
        let session = unsafe {
            if self.wire == 2 {
                tendril_session_accept_v2(self.host.0, timeout_ms)
            } else {
                tendril_session_accept(self.host.0, timeout_ms)
            }
        };
        if session.is_null() {
            assert_eq!(last_code(), "", "{}", last_err());
            return None;
        }
        Some(Sess(session))
    }

    fn connect(&self, stream: bool) -> Result<Sess, String> {
        let options = cs(&json!({
            "wire": self.wire,
            "endpoint": self.endpoint,
            "grant": self.grant,
            "stream": stream,
        })
        .to_string());
        let target = cs(&self.host_id);
        let session = unsafe {
            tendril_session_connect_with_options(self.client.0, target.as_ptr(), options.as_ptr())
        };
        if session.is_null() {
            Err(last_code())
        } else {
            Ok(Sess(session))
        }
    }

    /// The host and client end of a new session.
    fn sessions(&self, stream: bool) -> (Sess, Sess) {
        let (host, client) = while_blocked(
            || unsafe { tendril_endpoint_close(self.host.0) },
            || {
                // A foreign loopback connection fails one accept.
                let deadline = Instant::now() + Duration::from_millis(LONG);
                while Instant::now() < deadline {
                    if let Some(session) = self.accept(5_000) {
                        return session;
                    }
                }
                panic!("no session: {}", last_err());
            },
            || self.connect(stream).expect("a session"),
        );
        assert_eq!(host.is_stream(), i32::from(stream));
        assert_eq!(client.is_stream(), i32::from(stream));
        (host, client)
    }

    /// Runs `dial` while the host accepts. Returns the sessions that the host got meanwhile.
    fn accept_beside<T>(&self, dial: impl FnOnce() -> T) -> (Vec<Sess>, T) {
        let done = AtomicBool::new(false);
        while_blocked(
            || {
                done.store(true, Ordering::Relaxed);
                unsafe { tendril_endpoint_close(self.host.0) }
            },
            || {
                let mut accepted = Vec::new();
                while !done.load(Ordering::Relaxed) {
                    accepted.extend(self.accept(200));
                }
                accepted
            },
            || {
                let dialed = dial();
                done.store(true, Ordering::Relaxed);
                dialed
            },
        )
    }

    fn streams(&self) -> Ends {
        self.streams_with(&json!({}), &json!({}))
    }

    fn streams_with(&self, host_options: &Value, client_options: &Value) -> Ends {
        let (host_session, client_session) = self.sessions(true);
        let (host, client) = open_both(
            (&host_session, host_options),
            (&client_session, client_options),
        );
        Ends {
            host: host.expect("the host's stream"),
            client: client.expect("the client's stream"),
            host_session,
            client_session,
        }
    }
}

fn open_both(
    host: (&Sess, &Value),
    client: (&Sess, &Value),
) -> (Result<Stream, Outcome>, Result<Stream, Outcome>) {
    while_blocked(
        || host.0.shutdown(),
        || host.0.open(host.1, LONG),
        || client.0.open(client.1, LONG),
    )
}

struct Ends {
    host: Stream,
    client: Stream,
    host_session: Sess,
    client_session: Sess,
}

/// Runs calls that wait on `stream` beside `body`, and aborts it when `body` panics.
fn beside<A: Send, B>(
    stream: &Stream,
    waits: impl FnOnce() -> A + Send,
    body: impl FnOnce() -> B,
) -> (A, B) {
    while_blocked(|| stream.abort(), waits, body)
}

/// Bytes without a short period.
fn pattern(len: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend(x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn same(got: &[u8], want: &[u8], what: &str) {
    assert_eq!(got.len(), want.len(), "{what}: length");
    let (got, want) = (digest(&SHA256, got), digest(&SHA256, want));
    assert_eq!(got.as_ref(), want.as_ref(), "{what}: checksum");
}

#[test]
fn eight_mib_each_way_arrive_unchanged() {
    for wire in WIRES {
        let world = World::new(wire);
        let ends = world.streams();
        let sent = pattern(8 << 20);
        let echo = || {
            let host = &ends.host;
            loop {
                let (outcome, bytes) = host.read(50_000, LONG);
                match outcome.0 {
                    TENDRIL_OK => host.write_all(&bytes),
                    TENDRIL_EOF => break,
                    _ => panic!("echo: {outcome:?}"),
                }
            }
            assert_eq!(host.shutdown_write().0, TENDRIL_OK);
            host.close(LONG)
        };
        let (echoed, ()) = beside(&ends.host, echo, || {
            let send = || {
                for piece in sent.chunks(300_000) {
                    ends.client.write_all(piece);
                }
                ends.client.shutdown_write()
            };
            let (shut, got) = beside(&ends.client, send, || ends.client.to_end());
            assert_eq!(shut.0, TENDRIL_OK);
            same(&got, &sent, "echo");
            assert_eq!(ends.client.close(LONG), is(TENDRIL_OK, ""));
        });
        assert_eq!(echoed, is(TENDRIL_OK, ""));
    }
}

#[test]
fn a_side_ends_while_the_other_goes_on() {
    for wire in WIRES {
        let world = World::new(wire);
        let Ends { host, client, .. } = &world.streams();
        assert_eq!(host.no_bytes(0), is(TENDRIL_WOULD_BLOCK, ""));
        let start = Instant::now();
        assert_eq!(host.no_bytes(150), is(TENDRIL_WOULD_BLOCK, ""));
        assert!(start.elapsed() >= Duration::from_millis(150));

        client.write_all(b"request");
        assert_eq!(client.shutdown_write(), is(TENDRIL_OK, ""));
        assert_eq!(client.shutdown_write(), is(TENDRIL_OK, ""));
        assert_eq!(client.write(b"late", 0), (is(CLOSED, "stream_closed"), 0));
        assert_eq!(host.to_end(), b"request");
        assert_eq!(host.no_bytes(FOREVER), is(TENDRIL_EOF, ""));

        host.write_all(b"answer");
        assert_eq!(client.bytes(3), b"ans");
        assert_eq!(client.bytes(64), b"wer");
        assert_eq!(client.no_bytes(0), is(TENDRIL_WOULD_BLOCK, ""));
        assert_eq!(host.shutdown_write(), is(TENDRIL_OK, ""));
        assert_eq!(client.no_bytes(FOREVER), is(TENDRIL_EOF, ""));
        assert_eq!(client.close(LONG), is(TENDRIL_OK, ""));
        assert_eq!(host.close(LONG), is(TENDRIL_OK, ""));
    }
}

#[test]
fn a_write_tells_how_much_was_accepted() {
    for wire in WIRES {
        let world = World::new(wire);
        let ends = world.streams_with(&json!({}), &json!({"max_send_window": 65_536}));
        let data = pattern(1 << 20);
        let (outcome, accepted) = ends.client.write(&data, 1_000);
        assert_eq!(outcome, is(TENDRIL_WOULD_BLOCK, ""));
        // The local buffer and one window.
        assert!((262_144..=327_680).contains(&accepted), "{accepted}");
        let rest = || {
            ends.client.write_all(&data[accepted..]);
            ends.client.shutdown_write()
        };
        let (shut, got) = beside(&ends.client, rest, || ends.host.to_end());
        assert_eq!(shut.0, TENDRIL_OK);
        same(&got, &data, "both writes");
    }
}

#[test]
fn a_cancel_ends_the_running_call_or_the_next_one_once() {
    let world = World::new(1);
    let Ends { host, client, .. } = &world.streams();
    for which in [0, 3, -1] {
        assert_eq!(client.cancel(which), is(INVALID, ""), "{which}");
    }

    // The next one, though a byte is there. Calls without a buffer do not use it up.
    host.write_all(b"ab");
    assert_eq!(client.bytes(1), b"a");
    client.cancel_read();
    client.cancel_read();
    assert_eq!(client.read(0, FOREVER).0, is(TENDRIL_OK, ""));
    client.write_all(b"other direction");
    assert_eq!(client.no_bytes(FOREVER), is(TENDRIL_WOULD_BLOCK, ""));
    assert_eq!(client.bytes(8), b"b");
    client.cancel_write();
    assert_eq!(client.write(&[], FOREVER), (is(TENDRIL_OK, ""), 0));
    let (outcome, n) = client.write(b"x", FOREVER);
    assert_eq!((outcome, n), (is(TENDRIL_WOULD_BLOCK, ""), 0));
    client.write_all(b"!");
    assert_eq!(host.bytes(15), b"other direction");
    assert_eq!(host.bytes(64), b"!");

    // The running one.
    let caller = Caller::default();
    let (read, ()) = beside(
        client,
        || caller.run(|| client.no_bytes(FOREVER)),
        || {
            caller.waits();
            client.cancel_read();
        },
    );
    assert_eq!(read, is(TENDRIL_WOULD_BLOCK, ""));
    let data = pattern(4 << 20);
    let ((outcome, accepted), ()) = beside(
        client,
        || client.write(&data, FOREVER),
        || {
            assert_eq!(host.bytes(1), data[..1]);
            client.cancel_write();
        },
    );
    assert_eq!(outcome, is(TENDRIL_WOULD_BLOCK, ""));
    assert!(0 < accepted && accepted < data.len(), "{accepted}");
    assert_eq!(client.shutdown_write().0, TENDRIL_OK);
    same(&host.to_end(), &data[1..accepted], "a cancelled write");
}

#[test]
fn reads_queue_and_a_cancel_ends_the_running_one() {
    let world = World::new(2);
    let Ends { host, client, .. } = &world.streams();
    let (first, second) = (Caller::default(), Caller::default());
    let two_reads = || {
        thread::scope(|scope| {
            let running = scope.spawn(|| first.run(|| client.read(1, FOREVER)));
            first.waits();
            let queued = scope.spawn(|| second.run(|| client.read(1, FOREVER)));
            let running = running.join().unwrap();
            host.write_all(b"z");
            (running, queued.join().unwrap())
        })
    };
    let (ended, ()) = beside(client, two_reads, || {
        first.waits();
        second.waits();
        let start = Instant::now();
        assert_eq!(client.no_bytes(100), is(TENDRIL_WOULD_BLOCK, ""));
        assert!(start.elapsed() < SOON, "a queued read keeps its time limit");
        client.cancel_read();
    });
    let cancelled = (is(TENDRIL_WOULD_BLOCK, ""), vec![]);
    assert_eq!(ended, (cancelled, (is(TENDRIL_OK, ""), b"z".to_vec())));
}

/// In each round one byte arrives and one cancel is given, at about the same time.
#[test]
fn a_cancel_beside_an_arriving_byte_loses_neither() {
    for wire in WIRES {
        let world = World::new(wire);
        let Ends { host, client, .. } = &world.streams();
        let (start, rounds) = mpsc::channel::<u8>();
        let give = move || {
            for round in rounds {
                host.write_all(&[round]);
                let until = Instant::now() + Duration::from_micros(u64::from(round) * 8);
                while Instant::now() < until {
                    std::hint::spin_loop();
                }
                client.cancel_read();
            }
        };
        let read = move || {
            for round in 0..=u8::MAX {
                start.send(round).unwrap();
                let begin = Instant::now();
                let (mut bytes, mut cancelled) = (Vec::new(), 0);
                while bytes.len() + cancelled < 2 {
                    let (outcome, got) = client.read(8, LONG);
                    match outcome.0 {
                        TENDRIL_OK => bytes.extend(got),
                        TENDRIL_WOULD_BLOCK => cancelled += 1,
                        _ => panic!("round {round}: {outcome:?}"),
                    }
                }
                assert_eq!((bytes, cancelled), (vec![round], 1));
                assert!(begin.elapsed() < SOON, "round {round}: a cancel was lost");
            }
        };
        beside(client, give, read);
    }
}

#[test]
fn cancelled_writes_count_every_byte() {
    for wire in WIRES {
        let world = World::new(wire);
        let Ends { host, client, .. } = &world.streams();
        let data = pattern(3 << 20);
        let written = AtomicBool::new(false);
        let cancel = || {
            while !written.load(Ordering::Relaxed) {
                client.cancel_write();
                thread::sleep(Duration::from_micros(300));
            }
        };
        let write = || {
            let (mut at, mut cancelled) = (0, 0);
            while at < data.len() {
                let end = data.len().min(at + 100_000);
                let (outcome, n) = client.write(&data[at..end], LONG);
                assert!(outcome.0 >= 0, "{outcome:?}");
                cancelled += usize::from(outcome.0 == TENDRIL_WOULD_BLOCK);
                at += n;
            }
            written.store(true, Ordering::Relaxed);
            assert_eq!(client.shutdown_write().0, TENDRIL_OK);
            cancelled
        };
        let write_and_cancel = || {
            thread::scope(|scope| {
                scope.spawn(cancel);
                write()
            })
        };
        let (cancelled, got) = beside(client, write_and_cancel, || host.to_end());
        assert!(cancelled > 0);
        same(&got, &data, "cancelled writes");
    }
}

/// Two reads and one write wait while `end` runs on another thread. Returns how much was written;
/// the host has read the first byte.
fn ends_running_calls(ends: &Ends, data: &[u8], end: impl FnOnce()) -> usize {
    let Ends { host, client, .. } = ends;
    let callers = [(); 2].map(|()| Caller::default());
    let start = Instant::now();
    let calls = || {
        thread::scope(|scope| {
            let read = |caller: &'_ Caller| caller.run(|| client.no_bytes(FOREVER));
            let reads = callers.each_ref().map(|c| scope.spawn(move || read(c)));
            let (written, accepted) = client.write(data, FOREVER);
            let reads = reads.map(|read| read.join().unwrap());
            assert_eq!(reads, [(); 2].map(|()| is(CLOSED, "stream_closed")));
            assert_eq!(written, is(CLOSED, "stream_closed"));
            accepted
        })
    };
    let (accepted, ()) = beside(client, calls, || {
        for caller in &callers {
            caller.waits();
        }
        assert_eq!(host.bytes(1), data[..1]);
        end();
    });
    assert!(start.elapsed() < SOON);
    assert!(0 < accepted && accepted < data.len(), "{accepted}");
    accepted
}

#[test]
fn an_abort_ends_running_calls() {
    for wire in WIRES {
        let world = World::new(wire);
        let ends = world.streams();
        let Ends { host, client, .. } = &ends;
        ends_running_calls(&ends, &pattern(4 << 20), || client.abort());
        client.abort();
        assert_eq!(client.no_bytes(0), is(CLOSED, "stream_closed"));
        assert_eq!(client.shutdown_write(), is(CLOSED, "stream_closed"));
        assert_eq!(client.close(LONG), is(CLOSED, "stream_closed"));
        assert_eq!(host.rest().1, is(CLOSED, "stream_reset"));
    }
}

#[test]
fn a_close_ends_running_calls_and_delivers_what_was_accepted() {
    for wire in WIRES {
        let world = World::new(wire);
        let ends = world.streams();
        let Ends { host, client, .. } = &ends;
        let data = pattern(4 << 20);
        thread::scope(|scope| {
            let mut close = None;
            let accepted = ends_running_calls(&ends, &data, || {
                close = Some(scope.spawn(|| client.close(LONG)));
            });
            same(&host.to_end(), &data[1..accepted], "before the close");
            assert_eq!(host.close(LONG), is(TENDRIL_OK, ""));
            assert_eq!(close.unwrap().join().unwrap(), is(TENDRIL_OK, ""));
        });
        assert_eq!(client.close(0), is(TENDRIL_OK, ""));
        assert_eq!(client.no_bytes(0), is(CLOSED, "stream_closed"));
    }
}

#[test]
fn every_close_returns_the_result_of_the_first() {
    let world = World::new(1);

    // The peer discards what it has not read, and that is OK too.
    let Ends { host, client, .. } = &world.streams();
    client.write_all(b"never read");
    let (one, two) = (Caller::default(), Caller::default());
    let (first, ()) = beside(
        client,
        || one.run(|| client.close(LONG)),
        || {
            one.waits();
            let (second, ()) = beside(
                client,
                || two.run(|| client.close(0)),
                || {
                    two.waits();
                    assert_eq!(host.close(LONG), is(TENDRIL_OK, ""));
                },
            );
            assert_eq!(second, is(TENDRIL_OK, ""));
        },
    );
    assert_eq!(first, is(TENDRIL_OK, ""));

    let Ends { host, client, .. } = &world.streams();
    let start = Instant::now();
    assert_eq!(client.close(400), is(CLOSED, "stream_timeout"));
    assert!(start.elapsed() >= Duration::from_millis(400));
    assert!(start.elapsed() < SOON);
    client.abort();
    assert_eq!(client.close(LONG), is(CLOSED, "stream_timeout"));
    assert_eq!(host.close(LONG), is(CLOSED, "stream_reset"));

    let Ends { client, .. } = &world.streams();
    assert_eq!(client.close(0), is(CLOSED, "stream_timeout"));

    let Ends { client, .. } = &world.streams();
    let caller = Caller::default();
    let (closed, ()) = beside(
        client,
        || caller.run(|| client.close(FOREVER)),
        || {
            caller.waits();
            client.abort();
        },
    );
    assert_eq!(closed, is(CLOSED, "stream_closed"));
}

/// An ML-DSA-65 key outside the library, which counts how often it is released.
struct Signer {
    key: SigningKeypair,
    dropped: AtomicUsize,
}

unsafe extern "C" fn sign(
    ctx: *mut c_void,
    msg: *const u8,
    msg_len: usize,
    _mldsa_ctx: *const u8,
    _mldsa_ctx_len: usize,
    out_sig: *mut u8,
    out_sig_len: usize,
) -> i32 {
    let (signer, msg, out) = unsafe {
        (
            &*ctx.cast::<Signer>(),
            std::slice::from_raw_parts(msg, msg_len),
            std::slice::from_raw_parts_mut(out_sig, out_sig_len),
        )
    };
    out.copy_from_slice(&signer.key.sign(msg).unwrap()[ED25519_SIG_LEN..]);
    TENDRIL_OK
}

unsafe extern "C" fn drop_signer(ctx: *mut c_void) {
    let signer = unsafe { Arc::from_raw(ctx.cast_const().cast::<Signer>()) };
    signer.dropped.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn a_stream_outlives_its_session_and_endpoint_and_keeps_the_signer() {
    for wire in WIRES {
        let signer = Arc::new(Signer {
            key: SigningKeypair::from_seeds([0x81; 32], [0x91; 32]),
            dropped: AtomicUsize::new(0),
        });
        let public = signer.key.public_bytes()[32..].to_vec();
        let descriptor = TendrilMlDsa65Signer {
            ctx: Arc::into_raw(Arc::clone(&signer)).cast_mut().cast(),
            public_key: public.as_ptr(),
            public_key_len: public.len(),
            sign: Some(sign),
            drop_ctx: Some(drop_signer),
        };
        let world = World::with_client_signer(wire, Some(&descriptor));
        let Ends {
            host,
            client,
            host_session,
            client_session,
        } = world.streams();
        drop((world, host_session, client_session));

        client.write_all(b"still here");
        assert_eq!(client.shutdown_write(), is(TENDRIL_OK, ""));
        assert_eq!(host.to_end(), b"still here");
        host.write_all(b"so am I");
        assert_eq!(host.shutdown_write(), is(TENDRIL_OK, ""));
        assert_eq!(client.to_end(), b"so am I");
        assert_eq!(client.close(LONG), is(TENDRIL_OK, ""));
        assert_eq!(signer.dropped.load(Ordering::SeqCst), 0);
        let start = Instant::now();
        drop((client, host));
        assert!(start.elapsed() < Duration::from_secs(1), "free blocks");
        assert_eq!(signer.dropped.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn a_freed_stream_finishes_only_after_its_shutdown() {
    for wire in WIRES {
        let world = World::new(wire);
        for shut in [true, false] {
            let Ends {
                host,
                client,
                host_session: _host_session,
                client_session,
            } = world.streams();
            let data = pattern(200_000);
            client.write_all(&data);
            if shut {
                assert_eq!(client.shutdown_write().0, TENDRIL_OK);
            }
            let start = Instant::now();
            drop((client, client_session));
            assert!(start.elapsed() < Duration::from_secs(1), "free blocks");
            if shut {
                same(&host.to_end(), &data, "after a free");
                continue;
            }
            assert_eq!(host.rest().1, is(CLOSED, "stream_reset"));
        }
        unsafe { tendril_stream_free(ptr::null_mut()) };
    }
}

/// Stream, session, endpoint: the usual order of destructors.
#[test]
fn the_last_free_cuts_the_tail_and_the_peer_sees_no_clean_end() {
    for wire in WIRES {
        let world = World::new(wire);
        // More than the window: the host has to read before the rest can leave.
        let Ends {
            host,
            client,
            host_session: _host_session,
            client_session,
        } = world.streams_with(&json!({"window": 65_536}), &json!({}));
        let data = pattern(200_000);
        client.write_all(&data);
        assert_eq!(client.shutdown_write().0, TENDRIL_OK);
        drop(client);
        drop(client_session);
        drop(world.client);
        let (got, end) = host.rest();
        assert_eq!(end, is(CLOSED, "stream_reset"), "after {}", got.len());
        assert!(got.len() < data.len() && data.starts_with(&got));
    }
}

#[test]
fn a_revoke_ends_a_blocked_read_and_hides_unread_bytes() {
    for wire in WIRES {
        for unread in [false, true] {
            let world = World::new(wire);
            let Ends { host, client, .. } = &world.streams();
            if unread {
                client.write_all(b"0123456789");
                assert_eq!(host.bytes(1), b"0");
                world.host.revoke(&world.client_id);
                let deadline = Instant::now() + Duration::from_secs(2);
                while host.write(b"x", 0).0.0 != CLOSED {
                    assert!(Instant::now() < deadline, "the revoke has no effect");
                    thread::sleep(Duration::from_millis(1));
                }
            } else {
                let caller = Caller::default();
                let mut revoked = None;
                let ((read, at), ()) = beside(
                    host,
                    || (caller.run(|| host.no_bytes(FOREVER)), Instant::now()),
                    || {
                        caller.waits();
                        revoked = Some(Instant::now());
                        world.host.revoke(&world.client_id);
                    },
                );
                assert_eq!(read, is(CLOSED, "peer_revoked"));
                let took = at.duration_since(revoked.unwrap());
                assert!(took < Duration::from_secs(2), "{took:?}");
            }
            assert_eq!(host.no_bytes(0), is(CLOSED, "peer_revoked"));
            assert_eq!(host.write(b"x", 0), (is(CLOSED, "peer_revoked"), 0));
            assert_eq!(host.close(LONG), is(CLOSED, "peer_revoked"));
            assert_eq!(client.no_bytes(LONG), is(REFUSED, "refused_revoked"));
            assert_eq!(client.write(b"x", 0), (is(REFUSED, "refused_revoked"), 0));
        }
    }
}

/// Another endpoint on the same state directory stands for another process.
/// Not a stream: what the manual says about the messages of a revoked peer.
#[test]
fn a_revoke_leaves_a_message_session_until_the_next_rekey() {
    for wire in WIRES {
        let world = World::new(wire);
        let (host, client) = world.sessions(false);
        let allowed = || {
            let mut allowed = 9;
            let cap = cs("notes.sync");
            let rc = unsafe { tendril_session_authorize(host.0, cap.as_ptr(), &raw mut allowed) };
            assert_eq!(rc, TENDRIL_OK);
            allowed
        };
        host.grant(&["notes.sync"]);
        client.event_named("grant_updated");
        assert_eq!(allowed(), 1);
        world.host.revoke(&world.client_id);
        assert_eq!(allowed(), 0);
        for (from, to) in [(&client, &host), (&host, &client)] {
            assert_eq!(from.send(b"a message"), is(TENDRIL_OK, ""));
            to.event_named("data");
        }
        assert_eq!(unsafe { tendril_session_rekey(client.0) }, TENDRIL_OK);
        let ended = host.event();
        assert!(ended.is_err(), "{ended:?}");
        assert_ne!(host.send(b"a message").0, TENDRIL_OK);
    }
}

#[test]
fn a_revoke_by_another_process_ends_a_blocked_read() {
    let world = World::new(1);
    let Ends { host, .. } = &world.streams();
    let caller = Caller::default();
    let (read, ()) = beside(
        host,
        || caller.run(|| host.no_bytes(LONG)),
        || {
            caller.waits();
            Ep::new(&world.tmp.path().join("host"), None).revoke(&world.client_id);
        },
    );
    assert_eq!(read, is(CLOSED, "peer_revoked"));
}

#[test]
fn required_cap_is_checked_at_the_open() {
    for wire in WIRES {
        let world = World::new(wire);
        world.streams_with(&json!({"required_cap": "fs.read"}), &json!({}));
        let (host, client) = world.sessions(true);
        let ends = open_both(
            (&host, &json!({"required_cap": "fs.write"})),
            (&client, &json!({})),
        );
        assert_eq!(ends.0.err(), Some(is(REFUSED, "stream_denied")));
        assert_eq!(ends.1.err(), Some(is(REFUSED, "stream_denied")));
    }
}

#[test]
fn a_grant_that_loses_required_cap_ends_the_stream() {
    for wire in WIRES {
        let world = World::new(wire);
        let Ends {
            host,
            client,
            host_session,
            ..
        } = &world.streams_with(&json!({"required_cap": "fs.read"}), &json!({}));
        client.write_all(b"allowed");
        assert_eq!(host.bytes(64), b"allowed");
        host_session.grant(&["fs.read", "notes.sync"]);
        client.write_all(b"still");
        assert_eq!(host.bytes(64), b"still");

        let caller = Caller::default();
        let start = Instant::now();
        let (read, ()) = beside(
            client,
            || caller.run(|| client.no_bytes(FOREVER)),
            || {
                caller.waits();
                host_session.grant(&["notes.sync"]);
                assert_eq!(host.no_bytes(LONG), is(REFUSED, "stream_denied"));
            },
        );
        assert_eq!(read, is(REFUSED, "stream_denied"));
        assert!(start.elapsed() < SOON);
        assert_eq!(host.write(b"x", 0), (is(REFUSED, "stream_denied"), 0));
    }
}

#[test]
fn both_sides_must_ask_for_a_stream() {
    for wire in WIRES {
        let world = World::new(wire);
        let (host, client) = world.sessions(false);
        for session in [&host, &client] {
            let open = session.open(&json!({}), 1_000);
            assert_eq!(open.err(), Some(is(INVALID, "stream_not_negotiated")));
        }
        assert_eq!(client.send(b"a message"), is(TENDRIL_OK, ""));
        assert_eq!(host.event_named("data")["data_b64"], "YSBtZXNzYWdl");

        // Each call replaces the whole configuration.
        assert_eq!(world.host.configure(&json!({})).0, TENDRIL_OK);
        let (_accepted, dialed) = world.accept_beside(|| world.connect(true).err());
        assert_eq!(dialed.as_deref(), Some("stream_unsupported"));
    }
}

#[test]
fn the_host_limits_its_streams() {
    let world = World::new(1);
    for bad in [
        json!({"max_streams": 0}),
        json!({"max_streams": 4097}),
        json!({"max_streams": -1}),
        json!({"max_streams_per_peer": 0}),
        json!({"max_streams_per_peer": 65}),
        json!({"max_streams": 4, "max_streams_per_peer": 5}),
        json!({"accept_streams": 1}),
    ] {
        assert_eq!(world.host.configure(&bad), is(INVALID, ""), "{bad}");
    }
    for good in [
        json!({"accept_streams": true, "max_streams": 4096, "max_streams_per_peer": 4096}),
        json!({"accept_streams": true, "max_streams": 1}),
    ] {
        assert_eq!(world.host.configure(&good), is(TENDRIL_OK, ""), "{good}");
    }
    let _held = world.streams();
    let (accepted, opened) =
        world.accept_beside(|| world.connect(true).unwrap().open(&json!({}), LONG).err());
    assert!(accepted.is_empty());
    assert_eq!(opened, Some(is(CLOSED, "stream_busy")));
}

#[test]
fn a_new_configuration_leaves_open_streams_alone() {
    for wire in WIRES {
        let world = World::new(wire);
        let configure = |config| assert_eq!(world.host.configure(&config).0, TENDRIL_OK);
        let open = [world.streams(), world.streams()];
        let still_open = || {
            for Ends { host, client, .. } in &open {
                client.write_all(b"request");
                assert_eq!(host.bytes(64), b"request");
                host.write_all(b"answer");
                assert_eq!(client.bytes(64), b"answer");
            }
        };
        configure(json!({"accept_streams": true, "max_streams": 1}));
        let (accepted, opened) =
            world.accept_beside(|| world.connect(true).unwrap().open(&json!({}), LONG).err());
        assert!(accepted.is_empty());
        assert_eq!(opened, Some(is(CLOSED, "stream_busy")));
        still_open();

        configure(json!({}));
        let (_accepted, dialed) = world.accept_beside(|| world.connect(true).err());
        assert_eq!(dialed.as_deref(), Some("stream_unsupported"));
        still_open();

        configure(json!({"accept_streams": true, "max_streams": 3}));
        world.streams();
        still_open();
    }
}

#[test]
fn a_bad_open_changes_nothing() {
    let world = World::new(1);
    let (host, client) = world.sessions(true);
    let out_of_bounds = Some(is(INVALID, "stream_invalid_config"));
    for options in [
        json!({"window": 65_535}),
        json!({"window": 16_777_217}),
        json!({"window": u64::MAX}),
        json!({"max_send_window": 0}),
        json!({"max_send_window": 1_u64 << 32}),
        json!({"keepalive_ms": 999}),
        json!({"keepalive_ms": 3_600_001}),
        json!({"keepalive_ms": u64::MAX}),
    ] {
        let failed = client.open(&options, LONG).err();
        assert_eq!(failed, out_of_bounds, "{options}");
    }
    for timeout_ms in [0, 999, 60_001, FOREVER] {
        let failed = client.open(&json!({}), timeout_ms).err();
        assert_eq!(failed, out_of_bounds, "timeout_ms {timeout_ms}");
    }
    for options in [
        "{",
        "[]",
        r#"{"windows": 65536}"#,
        r#"{"window": "1"}"#,
        r#"{"window": -1}"#,
    ] {
        let failed = client.open_raw(cs(options).as_ptr(), LONG).err();
        assert_eq!(failed, Some(is(INVALID, "")), "{options}");
    }
    let null = Sess(ptr::null_mut());
    assert_eq!(null.open(&json!({}), LONG).err(), Some(is(INVALID, "")));
    assert_eq!(null.is_stream(), INVALID);
    let rc = unsafe { tendril_session_open_stream(client.0, ptr::null(), LONG, ptr::null_mut()) };
    assert_eq!(rc, INVALID);

    let least = json!({"window": 65_536, "max_send_window": 65_536, "keepalive_ms": 0});
    let most = json!({
        "window": 16_777_216,
        "max_send_window": 16_777_216,
        "keepalive_ms": 3_600_000,
        "required_cap": null,
    });
    let (host_stream, client_stream) = open_both((&host, &least), (&client, &most));
    let (host_stream, client_stream) = (host_stream.unwrap(), client_stream.unwrap());
    for session in [&host, &client] {
        let again = session.open_raw(ptr::null(), LONG).err();
        assert_eq!(again, Some(is(INVALID, "stream_already_open")));
    }
    client_stream.write_all(b"works");
    assert_eq!(host_stream.bytes(64), b"works");
}

#[test]
fn null_arguments_are_refused() {
    let world = World::new(1);
    let Ends { client, .. } = &world.streams();
    let (null, mut byte, mut n) = (ptr::null_mut::<TendrilStream>(), 0u8, 7usize);
    unsafe {
        assert_eq!(
            tendril_stream_read(null, &raw mut byte, 1, 0, &raw mut n),
            INVALID
        );
        assert_eq!(
            tendril_stream_write(null, &raw const byte, 1, 0, &raw mut n),
            INVALID
        );
        assert_eq!(n, 0);
        assert_eq!(tendril_stream_shutdown_write(null), INVALID);
        assert_eq!(tendril_stream_close(null, 0), INVALID);
        assert_eq!(tendril_stream_abort(null), INVALID);
        assert_eq!(tendril_stream_cancel(null, 1), INVALID);
        let out = ptr::null_mut();
        assert_eq!(
            tendril_stream_read(client.0, &raw mut byte, 1, 0, out),
            INVALID
        );
        assert_eq!(
            tendril_stream_write(client.0, &raw const byte, 1, 0, out),
            INVALID
        );
        let none = ptr::null_mut();
        assert_eq!(
            tendril_stream_read(client.0, none, 1, 0, &raw mut n),
            INVALID
        );
        assert_eq!(
            tendril_stream_write(client.0, none, 1, 0, &raw mut n),
            INVALID
        );
        assert_eq!(
            tendril_stream_read(client.0, none, 0, 0, &raw mut n),
            TENDRIL_OK
        );
        assert_eq!(
            tendril_stream_write(client.0, none, 0, 0, &raw mut n),
            TENDRIL_OK
        );
    }
}

#[test]
fn a_stream_session_takes_no_messages_and_still_grants() {
    for wire in WIRES {
        let world = World::new(wire);
        let Ends {
            host,
            client,
            host_session,
            client_session,
        } = &world.streams();
        for session in [host_session, client_session] {
            assert_eq!(session.send(b"a message"), is(INVALID, "stream_session"));
        }
        host_session.grant(&["notes.sync"]);
        let event = client_session.event_named("grant_updated");
        assert_eq!(event["grant"]["caps"], json!(["notes.sync"]));

        client.write_all(b"goes on");
        assert_eq!(host.bytes(64), b"goes on");
        let (closed, ()) = beside(
            client,
            || client.close(LONG),
            || assert_eq!(host.close(LONG), is(TENDRIL_OK, "")),
        );
        assert_eq!(closed, is(TENDRIL_OK, ""));
        for session in [host_session, client_session] {
            assert_eq!(session.event_named("closed")["code"], 1000);
            assert_eq!(session.event(), Err(TENDRIL_EOF));
        }
    }
}

#[test]
fn the_end_of_the_session_ends_its_stream() {
    for wire in WIRES {
        let world = World::new(wire);
        for close in [false, true] {
            let Ends {
                host,
                client,
                client_session,
                host_session: _host_session,
            } = &world.streams();
            let caller = Caller::default();
            let (read, ()) = beside(
                client,
                || caller.run(|| client.no_bytes(FOREVER)),
                || {
                    caller.waits();
                    if close {
                        client_session.close();
                    } else {
                        client_session.shutdown();
                    }
                },
            );
            assert_eq!(read, is(CLOSED, "stream_closed"), "close {close}");
            // The peer hears of it while every handle is still there.
            let start = Instant::now();
            assert_eq!(host.no_bytes(LONG), is(CLOSED, "stream_reset"));
            let events: &[&str] = if close { &["closed"] } else { &[] };
            assert_eq!(client_session.events_to_end(), events, "close {close}");
            assert!(start.elapsed() < SOON, "close {close}");
            let again = client_session.open(&json!({}), LONG).err();
            assert_eq!(again, Some(is(CLOSED, "stream_closed")), "close {close}");
        }
    }
}

#[test]
fn a_session_shutdown_ends_a_freed_stream_that_still_finishes() {
    for wire in WIRES {
        let world = World::new(wire);
        // More than the window: the stream cannot finish before the host reads.
        let Ends {
            host,
            client,
            client_session,
            host_session: _host_session,
        } = world.streams_with(&json!({"window": 65_536}), &json!({}));
        let data = pattern(200_000);
        client.write_all(&data);
        assert_eq!(client.shutdown_write(), is(TENDRIL_OK, ""));
        drop(client);
        client_session.shutdown();
        let start = Instant::now();
        assert_eq!(client_session.events_to_end(), [""; 0]);
        let (got, end) = host.rest();
        assert_eq!(end, is(CLOSED, "stream_reset"), "after {}", got.len());
        assert!(got.len() < data.len() && data.starts_with(&got));
        // Well before the stream gives up by itself.
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}

#[test]
fn a_session_shutdown_leaves_a_finished_stream_its_clean_end() {
    for wire in WIRES {
        let world = World::new(wire);
        for freed in [false, true] {
            let Ends {
                host,
                client,
                client_session,
                host_session: _host_session,
            } = world.streams();
            client.write_all(b"request");
            let (closed, ()) = beside(
                &client,
                || client.close(LONG),
                || {
                    assert_eq!(host.to_end(), b"request");
                    assert_eq!(host.shutdown_write(), is(TENDRIL_OK, ""));
                },
            );
            assert_eq!(closed, is(TENDRIL_OK, ""));
            let _kept = if freed {
                drop(client);
                None
            } else {
                Some(client)
            };
            client_session.shutdown();
            assert_eq!(host.close(LONG), is(TENDRIL_OK, ""), "freed {freed}");
        }
    }
}

#[test]
fn a_session_that_never_opened_its_stream_tells_the_peer_only_with_a_close() {
    for wire in WIRES {
        let world = World::new(wire);
        let (host, client) = world.sessions(true);
        client.shutdown();
        let failed = host.open(&json!({}), 1_000).err();
        assert_eq!(failed, Some(is(CLOSED, "stream_open_timeout")));

        let (host, client) = world.sessions(true);
        client.close();
        let start = Instant::now();
        let failed = host.open(&json!({}), LONG).err();
        assert_eq!(failed, Some(is(CLOSED, "stream_reset")));
        assert!(start.elapsed() < SOON);
    }
}

#[test]
fn an_open_ends_without_the_peer() {
    for wire in WIRES {
        let world = World::new(wire);
        let (_host, client) = world.sessions(true);
        let start = Instant::now();
        let failed = client.open(&json!({}), 1_000).err();
        assert_eq!(failed, Some(is(CLOSED, "stream_open_timeout")));
        assert!(start.elapsed() >= Duration::from_secs(1));

        let (host, client) = world.sessions(true);
        let caller = Caller::default();
        let (opened, ()) = while_blocked(
            || client.shutdown(),
            || caller.run(|| client.open(&json!({}), LONG).err()),
            || {
                caller.waits();
                client.shutdown();
            },
        );
        assert_eq!(opened, Some(is(CLOSED, "stream_closed")));
        // The client's side was open, so this open can succeed before it reads the reset.
        let start = Instant::now();
        let told = match host.open(&json!({}), LONG) {
            Ok(stream) => stream.no_bytes(LONG),
            Err(failed) => failed,
        };
        assert_eq!(told, is(CLOSED, "stream_reset"));
        assert!(start.elapsed() < SOON);
        assert_eq!(client.events_to_end(), [""; 0]);

        let (_host, client) = world.sessions(true);
        client.shutdown();
        let failed = client.open(&json!({}), LONG).err();
        assert_eq!(failed, Some(is(CLOSED, "stream_closed")));
    }
}
