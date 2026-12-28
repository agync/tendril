//! `tendril pipe` against `tendril serve --expose`. The local service is a TCP server of the test.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tempfile::TempDir;
use tendril_core::grants::Grant;
use tendril_core::identity::parse_rfc3339_utc;
use tendril_relay::{MAX_RELAY_FRAME_LEN, RelayServerMsg};
use tendril_runtime::providers::hints::{HintDialerConfig, HintDialers};
use tendril_runtime::{
    ConcurrentSession, ConnectOpts, DEFAULT_PRE_AUTH_TIMEOUT, DirectListener, PathListener,
    RefusalState, RosterAccess, SessionDriver, SessionStream, SessionStreamConfig, StateStore,
    V2ResponderState, V2SessionDriver,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;

/// A guard against a hang, never a speed limit.
const GUARD: Duration = Duration::from_secs(60);
const HOST_ID: &str = "pipe-host";
const DENIED: u8 = 0x01;
/// Well under the guard: a revoke or an expired grant is seen within about 2 s.
const CUT: Duration = Duration::from_secs(10);

fn tendril(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tendril"))
        .arg("--state-dir")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run tendril")
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let out = tendril(dir, args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("json")
}

fn wait_exit(child: &mut Child) -> i32 {
    let until = Instant::now() + GUARD;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return status.code().expect("ended by a signal");
        }
        if Instant::now() > until {
            let _ = child.kill();
            panic!("the process did not exit");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// A `tendril serve` child and the JSON lines of its stdout.
struct Host {
    child: Child,
    events: Receiver<Value>,
    endpoint: String,
    listening: Value,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Host {
    fn start(dir: &Path, args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tendril"))
            .arg("--state-dir")
            .arg(dir)
            .args(["serve", "--listen", "127.0.0.1:0"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn serve");
        let stdout = BufReader::new(child.stdout.take().expect("serve stdout"));
        let (lines, events) = mpsc::channel();
        thread::spawn(move || {
            for line in stdout.lines() {
                let Ok(line) = line else { return };
                if lines.send(json(&line)).is_err() {
                    return;
                }
            }
        });
        let listening = events.recv_timeout(GUARD).expect("listening line");
        let endpoint = listening["direct_endpoint"]
            .as_str()
            .expect("direct_endpoint")
            .to_owned();
        Self {
            child,
            events,
            endpoint,
            listening,
        }
    }

    /// The next line with this `event`; others are skipped.
    fn event(&self, name: &str) -> Value {
        let until = Instant::now() + GUARD;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(line) if line["event"] == name => return line,
                Ok(_) => {}
                Err(err) => panic!("no {name} event: {err}"),
            }
        }
    }
}

/// A host and a client that have paired and confirmed each other.
struct World {
    host: TempDir,
    client: TempDir,
    device: String,
    v2: bool,
}

impl World {
    fn paired(v2: bool) -> Self {
        let host = TempDir::new().expect("host dir");
        let client = TempDir::new().expect("client dir");
        ok(host.path(), &["init", "--host-id", HOST_ID]);
        let mut world = Self {
            host,
            client,
            device: String::new(),
            v2,
        };
        world.device = world.pair(world.client.path());
        world
    }

    /// Makes `client` a new device and pairs it with the host. Returns its id.
    fn pair(&self, client: &Path) -> String {
        let device = json(&ok(client, &["init"]))["device_id"]
            .as_str()
            .expect("device_id")
            .to_owned();
        let serve = self.serve(&["--issue-code", "lan"]);
        let code = serve.listening["pairing_code"].as_str().expect("code");
        let mut args = vec!["pair", "--endpoint", &serve.endpoint, "--code", code];
        if self.v2 {
            args.push("--wire-v2");
        }
        let sas = json(&ok(client, &args))["sas"]
            .as_str()
            .expect("sas")
            .to_owned();
        serve.event("paired");
        ok(client, &["confirm", HOST_ID, "--sas", &sas]);
        ok(self.host.path(), &["confirm", &device, "--sas", &sas]);
        device
    }

    fn serve(&self, args: &[&str]) -> Host {
        let mut all = args.to_vec();
        if self.v2 {
            all.push("--wire-v2");
        }
        Host::start(self.host.path(), &all)
    }

    fn expose(&self, services: &[(&str, SocketAddr)]) -> Host {
        let specs: Vec<String> = services
            .iter()
            .map(|(name, addr)| format!("{name}={addr}"))
            .collect();
        let args: Vec<&str> = specs.iter().flat_map(|s| ["--expose", s]).collect();
        self.serve(&args)
    }

    fn mint(&self, caps: &[&str], ttl_secs: u64) -> String {
        self.mint_for(&self.device, caps, ttl_secs)
    }

    fn mint_for(&self, device: &str, caps: &[&str], ttl_secs: u64) -> String {
        let ttl = ttl_secs.to_string();
        let mut args = vec!["mint", device, "--ttl-secs", &ttl];
        for cap in caps {
            args.extend(["--cap", cap]);
        }
        ok(self.host.path(), &args).trim().to_owned()
    }

    fn pipe_command(&self, host: &str, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tendril"));
        command.arg("--state-dir").arg(self.client.path()).args([
            "pipe",
            "--target",
            HOST_ID,
            "--endpoint",
            host,
        ]);
        if self.v2 {
            command.arg("--wire-v2");
        }
        command
            .args(args)
            .env("RUST_LOG", "trace")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Runs one `pipe` with `input` on stdin until it exits.
    fn pipe(&self, host: &Host, args: &[&str], input: &[u8]) -> Done {
        let mut pipe = Pipe::spawn(self.pipe_command(&host.endpoint, args));
        pipe.send(input);
        pipe.stdin = None;
        pipe.finish()
    }

    /// The client's session as a byte stream, for requests that `pipe` never sends.
    async fn raw(&self, endpoint: &str, grant: Option<&str>) -> SessionStream {
        self.raw_from(self.client.path(), endpoint, grant).await
    }

    /// [`Self::raw`] as the device whose state is in `dir`.
    async fn raw_from(&self, dir: &Path, endpoint: &str, grant: Option<&str>) -> SessionStream {
        let store = Arc::new(StateStore::open_or_create(dir).expect("store"));
        let identity = Arc::new(store.load_identity().expect("identity"));
        let access = RosterAccess::from_store(store)
            .expect("roster")
            .with_local_signer(
                identity.host_id(),
                identity.signing_key().public_key().clone(),
            );
        let dialers = Arc::new(HintDialers::new(HintDialerConfig::default()));
        let mut opts = ConnectOpts::new(dialers).with_stream(true);
        opts.operator_endpoint = Some(endpoint.to_owned());
        opts.grant = grant.map(|g| serde_json::from_str::<Grant>(g).expect("grant"));
        let cfg = SessionStreamConfig::new();
        if self.v2 {
            let found =
                V2SessionDriver::connect_with_policy_and_store(identity, HOST_ID, &access, opts)
                    .await
                    .expect("v2 connect");
            Arc::new(found.session.into_concurrent())
                .open_stream(access, cfg)
                .await
                .expect("open")
        } else {
            let found =
                SessionDriver::connect_with_policy_and_store(identity, HOST_ID, &access, opts)
                    .await
                    .expect("connect");
            Arc::new(found.session.into_concurrent())
                .open_stream(access, cfg)
                .await
                .expect("open")
        }
    }
}

/// How a `pipe` ended.
struct Done {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
}

impl Done {
    #[track_caller]
    fn expect(self, code: i32) -> Self {
        assert_eq!(self.code, code, "stderr: {}", tail(&self.stderr));
        self
    }
}

fn tail(text: &str) -> &str {
    let mut from = text.len().saturating_sub(4000);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    &text[from..]
}

/// A running `pipe`.
struct Pipe {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<Receiver<Vec<u8>>>,
    stderr: Option<thread::JoinHandle<String>>,
    got: Vec<u8>,
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Pipe {
    fn spawn(command: Command) -> Self {
        let mut pipe = Self::spawn_unread(command);
        pipe.start_reading();
        pipe
    }

    fn start_reading(&mut self) {
        let mut out = self.child.stdout.take().expect("stdout");
        let (chunks, stdout) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = vec![0; 64 * 1024];
            loop {
                match out.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) if chunks.send(buf[..n].to_vec()).is_err() => return,
                    Ok(_) => {}
                }
            }
        });
        self.stdout = Some(stdout);
    }

    /// A `pipe` whose stdout nobody reads.
    fn spawn_unread(mut command: Command) -> Self {
        let mut child = command.spawn().expect("spawn pipe");
        let mut err = child.stderr.take().expect("stderr");
        let stderr = thread::spawn(move || {
            let mut text = Vec::new();
            let _ = err.read_to_end(&mut text);
            String::from_utf8_lossy(&text).into_owned()
        });
        Self {
            stdin: child.stdin.take(),
            child,
            stdout: None,
            stderr: Some(stderr),
            got: Vec::new(),
        }
    }

    fn send(&mut self, data: &[u8]) {
        // A `pipe` that is refused does not read its stdin.
        let _ = self.stdin.as_mut().expect("stdin is open").write_all(data);
    }

    /// Reads stdout until it holds `len` bytes.
    fn read_until(&mut self, len: usize) -> &[u8] {
        let stdout = self.stdout.as_ref().expect("stdout is read");
        while self.got.len() < len {
            let chunk = stdout.recv_timeout(GUARD).expect("more stdout");
            self.got.extend(chunk);
        }
        &self.got
    }

    /// Whether stdout begins with `data`; `false` when it ends before.
    fn echoes(&mut self, data: &[u8]) -> bool {
        let stdout = self.stdout.as_ref().expect("stdout is read");
        while self.got.len() < data.len() {
            match stdout.recv_timeout(GUARD) {
                Ok(chunk) => self.got.extend(chunk),
                Err(RecvTimeoutError::Disconnected) => return false,
                Err(RecvTimeoutError::Timeout) => panic!("stdout did not end"),
            }
        }
        self.got.starts_with(data)
    }

    /// Reads stdout to its end.
    fn read_all(&mut self) -> Vec<u8> {
        if let Some(stdout) = &self.stdout {
            loop {
                match stdout.recv_timeout(GUARD) {
                    Ok(chunk) => self.got.extend(chunk),
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => panic!("stdout did not end"),
                }
            }
        }
        self.got.clone()
    }

    fn finish(&mut self) -> Done {
        let code = wait_exit(&mut self.child);
        let stdout = self.read_all();
        let stderr = self.stderr.take().expect("once").join().expect("stderr");
        Done {
            code,
            stdout,
            stderr,
        }
    }
}

/// The local service: every accepted connection, in the order of the accepts.
struct Service {
    addr: SocketAddr,
    accepted: Receiver<TcpStream>,
}

impl Service {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind service");
        let addr = listener.local_addr().expect("addr");
        let (streams, accepted) = mpsc::channel();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                stream.set_read_timeout(Some(GUARD)).expect("timeout");
                stream.set_write_timeout(Some(GUARD)).expect("timeout");
                if streams.send(stream).is_err() {
                    return;
                }
            }
        });
        Self { addr, accepted }
    }

    fn next(&self) -> TcpStream {
        self.accepted.recv_timeout(GUARD).expect("a connection")
    }

    /// The next connection of the host: another program probes new loopback ports with a
    /// `GET`. The host's connection must send bytes or its end.
    fn next_from_host(&self) -> TcpStream {
        loop {
            let stream = self.next();
            let mut head = [0; 4];
            stream.peek(&mut head).expect("first bytes");
            if &head != b"GET " {
                return stream;
            }
        }
    }

    /// Runs `serve` for every connection from now on.
    fn each(self, serve: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
        let serve = Arc::new(serve);
        let addr = self.addr;
        thread::spawn(move || {
            while let Ok(stream) = self.accepted.recv() {
                let serve = Arc::clone(&serve);
                thread::spawn(move || serve(stream));
            }
        });
        addr
    }

    /// An echo service. The receiver gets one message for each connection that ended.
    fn echo(self) -> (SocketAddr, Receiver<usize>) {
        let (ended, ends) = mpsc::channel();
        let addr = self.each(move |mut stream| {
            let mut buf = vec![0; 64 * 1024];
            let mut total = 0;
            while let Ok(n) = stream.read(&mut buf) {
                if total == 0 && buf[..n].starts_with(b"GET ") {
                    return;
                }
                if n == 0 || stream.write_all(&buf[..n]).is_err() {
                    break;
                }
                total += n;
            }
            let _ = stream.shutdown(Shutdown::Write);
            let _ = ended.send(total);
        });
        (addr, ends)
    }

    /// The connections made so far that are not the port probe of another program. A connection
    /// of the test itself marks the end of the queue, so nothing is missed and nothing sleeps.
    fn connections(&self) -> usize {
        let marker = TcpStream::connect(self.addr).expect("marker");
        let marker = marker.local_addr().expect("marker addr");
        let mut count = 0;
        loop {
            let mut stream = self.next();
            if stream.peer_addr().is_ok_and(|peer| peer == marker) {
                return count;
            }
            let mut head = [0; 4];
            if stream.read_exact(&mut head).is_err() || &head != b"GET " {
                count += 1;
            }
        }
    }
}

/// Reads until the connection ends, cleanly or not. A read that times out fails the test.
#[track_caller]
fn drain(stream: &mut TcpStream) -> usize {
    let mut buf = vec![0; 64 * 1024];
    let mut total = 0;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return total,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => return total,
            Err(err) => panic!("the connection did not end: {err}"),
        }
    }
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            state.to_le_bytes()[7]
        })
        .collect()
}

fn request(kind: u8, len: u8, name: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, len];
    bytes.extend_from_slice(name);
    bytes
}

fn named(name: &str) -> Vec<u8> {
    request(
        1,
        u8::try_from(name.len()).expect("short name"),
        name.as_bytes(),
    )
}

async fn reply(stream: &mut SessionStream) -> u8 {
    let mut byte = [0];
    tokio::time::timeout(GUARD, stream.read_exact(&mut byte))
        .await
        .expect("a reply in time")
        .expect("a reply");
    byte[0]
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().expect("runtime")
}

macro_rules! on_both_wires {
    ($($case:ident => $v1:ident, $v2:ident;)*) => {$(
        #[test]
        fn $v1() {
            $case(false);
        }

        #[test]
        fn $v2() {
            $case(true);
        }
    )*};
}

/// The security core: a request that is not authorized gets the one refusal byte, and no
/// connection to the local port is made.
fn refused_requests_never_open_a_connection(v2: bool) {
    let world = World::paired(v2);
    let service = Service::start();
    let host = world.expose(&[("echo", service.addr)]);
    let echo = world.mint(&["pipe.open:echo"], 600);
    let other = world.mint(&["pipe.open:other", "pipe.open:nope", "fs.read"], 600);
    let long = "a".repeat(33);
    let longest = "a".repeat(255);
    let cases: Vec<(&str, Option<&str>, Vec<u8>)> = vec![
        ("no grant", None, named("echo")),
        ("a grant for another service", Some(&other), named("echo")),
        (
            "an unknown name that is granted",
            Some(&other),
            named("nope"),
        ),
        ("an unknown name", Some(&echo), named("nope")),
        ("another request type", Some(&echo), request(2, 4, b"echo")),
        ("an empty name", Some(&echo), request(1, 0, b"")),
        (
            "a name of 33 bytes",
            Some(&echo),
            request(1, 33, long.as_bytes()),
        ),
        (
            "a name of 255 bytes",
            Some(&echo),
            request(1, 255, longest.as_bytes()),
        ),
        ("an upper case name", Some(&echo), named("Echo")),
        (
            "a name that is no text",
            Some(&echo),
            request(1, 4, &[0xff; 4]),
        ),
    ];
    runtime().block_on(async {
        for (case, grant, mut bytes) in cases {
            let mut stream = world.raw(&host.endpoint, grant).await;
            bytes.extend_from_slice(b"these bytes must reach no local port");
            stream.write_all(&bytes).await.expect("request");
            assert_eq!(reply(&mut stream).await, DENIED, "{case}");
            let _ = stream.close(GUARD).await;
            let closed = host.event("pipe_closed");
            assert_eq!(closed["peer_device_id"], world.device, "{case}");
        }
        // The host answers from the two bytes of the head, without waiting for more.
        for head in [[1, 33], [1, 255], [2, 4]] {
            let mut stream = world.raw(&host.endpoint, Some(&echo)).await;
            stream.write_all(&head).await.expect("head");
            assert_eq!(reply(&mut stream).await, DENIED, "{head:?} alone");
            let _ = stream.close(GUARD).await;
            host.event("pipe_closed");
        }
    });
    let fs = world.mint(&["fs.read"], 600);
    for (args, why) in [
        (vec!["echo"], "no grant"),
        (vec!["--grant", &fs, "echo"], "a grant without pipe.open"),
        (vec!["--grant", &echo, "nope"], "an unknown name"),
    ] {
        let done = world
            .pipe(&host, &args, b"nothing of this either")
            .expect(3);
        assert!(done.stdout.is_empty(), "{why}");
    }
    assert_eq!(service.connections(), 0);
}

fn a_grant_carries_8_mib_each_way(v2: bool) {
    let world = World::paired(v2);
    let (addr, ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    let grant = world.mint(&["pipe.open:echo"], 600);
    let sent = pattern(8 << 20, 7);
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "echo"]));
    let mut stdin = pipe.stdin.take().expect("stdin");
    let input = sent.clone();
    let writer = thread::spawn(move || stdin.write_all(&input));
    let done = pipe.finish().expect(0);
    writer
        .join()
        .expect("writer")
        .expect("all of stdin was taken");
    assert_eq!(done.stdout.len(), sent.len(), "{}", tail(&done.stderr));
    assert!(done.stdout == sent, "the bytes changed on the way");
    assert!(!done.stderr.is_empty(), "trace logs go to stderr");
    assert_eq!(ends.recv_timeout(GUARD), Ok(sent.len()));
    assert_eq!(host.event("pipe_opened")["service"], "echo");
}

fn a_host_without_expose_offers_no_stream(v2: bool) {
    let world = World::paired(v2);
    let host = world.serve(&[]);
    let done = world.pipe(&host, &["echo"], b"data").expect(5);
    assert!(done.stdout.is_empty());
}

fn message_sessions_work_beside_expose(v2: bool) {
    let world = World::paired(v2);
    let (addr, _ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    let grant = world.mint(&["fs.read"], 600);
    let mut args = vec![
        "dial",
        "--target",
        HOST_ID,
        "--endpoint",
        &host.endpoint,
        "--grant",
        &grant,
        "--message",
        "a message beside the pipes",
    ];
    if v2 {
        args.push("--wire-v2");
    }
    ok(world.client.path(), &args);
    host.event("session_established");
    assert_eq!(host.event("data")["utf8"], "a message beside the pipes");
}

/// Asks for `sink` as the device of `dir` and goes on sending behind the request, in many small
/// frames. Returns the reply.
async fn flood(world: &World, dir: &Path, endpoint: &str, grant: &str) -> u8 {
    let stream = world.raw_from(dir, endpoint, Some(grant)).await;
    let send = async {
        let mut writer = &stream;
        if writer.write_all(&named("sink")).await.is_ok() {
            for _ in 0..16 * 1024 {
                if writer.write_all(&[0]).await.is_err() {
                    break;
                }
            }
        }
        std::future::pending::<()>().await;
    };
    let mut reader = &stream;
    let mut byte = [0];
    tokio::select! {
        () = send => {}
        read = reader.read_exact(&mut byte) => {
            read.expect("a reply");
        }
    }
    byte[0]
}

/// The grant check takes the locks of a session in the order the session itself does. A peer
/// that goes on sending behind its request makes the two meet: in the wrong order the host never
/// answers, and two of its threads are lost to every other session.
fn a_peer_that_sends_behind_its_request_does_not_stall_the_host(v2: bool) {
    const ROUNDS: usize = 40;
    let world = World::paired(v2);
    let stranger = TempDir::new().expect("stranger dir");
    let sender = TempDir::new().expect("sender dir");
    let stranger_id = world.pair(stranger.path());
    let sender_id = world.pair(sender.path());
    let (echo, _ends) = Service::start().echo();
    let sink = Service::start().each(|mut stream| {
        drain(&mut stream);
    });
    let host = world.expose(&[("echo", echo), ("sink", sink)]);
    let denied = world.mint_for(&stranger_id, &["fs.read"], 600);
    let allowed = world.mint_for(&sender_id, &["pipe.open:sink"], 600);
    let grant = world.mint(&["pipe.open:echo"], 600);
    let mut pipe = open_echo(&world, &host, &["--grant", &grant, "echo"]);
    let message = world.mint(&["fs.read"], 600);
    let mut dial = vec![
        "dial",
        "--target",
        HOST_ID,
        "--endpoint",
        &host.endpoint,
        "--grant",
        &message,
        "--message",
        "beside the flood",
    ];
    if v2 {
        dial.push("--wire-v2");
    }
    let runtime = runtime();
    let mut echoed = b"ping".to_vec();
    for round in 0..ROUNDS {
        // Two connections a round: this keeps under the host's limit of 8 a second.
        thread::sleep(Duration::from_millis(300));
        let replies = runtime.block_on(async {
            tokio::time::timeout(GUARD, async {
                tokio::join!(
                    flood(&world, stranger.path(), &host.endpoint, &denied),
                    flood(&world, sender.path(), &host.endpoint, &allowed),
                )
            })
            .await
        });
        assert_eq!(replies.ok(), Some((DENIED, 0)), "round {round}");
        pipe.send(b"more");
        echoed.extend_from_slice(b"more");
        assert_eq!(pipe.read_until(echoed.len()), echoed, "round {round}");
        if round % 10 == 9 {
            ok(world.client.path(), &dial);
        }
    }
    pipe.stdin = None;
    pipe.finish().expect(0);
}

/// Starts an echo pipe and returns once a byte has made the round trip.
fn open_echo(world: &World, host: &Host, args: &[&str]) -> Pipe {
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, args));
    pipe.send(b"ping");
    assert_eq!(pipe.read_until(4), b"ping");
    pipe
}

fn revoke(world: &World) {
    ok(world.host.path(), &["revoke", &world.device]);
}

#[track_caller]
fn cut_in_time(since: Instant) {
    let took = since.elapsed();
    assert!(took < CUT, "ended {took:?} after the revoke");
}

fn a_revoke_ends_an_idle_pipe(v2: bool) {
    let world = World::paired(v2);
    let (addr, ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    let grant = world.mint(&["pipe.open:echo"], 600);
    let mut pipe = open_echo(&world, &host, &["--grant", &grant, "echo"]);
    revoke(&world);
    let revoked = Instant::now();
    pipe.finish().expect(3);
    cut_in_time(revoked);
    assert_eq!(ends.recv_timeout(GUARD), Ok(4));
}

/// The host waits on a service that reads nothing, so the copy itself sees no end.
fn a_revoke_frees_a_service_that_reads_nothing(v2: bool) {
    let world = World::paired(v2);
    let service = Service::start();
    let host = world.expose(&[("stuck", service.addr)]);
    let grant = world.mint(&["pipe.open:stuck"], 600);
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "stuck"]));
    let mut stdin = pipe.stdin.take().expect("stdin");
    let written = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&written);
    thread::spawn(move || {
        let chunk = vec![0x5a; 64 * 1024];
        while stdin.write_all(&chunk).is_ok() {
            count.fetch_add(chunk.len(), Ordering::SeqCst);
        }
    });
    host.event("pipe_opened");
    // Lets the buffers on the way fill up. The checks below do not depend on it.
    let mut before = 0;
    loop {
        thread::sleep(Duration::from_millis(500));
        let now = written.load(Ordering::SeqCst);
        if now == before && now > 0 {
            break;
        }
        before = now;
    }
    revoke(&world);
    let revoked = Instant::now();
    pipe.finish().expect(3);
    host.event("pipe_closed");
    cut_in_time(revoked);
    // Only now does the service read: what was on its way, and then the end.
    let mut stream = service.next_from_host();
    drain(&mut stream);
}

/// Both sides wait on their local end: the host on a silent service, the client on a stdout that
/// nobody reads.
fn a_revoke_ends_a_pipe_that_waits_on_its_local_ends(v2: bool) {
    let world = World::paired(v2);
    let silent = Service::start();
    let flood = Service::start();
    let host = world.expose(&[("silent", silent.addr), ("flood", flood.addr)]);
    let grant = world.mint(&["pipe.open:silent", "pipe.open:flood"], 600);

    let mut quiet = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "silent"]));
    quiet.send(b"last words");
    quiet.stdin = None;
    let mut service = silent.next_from_host();
    let mut heard = Vec::new();
    service.read_to_end(&mut heard).expect("the half close");
    assert_eq!(heard, b"last words");

    let mut unread =
        Pipe::spawn_unread(world.pipe_command(&host.endpoint, &["--grant", &grant, "flood"]));
    unread.stdin = None;
    let mut source = flood.next_from_host();
    let (ended, flood_ended) = mpsc::channel();
    let written = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&written);
    thread::spawn(move || {
        let chunk = vec![0xa5; 64 * 1024];
        while source.write_all(&chunk).is_ok() {
            count.fetch_add(chunk.len(), Ordering::SeqCst);
        }
        let _ = ended.send(());
    });
    let mut before = 0;
    loop {
        thread::sleep(Duration::from_millis(500));
        let now = written.load(Ordering::SeqCst);
        if now == before && now > 0 {
            break;
        }
        before = now;
    }

    revoke(&world);
    let revoked = Instant::now();
    quiet.finish().expect(3);
    unread.finish().expect(3);
    host.event("pipe_closed");
    host.event("pipe_closed");
    cut_in_time(revoked);
    flood_ended.recv_timeout(GUARD).expect("the flood ends");
    // The host has closed this connection too: a write fails soon.
    let until = Instant::now() + GUARD;
    while service.write_all(b"anybody there").is_ok() {
        assert!(Instant::now() < until, "the silent service was not closed");
        thread::sleep(Duration::from_millis(10));
    }
}

/// The host takes a grant that fails its check for no grant: the open pipe ends, and a new one is
/// denied before anything reaches the service.
fn a_grant_that_fails_ends_its_pipe_and_opens_no_other(v2: bool) {
    let world = World::paired(v2);
    let (addr, ends) = Service::start().echo();
    let unused = Service::start();
    let host = world.expose(&[("echo", addr), ("unused", unused.addr)]);
    let grant = world.mint(&["pipe.open:echo", "pipe.open:unused"], 600);
    let nonce = json(&grant)["nonce"].as_str().expect("nonce").to_owned();
    let mut pipe = open_echo(&world, &host, &["--grant", &grant, "echo"]);
    ok(world.host.path(), &["revoke-token", &nonce]);
    let revoked = Instant::now();
    pipe.finish().expect(3);
    cut_in_time(revoked);
    assert_eq!(ends.recv_timeout(GUARD), Ok(4));
    let done = world
        .pipe(&host, &["--grant", &grant, "unused"], b"no")
        .expect(3);
    assert!(done.stderr.contains("denied"), "{}", tail(&done.stderr));

    // `pipe` itself refuses an expired grant, so this one goes to the host by hand.
    let expired = world.mint(&["pipe.open:unused"], 1);
    thread::sleep(Duration::from_millis(2100));
    runtime().block_on(async {
        let mut stream = world.raw(&host.endpoint, Some(&expired)).await;
        stream.write_all(&named("unused")).await.expect("request");
        assert_eq!(reply(&mut stream).await, DENIED);
        let _ = stream.close(GUARD).await;
    });
    assert_eq!(unused.connections(), 0);
}

on_both_wires! {
    refused_requests_never_open_a_connection =>
        refused_requests_never_open_a_connection_v1, refused_requests_never_open_a_connection_v2;
    a_grant_carries_8_mib_each_way =>
        a_grant_carries_8_mib_each_way_v1, a_grant_carries_8_mib_each_way_v2;
    a_host_without_expose_offers_no_stream =>
        a_host_without_expose_offers_no_stream_v1, a_host_without_expose_offers_no_stream_v2;
    a_peer_that_sends_behind_its_request_does_not_stall_the_host =>
        a_peer_that_sends_behind_its_request_does_not_stall_the_host_v1,
        a_peer_that_sends_behind_its_request_does_not_stall_the_host_v2;
    message_sessions_work_beside_expose =>
        message_sessions_work_beside_expose_v1, message_sessions_work_beside_expose_v2;
    a_revoke_ends_an_idle_pipe =>
        a_revoke_ends_an_idle_pipe_v1, a_revoke_ends_an_idle_pipe_v2;
    a_grant_that_fails_ends_its_pipe_and_opens_no_other =>
        a_grant_that_fails_ends_its_pipe_and_opens_no_other_v1,
        a_grant_that_fails_ends_its_pipe_and_opens_no_other_v2;
    a_revoke_frees_a_service_that_reads_nothing =>
        a_revoke_frees_a_service_that_reads_nothing_v1,
        a_revoke_frees_a_service_that_reads_nothing_v2;
    a_revoke_ends_a_pipe_that_waits_on_its_local_ends =>
        a_revoke_ends_a_pipe_that_waits_on_its_local_ends_v1,
        a_revoke_ends_a_pipe_that_waits_on_its_local_ends_v2;
}

#[test]
fn a_pipe_runs_over_a_relay() {
    let relay_runtime = runtime();
    let relay = relay_runtime.block_on(async {
        tendril_relay::RelayServer::bind(tendril_relay::RelayConfig::default())
            .await
            .expect("bind relay")
            .spawn()
    });
    let url = relay.ws_url();
    let world = World::paired(false);
    let (addr, _ends) = Service::start().echo();
    let spec = format!("echo={addr}");
    let host = world.serve(&[
        "--relay",
        &url,
        "--relay-host",
        "localhost",
        "--expose",
        &spec,
    ]);
    let endpoint = host.listening["relay_endpoint"]
        .as_str()
        .expect("relay_endpoint");
    let grant = world.mint(&["pipe.open:echo"], 600);
    let sent = pattern(1 << 20, 11);
    let args = ["--relay-host", "localhost", "--grant", &grant, "echo"];
    let mut pipe = Pipe::spawn(world.pipe_command(endpoint, &args));
    let mut stdin = pipe.stdin.take().expect("stdin");
    let input = sent.clone();
    let writer = thread::spawn(move || stdin.write_all(&input));
    let done = pipe.finish().expect(0);
    writer
        .join()
        .expect("writer")
        .expect("all of stdin was taken");
    assert!(done.stdout == sent, "{}", tail(&done.stderr));
    assert_eq!(host.event("session_established")["provider"], "Relay");
}

#[test]
fn stdin_ends_first_and_the_answer_still_arrives() {
    let world = World::paired(false);
    let addr = Service::start().each(|mut stream| {
        let mut heard = Vec::new();
        if stream.read_to_end(&mut heard).is_ok() {
            heard.reverse();
            let _ = stream.write_all(&heard);
        }
    });
    let host = world.expose(&[("reverse", addr)]);
    let grant = world.mint(&["pipe.open:reverse"], 600);
    let done = world
        .pipe(&host, &["--grant", &grant, "reverse"], b"stressed")
        .expect(0);
    assert_eq!(done.stdout, b"desserts");
}

#[test]
fn stdout_ends_first_and_stdin_still_flows() {
    let world = World::paired(false);
    let (heard, hears) = mpsc::channel();
    let addr = Service::start().each(move |mut stream| {
        let _ = stream.write_all(b"greeting");
        let _ = stream.shutdown(Shutdown::Write);
        let mut got = Vec::new();
        if stream.read_to_end(&mut got).is_ok() {
            let _ = heard.send(got);
        }
    });
    let host = world.expose(&[("greet", addr)]);
    let grant = world.mint(&["pipe.open:greet"], 600);
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "greet"]));
    assert_eq!(
        pipe.read_all(),
        b"greeting",
        "stdout ends while stdin is open"
    );
    pipe.send(b"a late answer");
    pipe.stdin = None;
    pipe.finish().expect(0);
    loop {
        let got = hears.recv_timeout(GUARD).expect("what the service heard");
        if !got.starts_with(b"GET ") {
            assert_eq!(got, b"a late answer");
            break;
        }
    }
}

/// The service closes with input unread, which resets its connection.
#[test]
fn a_service_that_breaks_off_is_a_transport_error() {
    let world = World::paired(false);
    let service = Service::start();
    let host = world.expose(&[("rude", service.addr)]);
    let grant = world.mint(&["pipe.open:rude"], 600);
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "rude"]));
    // Stdin stays open, so only the break can end the pipe.
    pipe.send(b"never read");
    let source = service.next_from_host();
    drop(source);
    pipe.finish().expect(1);
    assert!(host.event("pipe_closed")["error"].is_string());
}

/// The service ends its side and then breaks off, while the client still sends. The client must
/// not take that for a clean end.
#[test]
fn a_service_that_breaks_off_after_its_end_is_a_transport_error() {
    let world = World::paired(false);
    let service = Service::start();
    let host = world.expose(&[("rude", service.addr)]);
    let grant = world.mint(&["pipe.open:rude"], 600);
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "rude"]));
    pipe.send(b"never read");
    let mut source = service.next_from_host();
    source.write_all(b"done").expect("answer");
    source.shutdown(Shutdown::Write).expect("end of the answer");
    // The end has reached stdout, so the client has all that the service wrote.
    assert_eq!(pipe.read_all(), b"done");
    drop(source);
    let until = Instant::now() + GUARD;
    while pipe.child.try_wait().expect("wait").is_none() {
        assert!(Instant::now() < until, "the pipe goes on");
        pipe.send(&[0; 4096]);
        thread::sleep(Duration::from_millis(20));
    }
    pipe.finish().expect(1);
    assert!(host.event("pipe_closed")["error"].is_string());
}

#[test]
fn a_closed_stdout_is_an_error_on_both_sides() {
    let world = World::paired(false);
    let service = Service::start();
    let host = world.expose(&[("flood", service.addr)]);
    let grant = world.mint(&["pipe.open:flood"], 600);
    let args = ["--grant", &grant, "flood"];
    let mut pipe = Pipe::spawn_unread(world.pipe_command(&host.endpoint, &args));
    drop(pipe.child.stdout.take());
    // Stdin stays open, so only the broken stdout can end the pipe.
    pipe.send(b"go");
    let mut source = service.next_from_host();
    thread::spawn(move || {
        let chunk = vec![0xa5; 64 * 1024];
        while source.write_all(&chunk).is_ok() {}
    });
    pipe.finish().expect(1);
    assert!(host.event("pipe_closed")["error"].is_string());
}

/// A host that stops answering leaves the connection open. The keepalive of `pipe` ends it.
#[cfg(unix)]
#[test]
fn a_dead_path_ends_the_pipe() {
    let world = World::paired(false);
    let (addr, _ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    let grant = world.mint(&["pipe.open:echo"], 600);
    let mut pipe = open_echo(&world, &host, &["--grant", &grant, "echo"]);
    let stopped = Command::new("kill")
        .args(["-STOP", &host.child.id().to_string()])
        .status()
        .expect("kill");
    assert!(stopped.success());
    pipe.finish().expect(1);
}

#[test]
fn an_unreachable_service_is_told_only_to_an_authorized_peer() {
    let world = World::paired(false);
    let closed = TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr");
    let host = world.expose(&[("gone", closed)]);
    let grant = world.mint(&["pipe.open:gone"], 600);
    let done = world
        .pipe(&host, &["--grant", &grant, "gone"], b"data")
        .expect(4);
    assert!(done.stdout.is_empty());
    world.pipe(&host, &["gone"], b"data").expect(3);
}

/// A listener whose accept queue is full drops further connects, so this one never completes.
#[cfg(target_os = "linux")]
#[test]
fn the_connect_to_a_service_has_a_time_limit() {
    use socket2::{Domain, Socket, Type};

    let world = World::paired(false);
    let listener = Socket::new(Domain::IPV4, Type::STREAM, None).expect("socket");
    listener
        .bind(&"127.0.0.1:0".parse::<SocketAddr>().expect("addr").into())
        .expect("bind");
    listener.listen(0).expect("listen");
    let addr = listener
        .local_addr()
        .expect("addr")
        .as_socket()
        .expect("inet");
    let mut queued = Vec::new();
    while let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
        queued.push(stream);
        assert!(queued.len() < 16, "the accept queue never filled");
    }
    let host = world.expose(&[("full", addr)]);
    let grant = world.mint(&["pipe.open:full"], 600);
    world
        .pipe(&host, &["--grant", &grant, "full"], b"data")
        .expect(4);
}

#[test]
fn the_kept_grant_is_presented_and_an_explicit_one_wins() {
    let world = World::paired(false);
    let (addr, _ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    let kept: Grant = serde_json::from_str(&world.mint(&["pipe.open:echo"], 600)).expect("grant");
    let store = StateStore::open_or_create(world.client.path()).expect("store");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    store
        .update_roster(|roster| {
            roster.store_held_grant(HOST_ID, &world.device, kept, now)?;
            Ok(())
        })
        .expect("keep the grant");
    let done = world.pipe(&host, &["echo"], b"kept").expect(0);
    assert_eq!(done.stdout, b"kept");
    let weak = world.mint(&["fs.read"], 600);
    world
        .pipe(&host, &["--grant", &weak, "echo"], b"given")
        .expect(3);
}

#[test]
fn an_expired_grant_ends_the_transfer() {
    let world = World::paired(false);
    let (addr, ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    // A loaded machine can need longer than the first grant lives to open the pipe.
    let (mut pipe, not_after) = [10, 45]
        .into_iter()
        .find_map(|ttl| {
            let grant = world.mint(&["pipe.open:echo"], ttl);
            let mut pipe =
                Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "echo"]));
            pipe.send(b"ping");
            let end = serde_json::from_str::<Grant>(&grant)
                .expect("grant")
                .not_after;
            let end = parse_rfc3339_utc(&end).expect("not_after");
            pipe.echoes(b"ping").then_some((pipe, end))
        })
        .expect("a pipe that opens within 45 s");
    pipe.finish().expect(3);
    let ended = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    let late = ended.saturating_sub(Duration::from_secs(not_after));
    assert!(late < CUT, "ended {late:?} after the grant expired");
    assert_eq!(ends.recv_timeout(GUARD), Ok(4));
}

#[test]
fn a_stuck_service_or_a_silent_peer_blocks_no_other_pipe() {
    let world = World::paired(false);
    let stuck = Service::start();
    let (addr, _ends) = Service::start().echo();
    let host = world.expose(&[("stuck", stuck.addr), ("echo", addr)]);
    let grant = world.mint(&["pipe.open:stuck", "pipe.open:echo"], 600);
    let runtime = runtime();
    let mut silent = runtime.block_on(world.raw(&host.endpoint, Some(&grant)));
    let mut blocked =
        Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "stuck"]));
    let mut stdin = blocked.stdin.take().expect("stdin");
    thread::spawn(move || {
        let chunk = vec![0; 64 * 1024];
        while stdin.write_all(&chunk).is_ok() {}
    });
    let _held = stuck.next_from_host();
    let done = world
        .pipe(&host, &["--grant", &grant, "echo"], b"still served")
        .expect(0);
    assert_eq!(done.stdout, b"still served");
    // A peer that asks for nothing is dropped after 10 s.
    runtime.block_on(async {
        let mut byte = [0];
        let read = tokio::time::timeout(GUARD, silent.read(&mut byte))
            .await
            .expect("the host gives up on a silent peer");
        assert!(read.is_err(), "no reply, only the reset");
    });
}

#[test]
fn a_peer_at_its_stream_limit_gets_a_transport_error() {
    let world = World::paired(false);
    let (addr, _ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    let grant = world.mint(&["pipe.open:echo"], 600);
    let runtime = runtime();
    let held = runtime.block_on(async {
        let mut held = Vec::new();
        for _ in 0..8 {
            let mut stream = world.raw(&host.endpoint, Some(&grant)).await;
            stream.write_all(&named("echo")).await.expect("request");
            assert_eq!(reply(&mut stream).await, 0);
            held.push(stream);
        }
        held
    });
    world
        .pipe(&host, &["--grant", &grant, "echo"], b"one too many")
        .expect(1);
    drop(held);
}

#[test]
fn a_host_that_goes_away_is_a_transport_error() {
    let world = World::paired(false);
    let (addr, _ends) = Service::start().echo();
    let mut host = world.expose(&[("echo", addr)]);
    let grant = world.mint(&["pipe.open:echo"], 600);
    let mut pipe = open_echo(&world, &host, &["--grant", &grant, "echo"]);
    host.child.kill().expect("kill serve");
    pipe.finish().expect(1);
}

/// A host may send its revocation list on a pipe session, and `pipe` keeps it. The host of this
/// test is made of the runtime, for `serve` sends none.
#[test]
fn a_revocation_list_the_host_sends_on_a_pipe_is_stored() {
    let world = World::paired(false);
    let store = Arc::new(StateStore::open_or_create(world.host.path()).expect("store"));
    let identity = Arc::new(store.load_identity().expect("identity"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let crl = store
        .update_roster(|roster| {
            roster
                .revoke_nonce(&identity, "a-nonce-of-the-host", now)
                .map_err(Into::into)
        })
        .expect("revoke a nonce");
    let mut pipe = runtime().block_on(async {
        let mut listener = DirectListener::bind("127.0.0.1:0".parse().expect("addr"), None)
            .await
            .expect("listen");
        let endpoint = listener.local_addr().to_string();
        let pipe = Pipe::spawn(world.pipe_command(&endpoint, &["ssh"]));
        let state = V2ResponderState::new();
        state.set_accept_streams(true);
        let refusal = RefusalState::new();
        let roster = Mutex::new(store.load_roster().expect("roster"));
        // Another program probes new loopback ports, so not every connection is the pipe's.
        let driver = loop {
            let stream = tokio::time::timeout(GUARD, listener.accept())
                .await
                .expect("a connection")
                .expect("accept");
            let accepted = SessionDriver::accept_locked_with_state(
                stream,
                &identity,
                &roster,
                now,
                &state,
                None,
                None,
                DEFAULT_PRE_AUTH_TIMEOUT,
                Vec::new(),
                Some(&refusal),
            )
            .await;
            if let Ok(driver) = accepted {
                break driver;
            }
        };
        let session: Arc<ConcurrentSession> = Arc::new(driver.into_concurrent());
        let access = RosterAccess::from_store(Arc::clone(&store))
            .expect("roster")
            .with_local_signer(
                identity.host_id(),
                identity.signing_key().public_key().clone(),
            );
        let mut stream = session
            .open_stream(access, SessionStreamConfig::new())
            .await
            .expect("open");
        session.send_revocation(&crl).await.expect("send the list");
        let mut request = [0; 5];
        tokio::time::timeout(GUARD, stream.read_exact(&mut request))
            .await
            .expect("a request in time")
            .expect("request");
        assert_eq!(request[..], named("ssh")[..]);
        stream.write_all(&[DENIED]).await.expect("reply");
        let _ = stream.close(GUARD).await;
        pipe
    });
    pipe.finish().expect(3);
    let roster = StateStore::open_or_create(world.client.path())
        .expect("client store")
        .load_roster()
        .expect("roster");
    let stored = roster.crl(HOST_ID).expect("the list of the host");
    assert_eq!(stored.seq, crl.seq);
}

#[test]
fn a_bad_expose_is_refused_at_startup() {
    let dir = TempDir::new().expect("dir");
    let long = format!("{}=127.0.0.1:22", "a".repeat(33));
    let refused: &[&[&str]] = &[
        &["ssh"],
        &["ssh=localhost:22"],
        &["ssh=0.0.0.0:22"],
        &["ssh=[::]:22"],
        &["ssh=[::1%lo]:22"],
        &["ssh=[::ffff:127.0.0.1]:22"],
        &["ssh=192.0.2.1:22"],
        &["ssh=127.0.0.1"],
        &["ssh=127.0.0.1:0"],
        &["=127.0.0.1:22"],
        &["SSH=127.0.0.1:22"],
        &["-ssh=127.0.0.1:22"],
        &["s_h=127.0.0.1:22"],
        &[&long],
        &["ssh=127.0.0.1:22", "ssh=127.0.0.1:23"],
    ];
    for specs in refused {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tendril"));
        command
            .arg("--state-dir")
            .arg(dir.path())
            .args(["serve", "--listen", "127.0.0.1:0"]);
        for spec in *specs {
            command.arg(format!("--expose={spec}"));
        }
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve");
        assert_eq!(wait_exit(&mut child), 2, "{specs:?}");
        let out = child.wait_with_output().expect("output");
        assert!(out.stdout.is_empty(), "{specs:?} must not listen");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("--expose"), "{specs:?}: {err}");
    }
    let longest = format!("{}=[::1]:22", "a".repeat(32));
    let other = "0-9=127.1.2.3:65535";
    drop(Host::start(
        dir.path(),
        &["--expose", &longest, "--expose", other],
    ));
}

#[test]
fn a_bad_keepalive_is_refused_at_startup() {
    let dir = TempDir::new().expect("dir");
    let expose: &[&str] = &["--expose", "ssh=127.0.0.1:22"];
    for (expose, secs) in [(expose, "0"), (expose, "3601"), (&[], "60")] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tendril"))
            .arg("--state-dir")
            .arg(dir.path())
            .args(["serve", "--listen", "127.0.0.1:0"])
            .args(expose)
            .args(["--expose-keepalive-secs", secs])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn serve");
        assert_eq!(wait_exit(&mut child), 2, "{expose:?} {secs}");
    }
    let longest = ["--expose-keepalive-secs", "3600"];
    drop(Host::start(dir.path(), &[expose, &longest].concat()));
}

#[test]
fn wrong_usage_exits_2() {
    let world = World::paired(false);
    let host = world.serve(&[]);
    let file = world.client.path().join("a-file");
    std::fs::write(&file, b"").expect("a file");
    let state = file.to_str().expect("path");
    let out = Command::new(env!("CARGO_BIN_EXE_tendril"))
        .args(["--state-dir", state, "pipe", "--target", HOST_ID, "ssh"])
        .stdin(Stdio::null())
        .output()
        .expect("run pipe");
    assert_eq!(out.status.code(), Some(2), "a state dir that is a file");
    // The control: right usage gets as far as the host.
    world
        .pipe(&host, &["--window-kib", "64", "ssh"], b"")
        .expect(5);
    for args in [
        vec!["SSH"],
        vec!["a_b"],
        vec!["--window-kib", "63", "ssh"],
        vec!["--window-kib", "16385", "ssh"],
        vec!["--write-timeout-ms", "999", "ssh"],
        vec!["--grant", "not a grant", "ssh"],
        vec![],
    ] {
        world.pipe(&host, &args, b"").expect(2);
    }
    let unknown = tendril(
        world.client.path(),
        &[
            "pipe",
            "--target",
            "nobody",
            "--endpoint",
            &host.endpoint,
            "ssh",
        ],
    );
    assert_eq!(unknown.status.code(), Some(2));
    let empty = TempDir::new().expect("dir");
    let uninitialized = tendril(empty.path(), &["pipe", "--target", HOST_ID, "ssh"]);
    assert_eq!(uninitialized.status.code(), Some(2));
    assert!(unknown.stdout.is_empty() && uninitialized.stdout.is_empty());
}

/// The service ends its side and then closes without reading what the client still sends. The
/// kernel takes the host's write, and the reset comes after it.
#[test]
fn an_upload_that_the_service_never_reads_is_an_error() {
    let world = World::paired(false);
    let service = Service::start();
    let host = world.expose(&[("deaf", service.addr)]);
    let grant = world.mint(&["pipe.open:deaf"], 600);
    // The rest is sent after the close, or is unread when the service closes. The client's end
    // of input follows at once, or only when the host has seen the reset.
    let cases = [(0, true), (0, false), (32 * 1024, true), (32 * 1024, false)];
    for case @ (unread_at_close, at_once) in cases {
        let args = ["--grant", &grant, "deaf"];
        let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &args));
        pipe.send(b"go");
        let mut source = service.next_from_host();
        source.read_exact(&mut [0; 2]).expect("the first bytes");
        source.write_all(b"done").expect("answer");
        source.shutdown(Shutdown::Write).expect("end of the answer");
        assert_eq!(pipe.read_all(), b"done");
        if unread_at_close == 0 {
            drop(source);
            pipe.send(&pattern(8 * 1024, 5));
        } else {
            pipe.send(&pattern(unread_at_close, 5));
            let mut held = vec![0; unread_at_close];
            let until = Instant::now() + GUARD;
            while source.peek(&mut held).expect("peek") < unread_at_close {
                assert!(Instant::now() < until, "the bytes do not arrive");
                thread::sleep(Duration::from_millis(10));
            }
            drop(source);
        }
        if at_once {
            // The client's stream is over once the host has read its end, which can be before
            // the reset is there. So only the host is sure to know.
            pipe.stdin = None;
            let code = pipe.finish().code;
            assert!(code == 0 || code == 1, "{case:?}: exit {code}");
        }
        let closed = host.event("pipe_closed");
        assert!(closed["error"].is_string(), "{case:?}: {closed}");
        if !at_once {
            pipe.finish().expect(1);
        }
    }
}

/// A cut upload must not look complete to the service.
#[test]
fn an_abort_resets_the_connection_to_the_service() {
    let world = World::paired(false);
    let service = Service::start();
    let host = world.expose(&[("sink", service.addr)]);
    let grant = world.mint(&["pipe.open:sink"], 600);
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "sink"]));
    pipe.send(b"part");
    let mut source = service.next_from_host();
    source.read_exact(&mut [0; 4]).expect("the first part");
    drop(pipe);
    match source.read(&mut [0; 16]) {
        Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset),
        Ok(n) => panic!("the service reads {n} bytes, not a reset"),
    }
}

/// A client that vanishes without a word frees its slot: the host pings the pipe.
#[cfg(unix)]
#[test]
fn a_vanished_client_frees_its_slot() {
    let world = World::paired(false);
    let (addr, _ends) = Service::start().echo();
    let spec = format!("echo={addr}");
    // The default is too long to wait for.
    let host = world.serve(&["--expose", &spec, "--expose-keepalive-secs", "1"]);
    let grant = world.mint(&["pipe.open:echo"], 600);
    let pipe = open_echo(&world, &host, &["--grant", &grant, "echo"]);
    let stopped = Command::new("kill")
        .args(["-STOP", &pipe.child.id().to_string()])
        .status()
        .expect("kill");
    assert!(stopped.success());
    assert!(host.event("pipe_closed")["error"].is_string());
}

/// No timer ends a transfer that waits for its reader: the service has answered and closed, the
/// client's window is full and nothing moves. After the stall the pipe is still there and every byte
/// arrives. A limit shorter than the stall would show here, and there is meant to be none at all.
#[test]
fn a_slow_reader_gets_every_byte() {
    const STALL: Duration = Duration::from_secs(4);
    let world = World::paired(false);
    let service = Service::start();
    let host = world.expose(&[("feed", service.addr)]);
    let grant = world.mint(&["pipe.open:feed"], 600);
    // More than the client's window and stdout hold.
    let answer = pattern(300 * 1024, 9);
    let args = ["--window-kib", "64", "--grant", &grant, "feed"];
    let mut pipe = Pipe::spawn_unread(world.pipe_command(&host.endpoint, &args));
    pipe.stdin = None;
    let mut source = service.next_from_host();
    source.write_all(&answer).expect("answer");
    source.shutdown(Shutdown::Write).expect("end of the answer");
    thread::sleep(STALL);
    assert!(
        host.events
            .try_iter()
            .all(|line| line["event"] != "pipe_closed"),
        "the host still waits"
    );
    pipe.start_reading();
    let done = pipe.finish().expect(0);
    assert_eq!(done.stdout.len(), answer.len());
    assert!(done.stdout == answer, "{}", tail(&done.stderr));
    assert!(host.event("pipe_closed")["error"].is_null());
}

/// Runs `pipe` against a relay that refuses the dial with `code`. It asks for admission first when
/// `pipe` has a ticket.
/// Returns what `pipe` did and the dial that the relay got.
fn pipe_to_a_refusing_relay(world: &World, code: &str, args: &[&str]) -> (Done, String) {
    // The form of a relay endpoint, with the address of the real relay replaced.
    let relay_runtime = runtime();
    let relay = relay_runtime.block_on(async {
        tendril_relay::RelayServer::bind(tendril_relay::RelayConfig::default())
            .await
            .expect("bind relay")
            .spawn()
    });
    let url = relay.ws_url();
    let real = url.split('/').nth(2).expect("authority").to_owned();
    let host = world.serve(&["--relay", &url, "--relay-host", "localhost"]);
    let endpoint = host.listening["relay_endpoint"]
        .as_str()
        .expect("relay_endpoint")
        .to_owned();

    let listener = relay_runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind the fake relay");
    let fake = listener.local_addr().expect("addr").to_string();
    let (dials, dialed) = mpsc::channel();
    let code = code.to_owned();
    let auth_required = args
        .contains(&"--relay-ticket-file")
        .then(|| vec!["dial".to_owned()]);
    relay_runtime.spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            // Another program probes new loopback ports.
            let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                continue;
            };
            let challenge = RelayServerMsg::Challenge {
                nonce: "XV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV0".to_owned(),
                host: "localhost".to_owned(),
                max_frame: MAX_RELAY_FRAME_LEN,
                auth_required: auth_required.clone(),
                fast_open: None,
                standby: None,
            };
            let text = serde_json::to_string(&challenge).expect("json");
            ws.send(Message::Text(text.into()))
                .await
                .expect("challenge");
            let Some(Ok(Message::Text(dial))) = ws.next().await else {
                continue;
            };
            let _ = dials.send(dial.to_string());
            let error = RelayServerMsg::Error { code: code.clone() };
            let text = serde_json::to_string(&error).expect("json");
            let _ = ws.send(Message::Text(text.into())).await;
            // Until the client has closed.
            while let Some(Ok(_)) = ws.next().await {}
        }
    });
    let endpoint = endpoint.replace(&real, &fake);
    let mut all = vec!["--relay-host", "localhost"];
    all.extend(args);
    let mut pipe = Pipe::spawn(world.pipe_command(&endpoint, &all));
    pipe.stdin = None;
    let done = pipe.finish();
    let dial = dialed.recv_timeout(GUARD).expect("the dial");
    (done, dial)
}

#[test]
fn a_relay_error_reaches_the_terminal_escaped() {
    let world = World::paired(false);
    let code = "\u{1b}]0;owned\u{7}\u{9b}2J\r\nforged";
    let (done, _) = pipe_to_a_refusing_relay(&world, code, &["ssh"]);
    let done = done.expect(1);
    assert!(done.stderr.contains("owned"), "{}", tail(&done.stderr));
    let raw: Vec<char> = done
        .stderr
        .chars()
        .filter(|c| c.is_control() && *c != '\n')
        .collect();
    assert!(raw.is_empty(), "{raw:?} in {:?}", tail(&done.stderr));
    assert!(!done.stderr.lines().any(|line| line.starts_with("forged")));
}

/// `RUST_LOG=trace` shows what `tendril` does, not what its libraries send.
#[cfg(unix)]
#[test]
fn the_log_of_pipe_holds_no_relay_ticket_and_no_grant() {
    use std::os::unix::fs::OpenOptionsExt;

    let world = World::paired(false);
    let ticket = ok(
        world.client.path(),
        &["relay-ticket", "--relay-host", "localhost"],
    );
    let secret = json(&ticket)["sig"].as_str().expect("sig").to_owned();
    let path = world.client.path().join("ticket.json");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| file.write_all(ticket.as_bytes()))
        .expect("write the ticket");
    let grant = world.mint(&["pipe.open:ssh"], 600);
    let signature = json(&grant)["sig"].as_str().expect("sig").to_owned();
    let path = path.to_str().expect("path");
    let args = ["--relay-ticket-file", path, "--grant", &grant, "ssh"];
    let (done, dial) = pipe_to_a_refusing_relay(&world, "no", &args);
    let done = done.expect(1);
    assert!(dial.contains(&secret), "the ticket was sent");
    let hex = |text: &str| -> String { text.bytes().map(|b| format!("{b:02x}")).collect() };
    for secret in [&secret, &signature] {
        assert!(
            !done.stderr.contains(secret.as_str()),
            "{}",
            tail(&done.stderr)
        );
        assert!(
            !done.stderr.contains(&hex(secret)),
            "{}",
            tail(&done.stderr)
        );
    }
    for line in done.stderr.lines() {
        let mut words = line.split_whitespace().skip(1);
        if matches!(words.next(), Some("TRACE" | "DEBUG")) {
            let target = words.next().unwrap_or_default();
            assert!(target.starts_with("tendril"), "{line:.200}");
        }
    }
}

#[test]
fn an_expired_grant_on_the_command_line_is_denied() {
    let world = World::paired(false);
    let (addr, _ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    let grant = world.mint(&["pipe.open:echo"], 1);
    // The grant has to be expired, which only time does.
    thread::sleep(Duration::from_millis(2100));
    let done = world
        .pipe(&host, &["--grant", &grant, "echo"], b"")
        .expect(3);
    assert!(done.stderr.contains("expired"), "{}", tail(&done.stderr));
}

#[cfg(unix)]
fn hang_up(pipe: &Pipe) {
    let sent = Command::new("kill")
        .args(["-HUP", &pipe.child.id().to_string()])
        .status()
        .expect("kill");
    assert!(sent.success());
}

/// `ssh` sends `SIGHUP` to its `ProxyCommand` as it exits, and its end of stdin closes. The pipe
/// then ends as it would have.
#[cfg(unix)]
#[test]
fn a_hang_up_with_stdin_ending_is_a_normal_end() {
    let world = World::paired(false);
    let (addr, ends) = Service::start().echo();
    let host = world.expose(&[("echo", addr)]);
    let grant = world.mint(&["pipe.open:echo"], 600);
    let mut pipe = open_echo(&world, &host, &["--grant", &grant, "echo"]);
    hang_up(&pipe);
    pipe.send(b"bye");
    pipe.stdin = None;
    let done = pipe.finish().expect(0);
    assert_eq!(done.stdout, b"pingbye");
    assert!(host.event("pipe_closed")["error"].is_null());
    assert_eq!(ends.recv_timeout(GUARD), Ok(7));
}

/// A hang up never turns a stdin that is still open into a clean end.
#[cfg(unix)]
#[test]
fn a_hang_up_with_stdin_open_cuts_the_pipe() {
    let world = World::paired(false);
    let service = Service::start();
    let host = world.expose(&[("sink", service.addr)]);
    let grant = world.mint(&["pipe.open:sink"], 600);
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "sink"]));
    pipe.send(b"part");
    let mut source = service.next_from_host();
    source.read_exact(&mut [0; 4]).expect("the first part");
    hang_up(&pipe);
    match source.read(&mut [0; 16]) {
        Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset),
        Ok(n) => panic!("the service reads {n} bytes, not a reset"),
    }
    pipe.finish().expect(1);
    assert!(host.event("pipe_closed")["error"].is_string());
}

/// `serve` may stop at any time. The service must not take a cut upload for a complete one.
#[cfg(unix)]
#[test]
fn a_serve_that_stops_during_an_upload_resets_the_service() {
    let world = World::paired(false);
    let service = Service::start();
    let grant = world.mint(&["pipe.open:sink"], 600);
    let signals = ["-INT", "-TERM", "-KILL"];
    let read = signals.map(|signal| {
        let host = world.expose(&[("sink", service.addr)]);
        let args = ["--grant", &grant, "sink"];
        let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &args));
        pipe.send(b"part");
        let mut source = service.next_from_host();
        source.read_exact(&mut [0; 4]).expect("the first part");
        let sent = Command::new("kill")
            .args([signal, &host.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(sent.success());
        source.read(&mut [0; 16]).map_err(|err| err.kind())
    });
    // A reset for each, never the `Ok(0)` of an end.
    let reset = Err(std::io::ErrorKind::ConnectionReset);
    assert_eq!(read, [reset; 3], "{signals:?}");
}

/// The reset of a host that stops must cost a clean end nothing: the service reads late, after
/// the host has closed its socket, and gets every byte and then the end.
#[test]
fn a_complete_upload_arrives_whole_after_the_host_has_closed() {
    let world = World::paired(false);
    let service = Service::start();
    let host = world.expose(&[("late", service.addr)]);
    let grant = world.mint(&["pipe.open:late"], 600);
    let upload = pattern(512 * 1024, 3);
    let mut pipe = Pipe::spawn(world.pipe_command(&host.endpoint, &["--grant", &grant, "late"]));
    pipe.send(&upload);
    pipe.stdin = None;
    let mut source = service.next_from_host();
    source.shutdown(Shutdown::Write).expect("the service's end");
    pipe.finish().expect(0);
    assert!(host.event("pipe_closed")["error"].is_null());
    let mut got = Vec::new();
    source.read_to_end(&mut got).expect("an end, not a reset");
    assert_eq!(got.len(), upload.len());
    assert!(got == upload);
}

/// The shell script of the CLI guide whose first line is `# name`.
#[cfg(unix)]
fn guide_script(name: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/usage/cli-demo.md");
    let guide = std::fs::read_to_string(path).expect("the CLI guide");
    let head = format!("```sh\n# {name}\n");
    let (_, rest) = guide.split_once(&head).expect("the script");
    let (script, _) = rest.split_once("```\n").expect("its end");
    script.to_owned()
}

/// Runs `script` with `sh`, with the `tendril` under test on the `PATH`.
#[cfg(unix)]
fn sh(script: &str, dir: &Path, vars: &[(&str, &str)], stdin: &[u8]) -> Output {
    let bin = Path::new(env!("CARGO_BIN_EXE_tendril"))
        .parent()
        .expect("bin dir");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").expect("PATH"));
    let mut child = Command::new("sh")
        .args(["-c", script])
        .current_dir(dir)
        .env("PATH", path)
        .env("TMPDIR", dir)
        .envs(vars.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sh");
    // A script that fails does not read its stdin.
    let _ = child.stdin.take().expect("stdin").write_all(stdin);
    child.wait_with_output().expect("sh output")
}

/// The part "From a CI job" of the CLI guide, run as written: its setup script on the host, then
/// its job script up to the deploy, whose `ProxyCommand` is run as `ssh` would run it.
#[cfg(unix)]
#[test]
fn the_ci_job_of_the_guide_reaches_the_service_until_revoked() {
    let host_state = TempDir::new().expect("host dir");
    let work = TempDir::new().expect("work dir");
    ok(host_state.path(), &["init", "--host-id", HOST_ID]);
    let (addr, _ends) = Service::start().echo();
    let spec = format!("ssh={addr}");
    let host = Host::start(host_state.path(), &["--allow-enroll", "--expose", &spec]);

    let state = host_state.path().to_str().expect("path");
    let out = sh(
        &guide_script("tendril-ci-setup.sh"),
        work.path(),
        &[("HOST_STATE", state), ("ENROLL_ENDPOINT", &host.endpoint)],
        b"",
    );
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let device = said.trim().strip_prefix("device: ").expect("the device id");
    // Enrollment is needed for the setup only.
    drop(host);
    let host = Host::start(host_state.path(), &["--expose", &spec]);
    let secret = |name: &str| std::fs::read_to_string(work.path().join(name)).expect(name);
    let (packed, grant) = (secret("state.b64"), secret("grant.json"));

    let script = guide_script("tendril-ci-job.sh");
    let (unpack, _deploy) = script.split_once("# deploy\n").expect("the deploy lines");
    let job = format!(
        "{unpack}echo \"$dir\" >job-dir\n\
         sed -n 's/^ *ProxyCommand //p' \"$dir/ssh_config\" >proxy\nsh proxy\n"
    );
    let vars = [
        ("TENDRIL_STATE", packed.as_str()),
        ("TENDRIL_GRANT", grant.trim()),
        ("TENDRIL_HOST_ID", HOST_ID),
        ("TENDRIL_ENDPOINT", host.endpoint.as_str()),
        ("DEPLOY_USER", "deploy"),
        ("DEPLOY_SSH_KEY", "not used here"),
        ("DEPLOY_KNOWN_HOSTS", "not used here"),
    ];
    let upload = pattern(256 * 1024, 11);
    let run = || {
        let out = sh(&job, work.path(), &vars, &upload);
        let dir = secret("job-dir");
        assert!(!Path::new(dir.trim()).exists(), "the job leaves no files");
        out
    };
    let out = run();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert_eq!(out.stdout.len(), upload.len(), "{err}");
    assert!(out.stdout == upload, "{err}");

    ok(host_state.path(), &["revoke", device]);
    let out = run();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{err}");
    assert!(out.stdout.is_empty(), "{err}");
}
