//! `tendril pipe` and `tendril serve --expose`: a TCP service of the host over a byte stream.
//!
//! The first bytes of the stream are the request: `0x01`, the length of the name, the name. The
//! host answers with one byte. After `0x00` the stream carries the connection.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use clap::Args;
use socket2::SockRef;
use tendril_core::error::CoreError;
use tendril_core::identity::{EndpointIdentity, parse_rfc3339_utc};
use tendril_core::roster::Roster;
use tendril_core::stream::StreamError;
use tendril_runtime::redact::redact_error;
use tendril_runtime::{
    ConcurrentSession, ConcurrentV2Session, ConnectOpts, DEFAULT_PRE_AUTH_TIMEOUT, HalfOpenGuard,
    PathStream, PreAuthRateLimiter, RefusalState, RosterAccess, RuntimeError, SessionDriver,
    SessionStream, SessionStreamConfig, StateStore, V2ResponderState, V2SessionDriver,
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::WriteHalf;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::timeout;
use tracing::Level;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::{LevelFilter, filter_fn};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use crate::{
    P2pTransportArgs, RelayAuthArgs, RelayOriginArgs, build_hint_dialers, candidate_failures_json,
    load_grant_arg, now_unix, print_json_line, resolve_relay_auth, validate_explicit_p2p_args,
    validate_relay_auth_origins,
};

const REQUEST: u8 = 0x01;
const ACCEPTED: u8 = 0x00;
const DENIED: u8 = 0x01;
const UNREACHABLE: u8 = 0x02;
const MAX_NAME: usize = 32;
/// The capability of a service is this and its name.
const CAPABILITY: &str = "pipe.open:";

const EXIT_TRANSPORT: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_DENIED: i32 = 3;
const EXIT_UNREACHABLE: i32 = 4;
const EXIT_UNSUPPORTED: i32 = 5;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the peer may take to read a refusal, which is one byte.
const REFUSAL_LINGER: Duration = Duration::from_secs(10);
/// How long the last frames of a stream that is over may take to be written.
const FLUSH: Duration = Duration::from_secs(30);
/// The dialing side's `PING` interval, so that a dead path ends the pipe.
const KEEPALIVE: Duration = Duration::from_secs(30);
/// The host's `PING` interval unless `serve` is told otherwise. Long, so that an `ssh` stopped with
/// Ctrl-Z and a short sleep of a laptop survive, and a client that vanished still frees its slot.
pub(crate) const HOST_KEEPALIVE_SECS: u64 = 15 * 60;
/// How long a failed stream may still deliver what the peer had finished.
const DELIVER: Duration = Duration::from_secs(10);
/// How long `pipe` goes on after a `SIGHUP`.
#[cfg(unix)]
const HANGUP_GRACE: Duration = Duration::from_secs(3);
/// How long a service may take the last bytes of a stream that is over.
const LAST_WRITE: Duration = Duration::from_secs(10);
/// Bytes per write to a service.
const CHUNK: usize = 32 * 1024;
/// How long the close of a session may take.
const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// The log of `pipe` goes to stderr, printable. Libraries are heard up to `info` only: below that
/// they log what they send, a relay ticket included.
pub(crate) fn init_log() {
    let level = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy();
    tracing_subscriber::fmt()
        .with_writer(|| Printable)
        .with_ansi(false)
        .with_env_filter(level)
        .finish()
        .with(filter_fn(|meta| {
            *meta.level() <= Level::INFO || meta.target().starts_with("tendril")
        }))
        .init();
}

/// Stderr for the log. One event comes as one write, and only its last line feed stays.
struct Printable;

impl io::Write for Printable {
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(event);
        let line = text.strip_suffix('\n').unwrap_or(&text);
        writeln!(io::stderr(), "{}", printable(line))?;
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

/// `text` with its control characters written out, so that nothing a peer or a relay says can
/// steer the terminal.
fn printable(text: &str) -> String {
    text.chars().fold(String::new(), |mut out, c| {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
        out
    })
}

/// The services of a host by name.
pub(crate) type Services = BTreeMap<String, SocketAddr>;

fn parse_name(name: &str) -> Result<String, String> {
    let plain = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let ok = name.len() <= MAX_NAME
        && name.bytes().next().is_some_and(plain)
        && name.bytes().all(|c| plain(c) || c == b'-');
    if ok {
        Ok(name.to_owned())
    } else {
        Err("a service name is [a-z0-9][a-z0-9-]{0,31}".to_owned())
    }
}

/// One `--expose NAME=ADDR`.
pub(crate) fn parse_service(spec: &str) -> Result<(String, SocketAddr), String> {
    let (name, addr) = spec.split_once('=').ok_or("expected NAME=ADDR")?;
    let name = parse_name(name)?;
    let addr = addr
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
        .ok_or("ADDR must be a loopback IP address and a port, such as 127.0.0.1:22")?;
    Ok((name, addr))
}

pub(crate) fn services(specs: Vec<(String, SocketAddr)>) -> Result<Services, String> {
    let mut services = Services::new();
    for (name, addr) in specs {
        if services.insert(name.clone(), addr).is_some() {
            return Err(format!("--expose names {name} twice"));
        }
    }
    Ok(services)
}

#[derive(Debug, Args)]
pub(crate) struct PipeArgs {
    /// Name of a service that the host exposes.
    #[arg(value_name = "NAME", value_parser = parse_name)]
    name: String,
    /// Paired host to reach.
    #[arg(long)]
    target: String,
    /// Dial only this endpoint; without it the stored routes are raced.
    #[arg(long)]
    endpoint: Option<String>,
    /// Grant to present, as JSON or @FILE, in place of the one kept from the host.
    #[arg(long, allow_hyphen_values = true)]
    grant: Option<String>,
    /// Connect over Wire v2.
    #[arg(long)]
    wire_v2: bool,
    /// Most KiB the host may send ahead of what stdout has taken (default 1024).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(64..=16384))]
    window_kib: Option<u32>,
    /// Limit of one write on the session, for slow links (default 30000).
    #[arg(long, value_name = "MS", value_parser = clap::value_parser!(u64).range(1000..=120_000))]
    write_timeout_ms: Option<u64>,
    /// Host name that a relay must prove.
    #[arg(long)]
    relay_host: Option<String>,
    #[command(flatten)]
    origins: RelayOriginArgs,
    #[command(flatten)]
    relay_auth: RelayAuthArgs,
    #[command(flatten)]
    p2p_args: P2pTransportArgs,
}

/// A split session of either wire.
pub(crate) enum Session {
    V1(Arc<ConcurrentSession>),
    V2(Arc<ConcurrentV2Session>),
}

impl Session {
    async fn open_stream(
        &self,
        access: RosterAccess,
        cfg: SessionStreamConfig,
    ) -> Result<SessionStream, RuntimeError> {
        match self {
            Self::V1(session) => session.open_stream(access, cfg).await,
            Self::V2(session) => session.open_stream(access, cfg).await,
        }
    }

    /// Whether the grant of the session allows `cap`. The session takes its own lock before the
    /// one of the roster, as the task that reads the stream does, so no caller holds the roster.
    fn allows(&self, cap: &str, access: &RosterAccess) -> bool {
        let (now, roster) = (now_unix(), access.roster());
        match self {
            Self::V1(session) => session.authorize_locked(cap, now, roster).0.is_ok(),
            Self::V2(session) => session.authorize_locked(cap, now, roster).0.is_ok(),
        }
    }

    fn peer_id(&self) -> String {
        match self {
            Self::V1(session) => session.peer_device_id().unwrap_or_default(),
            Self::V2(session) => session.peer_device_id().to_owned(),
        }
    }

    /// Ends the session, once what closes it already has been written.
    async fn close(&self) {
        match self {
            Self::V1(session) => {
                let _ = timeout(CLOSE_WAIT, session.send_close(1000, "")).await;
                session.shutdown();
            }
            Self::V2(session) => {
                let _ = timeout(CLOSE_WAIT, session.send_close(1000, "")).await;
                session.shutdown();
            }
        }
    }
}

/// What this endpoint keeps on disk.
pub(crate) struct Keys {
    pub(crate) store: Arc<StateStore>,
    pub(crate) identity: Arc<EndpointIdentity>,
}

impl Keys {
    fn access(&self) -> Result<RosterAccess, RuntimeError> {
        Ok(
            RosterAccess::from_store(Arc::clone(&self.store))?.with_local_signer(
                self.identity.host_id(),
                self.identity.signing_key().public_key().clone(),
            ),
        )
    }
}

/// The host side of the pipes of one `serve`.
pub(crate) struct Host {
    pub(crate) services: Services,
    pub(crate) state: Arc<V2ResponderState>,
    pub(crate) refusal: RefusalState,
    pub(crate) keys: Keys,
    /// The `PING` interval of every pipe.
    pub(crate) keepalive: Duration,
}

impl Host {
    /// The Wire v1 accept that offers a stream.
    pub(crate) async fn accept_v1(
        &self,
        stream: Box<dyn PathStream>,
        roster: &mut Roster,
        rate_limiter: &PreAuthRateLimiter,
        guard: HalfOpenGuard,
        upgrade_caps: Vec<String>,
    ) -> Result<SessionDriver, RuntimeError> {
        let shared = Mutex::new(std::mem::take(roster));
        let accepted = SessionDriver::accept_locked_with_state(
            stream,
            &self.keys.identity,
            &shared,
            now_unix(),
            &self.state,
            Some(rate_limiter),
            Some(guard),
            DEFAULT_PRE_AUTH_TIMEOUT,
            upgrade_caps,
            Some(&self.refusal),
        )
        .await;
        *roster = shared.into_inner().unwrap_or_else(PoisonError::into_inner);
        accepted
    }

    /// Serves one accepted stream session until it ends.
    pub(crate) async fn serve(&self, session: Session) {
        let peer = session.peer_id();
        let ended = match self.keys.access() {
            Ok(access) => self.answer(&session, &access, &peer).await,
            Err(err) => Err(redact_error(&err)),
        };
        session.close().await;
        print_json_line(&serde_json::json!({
            "event": "pipe_closed",
            "peer_device_id": peer,
            "error": ended.err(),
        }));
    }

    async fn answer(
        &self,
        session: &Session,
        access: &RosterAccess,
        peer: &str,
    ) -> Result<(), String> {
        let cfg = SessionStreamConfig::new().keepalive(self.keepalive);
        let mut stream = session
            .open_stream(access.clone(), cfg)
            .await
            .map_err(|err| redact_error(&err))?;
        let name = timeout(REQUEST_TIMEOUT, read_name(&mut stream))
            .await
            .map_err(|_| "no request in time".to_owned())?
            .map_err(|err| err.to_string())?;
        // Every request is authorized, also one for a name that no service has, so that the time
        // of a refusal tells nothing.
        let cap = format!("{CAPABILITY}{}", name.as_deref().unwrap_or("-"));
        access.reload().map_err(|err| redact_error(&err))?;
        let allowed = session.allows(&cap, access);
        let wanted = name.and_then(|name| self.services.get_key_value(&name));
        let Some((service, addr)) = wanted.filter(|_| allowed) else {
            report_refused(peer, "denied");
            return refuse(stream, DENIED).await;
        };
        // The gate. Nothing of the peer reaches a local port unless this holds, and it goes on
        // being checked while the pipe runs.
        stream
            .set_required_cap(cap)
            .map_err(|err| redact_error(&err))?;
        let Ok(Ok(tcp)) = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await else {
            report_refused(peer, "unreachable");
            return refuse(stream, UNREACHABLE).await;
        };
        // An interactive session sends single keys.
        let _ = tcp.set_nodelay(true);
        carry_to_service(stream, tcp, peer, service).await
    }
}

/// Carries the stream over the connection to its service, and closes the connection. A close
/// resets it, also the one that the end of this process makes, unless the whole upload has been
/// handed to the kernel: the service must never take a part for all of it.
async fn carry_to_service(
    stream: SessionStream,
    mut tcp: TcpStream,
    peer: &str,
    service: &str,
) -> Result<(), String> {
    tcp.set_zero_linger().map_err(|err| err.to_string())?;
    let carried = forward(stream, &mut tcp, peer, service).await;
    if carried.is_err() {
        // `deliver` may have ended the upload and taken the reset back.
        let _ = tcp.set_zero_linger();
    }
    carried
}

/// Tells the peer that it is connected, then carries the connection to the service.
async fn forward(
    mut stream: SessionStream,
    tcp: &mut TcpStream,
    peer: &str,
    service: &str,
) -> Result<(), String> {
    stream
        .write_all(&[ACCEPTED])
        .await
        .map_err(|err| err.to_string())?;
    print_json_line(&serde_json::json!({
        "event": "pipe_opened",
        "peer_device_id": peer,
        "service": service,
    }));
    let (mut from, mut to) = tcp.split();
    let half_closed = AtomicBool::new(false);
    let outbound = async {
        let mut theirs = &stream;
        tokio::io::copy(&mut from, &mut theirs).await?;
        if half_closed.swap(true, Ordering::AcqRel) {
            wait_closed(from.as_ref()).await?;
        }
        theirs.shutdown().await
    };
    let inbound = async {
        tokio::select! {
            done = deliver(&stream, &mut to, &half_closed) => done,
            err = not_taken(&stream) => Err(err),
        }
    };
    transfer(&stream, inbound, outbound)
        .await
        .map_err(|err| err.to_string())
}

/// Writes what the peer sends to the service, then ends that direction. A service that has reset
/// the connection is an error also when the kernel took every write.
async fn deliver(
    mut stream: &SessionStream,
    to: &mut WriteHalf<'_>,
    half_closed: &AtomicBool,
) -> io::Result<()> {
    let mut chunk = vec![0; CHUNK];
    loop {
        let n = tokio::select! {
            read = stream.read(&mut chunk) => read?,
            err = broken(to.as_ref()) => return Err(err),
        };
        if n == 0 {
            break;
        }
        to.write_all(&chunk[..n]).await?;
        pending_error(to.as_ref())?;
    }
    // The upload is complete, so from here a close keeps what the kernel holds. Before the
    // shutdown: macOS takes no option on a connection that is shut down in both directions.
    SockRef::from(to.as_ref()).set_linger(None)?;
    // Tokio takes the `ENOTCONN` of a reset connection for success.
    to.shutdown().await?;
    if half_closed.swap(true, Ordering::AcqRel) {
        wait_closed(to.as_ref()).await
    } else {
        pending_error(to.as_ref())
    }
}

/// Returns [`LAST_WRITE`] after the stream is over. All that is left then is in one write to the
/// service, and no revoke and no keepalive can end it.
async fn not_taken(stream: &SessionStream) -> io::Error {
    if stream.ended().await.is_err() {
        // `transfer` sees to a stream that failed.
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(LAST_WRITE).await;
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the service did not take the last bytes",
    )
}

fn pending_error(tcp: &TcpStream) -> io::Result<()> {
    tcp.take_error()?.map_or(Ok(()), Err)
}

/// Waits briefly after both directions half-close until the kernel leaves `LAST_ACK` for `CLOSE`,
/// so a loopback reset is reported via `SO_ERROR` without stalling a late reader behind zero window.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn wait_closed(tcp: &TcpStream) -> io::Result<()> {
    const SETTLE: Duration = Duration::from_millis(100);
    let wait = async {
        let mut pause = Duration::from_millis(1);
        loop {
            pending_error(tcp)?;
            if let Err(err) = tcp.peer_addr() {
                // Linux sets `sk_err` with a write barrier before moving to `TCP_CLOSE`.
                pending_error(tcp)?;
                return if err.kind() == io::ErrorKind::NotConnected {
                    Ok(())
                } else {
                    Err(err)
                };
            }
            tokio::select! {
                err = broken(tcp) => return Err(err),
                () = tokio::time::sleep(pause) => {}
            }
            pause = (pause * 2).min(Duration::from_millis(20));
        }
    };
    timeout(SETTLE, wait)
        .await
        .unwrap_or_else(|_| pending_error(tcp))
}

/// Elsewhere `getpeername` teardown timing is not guaranteed, so check `SO_ERROR` once.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn wait_closed(tcp: &TcpStream) -> io::Result<()> {
    pending_error(tcp)
}

/// The error the kernel records on a connection that nobody reads or writes, such as a reset.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn broken(tcp: &TcpStream) -> io::Error {
    if let Err(err) = tcp.ready(tokio::io::Interest::ERROR).await {
        return err;
    }
    match pending_error(tcp) {
        Err(err) => err,
        // A read or a write has taken it, and reports it.
        Ok(()) => std::future::pending().await,
    }
}

/// Elsewhere nothing tells of it, so this asks every second.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn broken(tcp: &TcpStream) -> io::Error {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if let Err(err) = pending_error(tcp) {
            return err;
        }
    }
}

fn report_refused(peer: &str, reason: &str) {
    print_json_line(&serde_json::json!({
        "event": "pipe_refused",
        "peer_device_id": peer,
        "reason": reason,
    }));
}

async fn refuse(mut stream: SessionStream, reply: u8) -> Result<(), String> {
    stream
        .write_all(&[reply])
        .await
        .map_err(|err| err.to_string())?;
    stream
        .close(REFUSAL_LINGER)
        .await
        .map_err(|err| redact_error(&err))
}

/// The name the peer asks for, `None` when the request is malformed. Reads 34 bytes at most.
async fn read_name(stream: &mut SessionStream) -> io::Result<Option<String>> {
    async fn read(stream: &mut SessionStream) -> io::Result<Option<String>> {
        let mut head = [0; 2];
        stream.read_exact(&mut head).await?;
        let len = usize::from(head[1]);
        if head[0] != REQUEST || len > MAX_NAME {
            return Ok(None);
        }
        let mut name = vec![0; len];
        stream.read_exact(&mut name).await?;
        Ok(String::from_utf8(name)
            .ok()
            .filter(|name| parse_name(name).is_ok()))
    }
    match read(stream).await {
        // A request that ends early is malformed too.
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        other => other,
    }
}

/// Why `pipe` ends with another code than 0.
struct Failure {
    code: i32,
    message: String,
}

impl Failure {
    fn new(code: i32, message: impl ToString) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }

    fn usage(message: impl ToString) -> Self {
        Self::new(EXIT_USAGE, message)
    }
}

impl From<RuntimeError> for Failure {
    fn from(err: RuntimeError) -> Self {
        Self::new(exit_code(&err), redact_error(&err))
    }
}

impl From<io::Error> for Failure {
    fn from(err: io::Error) -> Self {
        let code = match stream_error(&err) {
            Some(cause) => exit_code(&RuntimeError::Stream(cause)),
            None => EXIT_TRANSPORT,
        };
        Self::new(code, err)
    }
}

fn exit_code(err: &RuntimeError) -> i32 {
    if err.refusal().is_some() {
        return EXIT_DENIED;
    }
    match err {
        RuntimeError::Stream(StreamError::Unsupported) => EXIT_UNSUPPORTED,
        RuntimeError::Stream(StreamError::Denied | StreamError::PeerRevoked)
        | RuntimeError::Core(
            CoreError::PeerRevoked(_) | CoreError::PeerPending(_) | CoreError::GrantDenied(_),
        ) => EXIT_DENIED,
        RuntimeError::Core(CoreError::PeerNotFound(_)) => EXIT_USAGE,
        _ => EXIT_TRANSPORT,
    }
}

fn stream_error(err: &io::Error) -> Option<StreamError> {
    err.get_ref()?.downcast_ref::<StreamError>().copied()
}

/// Runs `tendril pipe` and returns its exit code.
pub(crate) async fn run(store: Arc<StateStore>, args: PipeArgs) -> i32 {
    match client(store, args).await {
        Ok(()) => 0,
        Err(failure) => {
            eprintln!("tendril pipe: {}", printable(&failure.message));
            failure.code
        }
    }
}

async fn client(store: Arc<StateStore>, args: PipeArgs) -> Result<(), Failure> {
    validate_explicit_p2p_args(&args.p2p_args).map_err(Failure::usage)?;
    validate_relay_auth_origins(&args.origins.relay_auth_origins).map_err(Failure::usage)?;
    let identity = Arc::new(store.load_identity().map_err(Failure::usage)?);
    let grant = args
        .grant
        .as_deref()
        .map(load_grant_arg)
        .transpose()
        .map_err(|err| Failure::usage(format!("--grant: {err}")))?;
    // The host would count it as no grant, and only say that the pipe is denied.
    if let Some(grant) = &grant
        && parse_rfc3339_utc(&grant.not_after).is_ok_and(|end| now_unix() >= end)
    {
        return Err(Failure::new(
            EXIT_DENIED,
            "the grant of --grant has expired",
        ));
    }
    let relay_auth = resolve_relay_auth(&args.relay_auth).map_err(Failure::usage)?;
    let dialers = build_hint_dialers(
        relay_auth,
        args.relay_host.as_deref(),
        &args.p2p_args,
        args.endpoint.as_deref(),
    )
    .map_err(Failure::usage)?;
    let keys = Keys { store, identity };
    let access = keys.access()?;

    let mut opts = ConnectOpts::new(dialers).with_stream(true);
    opts.grant = grant;
    opts.operator_endpoint.clone_from(&args.endpoint);
    opts.relay_auth_origins
        .clone_from(&args.origins.relay_auth_origins);
    if let Some(ms) = args.write_timeout_ms {
        opts = opts.with_write_timeout(Duration::from_millis(ms));
    }
    let identity = Arc::clone(&keys.identity);
    let session = if args.wire_v2 {
        V2SessionDriver::connect_with_policy_and_store(identity, &args.target, &access, opts)
            .await
            .map(|found| Session::V2(Arc::new(found.session.into_concurrent())))
    } else {
        SessionDriver::connect_with_policy_and_store(identity, &args.target, &access, opts)
            .await
            .map(|found| Session::V1(Arc::new(found.session.into_concurrent())))
    }
    .map_err(|err| {
        let failures = serde_json::json!(candidate_failures_json(&err.failures));
        tracing::debug!(%failures, "no route connected");
        Failure::from(err.error)
    })?;

    let ended = carry(&session, access, &args).await;
    session.close().await;
    ended
}

/// Asks for the service, then carries stdin and stdout until both are done.
async fn carry(session: &Session, access: RosterAccess, args: &PipeArgs) -> Result<(), Failure> {
    let mut cfg = SessionStreamConfig::new().keepalive(KEEPALIVE);
    if let Some(kib) = args.window_kib {
        cfg = cfg.window(kib * 1024);
    }
    let mut stream = session.open_stream(access, cfg).await?;
    let len = u8::try_from(args.name.len()).map_err(Failure::usage)?;
    let mut request = vec![REQUEST, len];
    request.extend_from_slice(args.name.as_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0];
    timeout(REPLY_TIMEOUT, stream.read_exact(&mut reply))
        .await
        .map_err(|_| Failure::new(EXIT_TRANSPORT, "the host did not answer"))??;
    let refused = match reply[0] {
        ACCEPTED => None,
        DENIED => Some(Failure::new(
            EXIT_DENIED,
            format!("denied: the host must grant {CAPABILITY}{}", args.name),
        )),
        UNREACHABLE => Some(Failure::new(
            EXIT_UNREACHABLE,
            "the host cannot reach the service",
        )),
        _ => Some(Failure::new(
            EXIT_TRANSPORT,
            "the host answered with an unknown reply",
        )),
    };
    if let Some(failure) = refused {
        let _ = stream.close(REFUSAL_LINGER).await;
        return Err(failure);
    }
    tracing::debug!(service = %args.name, "pipe open");
    let inbound = async {
        let (mut theirs, mut stdout) = (&stream, Stdout(tokio::io::stdout()));
        tokio::io::copy(&mut theirs, &mut stdout).await?;
        stdout.shutdown().await
    };
    let outbound = async {
        let (mut stdin, mut theirs) = (tokio::io::stdin(), &stream);
        tokio::io::copy(&mut stdin, &mut theirs).await?;
        theirs.shutdown().await
    };
    let transfer = transfer(&stream, inbound, outbound);
    Ok(through_hang_up(&stream, transfer).await?)
}

/// Runs `transfer`, and after a `SIGHUP` for [`HANGUP_GRACE`] at most. `ssh` sends one to its
/// `ProxyCommand` as it exits: stdin then ends by itself, and the pipe ends on both sides as it
/// would have. A stdin that stays open is cut, never ended.
#[cfg(unix)]
async fn through_hang_up(
    stream: &SessionStream,
    transfer: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let mut hang_up = signal(SignalKind::hangup())?;
    tokio::pin!(transfer);
    tokio::select! {
        done = &mut transfer => return done,
        _ = hang_up.recv() => {}
    }
    timeout(HANGUP_GRACE, transfer).await.unwrap_or_else(|_| {
        stream.abort();
        Err(io::Error::other("hung up while the pipe still ran"))
    })
}

#[cfg(not(unix))]
async fn through_hang_up(
    _stream: &SessionStream,
    transfer: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    transfer.await
}

/// Runs both directions until both are done, then waits until the stream is over. That has no
/// limit of its own, as the peer may read slowly: the keepalive, a revoke or an expired grant
/// ends it. On an error the stream is aborted, so that a local side that breaks never looks like a
/// clean end to the peer.
async fn transfer(
    stream: &SessionStream,
    inbound: impl Future<Output = io::Result<()>>,
    outbound: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let carried = carry_both(stream, inbound, outbound).await;
    if carried.is_err() {
        // A drop would let a stream that is shut down finish as if nothing had happened.
        stream.abort();
        return carried;
    }
    // Only its last frames are left to write.
    stream.close(FLUSH).await.map_err(io::Error::other)
}

async fn carry_both(
    stream: &SessionStream,
    inbound: impl Future<Output = io::Result<()>>,
    outbound: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let over = async {
        stream.ended().await.map_err(|err| match err {
            RuntimeError::Stream(cause) => io::Error::other(cause),
            other => io::Error::other(other),
        })
    };
    tokio::pin!(inbound, outbound, over);
    let (mut received, mut sent, mut ended) = (false, false, false);
    while !(received && sent && ended) {
        let err = tokio::select! {
            done = &mut inbound, if !received => {
                // After an error nothing more can be delivered.
                done?;
                received = true;
                continue;
            }
            done = &mut outbound, if !sent => match done {
                Ok(()) => {
                    sent = true;
                    continue;
                }
                Err(err) => err,
            },
            done = &mut over, if !ended => match done {
                Ok(()) => {
                    ended = true;
                    continue;
                }
                Err(err) => err,
            },
        };
        // A failed stream may still hold what the peer had finished. Not for a peer that may no
        // longer talk, and not after an error of the local side.
        let at_once = matches!(
            stream_error(&err),
            None | Some(StreamError::Denied | StreamError::PeerRevoked | StreamError::Refused(_))
        );
        if !received && !at_once {
            let _ = timeout(DELIVER, &mut inbound).await;
        }
        return Err(err);
    }
    Ok(())
}

/// Stdout that a shutdown closes, so that its reader sees the end while stdin goes on.
struct Stdout(tokio::io::Stdout);

impl AsyncWrite for Stdout {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.0).poll_flush(cx))?;
        Poll::Ready(close_stdout())
    }
}

#[cfg(unix)]
fn close_stdout() -> io::Result<()> {
    // The descriptor stays open on the null device, so nothing else can take its number.
    let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    Ok(rustix::stdio::dup2_stdout(&null)?)
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
const fn close_stdout() -> io::Result<()> {
    // The end of the process closes it.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use socket2::SockRef;
    use std::net::IpAddr;
    use tendril_core::UPGRADE_CAP_STREAM_V1;
    use tendril_core::crypto::{SigningKeypair, StaticKeypair};
    use tendril_core::policy::ProviderId;
    use tendril_runtime::{PathReader, PathWriter};
    use tokio::io::{DuplexStream, ReadHalf};
    use tokio::net::TcpSocket;
    use tokio::time::sleep;

    #[test]
    fn the_exit_codes_of_stream_errors() {
        let code = |err| exit_code(&RuntimeError::Stream(err));
        assert_eq!(code(StreamError::Reset), 1);
        assert_eq!(code(StreamError::Busy), 1);
        assert_eq!(code(StreamError::Timeout), 1);
        assert_eq!(code(StreamError::Denied), 3);
        assert_eq!(code(StreamError::PeerRevoked), 3);
        assert_eq!(code(StreamError::Unsupported), 5);
    }

    #[test]
    fn the_host_pings_every_15_minutes() {
        assert_eq!(HOST_KEEPALIVE_SECS, 900);
    }

    /// One end of a path in memory, so that a paused clock can pass any timer.
    struct Memory(DuplexStream);
    struct MemoryRead(ReadHalf<DuplexStream>);
    struct MemoryWrite(tokio::io::WriteHalf<DuplexStream>);

    #[async_trait]
    impl PathStream for Memory {
        fn provider_id(&self) -> ProviderId {
            ProviderId::Direct
        }

        fn peer_ip(&self) -> Option<IpAddr> {
            None
        }

        async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
            Ok(self.0.write_all(bytes).await?)
        }

        async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
            Ok(self.0.read(buf).await?)
        }

        async fn close(&mut self) -> Result<(), RuntimeError> {
            Ok(self.0.shutdown().await?)
        }

        fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
            let (read, write) = tokio::io::split(self.0);
            (Box::new(MemoryRead(read)), Box::new(MemoryWrite(write)))
        }
    }

    #[async_trait]
    impl PathReader for MemoryRead {
        async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
            Ok(self.0.read(buf).await?)
        }
    }

    #[async_trait]
    impl PathWriter for MemoryWrite {
        async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
            Ok(self.0.write_all(bytes).await?)
        }

        async fn close(&mut self) -> Result<(), RuntimeError> {
            Ok(self.0.shutdown().await?)
        }
    }

    /// A stream between two paired endpoints: the client's end, then the host's.
    async fn stream_pair() -> (SessionStream, SessionStream) {
        let identity = |scalar, seed| {
            EndpointIdentity::from_keys(
                StaticKeypair::from_scalar([scalar; 32]),
                SigningKeypair::from_seed([seed; 32]),
            )
        };
        let (host, client) = (identity(1, 2), identity(3, 4));
        let mut theirs = Roster::new();
        theirs
            .record_pending_pair(
                *client.static_key().public_bytes(),
                Some(client.signing_key().public_key().clone()),
                "client".into(),
                "cli".into(),
                "1234".into(),
            )
            .expect("pending pair");
        theirs
            .confirm_peer(&client.device_id(), Some("1234"))
            .expect("confirm");
        let mut ours = Roster::new();
        ours.insert_pinned_host(
            host.host_id().into(),
            "host".into(),
            *host.static_key().public_bytes(),
            Some(host.signing_key().public_key().clone()),
            host.rotation_seq(),
            vec![],
        )
        .expect("pin");
        let (near, far) = tokio::io::duplex(64 * 1024);
        let state = V2ResponderState::new();
        state.set_accept_streams(true);
        let refusal = RefusalState::new();
        let theirs = Mutex::new(theirs);
        let (dialed, accepted) = tokio::join!(
            SessionDriver::connect_with_upgrade_caps(
                Box::new(Memory(near)),
                &client,
                host.host_id(),
                None,
                &mut ours,
                now_unix(),
                vec![UPGRADE_CAP_STREAM_V1.to_owned()],
            ),
            SessionDriver::accept_locked_with_state(
                Box::new(Memory(far)),
                &host,
                &theirs,
                now_unix(),
                &state,
                None,
                None,
                DEFAULT_PRE_AUTH_TIMEOUT,
                Vec::new(),
                Some(&refusal),
            ),
        );
        let dialed = Arc::new(dialed.expect("dialed").into_concurrent());
        let accepted = Arc::new(accepted.expect("accepted").into_concurrent());
        let theirs = theirs.into_inner().expect("roster");
        let (near, far) = tokio::join!(
            dialed.open_stream(
                RosterAccess::memory(ours),
                SessionStreamConfig::new().keepalive(KEEPALIVE)
            ),
            accepted.open_stream(RosterAccess::memory(theirs), SessionStreamConfig::new()),
        );
        (near.expect("our stream"), far.expect("their stream"))
    }

    /// Nothing ends a transfer because its peer reads late: not after two minutes, nor after ten,
    /// while the keepalives go on.
    #[tokio::test(start_paused = true)]
    async fn a_reader_stalled_for_minutes_is_not_cut() {
        let (near, far) = stream_pair().await;
        let data = vec![7; 32 * 1024];
        let outbound = async {
            let mut writer = &near;
            writer.write_all(&data).await?;
            writer.shutdown().await
        };
        let inbound = async {
            let mut reader = &near;
            tokio::io::copy(&mut reader, &mut tokio::io::sink())
                .await
                .map(drop)
        };
        let carried = transfer(&near, inbound, outbound);
        tokio::pin!(carried);
        let (mut reader, mut writer) = (&far, &far);
        writer.shutdown().await.expect("their end");
        tokio::select! {
            done = &mut carried => panic!("over before the peer has read: {done:?}"),
            () = sleep(Duration::from_secs(600)) => {}
        }
        let mut got = Vec::new();
        let (carried, read) = tokio::join!(carried, reader.read_to_end(&mut got));
        carried.expect("the transfer");
        read.expect("their read");
        assert_eq!(got, data);
    }

    /// A service and the host's connection to it, which takes no byte more: the service reads
    /// nothing and both buffers are small and full. Also returns the number of bytes in them.
    async fn full_connection() -> (TcpStream, TcpStream, usize) {
        let listener = TcpSocket::new_v4().expect("socket");
        SockRef::from(&listener)
            .set_recv_buffer_size(16 * 1024)
            .expect("receive buffer");
        listener
            .bind("127.0.0.1:0".parse().expect("addr"))
            .expect("bind");
        let listener = listener.listen(1).expect("listen");
        let host = TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("connect");
        SockRef::from(&host)
            .set_send_buffer_size(16 * 1024)
            .expect("send buffer");
        let (service, _) = listener.accept().await.expect("accept");
        let mut filled = 0;
        loop {
            match host.try_write(&[0; 4096]) {
                Ok(n) => filled += n,
                Err(err) => {
                    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
                    // The kernel may still move a little.
                    if timeout(Duration::from_millis(200), host.writable())
                        .await
                        .is_err()
                    {
                        return (host, service, filled);
                    }
                }
            }
        }
    }

    /// Reads the service's end until it ends, and returns how.
    async fn drain(service: &mut TcpStream) -> (usize, io::Result<()>) {
        let (mut got, mut chunk) = (0, [0; 4096]);
        loop {
            match service.read(&mut chunk).await {
                Ok(0) => return (got, Ok(())),
                Ok(n) => got += n,
                Err(err) => return (got, Err(err)),
            }
        }
    }

    /// The service ends its side and then takes nothing, so the last bytes block while the stream
    /// is over: no revoke and no keepalive reaches the task any more.
    ///
    /// Only on Linux: macOS can make room again in a full connection, and can lose the reset.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_service_that_takes_nothing_after_the_end_is_reset() {
        let (near, far) = stream_pair().await;
        let (host, mut service, _) = full_connection().await;
        service.shutdown().await.expect("the service's end");
        let carried = carry_to_service(far, host, "peer", "stuck");
        let client = async {
            let (mut reader, mut writer) = (&near, &near);
            assert_eq!(reader.read_u8().await.expect("reply"), ACCEPTED);
            writer.write_all(b"last").await.expect("write");
            writer.shutdown().await.expect("end");
            reader
                .read_to_end(&mut Vec::new())
                .await
                .expect("their end");
            near.ended().await.expect("over");
        };
        tokio::pin!(carried, client);
        tokio::select! {
            done = &mut carried => panic!("the host ended first: {done:?}"),
            () = &mut client => {}
        }
        tokio::time::pause();
        let carried = timeout(Duration::from_secs(60), carried)
            .await
            .expect("the host gives the service up");
        assert!(carried.is_err(), "{carried:?}");
        tokio::time::resume();
        let (_, end) = drain(&mut service).await;
        assert_eq!(
            end.expect_err("a reset").kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    /// A service may take as long as it likes while the stream lives.
    #[tokio::test]
    async fn a_slow_service_is_not_cut_while_the_stream_lives() {
        let (near, far) = stream_pair().await;
        let (host, mut service, filled) = full_connection().await;
        service.shutdown().await.expect("the service's end");
        let carried = carry_to_service(far, host, "peer", "slow");
        tokio::pin!(carried);
        let (mut reader, mut writer) = (&near, &near);
        tokio::select! {
            done = &mut carried => panic!("the host ended first: {done:?}"),
            read = async {
                assert_eq!(reader.read_u8().await.expect("reply"), ACCEPTED);
                writer.write_all(b"last").await
            } => read.expect("write"),
        }
        tokio::time::pause();
        tokio::select! {
            done = &mut carried => panic!("cut while the stream lives: {done:?}"),
            () = sleep(Duration::from_secs(600)) => {}
        }
        tokio::time::resume();
        let client = async {
            writer.shutdown().await.expect("end");
            reader
                .read_to_end(&mut Vec::new())
                .await
                .expect("their end");
        };
        let (carried, (), (got, end)) = tokio::join!(carried, client, drain(&mut service));
        carried.expect("a clean end");
        end.expect("an end, not a reset");
        assert_eq!(got, filled + 4);
    }

    /// A connected loopback TCP pair: the host's end, then the service's.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpSocket::new_v4().expect("socket");
        listener
            .bind("127.0.0.1:0".parse().expect("addr"))
            .expect("bind");
        let listener = listener.listen(1).expect("listen");
        let host = TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("connect");
        let (service, _) = listener.accept().await.expect("accept");
        (host, service)
    }

    /// `wait_closed` stays in `LAST_ACK` until a reset arrives rather than returning after one
    /// synchronous `take_error` check.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wait_closed_reports_a_reset_after_shutdown() {
        let (mut host, mut service, _) = full_connection().await;
        service.shutdown().await.expect("the service's end");
        assert_eq!(
            host.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        host.shutdown().await.expect("shutdown");
        tokio::spawn(async move {
            sleep(Duration::from_millis(1)).await;
            drop(service);
        });
        let err = wait_closed(&host).await.expect_err("a reset");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    /// A late reader still receives a complete 512 KiB upload after `carry_to_service` returns.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_late_reader_keeps_a_complete_upload() {
        let (near, far) = stream_pair().await;
        let (host, mut service) = tcp_pair().await;
        service.shutdown().await.expect("the service's end");
        let upload = vec![3; 512 * 1024];
        let carried = carry_to_service(far, host, "peer", "late");
        let client = async {
            let (mut reader, mut writer) = (&near, &near);
            assert_eq!(reader.read_u8().await.expect("reply"), ACCEPTED);
            writer.write_all(&upload).await.expect("write");
            writer.shutdown().await.expect("end");
            reader
                .read_to_end(&mut Vec::new())
                .await
                .expect("their end");
        };
        let (carried, ()) = tokio::join!(carried, client);
        carried.expect("a clean end");
        let (got, end) = drain(&mut service).await;
        end.expect("an end, not a reset");
        assert_eq!(got, upload.len());
    }

    /// A service that sends `FIN` and closes before a final write fails `carry_to_service`
    /// whether `outbound` or `deliver` finishes first.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_post_shutdown_reset_is_reported() {
        let data = [5u8; 8 * 1024];
        for deliver_first in [false, true] {
            let (near, far) = stream_pair().await;
            let (host, mut service) = tcp_pair().await;
            service.shutdown().await.expect("the service's end");
            let carried = carry_to_service(far, host, "peer", "deaf");
            let client = async {
                let (mut reader, mut writer) = (&near, &near);
                assert_eq!(reader.read_u8().await.expect("reply"), ACCEPTED);
                if deliver_first {
                    drop(service);
                    writer.write_all(&data).await.expect("write");
                    let _ = writer.shutdown().await;
                    let _ = reader.read_to_end(&mut Vec::new()).await;
                } else {
                    reader
                        .read_to_end(&mut Vec::new())
                        .await
                        .expect("their end");
                    drop(service);
                    writer.write_all(&data).await.expect("write");
                    let _ = writer.shutdown().await;
                }
            };
            let (carried, ()) = tokio::join!(carried, client);
            assert!(carried.is_err(), "deliver_first={deliver_first}");
        }
    }
}
