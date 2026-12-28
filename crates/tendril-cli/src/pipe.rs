//! `tendril pipe` and `tendril serve --expose`: a TCP service of the host over a byte stream.
//!
//! The first bytes of the stream are the request: `0x01`, the length of the name, the name. The
//! host answers with one byte. After `0x00` the stream carries the connection.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use clap::Args;
use tendril_core::error::CoreError;
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::Roster;
use tendril_core::stream::StreamError;
use tendril_runtime::redact::redact_error;
use tendril_runtime::{
    ConcurrentSession, ConcurrentV2Session, ConnectOpts, DEFAULT_PRE_AUTH_TIMEOUT, HalfOpenGuard,
    PathStream, PreAuthRateLimiter, RefusalState, RosterAccess, RuntimeError, SessionDriver,
    SessionStream, SessionStreamConfig, StateStore, V2ResponderState, V2SessionDriver,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{MissedTickBehavior, interval, timeout};

use crate::{
    P2pTransportArgs, RelayAuthArgs, RelayOriginArgs, attempt_failed, build_hint_dialers,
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
/// How long the peer may take to read what is still on the way when a transfer is done.
const LINGER: Duration = Duration::from_secs(120);
/// The same for a refusal, which is one byte.
const REFUSAL_LINGER: Duration = Duration::from_secs(10);
/// The dialing side's `PING` interval, so that a dead path ends the pipe.
const KEEPALIVE: Duration = Duration::from_secs(30);
/// How often a transfer asks whether its stream has failed.
const WATCH: Duration = Duration::from_millis(200);
/// How long a failed stream may still deliver what the peer had finished.
const DELIVER: Duration = Duration::from_secs(10);
/// How long the close of a session may take.
const CLOSE_WAIT: Duration = Duration::from_secs(1);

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
}

impl Host {
    /// The Wire v1 accept that offers a stream. It tells a refused peer so, as Wire v2 does.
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
        let mut stream = session
            .open_stream(access.clone(), SessionStreamConfig::new())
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
        stream
            .write_all(&[ACCEPTED])
            .await
            .map_err(|err| err.to_string())?;
        print_json_line(&serde_json::json!({
            "event": "pipe_opened",
            "peer_device_id": peer,
            "service": service,
        }));
        let (from, to) = tcp.into_split();
        let stream = transfer(stream, from, to)
            .await
            .map_err(|err| err.to_string())?;
        stream.close(LINGER).await.map_err(|err| redact_error(&err))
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
            eprintln!("tendril pipe: {}", failure.message);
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
        let code = exit_code(&err.error);
        Failure::new(code, attempt_failed(err))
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
    let stdout = Stdout(tokio::io::stdout());
    let stream = transfer(stream, tokio::io::stdin(), stdout).await?;
    Ok(stream.close(LINGER).await?)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A stream that the copy and the watch share.
#[derive(Clone)]
struct Shared(Arc<Mutex<SessionStream>>);

impl AsyncRead for Shared {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *lock(&self.0)).poll_read(cx, buf)
    }
}

impl AsyncWrite for Shared {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *lock(&self.0)).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *lock(&self.0)).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *lock(&self.0)).poll_shutdown(cx)
    }
}

/// The error of `stream` once it has one. A copy that waits on its local side only would not
/// see it.
async fn failed(mut stream: Shared) -> io::Error {
    let mut tick = interval(WATCH);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // A flush of a stream moves nothing and reports how the stream is.
        if let Err(err) = stream.flush().await {
            return err;
        }
    }
}

/// Copies both ways until `to` has the peer's end and the stream has ours, and hands the stream
/// back to be closed. On an error the stream is aborted: a local side that breaks must never
/// look like a clean end to the peer.
async fn transfer<R, W>(stream: SessionStream, from: R, to: W) -> io::Result<SessionStream>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let shared = Shared(Arc::new(Mutex::new(stream)));
    if let Err(err) = copy_both(&shared, from, to).await {
        // A drop would let a stream that is shut down finish as if nothing had happened.
        lock(&shared.0).abort();
        return Err(err);
    }
    Arc::into_inner(shared.0)
        .map(|stream| stream.into_inner().unwrap_or_else(PoisonError::into_inner))
        .ok_or_else(|| io::Error::other("the stream is still in use"))
}

async fn copy_both<R, W>(shared: &Shared, mut from: R, mut to: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut theirs, mut ours) = (shared.clone(), shared.clone());
    let inbound = async {
        tokio::io::copy(&mut theirs, &mut to).await?;
        to.shutdown().await
    };
    let outbound = async {
        tokio::io::copy(&mut from, &mut ours).await?;
        ours.shutdown().await
    };
    let watch = failed(shared.clone());
    tokio::pin!(inbound, outbound, watch);
    let (mut received, mut sent) = (false, false);
    while !(received && sent) {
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
            err = &mut watch => err,
        };
        // A failed stream may still hold what the peer had finished. Not for a peer that may
        // no longer talk, and not after an error of the local side.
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
}
