//! Untrusted WebSocket relay path provider (`relay`) speaking `spec/relay-v1.md`.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use tendril_core::crypto::{b64url_decode_array, b64url_encode, random_bytes};
use tendril_core::error::CoreError;
use tendril_core::meeting::MeetingFailure;
use tendril_core::policy::ProviderId;
use tendril_core::relay_auth::{
    RelayAuthProof, RelayAuthSecret, RelayTicket, compute_relay_auth_hmac_b64, origin_allowed,
};
use tendril_core::v2::canonical_relay_host;
use tendril_relay::protocol::{
    MAX_RELAY_FRAME_LEN, RelayClientMsg, RelayServerMsg, sign_relay_accept, sign_relay_register,
};
use tendril_relay::server::{ClientWsStream, RelayConfig, RelayHandle, RelayServer};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant as TokioInstant, timeout};
use tokio_tungstenite::MaybeTlsStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use super::relay_v2::{BACKOFF_INITIAL, BACKOFF_MAX, STABLE_UPTIME_RESET, jittered_backoff};
use super::{
    ActiveStandbyGuard, StandbyPoolHandle, StandbySlotOutcome, WsBinaryPathStream,
    await_standby_ready_with_deadline, coalesced_ping_delay, connect_ws_resolved,
    decode_incoming_init_frame, encode_fast_open_init_frame, ensure_rustls_ring_provider,
    spawn_standby_pool_supervisor, ws_binary_config, ws_control_config,
};
use crate::error::{RelayOffline, RuntimeError};
use crate::power::PowerProfile;
use crate::provider::{DEFAULT_WRITE_TIMEOUT, PathDialer, PathListener, PathStream};
use crate::redact::{redact_hint, redact_url_str};

/// Text before the relay error code in a rejected `register`, which the meeting host parses.
pub(crate) const REGISTER_REJECTED_PREFIX: &str = "relay register rejected: ";

const RELAY_HOST_MISMATCH: &str = "relay host mismatch";
const RELAY_MAX_FRAME_LOW: &str = "relay max_frame";
const RELAY_CHALLENGE_EXPECTED: &str = "expected relay challenge frame";
const RELAY_CONTROL_JSON_INVALID: &str = "invalid relay control json";
const RELAY_CONTROL_FRAME_UNEXPECTED: &str = "unexpected relay control frame";
const RELAY_REGISTER_UNEXPECTED: &str = "unexpected relay register response";

/// Texts of `RuntimeError::Protocol` that a relay can never fix by coming back: the host named
/// in its challenge, a challenge or control frame that is wrong, a reply that makes no sense.
/// Every other bind error, such as a reset or a proxy's `502`, is a failure of the network.
pub(crate) const FINAL_BIND_ERRORS: [&str; 6] = [
    RELAY_HOST_MISMATCH,
    RELAY_MAX_FRAME_LOW,
    RELAY_CHALLENGE_EXPECTED,
    RELAY_CONTROL_JSON_INVALID,
    RELAY_CONTROL_FRAME_UNEXPECTED,
    RELAY_REGISTER_UNEXPECTED,
];

/// The `/v2/relay` counterparts of [`FINAL_BIND_ERRORS`].
const FINAL_V2_BIND_ERRORS: [&str; 5] = [
    "expected v2 relay challenge frame",
    "v2 relay max_frame",
    "invalid v2 relay control json",
    "unexpected v2 relay control frame",
    "unexpected v2 relay register response",
];

/// Precedes the code of an `error` frame a relay sends in place of its challenge.
pub(super) const CHALLENGE_REFUSED: &str = ": relay sent error ";

/// `true` when trying again cannot help: the relay refuses the credential, or it is not the
/// relay the URL names. A network failure, or a refusal such as `rate_limited`, is not final.
#[must_use]
pub fn is_final_relay_error(err: &RuntimeError) -> bool {
    match err {
        RuntimeError::Core(_) => true,
        RuntimeError::Protocol(message) => {
            let code = message
                .split_once(CHALLENGE_REFUSED)
                .map(|(_, code)| code)
                .or_else(|| message.strip_prefix(REGISTER_REJECTED_PREFIX))
                .or_else(|| message.strip_prefix("v2 relay register rejected: "));
            match code {
                Some(code) => code == "unauthorized",
                None => FINAL_BIND_ERRORS
                    .iter()
                    .chain(&FINAL_V2_BIND_ERRORS)
                    .any(|text| message.starts_with(text)),
            }
        }
        _ => false,
    }
}

/// Checks `relay_url` as a listener does, returning the form its endpoint is written with.
pub fn check_relay_url(relay_url: &str) -> Result<String, RuntimeError> {
    Ok(super::validate_ws_url(relay_url, false)?
        .as_str()
        .to_owned())
}

const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const CONTROL_PING_MIN_MS: u64 = 22_500;
pub(crate) const CONTROL_PING_MAX_MS: u64 = 37_500;
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_CONCURRENT_ACCEPTS: usize = 16;

/// Configuration for [`RelayListener::bind_with_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayListenerConfig {
    pub write_timeout: Duration,
    pub power_profile: PowerProfile,
    /// Opens a standby pool when the relay advertises one and the power profile asks for it.
    pub standby: bool,
    /// Sends `fast_open` in `register` when the relay advertises it.
    pub fast_open: bool,
    /// Refuses a relay whose challenge does not require admission for `register`.
    pub require_register_auth: bool,
    /// Registers again after the control connection is lost. Without it `accept` returns
    /// [`RuntimeError::Closed`] instead, for a caller that supervises its own listeners.
    pub reconnect: bool,
}

impl Default for RelayListenerConfig {
    fn default() -> Self {
        Self {
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            power_profile: PowerProfile::Standard,
            standby: true,
            fast_open: true,
            require_register_auth: false,
            reconnect: true,
        }
    }
}

impl RelayListenerConfig {
    /// Creates a [`RelayListenerConfig`] with default write timeout and [`PowerProfile::Standard`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the WebSocket control/frame write timeout.
    #[must_use]
    pub const fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Sets the listener's [`PowerProfile`].
    #[must_use]
    pub const fn with_power_profile(mut self, power_profile: PowerProfile) -> Self {
        self.power_profile = power_profile;
        self
    }

    /// Never opens a standby pool, whatever the relay advertises.
    #[must_use]
    pub const fn without_standby(mut self) -> Self {
        self.standby = false;
        self
    }

    /// Sets whether `register` carries `fast_open` when the relay advertises it.
    #[must_use]
    pub const fn with_fast_open(mut self, fast_open: bool) -> Self {
        self.fast_open = fast_open;
        self
    }

    /// Ends the listener when its control connection is lost, instead of registering again.
    #[must_use]
    pub const fn without_reconnect(mut self) -> Self {
        self.reconnect = false;
        self
    }

    /// Sets whether a relay that needs no admission for `register` is refused before any frame
    /// is sent.
    #[must_use]
    pub const fn with_require_register_auth(mut self, require: bool) -> Self {
        self.require_register_auth = require;
        self
    }
}

/// Keepalive timing of a [`RelayListener`] control socket.
#[derive(Clone, Copy)]
struct ControlTimings {
    idle_timeout: Duration,
    power_profile: PowerProfile,
    ping_delay: Option<fn() -> Duration>,
    standby: bool,
    fast_open: bool,
    require_register_auth: bool,
    reconnect: bool,
}

impl Default for ControlTimings {
    fn default() -> Self {
        Self {
            idle_timeout: CONTROL_IDLE_TIMEOUT,
            power_profile: PowerProfile::Standard,
            ping_delay: None,
            standby: true,
            fast_open: true,
            require_register_auth: false,
            reconnect: true,
        }
    }
}

impl ControlTimings {
    fn next_ping_delay(self) -> Duration {
        match self.ping_delay {
            Some(f) => f(),
            None => coalesced_ping_delay(self.power_profile),
        }
    }
}

#[cfg(test)]
pub(crate) fn jittered_ping_delay() -> Duration {
    let raw = u32::from_le_bytes(random_bytes::<4>().unwrap_or([0; 4]));
    Duration::from_millis(
        CONTROL_PING_MIN_MS + u64::from(raw) % (CONTROL_PING_MAX_MS - CONTROL_PING_MIN_MS + 1),
    )
}

/// Client-side admission credentials presented to `/v1/relay` and `/v2/relay` servers.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum RelayClientAuth {
    #[default]
    None,
    HmacSecret(RelayAuthSecret),
    Ticket(RelayTicket),
}

impl fmt::Debug for RelayClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("RelayClientAuth::None"),
            Self::HmacSecret(_) => f.write_str("RelayClientAuth::HmacSecret(<redacted>)"),
            Self::Ticket(ticket) => f
                .debug_tuple("RelayClientAuth::Ticket")
                .field(ticket)
                .finish(),
        }
    }
}

pub(crate) fn build_relay_auth_proof(
    auth: &RelayClientAuth,
    auth_required: Option<&[String]>,
    op: &str,
    challenge_host: &str,
    nonce: &[u8; 32],
    pub_or_target: &[u8; 32],
) -> Result<Option<RelayAuthProof>, RuntimeError> {
    let required_scope = match op {
        "register" | "accept" => "register",
        "dial" => "dial",
        other => {
            return Err(RuntimeError::Protocol(format!(
                "unsupported relay auth operation '{other}'"
            )));
        }
    };
    let Some(reqs) = auth_required else {
        return Ok(None);
    };
    if !reqs.iter().any(|r| r == required_scope) {
        return Ok(None);
    }
    match auth {
        RelayClientAuth::None => Ok(None),
        RelayClientAuth::HmacSecret(secret) => {
            let mac = compute_relay_auth_hmac_b64(
                secret.as_bytes(),
                op,
                challenge_host,
                nonce,
                pub_or_target,
            )?;
            Ok(Some(RelayAuthProof::Hmac { mac }))
        }
        RelayClientAuth::Ticket(ticket) if names_relay(ticket, challenge_host) => {
            Ok(Some(RelayAuthProof::Ticket {
                ticket: ticket.clone(),
            }))
        }
        RelayClientAuth::Ticket(_) => {
            tracing::debug!("relay ticket names another relay host and is not sent");
            Ok(None)
        }
    }
}

/// Compares the hosts as the relay does when it verifies the ticket.
fn names_relay(ticket: &RelayTicket, challenge_host: &str) -> bool {
    matches!(
        (
            canonical_relay_host(&ticket.relay_host),
            canonical_relay_host(challenge_host),
        ),
        (Ok(named), Ok(asking)) if named == asking
    )
}

fn client_ws_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    ws_binary_config()
}

async fn recv_control_msg(ws: &mut ClientWsStream) -> Result<RelayServerMsg, RuntimeError> {
    while let Some(item) = timeout(CONTROL_TIMEOUT, ws.next())
        .await
        .map_err(|_| RuntimeError::Timeout("relay control read timed out"))?
    {
        match item {
            Ok(Message::Text(text)) => {
                let msg = serde_json::from_str::<RelayServerMsg>(&text).map_err(|err| {
                    RuntimeError::Protocol(format!("{RELAY_CONTROL_JSON_INVALID}: {err}"))
                })?;
                return Ok(msg);
            }
            Ok(Message::Ping(_) | Message::Pong(_)) => continue,
            Ok(Message::Close(_)) => return Err(RuntimeError::Closed),
            Ok(other) => {
                return Err(RuntimeError::Protocol(format!(
                    "{RELAY_CONTROL_FRAME_UNEXPECTED}: {other:?}"
                )));
            }
            Err(err) => return Err(RuntimeError::Protocol(err.to_string())),
        }
    }
    Err(RuntimeError::Closed)
}

async fn send_control_msg(
    ws: &mut ClientWsStream,
    msg: &RelayClientMsg,
    write_timeout: Duration,
) -> Result<(), RuntimeError> {
    let text = serde_json::to_string(msg)
        .map_err(|err| RuntimeError::Protocol(format!("serialize relay control failed: {err}")))?;
    match timeout(write_timeout, ws.send(Message::Text(text.into()))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(RuntimeError::Protocol(err.to_string())),
        Err(_) => Err(RuntimeError::Timeout("relay control write timed out")),
    }
}

fn extract_url_host(relay_url: &str) -> Result<String, RuntimeError> {
    let after_scheme = relay_url
        .strip_prefix("wss://")
        .or_else(|| relay_url.strip_prefix("ws://"))
        .ok_or_else(|| {
            RuntimeError::Protocol(format!(
                "relay URL must use ws:// or wss://: {}",
                redact_url_str(relay_url)
            ))
        })?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hostport)| hostport);
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    if host.is_empty() {
        return Err(RuntimeError::Protocol(format!(
            "missing host in relay URL: {}",
            redact_url_str(relay_url)
        )));
    }
    Ok(host.to_owned())
}

async fn connect_and_verify_challenge(
    relay_url: &str,
    expected_host: Option<&str>,
    ws_config: WebSocketConfig,
) -> Result<
    (
        ClientWsStream,
        String,
        [u8; 32],
        Option<Vec<String>>,
        bool,
        bool,
    ),
    RuntimeError,
> {
    let required_host = match expected_host {
        Some(h) if !h.is_empty() => h.to_owned(),
        _ => extract_url_host(relay_url)?,
    };
    ensure_rustls_ring_provider();
    let (mut ws, _) = timeout(
        CONTROL_TIMEOUT,
        connect_ws_resolved(relay_url, Some(ws_config), "relay websocket connect"),
    )
    .await
    .map_err(|_| RuntimeError::Timeout("relay websocket connect timed out"))??;

    let (nonce, host, max_frame, auth_required, fast_open, standby) =
        match recv_control_msg(&mut ws).await? {
            RelayServerMsg::Challenge {
                nonce,
                host,
                max_frame,
                auth_required,
                fast_open,
                standby,
            } => (nonce, host, max_frame, auth_required, fast_open, standby),
            RelayServerMsg::Error { code } => {
                return Err(RuntimeError::Protocol(format!(
                    "{RELAY_CHALLENGE_EXPECTED}{CHALLENGE_REFUSED}{code}"
                )));
            }
            _ => return Err(RuntimeError::Protocol(RELAY_CHALLENGE_EXPECTED.to_owned())),
        };
    if max_frame < MAX_RELAY_FRAME_LEN {
        return Err(RuntimeError::Protocol(format!(
            "{RELAY_MAX_FRAME_LOW} {max_frame} below required {MAX_RELAY_FRAME_LEN}"
        )));
    }
    if host != required_host {
        return Err(RuntimeError::Protocol(format!(
            "{RELAY_HOST_MISMATCH}: expected '{required_host}', got '{host}'"
        )));
    }
    let nonce_bytes = b64url_decode_array::<32>(&nonce)?;
    Ok((
        ws,
        host,
        nonce_bytes,
        auth_required,
        fast_open == Some(true),
        standby == Some(true),
    ))
}

/// Active binary bridge stream over a Tendril v1 WebSocket relay.
pub struct RelayStream {
    inner: WsBinaryPathStream<MaybeTlsStream<TcpStream>>,
    fast_open_sent: bool,
    /// The `/v2/relay` mailbox an accepted stream arrived at, for pre-auth limits.
    limiter_key: Option<Arc<str>>,
}

impl RelayStream {
    pub(crate) fn new(ws: ClientWsStream, write_timeout: Duration) -> Self {
        Self::with_initial_bytes(ws, write_timeout, Vec::new())
    }

    pub(crate) fn with_initial_bytes(
        ws: ClientWsStream,
        write_timeout: Duration,
        initial_bytes: Vec<u8>,
    ) -> Self {
        Self {
            inner: WsBinaryPathStream::with_initial_bytes(
                ProviderId::Relay,
                None,
                ws,
                write_timeout,
                MAX_RELAY_FRAME_LEN,
                initial_bytes,
            ),
            fast_open_sent: false,
            limiter_key: None,
        }
    }

    /// Sets the key the pre-auth limiter counts this stream under.
    #[must_use]
    pub(crate) fn with_limiter_key(mut self, key: &Arc<str>) -> Self {
        self.limiter_key = Some(Arc::clone(key));
        self
    }

    pub(crate) fn with_fast_open_sent(mut self, sent: bool) -> Self {
        self.fast_open_sent = sent;
        self
    }

    /// Returns `true` when the caller's 0-RTT `init_frame` was accepted inside `Dial`.
    #[must_use]
    pub fn fast_open_sent(&self) -> bool {
        self.fast_open_sent
    }
}

#[async_trait]
impl PathStream for RelayStream {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.inner.peer_ip()
    }

    fn is_upgraded(&self) -> bool {
        self.inner.is_upgraded()
    }

    fn peer_transport_id(&self) -> Option<String> {
        self.limiter_key.as_deref().map(str::to_owned)
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.inner.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.inner.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    // `shutdown_write` keeps the trait default: a WebSocket has no half-close, so it is a no-op
    // and `close()` ends the stream.

    fn set_write_timeout(&mut self, limit: Duration) {
        self.inner.set_write_timeout(limit);
    }

    fn peer_authenticated(&mut self) {
        self.inner.peer_authenticated();
    }

    fn into_split(
        self: Box<Self>,
    ) -> (
        Box<dyn crate::provider::PathReader>,
        Box<dyn crate::provider::PathWriter>,
    ) {
        Box::new(self.inner).into_split()
    }
}

/// Listener holding an authenticated mailbox control WebSocket and accepting relayed streams.
///
/// A lost control connection is registered again with jittered backoff (see
/// [`RelayListenerConfig::reconnect`]). `accept` returns [`RuntimeError::Closed`] once a newer
/// listener takes the mailbox over, or the relay refuses the credential.
pub struct RelayListener {
    accepted_rx: mpsc::Receiver<RelayStream>,
    endpoint: String,
    mailbox_pub_b64: String,
    active_standby_sockets: Arc<AtomicUsize>,
    replaced: Arc<AtomicBool>,
    register_authenticated: bool,
    standby_pool: Option<StandbyPoolHandle>,
    shutdown_tx: Arc<watch::Sender<bool>>,
    control_task: Option<JoinHandle<()>>,
}

impl RelayListener {
    /// Connects to `relay_url`, proves mailbox ownership with `signing_key`, and starts listening.
    pub async fn bind(
        relay_url: impl Into<String>,
        expected_host: Option<String>,
        signing_key: SigningKey,
        write_timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        Self::bind_with_auth(
            relay_url,
            expected_host,
            signing_key,
            write_timeout,
            RelayClientAuth::None,
        )
        .await
    }

    /// Connects to `relay_url` with admission credentials `auth`, proves mailbox ownership with
    /// `signing_key`, and starts listening.
    pub async fn bind_with_auth(
        relay_url: impl Into<String>,
        expected_host: Option<String>,
        signing_key: SigningKey,
        write_timeout: Duration,
        auth: RelayClientAuth,
    ) -> Result<Self, RuntimeError> {
        Self::bind_with_config(
            relay_url,
            expected_host,
            signing_key,
            auth,
            RelayListenerConfig::new().with_write_timeout(write_timeout),
        )
        .await
    }

    /// Connects to `relay_url` with admission credentials `auth` and explicit [`RelayListenerConfig`].
    pub async fn bind_with_config(
        relay_url: impl Into<String>,
        expected_host: Option<String>,
        signing_key: SigningKey,
        auth: RelayClientAuth,
        config: RelayListenerConfig,
    ) -> Result<Self, RuntimeError> {
        Self::bind_with_timings(
            relay_url,
            expected_host,
            signing_key,
            config.write_timeout,
            auth,
            ControlTimings {
                idle_timeout: CONTROL_IDLE_TIMEOUT,
                power_profile: config.power_profile,
                ping_delay: None,
                standby: config.standby,
                fast_open: config.fast_open,
                require_register_auth: config.require_register_auth,
                reconnect: config.reconnect,
            },
        )
        .await
    }

    async fn bind_with_timings(
        relay_url: impl Into<String>,
        expected_host: Option<String>,
        signing_key: SigningKey,
        write_timeout: Duration,
        auth: RelayClientAuth,
        timings: ControlTimings,
    ) -> Result<Self, RuntimeError> {
        let relay_url = check_relay_url(&relay_url.into())?;
        let pub_b64 = b64url_encode(&signing_key.verifying_key().to_bytes());
        let endpoint = format!("{relay_url}#{pub_b64}");
        let mailbox = Arc::new(Mailbox {
            relay_url,
            expected_host,
            signing_key: Arc::new(signing_key),
            pub_b64: pub_b64.clone(),
            auth: Arc::new(auth),
            write_timeout,
            timings,
        });
        let registration = mailbox.register().await?;
        let register_authenticated = registration.authenticated;
        let server_standby = registration.server_standby;

        let (accepted_tx, accepted_rx) = mpsc::channel(32);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shutdown_tx = Arc::new(shutdown_tx);
        let replaced = Arc::new(AtomicBool::new(false));
        let accept_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_ACCEPTS));
        let active_standby_sockets = Arc::new(AtomicUsize::new(0));
        let supervisor = Supervisor {
            mailbox: Arc::clone(&mailbox),
            accepted_tx: accepted_tx.clone(),
            accept_sem: Arc::clone(&accept_sem),
            active_standby: Arc::clone(&active_standby_sockets),
            replaced: Arc::clone(&replaced),
        };

        // Watch the control socket before waiting on standby readiness, so a registration that
        // ends during that wait (replaced, expired, or lost) stops the pool at once.
        let (ended_tx, ended_rx) = watch::channel(false);
        let control_task = tokio::spawn(supervisor.run(registration.ws, ended_tx, shutdown_rx));

        // Until bind returns, dropping this guard (bind cancelled) stops the control task.
        let mut bind_guard = ControlTaskGuard {
            shutdown_tx: Arc::clone(&shutdown_tx),
            control_task: Some(control_task),
        };

        let standby_pool = if server_standby && mailbox.wants_standby() && !*ended_rx.borrow() {
            let (pool_handle, sb_ready_rxs) = spawn_v1_standby_pool(
                &mailbox,
                Arc::clone(&accept_sem),
                accepted_tx.clone(),
                Arc::clone(&active_standby_sockets),
                ended_rx,
            );
            await_standby_ready_with_deadline(sb_ready_rxs, CONTROL_TIMEOUT).await;
            Some(pool_handle)
        } else {
            None
        };
        drop(accepted_tx);

        Ok(Self {
            accepted_rx,
            endpoint,
            mailbox_pub_b64: pub_b64,
            active_standby_sockets,
            replaced,
            register_authenticated,
            standby_pool,
            shutdown_tx,
            control_task: bind_guard.control_task.take(),
        })
    }

    /// Returns the base64url Ed25519 mailbox public key registered on the relay.
    #[must_use]
    pub fn mailbox_pub_b64(&self) -> &str {
        &self.mailbox_pub_b64
    }

    /// Returns the number of currently registered standby acceptor sockets.
    #[must_use]
    pub fn active_standby_socket_count(&self) -> usize {
        self.active_standby_sockets.load(Ordering::Acquire)
    }

    /// Reports whether the relay ended this registration because a newer listener registered the
    /// same mailbox key (error code `replaced`), as opposed to a transport drop or expiry.
    ///
    /// Once [`PathListener::accept`] has returned [`RuntimeError::Closed`], a `true` result means
    /// another listener now owns the mailbox and re-registering would displace it in turn.
    #[must_use]
    pub fn was_replaced(&self) -> bool {
        self.replaced.load(Ordering::Acquire)
    }

    /// Reports whether `register` carried admission material, which the relay admitted.
    #[must_use]
    pub const fn register_authenticated(&self) -> bool {
        self.register_authenticated
    }
}

/// Stops a [`RelayListener`] control task unless bind completed and took it over.
struct ControlTaskGuard {
    shutdown_tx: Arc<watch::Sender<bool>>,
    control_task: Option<JoinHandle<()>>,
}

impl Drop for ControlTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.control_task.take() {
            self.shutdown_tx.send_replace(true);
            task.abort();
        }
    }
}

impl Drop for RelayListener {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        drop(self.standby_pool.take());
        if let Some(handle) = self.control_task.take() {
            handle.abort();
        }
    }
}

/// What a listener needs to register its mailbox, the first time and after a lost connection.
struct Mailbox {
    relay_url: String,
    expected_host: Option<String>,
    signing_key: Arc<SigningKey>,
    pub_b64: String,
    auth: Arc<RelayClientAuth>,
    write_timeout: Duration,
    timings: ControlTimings,
}

/// A control socket the relay accepted the mailbox on.
struct Registration {
    ws: ClientWsStream,
    authenticated: bool,
    server_standby: bool,
}

impl Mailbox {
    async fn register(&self) -> Result<Registration, RuntimeError> {
        let (mut ws, challenge_host, nonce, auth_required, server_fast_open, server_standby) =
            connect_and_verify_challenge(
                &self.relay_url,
                self.expected_host.as_deref(),
                ws_control_config(),
            )
            .await?;
        if self.timings.require_register_auth
            && !auth_required
                .as_deref()
                .is_some_and(|reqs| reqs.iter().any(|r| r == "register"))
        {
            let _ = timeout(self.write_timeout, ws.close(None)).await;
            return Err(RuntimeError::Core(CoreError::Meeting(
                MeetingFailure::AdmissionRequired,
            )));
        }
        let (pub_b64, sig_b64) = sign_relay_register(&self.signing_key, &challenge_host, &nonce);
        let reg_auth = build_relay_auth_proof(
            &self.auth,
            auth_required.as_deref(),
            "register",
            &challenge_host,
            &nonce,
            &self.signing_key.verifying_key().to_bytes(),
        )?;
        let authenticated = reg_auth.is_some();
        send_control_msg(
            &mut ws,
            &RelayClientMsg::Register {
                pub_key: pub_b64.clone(),
                sig: sig_b64,
                auth: reg_auth,
                fast_open: (server_fast_open && self.timings.fast_open).then_some(true),
            },
            self.write_timeout,
        )
        .await?;

        match recv_control_msg(&mut ws).await? {
            RelayServerMsg::Registered { pub_key } if pub_key == pub_b64 => Ok(Registration {
                ws,
                authenticated,
                server_standby,
            }),
            RelayServerMsg::Error { code } => Err(RuntimeError::Protocol(format!(
                "{REGISTER_REJECTED_PREFIX}{code}"
            ))),
            other => Err(RuntimeError::Protocol(format!(
                "{RELAY_REGISTER_UNEXPECTED}: {other:?}"
            ))),
        }
    }

    fn wants_standby(&self) -> bool {
        self.timings.standby && self.timings.power_profile.standby_pool_size() > 0
    }
}

/// Why a registration ended.
#[derive(PartialEq, Eq)]
enum ControlEnd {
    Shutdown,
    Replaced,
    Lost,
}

/// The control task of a [`RelayListener`].
struct Supervisor {
    mailbox: Arc<Mailbox>,
    accepted_tx: mpsc::Sender<RelayStream>,
    accept_sem: Arc<Semaphore>,
    active_standby: Arc<AtomicUsize>,
    replaced: Arc<AtomicBool>,
}

impl Supervisor {
    /// Serves `control_ws` and, unless the listener is supervised by its caller, every later
    /// registration until one ends for good. `ended_tx` stops the standby pool of the current
    /// registration.
    async fn run(
        self,
        mut control_ws: ClientWsStream,
        mut ended_tx: watch::Sender<bool>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let write_timeout = self.mailbox.write_timeout;
        let mut accept_tasks: JoinSet<()> = JoinSet::new();
        // The pool of the first registration belongs to the listener; later ones live here.
        let mut standby_pool = None;
        let mut backoff = BACKOFF_INITIAL;
        let end = loop {
            let registered_at = TokioInstant::now();
            let end = self
                .serve(&mut control_ws, &mut accept_tasks, &mut shutdown_rx)
                .await;
            let _ = timeout(write_timeout, control_ws.close(None)).await;
            // Without a registration no stream can arrive: stop the standby pool so it does not
            // park sockets for whoever holds the mailbox now.
            ended_tx.send_replace(true);
            drop(standby_pool.take());
            if end != ControlEnd::Lost || !self.mailbox.timings.reconnect {
                break end;
            }
            tracing::warn!("relay listener lost its relay connection; reconnecting");
            if registered_at.elapsed() >= STABLE_UPTIME_RESET {
                backoff = BACKOFF_INITIAL;
            }
            let registration = loop {
                tokio::time::sleep(jittered_backoff(backoff)).await;
                backoff = (backoff * 2).min(BACKOFF_MAX);
                match self.mailbox.register().await {
                    Ok(registration) => break Some(registration),
                    Err(err) if is_final_relay_error(&err) => {
                        tracing::warn!(error = %err, "relay listener stopped");
                        break None;
                    }
                    Err(err) => tracing::debug!(error = %err, "relay registration failed"),
                }
            };
            let Some(registration) = registration else {
                break end;
            };
            tracing::info!("relay listener registered again");
            control_ws = registration.ws;
            let ended_rx;
            (ended_tx, ended_rx) = watch::channel(false);
            if registration.server_standby && self.mailbox.wants_standby() {
                let (pool, _) = spawn_v1_standby_pool(
                    &self.mailbox,
                    Arc::clone(&self.accept_sem),
                    self.accepted_tx.clone(),
                    Arc::clone(&self.active_standby),
                    ended_rx,
                );
                standby_pool = Some(pool);
            }
        };
        // Let `accept` end once every in-flight accept has been delivered.
        drop(self.accepted_tx);
        if end == ControlEnd::Shutdown {
            accept_tasks.abort_all();
        }
        while accept_tasks.join_next().await.is_some() {}
    }

    /// Reads one control socket until its registration ends.
    async fn serve(
        &self,
        control_ws: &mut ClientWsStream,
        accept_tasks: &mut JoinSet<()>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> ControlEnd {
        let timings = self.mailbox.timings;
        let write_timeout = self.mailbox.write_timeout;
        let idle_sleep = tokio::time::sleep(timings.idle_timeout);
        tokio::pin!(idle_sleep);
        let ping_sleep = tokio::time::sleep(timings.next_ping_delay());
        tokio::pin!(ping_sleep);
        loop {
            if *shutdown_rx.borrow() {
                return ControlEnd::Shutdown;
            }
            tokio::select! {
                // A waiting `replaced` is read before a timer can call the link lost.
                biased;
                _ = shutdown_rx.changed() => return ControlEnd::Shutdown,
                maybe_msg = control_ws.next() => {
                    match maybe_msg {
                        Some(Ok(Message::Text(text))) => {
                            idle_sleep
                                .as_mut()
                                .reset(TokioInstant::now() + timings.idle_timeout);
                            let msg = serde_json::from_str::<RelayServerMsg>(&text);
                            if let Ok(RelayServerMsg::Error { code }) = msg {
                                if code == "replaced" {
                                    self.replaced.store(true, Ordering::Release);
                                    tracing::warn!(
                                        "relay mailbox registration replaced by a newer listener"
                                    );
                                    return ControlEnd::Replaced;
                                }
                                return ControlEnd::Lost;
                            }
                            if let Ok(RelayServerMsg::Incoming { conn_id, init_frame }) = msg {
                                self.accept_incoming(accept_tasks, conn_id, init_frame);
                            }
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                            idle_sleep
                                .as_mut()
                                .reset(TokioInstant::now() + timings.idle_timeout);
                        }
                        None | Some(Ok(Message::Close(_))) | Some(Err(_)) => {
                            return ControlEnd::Lost;
                        }
                        Some(Ok(_)) => {}
                    }
                }
                Some(_) = accept_tasks.join_next(), if !accept_tasks.is_empty() => {}
                () = &mut idle_sleep => return ControlEnd::Lost,
                () = &mut ping_sleep => {
                    ping_sleep
                        .as_mut()
                        .reset(TokioInstant::now() + timings.next_ping_delay());
                    if !timeout(write_timeout, control_ws.send(Message::Ping(Vec::new().into())))
                        .await
                        .is_ok_and(|res| res.is_ok())
                    {
                        return ControlEnd::Lost;
                    }
                }
            }
        }
    }

    fn accept_incoming(
        &self,
        accept_tasks: &mut JoinSet<()>,
        conn_id: String,
        init_frame: Option<String>,
    ) {
        let Ok(permit) = Arc::clone(&self.accept_sem).try_acquire_owned() else {
            tracing::warn!("relay listener dropping incoming dial at accept cap");
            return;
        };
        let mailbox = Arc::clone(&self.mailbox);
        let accepted_tx = self.accepted_tx.clone();
        accept_tasks.spawn(async move {
            let _permit = permit;
            if let Ok(stream) = accept_one_stream(
                &mailbox.relay_url,
                mailbox.expected_host.as_deref(),
                &mailbox.signing_key,
                &mailbox.pub_b64,
                &conn_id,
                init_frame.as_deref(),
                &mailbox.auth,
                mailbox.write_timeout,
            )
            .await
            {
                let _ = timeout(CONTROL_TIMEOUT, accepted_tx.send(stream)).await;
            }
        });
    }
}

fn spawn_v1_standby_pool(
    mailbox: &Arc<Mailbox>,
    accept_sem: Arc<Semaphore>,
    accepted_tx: mpsc::Sender<RelayStream>,
    active_standby: Arc<AtomicUsize>,
    ended_rx: watch::Receiver<bool>,
) -> (
    StandbyPoolHandle,
    Vec<oneshot::Receiver<Result<(), RuntimeError>>>,
) {
    let mailbox = Arc::clone(mailbox);
    let power_profile = mailbox.timings.power_profile;
    spawn_standby_pool_supervisor(
        power_profile.standby_pool_size(),
        ended_rx,
        move |ready_tx, consumed_tx, slot_shutdown| {
            Box::pin(run_v1_standby_slot(
                mailbox.relay_url.clone(),
                mailbox.expected_host.clone(),
                Arc::clone(&mailbox.signing_key),
                mailbox.pub_b64.clone(),
                Arc::clone(&accept_sem),
                accepted_tx.clone(),
                Arc::clone(&active_standby),
                Arc::clone(&mailbox.auth),
                mailbox.write_timeout,
                power_profile,
                ready_tx,
                consumed_tx,
                slot_shutdown,
            ))
        },
    )
}

#[allow(clippy::too_many_arguments)]
async fn run_v1_standby_slot(
    relay_url: String,
    expected_host: Option<String>,
    signing_key: Arc<SigningKey>,
    pub_b64: String,
    accept_sem: Arc<Semaphore>,
    accepted_tx: mpsc::Sender<RelayStream>,
    active_standby: Arc<AtomicUsize>,
    auth: Arc<RelayClientAuth>,
    write_timeout: Duration,
    power_profile: PowerProfile,
    mut ready_tx: Option<oneshot::Sender<Result<(), RuntimeError>>>,
    consumed_tx: oneshot::Sender<()>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> StandbySlotOutcome {
    if *shutdown_rx.borrow() {
        return StandbySlotOutcome::Shutdown;
    }
    let (mut ws, challenge_host, nonce, auth_required, _fast_open, server_standby) =
        match connect_and_verify_challenge(
            &relay_url,
            expected_host.as_deref(),
            ws_control_config(),
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(err));
                }
                return StandbySlotOutcome::Retry;
            }
        };
    if !server_standby {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(()));
        }
        let _ = timeout(write_timeout, ws.close(None)).await;
        return StandbySlotOutcome::Unsupported;
    }

    let (derived_pub, sig_b64) = sign_relay_register(&signing_key, &challenge_host, &nonce);
    if derived_pub != pub_b64 {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(RuntimeError::Protocol(
                "standby signing key mismatch".to_owned(),
            )));
        }
        return StandbySlotOutcome::Unsupported;
    }
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let sb_auth = match build_relay_auth_proof(
        &auth,
        auth_required.as_deref(),
        "register",
        &challenge_host,
        &nonce,
        &pub_bytes,
    ) {
        Ok(p) => p,
        Err(err) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(err));
            }
            return StandbySlotOutcome::Unsupported;
        }
    };
    if let Err(err) = send_control_msg(
        &mut ws,
        &RelayClientMsg::Standby {
            pub_key: pub_b64.clone(),
            sig: sig_b64,
            auth: sb_auth,
        },
        write_timeout,
    )
    .await
    {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(err));
        }
        return StandbySlotOutcome::Retry;
    }

    match recv_control_msg(&mut ws).await {
        Ok(RelayServerMsg::StandbyReady) => {}
        Ok(RelayServerMsg::Error { code }) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(RuntimeError::Protocol(format!(
                    "relay standby rejected: {code}"
                ))));
            }
            return StandbySlotOutcome::Retry;
        }
        Ok(other) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(RuntimeError::Protocol(format!(
                    "unexpected relay standby response: {other:?}"
                ))));
            }
            return StandbySlotOutcome::Retry;
        }
        Err(err) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(err));
            }
            return StandbySlotOutcome::Retry;
        }
    }

    let active_guard = ActiveStandbyGuard::enter(&active_standby);
    if let Some(tx) = ready_tx.take() {
        let _ = tx.send(Ok(()));
    }

    let idle_sleep = tokio::time::sleep(CONTROL_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);
    let ping_sleep = tokio::time::sleep(coalesced_ping_delay(power_profile));
    tokio::pin!(ping_sleep);

    loop {
        if *shutdown_rx.borrow() {
            let _ = timeout(write_timeout, ws.close(None)).await;
            return StandbySlotOutcome::Shutdown;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                let _ = timeout(write_timeout, ws.close(None)).await;
                return StandbySlotOutcome::Shutdown;
            }
            () = &mut idle_sleep => {
                let _ = timeout(write_timeout, ws.close(None)).await;
                return StandbySlotOutcome::Retry;
            }
            () = &mut ping_sleep => {
                ping_sleep
                    .as_mut()
                    .reset(TokioInstant::now() + coalesced_ping_delay(power_profile));
                if !timeout(write_timeout, ws.send(Message::Ping(Vec::new().into())))
                    .await
                    .is_ok_and(|res| res.is_ok())
                {
                    let _ = timeout(write_timeout, ws.close(None)).await;
                    return StandbySlotOutcome::Retry;
                }
            }
            maybe_msg = ws.next() => {
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(RelayServerMsg::Incoming { conn_id: _, init_frame }) =
                            serde_json::from_str::<RelayServerMsg>(&text)
                        else {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        };
                        drop(active_guard);

                        let Ok(init_bytes) = decode_incoming_init_frame(init_frame.as_deref()) else {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        };
                        let Ok(permit) = Arc::clone(&accept_sem).try_acquire_owned() else {
                            let _ = timeout(write_timeout, ws.close(None)).await;
                            return StandbySlotOutcome::Retry;
                        };
                        let _ = consumed_tx.send(());
                        let stream = RelayStream::with_initial_bytes(ws, write_timeout, init_bytes);
                        let _ = timeout(CONTROL_TIMEOUT, accepted_tx.send(stream)).await;
                        drop(permit);
                        return StandbySlotOutcome::Consumed;
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        idle_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + CONTROL_IDLE_TIMEOUT);
                        ping_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + coalesced_ping_delay(power_profile));
                    }
                    _ => return StandbySlotOutcome::Retry,
                }
            }
        }
    }
}

#[async_trait]
impl PathListener for RelayListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        let stream = self.accepted_rx.recv().await.ok_or(RuntimeError::Closed)?;
        Ok(Box::new(stream))
    }

    fn local_endpoint(&self) -> String {
        self.endpoint.clone()
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_one_stream(
    relay_url: &str,
    expected_host: Option<&str>,
    signing_key: &SigningKey,
    pub_b64: &str,
    conn_id_b64: &str,
    init_frame: Option<&str>,
    auth: &RelayClientAuth,
    write_timeout: Duration,
) -> Result<RelayStream, RuntimeError> {
    let conn_id_bytes = b64url_decode_array::<16>(conn_id_b64)?;
    let init_bytes = decode_incoming_init_frame(init_frame)?;
    let (mut ws, host, nonce, auth_required, _, _) =
        connect_and_verify_challenge(relay_url, expected_host, client_ws_config()).await?;
    let sig_b64 = sign_relay_accept(signing_key, &host, &nonce, &conn_id_bytes);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let acc_auth = build_relay_auth_proof(
        auth,
        auth_required.as_deref(),
        "accept",
        &host,
        &nonce,
        &pub_bytes,
    )?;
    send_control_msg(
        &mut ws,
        &RelayClientMsg::Accept {
            pub_key: pub_b64.to_owned(),
            conn_id: conn_id_b64.to_owned(),
            sig: sig_b64,
            auth: acc_auth,
        },
        write_timeout,
    )
    .await?;

    match recv_control_msg(&mut ws).await? {
        RelayServerMsg::Ready { conn_id } if conn_id == conn_id_b64 => Ok(
            RelayStream::with_initial_bytes(ws, write_timeout, init_bytes),
        ),
        RelayServerMsg::Error { code } => Err(RuntimeError::Protocol(format!(
            "relay accept rejected: {code}"
        ))),
        other => Err(RuntimeError::Protocol(format!(
            "unexpected relay accept response: {other:?}"
        ))),
    }
}

/// Dialer connecting through a Tendril v1 WebSocket relay (`ws://` or `wss://`).
#[derive(Debug, Clone)]
pub struct RelayDialer {
    expected_host: Option<String>,
    write_timeout: Duration,
    allow_insecure_ws: bool,
    auth: RelayClientAuth,
    /// No admission material may be presented (none configured, or withheld by the origin
    /// gate): a relay demanding dial auth fails fast with `relay_auth_unconfigured`.
    auth_withheld: bool,
}

impl Default for RelayDialer {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayDialer {
    /// Constructs a `RelayDialer` with [`DEFAULT_WRITE_TIMEOUT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            expected_host: None,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            allow_insecure_ws: false,
            auth: RelayClientAuth::None,
            auth_withheld: false,
        }
    }

    /// Explicitly permits cleartext `ws://` outside loopback hosts.
    #[must_use]
    pub fn with_allow_insecure_ws(mut self, allow: bool) -> Self {
        self.allow_insecure_ws = allow;
        self
    }

    /// Requires the server `Challenge.host` field to match `host`.
    #[must_use]
    pub fn with_expected_host(mut self, host: impl Into<String>) -> Self {
        self.expected_host = Some(host.into());
        self
    }

    /// Overrides the per-write backpressure timeout.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Attaches stateless admission credentials for relays requiring dial auth.
    #[must_use]
    pub fn with_auth(mut self, auth: RelayClientAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Connects through `relay_url` to `target_signing_pub`.
    pub async fn connect(
        &self,
        relay_url: &str,
        target_signing_pub: &[u8; 32],
    ) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.connect_with_init(relay_url, target_signing_pub, None)
            .await
            .map(|(stream, _)| stream)
    }

    /// Connects through `relay_url` to `target_signing_pub`, optionally attaching `init_frame`
    /// inside `Dial` when the relay advertises `fast_open`. Returns `(stream, fast_open_sent)`.
    pub async fn connect_with_init(
        &self,
        relay_url: &str,
        target_signing_pub: &[u8; 32],
        init_frame: Option<&[u8]>,
    ) -> Result<(Box<dyn PathStream>, bool), RuntimeError> {
        let parsed = super::validate_ws_url(relay_url, self.allow_insecure_ws)?;
        let (mut ws, host, nonce, auth_required, server_fast_open, _server_standby) =
            connect_and_verify_challenge(
                parsed.as_str(),
                self.expected_host.as_deref(),
                client_ws_config(),
            )
            .await?;
        if self.auth_withheld
            && auth_required
                .as_deref()
                .is_some_and(|reqs| reqs.iter().any(|r| r == "dial"))
        {
            return Err(RuntimeError::Protocol(format!(
                "relay_auth_unconfigured: relay '{host}' requires admission credentials and its \
                 origin is not in relay_auth_origins"
            )));
        }
        let conn_id_bytes = random_bytes::<16>()?;
        let conn_id_b64 = b64url_encode(&conn_id_bytes);
        let target_b64 = b64url_encode(target_signing_pub);
        let dial_auth = build_relay_auth_proof(
            &self.auth,
            auth_required.as_deref(),
            "dial",
            &host,
            &nonce,
            target_signing_pub,
        )?;
        let (init_b64, fast_open_sent) = encode_fast_open_init_frame(init_frame, server_fast_open)?;
        send_control_msg(
            &mut ws,
            &RelayClientMsg::Dial {
                target_pub: target_b64,
                conn_id: conn_id_b64.clone(),
                auth: dial_auth,
                init_frame: init_b64,
            },
            self.write_timeout,
        )
        .await?;

        match recv_control_msg(&mut ws).await? {
            RelayServerMsg::Ready { conn_id } if conn_id == conn_id_b64 => Ok((
                Box::new(
                    RelayStream::new(ws, self.write_timeout).with_fast_open_sent(fast_open_sent),
                ),
                fast_open_sent,
            )),
            RelayServerMsg::Error { code } if code == "offline" => {
                Err(RuntimeError::RelayOffline(RelayOffline::V1Dial))
            }
            RelayServerMsg::Error { code } => Err(RuntimeError::Protocol(format!(
                "relay dial rejected: {code}"
            ))),
            other => Err(RuntimeError::Protocol(format!(
                "unexpected relay dial response: {other:?}"
            ))),
        }
    }
}

#[async_trait]
impl PathDialer for RelayDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Relay
    }

    fn supports_fast_open(&self) -> bool {
        true
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.dial_with_init(endpoint, None)
            .await
            .map(|(stream, _)| stream)
    }

    async fn dial_with_init(
        &self,
        endpoint: &str,
        init_frame: Option<&[u8]>,
    ) -> Result<(Box<dyn PathStream>, bool), RuntimeError> {
        let (url, target_b64) = endpoint.split_once('#').ok_or_else(|| {
            RuntimeError::Protocol(format!(
                "relay endpoint must include #<b64url_signing_pub>: {}",
                redact_hint(endpoint)
            ))
        })?;
        let target_pub = b64url_decode_array::<32>(target_b64)?;
        self.connect_with_init(url, &target_pub, init_frame).await
    }
}

/// Admission material for a pairing or Day-2 relay dial to `dial_url`.
///
/// Returns `auth` only when the URL's origin `(scheme, host, port)` is byte-equal to one of
/// `origins` ([`origin_allowed`]) or `operator_endpoint` is set (the explicit operator endpoint
/// of this call). Origins learned from a pairing URI, a stored `signed` or `committed` route or
/// an announcement get [`RelayClientAuth::None`].
#[must_use]
pub fn gate_relay_auth<S: AsRef<str>>(
    auth: &RelayClientAuth,
    dial_url: &str,
    origins: &[S],
    operator_endpoint: bool,
) -> RelayClientAuth {
    if operator_endpoint || origin_allowed(dial_url, origins) {
        auth.clone()
    } else {
        RelayClientAuth::None
    }
}

/// Relay adapter for pairing and Day-2 candidates: dials a fragment-free `/v1/relay` hint to a
/// target mailbox key that never comes from the hint, and attaches admission material only
/// through [`gate_relay_auth`] on the dialed URL.
///
/// A hint that carries `#` is rejected. When no admission material may be presented and the
/// relay demands dial authentication, the dial fails with `relay_auth_unconfigured`.
#[derive(Debug, Clone)]
pub struct RelayHintDialer {
    target_key: [u8; 32],
    auth: RelayClientAuth,
    origins: Vec<String>,
    operator_endpoint: bool,
    expected_host: Option<String>,
    write_timeout: Duration,
}

impl RelayHintDialer {
    /// Adapter dialing the mailbox of `target_key` (the Ed25519 component of the host key).
    #[must_use]
    pub fn new(target_key: [u8; 32]) -> Self {
        Self {
            target_key,
            auth: RelayClientAuth::None,
            origins: Vec::new(),
            operator_endpoint: false,
            expected_host: None,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
        }
    }

    /// Configured admission material and the origins allowed to receive it.
    #[must_use]
    pub fn with_admission(mut self, auth: RelayClientAuth, origins: Vec<String>) -> Self {
        self.auth = auth;
        self.origins = origins;
        self
    }

    /// Marks the dial target as the explicit operator endpoint of this call.
    #[must_use]
    pub fn with_operator_endpoint(mut self, operator: bool) -> Self {
        self.operator_endpoint = operator;
        self
    }

    /// Requires the server `Challenge.host` field to match `host`.
    #[must_use]
    pub fn with_expected_host(mut self, host: Option<String>) -> Self {
        self.expected_host = host;
        self
    }

    /// Overrides the per-write backpressure timeout.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// `true` when a dial to `dial_url` would carry admission material.
    #[must_use]
    pub fn attaches_credentials(&self, dial_url: &str) -> bool {
        !matches!(self.gated_auth(dial_url), RelayClientAuth::None)
    }

    fn gated_auth(&self, dial_url: &str) -> RelayClientAuth {
        gate_relay_auth(&self.auth, dial_url, &self.origins, self.operator_endpoint)
    }

    fn build_inner_dialer(&self, endpoint: &str) -> Result<RelayDialer, RuntimeError> {
        if endpoint.contains('#') {
            return Err(RuntimeError::Protocol(format!(
                "invalid: relay hint must not carry a fragment: {}",
                redact_hint(endpoint)
            )));
        }
        let auth = self.gated_auth(endpoint);
        let mut dialer = RelayDialer::new().with_write_timeout(self.write_timeout);
        dialer.auth_withheld = matches!(auth, RelayClientAuth::None);
        dialer.auth = auth;
        if let Some(host) = &self.expected_host {
            dialer = dialer.with_expected_host(host.clone());
        }
        Ok(dialer)
    }
}

#[async_trait]
impl PathDialer for RelayHintDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Relay
    }

    fn supports_fast_open(&self) -> bool {
        true
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.build_inner_dialer(endpoint)?
            .connect(endpoint, &self.target_key)
            .await
    }

    async fn dial_with_init(
        &self,
        endpoint: &str,
        init_frame: Option<&[u8]>,
    ) -> Result<(Box<dyn PathStream>, bool), RuntimeError> {
        self.build_inner_dialer(endpoint)?
            .connect_with_init(endpoint, &self.target_key, init_frame)
            .await
    }
}

/// Embedded in-process [`tendril_relay`] server backing zero-dependency relay fallback.
#[derive(Debug)]
pub struct EmbeddedRelay {
    handle: RelayHandle,
    host: String,
}

impl EmbeddedRelay {
    /// Starts an embedded relay configured with `config`.
    pub async fn start(config: RelayConfig) -> Result<Self, RuntimeError> {
        super::egress::check_bind_addr(config.listen_addr)?;
        let host = config.host.clone();
        let server = RelayServer::bind(config)
            .await
            .map_err(|err| RuntimeError::Protocol(err.to_string()))?;
        let handle = server.spawn();
        Ok(Self { handle, host })
    }

    /// Binds an embedded relay on `127.0.0.1:0` expecting `host` in challenge messages.
    pub async fn bind_local(host: impl Into<String>) -> Result<Self, RuntimeError> {
        let config = RelayConfig {
            host: host.into(),
            ..RelayConfig::default()
        };
        Self::start(config).await
    }

    /// Returns the bound local socket address of the embedded relay.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.handle.local_addr()
    }

    /// Returns the `ws://.../v1/relay` URL served by this embedded relay.
    #[must_use]
    pub fn ws_url(&self) -> String {
        self.handle.ws_url()
    }

    /// Returns the `ws://.../v2/relay` URL served by this embedded relay.
    #[must_use]
    pub fn ws_v2_url(&self) -> String {
        self.handle.ws_v2_url()
    }

    /// Returns the configured expected host identifier advertised by challenges.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Gracefully stops the embedded relay task.
    pub async fn shutdown(self) -> Result<(), RuntimeError> {
        self.handle
            .stop()
            .await
            .map_err(|err| RuntimeError::Protocol(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn embedded_relay_refuses_blocked_listen_addresses() {
        for raw in ["224.0.0.1:0", "240.0.0.1:0", "[2001::1]:0", "[fec0::1]:0"] {
            let err = EmbeddedRelay::start(RelayConfig {
                listen_addr: raw.parse().expect("addr"),
                ..RelayConfig::default()
            })
            .await
            .expect_err("blocked listen address");
            assert_eq!(
                err.skip_reason(),
                Some(super::super::egress::SkipReason::BlockedAddress),
                "{raw}: {err:?}"
            );
        }
        EmbeddedRelay::bind_local("relay.test")
            .await
            .expect("loopback stays allowed");
    }

    #[test]
    fn only_a_refusal_that_cannot_change_is_final() {
        for (text, gives_up) in [
            ("expected relay challenge frame", true),
            (
                "expected relay challenge frame: relay sent error rate_limited",
                false,
            ),
            (
                "expected relay challenge frame: relay sent error unauthorized",
                true,
            ),
            ("expected v2 relay challenge frame", true),
            (
                "expected v2 relay challenge frame: relay sent error rate_limited",
                false,
            ),
            (
                "expected v2 relay challenge frame: relay sent error capacity_exceeded",
                false,
            ),
            (
                "expected v2 relay challenge frame: relay sent error unauthorized",
                true,
            ),
            ("relay register rejected: unauthorized", true),
            ("relay register rejected: rate_limited", false),
            ("v2 relay register rejected: unauthorized", true),
            ("v2 relay register rejected: capacity_exceeded", false),
            (
                "v2 relay register rejected: epoch_skew: check the clock",
                false,
            ),
            ("v2 relay websocket connect failed: HTTP error: 429", false),
        ] {
            let err = RuntimeError::Protocol(text.to_owned());
            assert_eq!(is_final_relay_error(&err), gives_up, "{text}");
        }
        assert!(!is_final_relay_error(&RuntimeError::Closed));
        assert!(!is_final_relay_error(&RuntimeError::Timeout("timed out")));
    }

    #[tokio::test]
    async fn replaced_listener_returns_closed_and_stops_its_standby_pool() {
        let relay = EmbeddedRelay::bind_local("127.0.0.1").await.expect("relay");
        let key = SigningKey::from_bytes(&[0x5A; 32]);
        let mut old = RelayListener::bind(relay.ws_url(), None, key.clone(), DEFAULT_WRITE_TIMEOUT)
            .await
            .expect("bind old listener");
        assert!(old.active_standby_socket_count() > 0);

        let mut new = RelayListener::bind(relay.ws_url(), None, key, DEFAULT_WRITE_TIMEOUT)
            .await
            .expect("bind displacing listener");
        let ended = timeout(Duration::from_secs(5), old.accept())
            .await
            .expect("replaced listener kept waiting for streams");
        assert!(matches!(ended, Err(RuntimeError::Closed)));
        assert!(old.was_replaced());
        assert!(!new.was_replaced());
        // `Closed` means every task that could hand over a stream has ended, the standby slots
        // included, so none of them can park on the displacing registration any more.
        assert_eq!(old.active_standby_socket_count(), 0);

        let dialer = RelayDialer::new().with_allow_insecure_ws(true);
        let _stream = dialer
            .dial(&new.local_endpoint())
            .await
            .expect("dial displacing listener");
        timeout(Duration::from_secs(5), new.accept())
            .await
            .expect("displacing listener accepts in time")
            .expect("displacing listener stream");
        relay.shutdown().await.expect("stop relay");
    }

    #[tokio::test]
    async fn listener_closes_without_replacement_when_its_ticket_expires() {
        use std::sync::atomic::AtomicU64;

        use tendril_core::relay_auth::{RELAY_TICKET_CLOCK_SKEW_SECS, RelayAuthRole};
        use tendril_relay::RelayAuthScope;

        let now = 1_760_000_000;
        let clock = Arc::new(AtomicU64::new(now));
        let read = Arc::clone(&clock);
        let issuer = SigningKey::from_bytes(&[0x5B; 32]);
        let relay = EmbeddedRelay::start(RelayConfig {
            host: "127.0.0.1".to_owned(),
            trusted_issuers: vec![issuer.verifying_key().to_bytes()],
            auth_scope: RelayAuthScope::RegisterOnly,
            clock: Some(Arc::new(move || read.load(Ordering::Acquire))),
            ..RelayConfig::default()
        })
        .await
        .expect("relay");
        let key = SigningKey::from_bytes(&[0x5C; 32]);
        let ticket = tendril_core::relay_auth::mint_relay_ticket(
            &issuer,
            "127.0.0.1",
            RelayAuthRole::Register,
            &b64url_encode(&key.verifying_key().to_bytes()),
            now - 10,
            70,
        )
        .expect("ticket");
        let deadline = ticket.not_after + RELAY_TICKET_CLOCK_SKEW_SECS + 1;
        let mut listener = RelayListener::bind_with_auth(
            relay.ws_url(),
            None,
            key,
            DEFAULT_WRITE_TIMEOUT,
            RelayClientAuth::Ticket(ticket),
        )
        .await
        .expect("bind listener");

        clock.store(deadline, Ordering::Release);
        let ended = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("expired listener kept waiting for streams");
        assert!(matches!(ended, Err(RuntimeError::Closed)));
        assert!(!listener.was_replaced());
        relay.shutdown().await.expect("stop relay");
    }

    #[tokio::test]
    async fn silent_relay_is_registered_with_again_after_the_idle_timeout() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;

        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let url = format!("ws://{}/v1/relay", tcp.local_addr().expect("addr"));
        let (seen_tx, mut seen_rx) = mpsc::unbounded_channel::<&'static str>();
        let (silence_tx, silence_rx) = watch::channel(false);
        tokio::spawn(async move {
            let mut registrations = 0;
            while let Ok((stream, _)) = tcp.accept().await {
                // Skip stray non-WebSocket connections to the loopback port.
                let Ok(mut ws) = accept_async(stream).await else {
                    continue;
                };
                registrations += 1;
                let seen = seen_tx.clone();
                let mut silence = silence_rx.clone();
                tokio::spawn(async move {
                    let challenge = RelayServerMsg::Challenge {
                        nonce: b64url_encode(&[0x5D; 32]),
                        host: "127.0.0.1".to_owned(),
                        max_frame: MAX_RELAY_FRAME_LEN,
                        auth_required: None,
                        fast_open: None,
                        standby: None,
                    };
                    let text = serde_json::to_string(&challenge).expect("json");
                    ws.send(Message::Text(text.into()))
                        .await
                        .expect("challenge");
                    let Some(Ok(Message::Text(msg))) = ws.next().await else {
                        return;
                    };
                    let Ok(RelayClientMsg::Register { pub_key, .. }) = serde_json::from_str(&msg)
                    else {
                        return;
                    };
                    let reply = serde_json::to_string(&RelayServerMsg::Registered { pub_key })
                        .expect("json");
                    ws.send(Message::Text(reply.into()))
                        .await
                        .expect("registered");
                    let _ = seen.send("registered");
                    // Reading answers each ping with a pong, which keeps the listener alive.
                    let mut pinged = false;
                    loop {
                        tokio::select! {
                            _ = silence.wait_for(|quiet| *quiet), if registrations == 1 => break,
                            frame = ws.next() => match frame {
                                Some(Ok(Message::Ping(_))) if !pinged => {
                                    pinged = true;
                                    let _ = seen.send("pinged");
                                }
                                Some(Ok(_)) => {}
                                _ => return,
                            },
                        }
                    }
                    // Then hold the socket without reading, so pings go unanswered.
                    std::future::pending::<()>().await;
                    drop(ws);
                });
            }
        });

        let timings = ControlTimings {
            idle_timeout: Duration::from_millis(1200),
            ping_delay: Some(|| Duration::from_millis(200)),
            ..ControlTimings::default()
        };
        let _listener = RelayListener::bind_with_timings(
            url,
            None,
            SigningKey::from_bytes(&[0x5E; 32]),
            DEFAULT_WRITE_TIMEOUT,
            RelayClientAuth::None,
            timings,
        )
        .await
        .expect("bind listener");
        let mut next = async || {
            timeout(Duration::from_secs(5), seen_rx.recv())
                .await
                .expect("mock relay event in time")
                .expect("mock relay alive")
        };
        assert_eq!(next().await, "registered");
        assert_eq!(next().await, "pinged");
        assert!(
            timeout(Duration::from_millis(1800), next()).await.is_err(),
            "answered pings keep the registration past its idle timeout"
        );
        silence_tx.send(true).expect("silence the mock relay");
        assert_eq!(next().await, "registered");
    }

    #[tokio::test]
    async fn cancelled_bind_closes_its_control_socket() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;

        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let url = format!("ws://{}/v1/relay", tcp.local_addr().expect("addr"));
        let (control_closed_tx, control_closed_rx) = oneshot::channel::<()>();
        let control_closed_tx = Arc::new(std::sync::Mutex::new(Some(control_closed_tx)));
        tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                let closed_tx = Arc::clone(&control_closed_tx);
                tokio::spawn(async move {
                    let Ok(mut ws) = accept_async(stream).await else {
                        return;
                    };
                    let challenge = RelayServerMsg::Challenge {
                        nonce: b64url_encode(&[0x5F; 32]),
                        host: "127.0.0.1".to_owned(),
                        max_frame: MAX_RELAY_FRAME_LEN,
                        auth_required: None,
                        fast_open: None,
                        standby: Some(true),
                    };
                    let text = serde_json::to_string(&challenge).expect("json");
                    ws.send(Message::Text(text.into()))
                        .await
                        .expect("challenge");
                    let Some(Ok(Message::Text(msg))) = ws.next().await else {
                        return;
                    };
                    match serde_json::from_str::<RelayClientMsg>(&msg) {
                        Ok(RelayClientMsg::Register { pub_key, .. }) => {
                            let reply =
                                serde_json::to_string(&RelayServerMsg::Registered { pub_key })
                                    .expect("json");
                            ws.send(Message::Text(reply.into()))
                                .await
                                .expect("registered");
                            while let Some(Ok(_)) = ws.next().await {}
                            let tx = closed_tx.lock().expect("mock lock").take();
                            if let Some(tx) = tx {
                                let _ = tx.send(());
                            }
                        }
                        // Standby requests never get an answer, so bind waits on them.
                        _ => std::future::pending::<()>().await,
                    }
                });
            }
        });

        let bind = RelayListener::bind(
            url,
            None,
            SigningKey::from_bytes(&[0x60; 32]),
            DEFAULT_WRITE_TIMEOUT,
        );
        assert!(
            timeout(Duration::from_millis(500), bind).await.is_err(),
            "bind waits for standby readiness"
        );
        timeout(Duration::from_secs(5), control_closed_rx)
            .await
            .expect("cancelled bind left its control socket open")
            .expect("mock relay saw the control socket close");
    }

    #[tokio::test]
    async fn low_power_v1_listener_opens_zero_standby_sockets() {
        use tendril_relay::server::RelayConfig;

        use crate::EmbeddedRelay;

        let relay = EmbeddedRelay::start(RelayConfig {
            host: "127.0.0.1".to_owned(),
            ..RelayConfig::default()
        })
        .await
        .expect("start relay");
        let listener = RelayListener::bind_with_config(
            relay.ws_url(),
            None,
            SigningKey::from_bytes(&[0x61; 32]),
            RelayClientAuth::None,
            RelayListenerConfig::new().with_power_profile(PowerProfile::LowPower),
        )
        .await
        .expect("bind low power v1 listener");
        assert_eq!(listener.active_standby_socket_count(), 0);
        drop(listener);
        relay.shutdown().await.expect("stop relay");
    }
}
