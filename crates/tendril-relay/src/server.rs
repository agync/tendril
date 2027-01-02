//! Stateless async WebSocket relay server implementing `spec/relay-v1.md` and `spec/relay-v2.md`.

use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use subtle::ConstantTimeEq;
use tendril_core::crypto::{
    b64url_decode_array, b64url_encode, is_valid_ed25519_public_key, random_bytes,
};
use tendril_core::meeting::{
    DEFAULT_MAX_MEETING_TTL_SECS, DEFAULT_MEETING_ISSUER_LIVE_QUOTA,
    DEFAULT_MEETING_ISSUER_WINDOW_ADMITS, MAX_MEETING_CODE_TTL_SECS, MEETING_SKEW_COVER_SECS,
    MEETING_STREAM_MAX_BYTES, MEETING_STREAM_MAX_SECS,
};
use tendril_core::relay_auth::{
    MAX_RELAY_TICKET_TTL_SECS, RELAY_TICKET_CLOCK_SKEW_SECS, RelayAuthProof, RelayAuthRole,
    RelayAuthScope, validate_relay_auth_secret, verify_delegated_meeting_ticket,
    verify_relay_auth_hmac, verify_relay_ticket,
};
use tendril_core::v2::{
    RELAY_V2_EPOCH_SECS, canonical_relay_host, epoch_for_unix, epoch_within_skew,
    verify_v2_relay_accept, verify_v2_relay_register,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderName, StatusCode};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::frame::{CloseFrame, Utf8Bytes};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use zeroize::Zeroizing;

use crate::cluster::{
    ClusterConfig, ClusterDialMatch, ClusterDialResult, ClusterNode, ClusterStandbyActivation,
};
use crate::protocol::{
    MAX_RELAY_FRAME_LEN, RELAY_HEALTH_PATH, RELAY_PATH, RELAY_V2_PATH, RelayClientMsg,
    RelayServerMsg, RelayV2ClientMsg, RelayV2ServerMsg, decode_init_frame, verify_relay_accept,
    verify_relay_register,
};
use crate::rate_limit::ShardedIpLimiter;
use crate::tables::{
    DialV1Step, DialV2Step, IncomingV1Notification, IncomingV2Notification, RegisterV1Request,
    RegisterV2Request, ShardedRelayTables, StandbyDispatch, V1ClaimResult, V2ClaimResult,
};

const CRYPTO_SEMAPHORE_PERMITS: usize = 64;
const DEFAULT_START_DRAIN_JITTER_MS: u64 = 250;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // rustls >=0.23.48 deprecates ring::default_provider() for lacking PQ KX;
    // Tendril negotiates hybrid ML-KEM-768 inside Noise and uses ring across
    // mobile, container, and WASM targets without aws-lc-sys.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// IPv4 or IPv6 CIDR matcher used to configure trusted reverse proxies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpCidr {
    /// Checks whether `ip` (unwrapping IPv4-mapped IPv6 addresses) belongs to this CIDR range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        };
        match (self, canonical) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = if *prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - *prefix)
                };
                (u32::from(v4) & mask) == *network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = if *prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - *prefix)
                };
                (u128::from(v6) & mask) == *network
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_s
                .parse()
                .map_err(|e| format!("invalid CIDR address '{ip_s}': {e}"))?;
            let prefix: u8 = pfx_s
                .parse()
                .map_err(|e| format!("invalid CIDR prefix '{pfx_s}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 CIDR prefix {prefix} > 32"));
                    }
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    Ok(Self::V4 {
                        network: u32::from(v4) & mask,
                        prefix,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 CIDR prefix {prefix} > 128"));
                    }
                    if prefix >= 96
                        && let Some(v4) = v6.to_ipv4_mapped()
                    {
                        let pfx4 = prefix - 96;
                        let mask4 = if pfx4 == 0 {
                            0u32
                        } else {
                            !0u32 << (32 - pfx4)
                        };
                        return Ok(Self::V4 {
                            network: u32::from(v4) & mask4,
                            prefix: pfx4,
                        });
                    }
                    let mask = if prefix == 0 {
                        0u128
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    Ok(Self::V6 {
                        network: u128::from(v6) & mask,
                        prefix,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|e| format!("invalid IP/CIDR '{trimmed}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => Ok(Self::V4 {
                    network: u32::from(v4),
                    prefix: 32,
                }),
                IpAddr::V6(v6) => {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        Ok(Self::V4 {
                            network: u32::from(v4),
                            prefix: 32,
                        })
                    } else {
                        Ok(Self::V6 {
                            network: u128::from(v6),
                            prefix: 128,
                        })
                    }
                }
            }
        }
    }
}

/// Maximum byte size accepted for `--auth-secret-file`.
pub const MAX_AUTH_SECRET_FILE_BYTES: usize = 16 * 1024;
/// Maximum byte size accepted for `--tls-key`.
pub const MAX_TLS_KEY_FILE_BYTES: usize = 256 * 1024;

/// Reads a private key or secret file after verifying it is a regular non-symlink file
/// within `max_bytes` and, on Unix, has owner-only permissions (`mode & 0o077 == 0`).
pub fn read_private_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let sym_meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat {label} '{}': {err}", path.display()))?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!(
            "{label} '{}' must not be a symlink",
            path.display()
        ));
    }
    if !sym_meta.file_type().is_file() {
        return Err(format!(
            "{label} '{}' must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (sym_meta.mode() & 0o077) != 0 {
            return Err(format!(
                "{label} '{}' must have owner-only permissions (0600 or stricter)",
                path.display()
            ));
        }
    }
    if sym_meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }

    let file = std::fs::File::open(path)
        .map_err(|err| format!("failed to open {label} '{}': {err}", path.display()))?;
    let fd_meta = file
        .metadata()
        .map_err(|err| format!("failed to stat open {label} '{}': {err}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "{label} '{}' must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd_meta.mode() & 0o077) != 0 {
            return Err(format!(
                "{label} '{}' must have owner-only permissions (0600 or stricter)",
                path.display()
            ));
        }
        if fd_meta.dev() != sym_meta.dev() || fd_meta.ino() != sym_meta.ino() {
            return Err(format!("{label} '{}' changed during open", path.display()));
        }
    }
    if fd_meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }

    let mut buf = Zeroizing::new(Vec::new());
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read {label} '{}': {err}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

/// Header inspected when extracting the client IP from a trusted reverse proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrustedProxyHeader {
    #[default]
    Xff,
    Forwarded,
}

/// Awaits the configured test hook at `$point`; expands to nothing without `test-hooks`.
#[cfg(feature = "test-hooks")]
macro_rules! test_point {
    ($config:expr, $point:ident) => {
        $config.test_point(RelayTestPoint::$point).await
    };
}

#[cfg(not(feature = "test-hooks"))]
macro_rules! test_point {
    ($config:expr, $point:ident) => {};
}

/// Smallest `max_ttl` a relay accepts for delegated meeting tickets: a valid meeting ticket
/// spans up to `900 + 2 * 120` seconds, so a lower cap would refuse legitimate hosts.
pub const MIN_MAX_MEETING_TTL_SECS: u64 = MAX_MEETING_CODE_TTL_SECS + 2 * MEETING_SKEW_COVER_SECS;

/// Limits of the opt-in delegated meeting tickets (`spec/relay-v1.md` Section 2.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeetingTicketConfig {
    /// Longest `not_after - not_before` of an accepted delegated ticket, whole seconds in
    /// [`MIN_MAX_MEETING_TTL_SECS`]`..=86400`.
    pub max_ttl: Duration,
    /// Live delegated registrations and running streams one issuer may hold at once.
    pub issuer_live_quota: usize,
    /// Delegated admissions, and separately claimed streams, one issuer may make in any rolling
    /// 900 s.
    pub issuer_window_admits: usize,
}

impl Default for MeetingTicketConfig {
    fn default() -> Self {
        Self {
            max_ttl: Duration::from_secs(DEFAULT_MAX_MEETING_TTL_SECS),
            issuer_live_quota: DEFAULT_MEETING_ISSUER_LIVE_QUOTA,
            issuer_window_admits: DEFAULT_MEETING_ISSUER_WINDOW_ADMITS,
        }
    }
}

const BRIDGE_WRITE_TIMEOUT_RANGE: RangeInclusive<Duration> =
    Duration::from_secs(1)..=Duration::from_secs(120);

/// Configuration for [`RelayServer`].
#[derive(Clone)]
pub struct RelayConfig {
    pub listen_addr: SocketAddr,
    pub host: String,
    pub max_pending_per_mailbox: usize,
    pub max_active_per_ip: usize,
    pub max_active_per_mailbox: usize,
    pub max_total_connections: usize,
    pub max_mailboxes: usize,
    pub max_tracked_ips: usize,
    pub ip_burst_capacity: u32,
    pub ip_refill_per_sec: u32,
    pub accept_timeout: Duration,
    pub idle_timeout: Duration,
    pub pong_timeout: Duration,
    /// Limit of one control or handshake write.
    pub write_timeout: Duration,
    /// Limit of one forwarded frame on a bridged stream (1..=120 s). A receiver that takes
    /// longer ends the stream.
    pub bridge_write_timeout: Duration,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub trusted_proxies: Vec<IpCidr>,
    pub trusted_proxy_header: TrustedProxyHeader,
    /// Request header that carries the client address, for a proxy that overwrites it on every
    /// request. The per-address limits are then keyed by it and applied once the headers are
    /// read; a request without exactly one address in it has none. A client that reaches the
    /// relay without that proxy could claim any address. [`RelayServer::bind`] refuses it
    /// together with `trusted_proxies`.
    pub client_ip_header: Option<String>,
    pub allowed_mailboxes: Vec<[u8; 32]>,
    pub auth_secret: Option<Zeroizing<Vec<u8>>>,
    pub trusted_issuers: Vec<[u8; 32]>,
    /// Option 1A scope. [`RelayServer::bind`] rejects [`RelayAuthScope::All`] when a mailbox
    /// allowlist is the only admission control, since no proof could then admit a `dial`.
    pub auth_scope: RelayAuthScope,
    /// Delegated meeting tickets; `None` leaves them off. [`RelayServer::bind`] requires a mailbox
    /// allowlist and refuses any allowlisted key that is also a trusted issuer.
    pub meeting: Option<MeetingTicketConfig>,
    /// Multi-node mTLS 1.3 HA mesh configuration; `None` runs as a zero-overhead standalone node.
    pub cluster: Option<ClusterConfig>,
    /// Test-only clock seam overriding wall-clock Unix seconds for deterministic expiry tests.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    /// Test-only seam awaited at each [`RelayTestPoint`] so tests can order racing handlers.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub test_hook: Option<RelayTestHook>,
}

/// Points at which the relay awaits [`RelayConfig::test_hook`].
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayTestPoint {
    /// An `accept` claimed a pending dial and has not answered either socket yet.
    AcceptClaimed,
    /// A pending dial saw its control connection end or its accept deadline pass.
    DialTeardown,
    /// A registration reached its admission deadline and has not been torn down yet.
    RegistrationExpired,
    /// A parked standby socket reached its admission deadline and has not closed yet.
    StandbyExpired,
}

/// Hook type of [`RelayConfig::test_hook`].
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub type RelayTestHook =
    Arc<dyn Fn(RelayTestPoint) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("RelayConfig");
        let f = f
            .field("listen_addr", &self.listen_addr)
            .field("host", &self.host)
            .field("max_pending_per_mailbox", &self.max_pending_per_mailbox)
            .field("max_active_per_ip", &self.max_active_per_ip)
            .field("max_active_per_mailbox", &self.max_active_per_mailbox)
            .field("max_total_connections", &self.max_total_connections)
            .field("max_mailboxes", &self.max_mailboxes)
            .field("max_tracked_ips", &self.max_tracked_ips)
            .field("ip_burst_capacity", &self.ip_burst_capacity)
            .field("ip_refill_per_sec", &self.ip_refill_per_sec)
            .field("accept_timeout", &self.accept_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("pong_timeout", &self.pong_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("bridge_write_timeout", &self.bridge_write_timeout)
            .field("tls_cert_path", &self.tls_cert_path)
            .field("tls_key_path", &self.tls_key_path)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("trusted_proxy_header", &self.trusted_proxy_header)
            .field("client_ip_header", &self.client_ip_header)
            .field("allowed_mailboxes", &self.allowed_mailboxes.len())
            .field(
                "auth_secret",
                &self.auth_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("trusted_issuers", &self.trusted_issuers.len())
            .field("auth_scope", &self.auth_scope)
            .field("meeting", &self.meeting)
            .field("cluster", &self.cluster);
        #[cfg(feature = "test-hooks")]
        let f = f
            .field("clock", &self.clock.as_ref().map(|_| "<clock>"))
            .field("test_hook", &self.test_hook.as_ref().map(|_| "<hook>"));
        f.finish()
    }
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            host: "localhost".to_owned(),
            max_pending_per_mailbox: 8,
            max_active_per_ip: 64,
            max_active_per_mailbox: 64,
            max_total_connections: 4096,
            max_mailboxes: 1024,
            max_tracked_ips: 4096,
            ip_burst_capacity: 60,
            ip_refill_per_sec: 20,
            accept_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(300),
            pong_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(1),
            bridge_write_timeout: Duration::from_secs(30),
            tls_cert_path: None,
            tls_key_path: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_header: TrustedProxyHeader::default(),
            client_ip_header: None,
            allowed_mailboxes: Vec::new(),
            auth_secret: None,
            trusted_issuers: Vec::new(),
            auth_scope: RelayAuthScope::All,
            meeting: None,
            cluster: None,
            #[cfg(feature = "test-hooks")]
            clock: None,
            #[cfg(feature = "test-hooks")]
            test_hook: None,
        }
    }
}

impl RelayConfig {
    fn has_tier2_or_3(&self) -> bool {
        self.auth_secret.is_some() || !self.trusted_issuers.is_empty()
    }

    fn requires_register_admission(&self) -> bool {
        !self.allowed_mailboxes.is_empty() || self.has_tier2_or_3()
    }

    fn requires_dial_admission(&self) -> bool {
        self.has_tier2_or_3() && self.auth_scope.includes_dial()
    }

    fn challenge_auth_required(&self) -> Option<Vec<String>> {
        if !self.requires_register_admission() {
            return None;
        }
        if self.requires_dial_admission() {
            Some(vec!["register".to_owned(), "dial".to_owned()])
        } else {
            Some(vec!["register".to_owned()])
        }
    }

    #[cfg(feature = "test-hooks")]
    fn now_unix_secs(&self) -> u64 {
        self.clock
            .as_ref()
            .map_or_else(current_unix_secs, |clock| clock())
    }

    #[cfg(not(feature = "test-hooks"))]
    #[allow(clippy::unused_self)]
    fn now_unix_secs(&self) -> u64 {
        current_unix_secs()
    }

    #[cfg(feature = "test-hooks")]
    async fn test_point(&self, point: RelayTestPoint) {
        if let Some(hook) = &self.test_hook {
            hook(point).await;
        }
    }
}

/// Errors produced by [`RelayServer`] and [`RelayHandle`].
#[derive(Debug, Error)]
pub enum RelayError {
    #[error("relay i/o failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("relay background task failed: {0}")]
    TaskJoin(String),
    #[error("invalid relay configuration: {0}")]
    InvalidConfig(String),
    #[error("tls setup failed: {0}")]
    Tls(String),
}

/// Handle to a background [`RelayServer`] instance.
pub struct RelayHandle {
    addr: SocketAddr,
    uses_tls: bool,
    state: Arc<RelayState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for RelayHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHandle")
            .field("addr", &self.addr)
            .field("uses_tls", &self.uses_tls)
            .field("draining", &self.is_draining())
            .field("cluster_has_quorum", &self.cluster_has_quorum())
            .finish()
    }
}

impl RelayHandle {
    /// Returns the local socket address the relay is bound to.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns a `ws://` or `wss://` URL pointing at the canonical `/v1/relay` path.
    #[must_use]
    pub fn ws_url(&self) -> String {
        let scheme = if self.uses_tls { "wss" } else { "ws" };
        format!("{scheme}://{}{RELAY_PATH}", self.addr)
    }

    /// Returns a `ws://` or `wss://` URL pointing at the `/v2/relay` path.
    #[must_use]
    pub fn ws_v2_url(&self) -> String {
        let scheme = if self.uses_tls { "wss" } else { "ws" };
        format!("{scheme}://{}{RELAY_V2_PATH}", self.addr)
    }

    /// Returns the bound mesh listener address when clustering is enabled.
    #[must_use]
    pub fn cluster_local_addr(&self) -> Option<SocketAddr> {
        self.state.cluster.as_ref().map(|c| c.local_addr())
    }

    /// Enters graceful drain mode: switches `/healthz` to `503` (`draining`), refuses new
    /// WebSocket upgrades with `503`, removes this node from HRW ownership, and closes parked
    /// control and standby sockets in jittered waves with WebSocket `1012` (`Service Restart`).
    pub fn start_drain(&self) {
        self.state.draining.store(true, Ordering::Release);
        if let Some(cluster) = &self.state.cluster {
            cluster.notify_draining();
        }
        self.state.drain_notify.notify_waiters();
    }

    /// Reports whether this relay is currently draining.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.state.draining.load(Ordering::Acquire)
    }

    /// Reports whether this node holds a skew-coherent majority quorum (`true` when standalone).
    #[must_use]
    pub fn cluster_has_quorum(&self) -> bool {
        self.state.cluster.as_ref().is_none_or(|c| c.has_quorum())
    }

    /// Returns the active quorum member count (`0` when fenced, `1` when standalone).
    #[must_use]
    pub fn cluster_active_member_count(&self) -> usize {
        self.state
            .cluster
            .as_ref()
            .map_or(1, |c| c.active_member_count())
    }

    /// Gracefully drains this relay for up to `grace` before stopping the server task.
    pub async fn drain(self, grace: Duration) -> Result<(), RelayError> {
        let jitter_max = u64::try_from(grace.as_millis() / 2)
            .unwrap_or(2000)
            .min(2000);
        self.state
            .drain_jitter_max_ms
            .store(jitter_max, Ordering::Release);
        self.start_drain();
        if !grace.is_zero() {
            let deadline = TokioInstant::now() + grace;
            loop {
                let notified = self.state.conn_zero_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.state.active_connections.load(Ordering::Acquire) == 0 {
                    break;
                }
                if timeout_at(deadline, notified).await.is_err() {
                    break;
                }
            }
        }
        self.stop().await
    }

    /// Signals graceful shutdown and awaits server task exit.
    pub async fn stop(mut self) -> Result<(), RelayError> {
        if let Some(cluster) = &self.state.cluster {
            cluster.shutdown();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.await
                .map_err(|e| RelayError::TaskJoin(e.to_string()))?;
        }
        Ok(())
    }
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        if let Some(cluster) = &self.state.cluster {
            cluster.shutdown();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub(crate) enum RelayTcpStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for RelayTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

pub(crate) type RelayWsStream = WebSocketStream<PrefixedStream<RelayTcpStream>>;

pub(crate) struct AcceptorTransfer {
    ws: RelayWsStream,
    _global_guard: GlobalConnGuard,
    _ip_guard: Option<IpConnGuard>,
    _stream_guard: MailboxStreamGuard,
    /// Present when the stream belongs to a delegated meeting registration.
    meeting: Option<MeetingStream>,
}

/// Holds a delegated registration's stream slot and carries the stream's cut-off.
struct MeetingStream {
    _guard: MeetingStreamGuard,
    /// Unix second at which the registration ends, which also ends its stream.
    registration_deadline_unix: u64,
    /// Unix second of the claim, from which the stream's `60 s` run.
    claimed_unix: u64,
}

pub(crate) struct RelayState {
    config: RelayConfig,
    /// [`RelayConfig::client_ip_header`], parsed.
    client_ip_header: Option<HeaderName>,
    ip_limiter: ShardedIpLimiter,
    active_connections: AtomicUsize,
    conn_zero_notify: Notify,
    pre_upgrade_semaphore: Arc<Semaphore>,
    crypto_semaphore: Arc<Semaphore>,
    tables: ShardedRelayTables,
    draining: Arc<AtomicBool>,
    drain_notify: Arc<Notify>,
    drain_jitter_max_ms: AtomicU64,
    cluster: Option<Arc<ClusterNode>>,
}

impl RelayState {
    fn new(
        config: RelayConfig,
        client_ip_header: Option<HeaderName>,
        draining: Arc<AtomicBool>,
        drain_notify: Arc<Notify>,
        cluster: Option<Arc<ClusterNode>>,
    ) -> Self {
        let ip_limiter = ShardedIpLimiter::new(
            config.max_tracked_ips,
            config.ip_burst_capacity,
            config.ip_refill_per_sec,
        );
        let pre_upgrade_cap = (config.max_total_connections / 4).max(1);
        Self {
            config,
            client_ip_header,
            ip_limiter,
            active_connections: AtomicUsize::new(0),
            conn_zero_notify: Notify::new(),
            pre_upgrade_semaphore: Arc::new(Semaphore::new(pre_upgrade_cap)),
            crypto_semaphore: Arc::new(Semaphore::new(CRYPTO_SEMAPHORE_PERMITS)),
            tables: ShardedRelayTables::new(),
            draining,
            drain_notify,
            drain_jitter_max_ms: AtomicU64::new(DEFAULT_START_DRAIN_JITTER_MS),
            cluster,
        }
    }

    fn is_unavailable(&self) -> bool {
        self.draining.load(Ordering::Acquire)
            || self.cluster.as_ref().is_some_and(|c| !c.has_quorum())
    }

    async fn sleep_drain_jitter(&self) {
        let max_ms = self.drain_jitter_max_ms.load(Ordering::Acquire);
        if max_ms > 0
            && let Ok(rand) = random_bytes::<2>()
        {
            let delay = u64::from(u16::from_be_bytes(rand)) % (max_ms + 1);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
    }

    async fn close_parked_ws(&self, ws: &mut RelayWsStream, jitter: bool) {
        if jitter {
            self.sleep_drain_jitter().await;
        }
        let frame = CloseFrame {
            code: CloseCode::Restart,
            reason: Utf8Bytes::from_static("draining"),
        };
        let _ = timeout(self.config.write_timeout, ws.close(Some(frame))).await;
    }

    fn try_acquire_global(self: &Arc<Self>) -> Option<GlobalConnGuard> {
        let cap = self.config.max_total_connections.max(1);
        loop {
            let cur = self.active_connections.load(Ordering::Acquire);
            if cur >= cap {
                return None;
            }
            if self
                .active_connections
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(GlobalConnGuard {
                    state: Arc::clone(self),
                });
            }
        }
    }

    fn try_acquire_ip(self: &Arc<Self>, ip: IpAddr) -> Option<IpConnGuard> {
        let key = self
            .ip_limiter
            .try_acquire(ip, self.config.max_active_per_ip, Instant::now())?;
        Some(IpConnGuard {
            state: Arc::clone(self),
            ip: key,
        })
    }

    /// The address slot of a `register` or `standby` that passed admission: released on a relay
    /// with admission, so only an open relay keeps counting it.
    fn admitted_slot(&self, slot: Option<IpConnGuard>) -> Option<IpConnGuard> {
        slot.filter(|_| !self.config.requires_register_admission())
    }
}

async fn with_crypto_permit<T, F>(state: &RelayState, f: F) -> Option<T>
where
    F: FnOnce() -> T,
{
    let _permit = timeout(
        state.config.accept_timeout,
        state.crypto_semaphore.acquire(),
    )
    .await
    .ok()?
    .ok()?;
    Some(f())
}

struct GlobalConnGuard {
    state: Arc<RelayState>,
}

impl Drop for GlobalConnGuard {
    fn drop(&mut self) {
        if self.state.active_connections.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.state.conn_zero_notify.notify_waiters();
        }
    }
}

struct IpConnGuard {
    state: Arc<RelayState>,
    ip: IpAddr,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        self.state.ip_limiter.release(self.ip);
    }
}

struct MailboxRegGuard {
    state: Arc<RelayState>,
    mailbox_pub: [u8; 32],
    reg_id: u64,
    meeting_issuer: Option<[u8; 32]>,
}

impl Drop for MailboxRegGuard {
    fn drop(&mut self) {
        self.state
            .tables
            .end_v1_registration(&self.mailbox_pub, self.reg_id, self.meeting_issuer);
    }
}

struct MeetingStreamGuard {
    state: Arc<RelayState>,
    issuer: [u8; 32],
    reg_id: u64,
}

impl Drop for MeetingStreamGuard {
    fn drop(&mut self) {
        self.state
            .tables
            .meeting_stream_ended(&self.issuer, self.reg_id);
    }
}

struct PendingDialGuard {
    state: Arc<RelayState>,
    target_pub: [u8; 32],
    conn_id: [u8; 16],
    dial_id: u64,
}

impl PendingDialGuard {
    /// Withdraws this dial unless an `accept` already claimed it; returns whether it withdrew.
    fn withdraw(&self) -> bool {
        self.state
            .tables
            .withdraw_v1_pending(&self.target_pub, &self.conn_id, self.dial_id)
    }
}

impl Drop for PendingDialGuard {
    fn drop(&mut self) {
        self.withdraw();
    }
}

pub(crate) struct MailboxStreamGuard {
    state: Arc<RelayState>,
    key: [u8; 32],
    is_v2: bool,
}

impl MailboxStreamGuard {
    pub(crate) fn new(state: Arc<RelayState>, key: [u8; 32], is_v2: bool) -> Self {
        Self { state, key, is_v2 }
    }
}

impl Drop for MailboxStreamGuard {
    fn drop(&mut self) {
        self.state
            .tables
            .decrement_active_stream(self.is_v2, &self.key);
    }
}

struct MailboxV2RegGuard {
    state: Arc<RelayState>,
    mailbox_id: [u8; 32],
    reg_id: u64,
}

impl Drop for MailboxV2RegGuard {
    fn drop(&mut self) {
        self.state
            .tables
            .end_v2_registration(&self.mailbox_id, self.reg_id);
    }
}

struct PendingV2DialGuard {
    state: Arc<RelayState>,
    target_mailbox: [u8; 32],
    conn_id: [u8; 16],
    dial_id: u64,
}

impl PendingV2DialGuard {
    /// Withdraws this dial unless an `accept` already claimed it; returns whether it withdrew.
    fn withdraw(&self) -> bool {
        self.state
            .tables
            .withdraw_v2_pending(&self.target_mailbox, &self.conn_id, self.dial_id)
    }
}

impl Drop for PendingV2DialGuard {
    fn drop(&mut self) {
        self.withdraw();
    }
}

struct StandbySlotGuard {
    state: Arc<RelayState>,
    key: [u8; 32],
    standby_id: u64,
    is_v2: bool,
}

impl Drop for StandbySlotGuard {
    fn drop(&mut self) {
        self.state
            .tables
            .remove_standby_slot(self.is_v2, &self.key, self.standby_id);
    }
}

/// Stateless WebSocket ciphertext relay listening on `/v1/relay`.
pub struct RelayServer {
    listener: TcpListener,
    addr: SocketAddr,
    state: Arc<RelayState>,
    tls_acceptor: Option<TlsAcceptor>,
}

impl RelayServer {
    /// Binds a TCP listener using `config`, optionally enabling native `rustls` TLS.
    pub async fn bind(config: RelayConfig) -> Result<Self, RelayError> {
        for (label, keys) in [
            ("allowed_mailboxes", &config.allowed_mailboxes),
            ("trusted_issuers", &config.trusted_issuers),
        ] {
            if !keys.iter().all(is_valid_ed25519_public_key) {
                return Err(RelayError::InvalidConfig(format!(
                    "{label} must contain only valid Ed25519 public keys"
                )));
            }
        }
        if !config.allowed_mailboxes.is_empty()
            && !config.has_tier2_or_3()
            && config.auth_scope.includes_dial()
        {
            return Err(RelayError::InvalidConfig(
                "auth_scope all needs a shared secret or trusted issuers; a mailbox allowlist \
                 alone admits only register"
                    .to_owned(),
            ));
        }
        if !BRIDGE_WRITE_TIMEOUT_RANGE.contains(&config.bridge_write_timeout) {
            return Err(RelayError::InvalidConfig(
                "bridge_write_timeout must be 1..=120 s".to_owned(),
            ));
        }
        // The idle watchdog counts from the last frame, so a shorter one cuts a waiting write.
        if config.idle_timeout <= config.bridge_write_timeout {
            return Err(RelayError::InvalidConfig(format!(
                "idle_timeout (--idle-secs, {:?}) must be greater than bridge_write_timeout \
                 (--write-timeout-secs, {:?})",
                config.idle_timeout, config.bridge_write_timeout
            )));
        }
        if let Some(secret) = &config.auth_secret {
            validate_relay_auth_secret(secret)
                .map_err(|err| RelayError::InvalidConfig(err.to_string()))?;
        }
        if let Some(meeting) = &config.meeting {
            validate_meeting_config(&config, meeting)?;
        }
        if config.has_tier2_or_3() || config.meeting.is_some() {
            canonical_relay_host(&config.host)
                .map_err(|err| RelayError::InvalidConfig(err.to_string()))?;
        }
        let client_ip_header = match &config.client_ip_header {
            None => None,
            Some(_) if !config.trusted_proxies.is_empty() => {
                return Err(RelayError::InvalidConfig(
                    "client_ip_header and trusted_proxies cannot be combined".to_owned(),
                ));
            }
            Some(name) => Some(HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                RelayError::InvalidConfig(format!("'{name}' is not a header name"))
            })?),
        };
        let tls_acceptor = match (&config.tls_cert_path, &config.tls_key_path) {
            (None, None) => None,
            (Some(_), None) | (None, Some(_)) => {
                return Err(RelayError::InvalidConfig(
                    "both tls_cert_path and tls_key_path must be set".to_owned(),
                ));
            }
            (Some(cert_path), Some(key_path)) => {
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
                    .map_err(|e| {
                        RelayError::Tls(format!("read cert '{}': {e}", cert_path.display()))
                    })?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| {
                        RelayError::Tls(format!("parse cert '{}': {e}", cert_path.display()))
                    })?;
                if certs.is_empty() {
                    return Err(RelayError::Tls(format!(
                        "no certificates found in '{}'",
                        cert_path.display()
                    )));
                }
                let key_bytes = read_private_file(key_path, MAX_TLS_KEY_FILE_BYTES, "tls-key")
                    .map_err(RelayError::Tls)?;
                let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
                    RelayError::Tls(format!("parse private key '{}': {e}", key_path.display()))
                })?;
                let server_cfg =
                    rustls::ServerConfig::builder_with_provider(ring_crypto_provider())
                        .with_safe_default_protocol_versions()
                        .map_err(|e| {
                            RelayError::Tls(format!("configure TLS protocol versions: {e}"))
                        })?
                        .with_no_client_auth()
                        .with_single_cert(certs, key)
                        .map_err(|e| RelayError::Tls(format!("invalid TLS cert/key pair: {e}")))?;
                Some(TlsAcceptor::from(Arc::new(server_cfg)))
            }
        };
        let draining = Arc::new(AtomicBool::new(false));
        let drain_notify = Arc::new(Notify::new());
        let cluster = match &config.cluster {
            Some(cluster_cfg) => Some(
                ClusterNode::bind_and_start(
                    &config,
                    cluster_cfg,
                    Arc::clone(&draining),
                    Arc::clone(&drain_notify),
                )
                .await?,
            ),
            None => None,
        };
        let listener = TcpListener::bind(config.listen_addr).await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(RelayState::new(
            config,
            client_ip_header,
            draining,
            drain_notify,
            cluster,
        ));
        Ok(Self {
            listener,
            addr,
            state,
            tls_acceptor,
        })
    }

    /// Returns the local socket address bound by this relay.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns a `ws://` or `wss://` URL pointing at `/v1/relay`.
    #[must_use]
    pub fn ws_url(&self) -> String {
        let scheme = if self.tls_acceptor.is_some() {
            "wss"
        } else {
            "ws"
        };
        format!("{scheme}://{}{RELAY_PATH}", self.addr)
    }

    /// Returns a `ws://` or `wss://` URL pointing at `/v2/relay`.
    #[must_use]
    pub fn ws_v2_url(&self) -> String {
        let scheme = if self.tls_acceptor.is_some() {
            "wss"
        } else {
            "ws"
        };
        format!("{scheme}://{}{RELAY_V2_PATH}", self.addr)
    }

    /// Runs the accept loop until `shutdown` fires.
    pub async fn serve_until(self, mut shutdown: oneshot::Receiver<()>) -> Result<(), RelayError> {
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    if let Some(cluster) = &self.state.cluster {
                        cluster.shutdown();
                    }
                    tracing::info!(addr = %self.addr, "relay shutting down");
                    return Ok(());
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            let Some(global_guard) = self.state.try_acquire_global() else {
                                tracing::debug!(ip = %peer_addr.ip(), "rejected relay connection at global cap");
                                drop(stream);
                                continue;
                            };
                            let peer_ip = peer_addr.ip();
                            // The client address is in the request headers, not the TCP peer.
                            let behind_proxy = self.state.client_ip_header.is_some()
                                || self
                                    .state
                                    .config
                                    .trusted_proxies
                                    .iter()
                                    .any(|cidr| cidr.contains(peer_ip));
                            let (ip_guard, pre_upgrade_permit) = if behind_proxy {
                                let Ok(permit) =
                                    self.state.pre_upgrade_semaphore.clone().try_acquire_owned()
                                else {
                                    tracing::debug!(
                                        ip = %peer_ip,
                                        "rejected proxied connection at pre-upgrade cap"
                                    );
                                    drop(stream);
                                    continue;
                                };
                                (None, Some(permit))
                            } else {
                                let Some(guard) = self.state.try_acquire_ip(peer_ip) else {
                                    tracing::debug!(ip = %peer_ip, "rejected relay connection by rate/ip cap");
                                    drop(stream);
                                    continue;
                                };
                                (Some(guard), None)
                            };
                            let state = Arc::clone(&self.state);
                            let tls = self.tls_acceptor.clone();
                            tokio::spawn(async move {
                                handle_connection(
                                    stream,
                                    peer_ip,
                                    global_guard,
                                    ip_guard,
                                    pre_upgrade_permit,
                                    tls,
                                    state,
                                )
                                .await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "relay tcp accept error");
                        }
                    }
                }
            }
        }
    }

    /// Spawns the relay server on a background Tokio task and returns a control handle.
    #[must_use]
    pub fn spawn(self) -> RelayHandle {
        let addr = self.addr;
        let uses_tls = self.tls_acceptor.is_some();
        let state = Arc::clone(&self.state);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = self.serve_until(shutdown_rx).await;
        });
        RelayHandle {
            addr,
            uses_tls,
            state,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }
}

async fn send_json<T: Serialize>(
    ws: &mut WebSocketStream<PrefixedStream<RelayTcpStream>>,
    msg: &T,
    write_timeout: Duration,
) -> bool {
    let Ok(text) = serde_json::to_string(msg) else {
        return false;
    };
    timeout(write_timeout, ws.send(Message::Text(text.into())))
        .await
        .is_ok_and(|res| res.is_ok())
}

async fn send_error_and_close(
    ws: &mut WebSocketStream<PrefixedStream<RelayTcpStream>>,
    code: &str,
    write_timeout: Duration,
) {
    let _ = send_json(
        ws,
        &RelayServerMsg::Error {
            code: code.to_owned(),
        },
        write_timeout,
    )
    .await;
    close_after_error(ws, write_timeout).await;
}

async fn send_v2_error_and_close(
    ws: &mut WebSocketStream<PrefixedStream<RelayTcpStream>>,
    code: &str,
    write_timeout: Duration,
) {
    let _ = send_json(
        ws,
        &RelayV2ServerMsg::Error {
            code: code.to_owned(),
        },
        write_timeout,
    )
    .await;
    close_after_error(ws, write_timeout).await;
}

/// Closes `ws` and briefly reads what the peer still sends, so the error frame written just
/// before is not discarded by a reset when unread input is pending at close.
async fn close_after_error(
    ws: &mut WebSocketStream<PrefixedStream<RelayTcpStream>>,
    write_timeout: Duration,
) {
    const ERROR_DRAIN: Duration = Duration::from_millis(250);
    let _ = timeout(write_timeout, ws.close(None)).await;
    let _ = timeout(ERROR_DRAIN, async {
        while let Some(Ok(_)) = ws.next().await {}
    })
    .await;
}

fn validate_meeting_config(
    config: &RelayConfig,
    meeting: &MeetingTicketConfig,
) -> Result<(), RelayError> {
    if config.allowed_mailboxes.is_empty() {
        return Err(RelayError::InvalidConfig(
            "delegated meeting tickets need a mailbox allowlist".to_owned(),
        ));
    }
    if let Some(shared) = config.allowed_mailboxes.iter().find(|allowed| {
        config
            .trusted_issuers
            .iter()
            .any(|issuer| bool::from(allowed.ct_eq(issuer)))
    }) {
        return Err(RelayError::InvalidConfig(format!(
            "key {} is both allowlisted and a trusted issuer",
            b64url_encode(shared)
        )));
    }
    let ttl = meeting.max_ttl.as_secs();
    if meeting.max_ttl.subsec_nanos() != 0
        || !(MIN_MAX_MEETING_TTL_SECS..=MAX_RELAY_TICKET_TTL_SECS).contains(&ttl)
    {
        return Err(RelayError::InvalidConfig(format!(
            "max meeting ttl must be whole seconds within {MIN_MAX_MEETING_TTL_SECS}..={MAX_RELAY_TICKET_TTL_SECS}"
        )));
    }
    if meeting.issuer_live_quota == 0 || meeting.issuer_window_admits == 0 {
        return Err(RelayError::InvalidConfig(
            "meeting issuer quota and window must be at least 1".to_owned(),
        ));
    }
    Ok(())
}

fn is_mailbox_allowlisted(config: &RelayConfig, key: &[u8; 32]) -> bool {
    config
        .allowed_mailboxes
        .iter()
        .any(|allowed| bool::from(allowed.ct_eq(key)))
}

fn verify_admission_proof(
    config: &RelayConfig,
    op: &str,
    role: RelayAuthRole,
    nonce: &[u8; 32],
    target_key: &[u8; 32],
    auth: Option<&RelayAuthProof>,
) -> bool {
    let Some(proof) = auth else {
        return false;
    };
    match proof {
        RelayAuthProof::Hmac { mac } => {
            let Some(secret) = config.auth_secret.as_ref() else {
                return false;
            };
            verify_relay_auth_hmac(secret.as_slice(), op, &config.host, nonce, target_key, mac)
                .is_ok()
        }
        RelayAuthProof::Ticket { ticket } => {
            if config.trusted_issuers.is_empty() {
                return false;
            }
            verify_relay_ticket(
                ticket,
                &config.trusted_issuers,
                &config.host,
                role,
                target_key,
                config.now_unix_secs(),
            )
            .is_ok()
        }
    }
}

/// How a `register` or `accept` was admitted on `/v1/relay`.
enum V1Admission {
    /// Open relay, allowlist, shared secret or trusted-issuer ticket.
    Standard,
    /// A delegated meeting ticket from `issuer`, valid until `deadline_unix`.
    Delegated {
        issuer: [u8; 32],
        deadline_unix: u64,
    },
}

fn verify_register_or_accept_admission(
    config: &RelayConfig,
    op: &str,
    nonce: &[u8; 32],
    mailbox_key: &[u8; 32],
    auth: Option<&RelayAuthProof>,
) -> bool {
    if !config.requires_register_admission() {
        return true;
    }
    if is_mailbox_allowlisted(config, mailbox_key) {
        return true;
    }
    verify_admission_proof(
        config,
        op,
        RelayAuthRole::Register,
        nonce,
        mailbox_key,
        auth,
    )
}

/// Admission for a `/v1/relay` `register` or `accept`: the existing paths first, then a
/// delegated meeting ticket when the relay enables them.
fn admit_v1_register_or_accept(
    config: &RelayConfig,
    op: &str,
    nonce: &[u8; 32],
    mailbox_key: &[u8; 32],
    auth: Option<&RelayAuthProof>,
) -> Option<V1Admission> {
    if verify_register_or_accept_admission(config, op, nonce, mailbox_key, auth) {
        return Some(V1Admission::Standard);
    }
    let meeting = config.meeting.as_ref()?;
    let Some(RelayAuthProof::Ticket { ticket }) = auth else {
        return None;
    };
    let issuer = verify_delegated_meeting_ticket(
        ticket,
        &config.allowed_mailboxes,
        &config.trusted_issuers,
        &config.host,
        mailbox_key,
        config.now_unix_secs(),
        meeting.max_ttl.as_secs(),
    )
    .ok()?;
    Some(V1Admission::Delegated {
        issuer,
        deadline_unix: ticket
            .not_after
            .saturating_add(RELAY_TICKET_CLOCK_SKEW_SECS)
            .saturating_add(1),
    })
}

fn verify_dial_admission(
    config: &RelayConfig,
    nonce: &[u8; 32],
    target_key: &[u8; 32],
    auth: Option<&RelayAuthProof>,
) -> bool {
    if !config.requires_dial_admission() {
        return true;
    }
    verify_admission_proof(config, "dial", RelayAuthRole::Dial, nonce, target_key, auth)
}

/// Returns the Unix second at which an admitted `register` or `standby` stops being valid: the
/// first second after `not_after + RELAY_TICKET_CLOCK_SKEW_SECS` when a ticket admitted it.
fn admission_deadline_unix(
    config: &RelayConfig,
    mailbox_key: &[u8; 32],
    auth: Option<&RelayAuthProof>,
) -> Option<u64> {
    if !config.requires_register_admission() || is_mailbox_allowlisted(config, mailbox_key) {
        return None;
    }
    match auth {
        Some(RelayAuthProof::Ticket { ticket }) => Some(
            ticket
                .not_after
                .saturating_add(RELAY_TICKET_CLOCK_SKEW_SECS)
                .saturating_add(1),
        ),
        _ => None,
    }
}

/// Unix second at which a `/v2/relay` registration for `epoch` rotates out of the window.
fn v2_epoch_deadline_unix(epoch: u64) -> u64 {
    epoch.saturating_add(2).saturating_mul(RELAY_V2_EPOCH_SECS)
}

/// Earliest of two optional Unix deadlines.
fn earliest_deadline(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Resolves once the relay clock reaches `deadline_unix`, or never when it is `None`.
pub(crate) async fn unix_deadline(
    #[cfg_attr(not(feature = "test-hooks"), allow(unused_variables))] config: &RelayConfig,
    deadline_unix: Option<u64>,
) {
    let Some(deadline) = deadline_unix else {
        return std::future::pending().await;
    };
    #[cfg(feature = "test-hooks")]
    if config.clock.is_some() {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while config.now_unix_secs() < deadline {
            poll.tick().await;
        }
        return;
    }
    // Sleep directly for the remaining duration (single wakeup for sub-second boundary check).
    let deadline_ms = u128::from(deadline).saturating_mul(1000);
    loop {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let Some(left_ms) = deadline_ms.checked_sub(now_ms).filter(|left| *left > 0) else {
            return;
        };
        let wait_ms = u64::try_from(left_ms).unwrap_or(u64::MAX);
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayProtocolVersion {
    V1,
    V2,
}

fn parse_forwarded_ip_token(raw: &str) -> Option<IpAddr> {
    let mut s = raw.trim().trim_matches('"');
    if s.is_empty() {
        return None;
    }
    if let Some(bracketed) = s.strip_prefix('[')
        && let Some((inner, _)) = bracketed.split_once(']')
    {
        return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some((h, port)) = s.rsplit_once(':')
        && port.parse::<u16>().is_ok()
    {
        s = h;
        return s.parse::<IpAddr>().ok();
    }
    None
}

/// The address in `name`, only when the request has exactly one such header and it is a bare IP.
fn single_header_ip(headers: &HeaderMap, name: &HeaderName) -> Option<IpAddr> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()?.trim().parse().ok()
}

fn extract_trusted_client_ip(
    headers: &HeaderMap,
    trusted_proxies: &[IpCidr],
    trusted_header: TrustedProxyHeader,
    peer_ip: IpAddr,
) -> IpAddr {
    let mut candidates = Vec::new();
    match trusted_header {
        TrustedProxyHeader::Forwarded => {
            for val in headers.get_all("forwarded") {
                if let Ok(s) = val.to_str() {
                    for entry in s.split(',') {
                        for param in entry.split(';') {
                            let trimmed = param.trim();
                            if trimmed.len() > 4
                                && trimmed[..4].eq_ignore_ascii_case("for=")
                                && let Some(ip) = parse_forwarded_ip_token(&trimmed[4..])
                            {
                                candidates.push(ip);
                            }
                        }
                    }
                }
            }
        }
        TrustedProxyHeader::Xff => {
            for val in headers.get_all("x-forwarded-for") {
                if let Ok(s) = val.to_str() {
                    for part in s.split(',') {
                        if let Some(ip) = parse_forwarded_ip_token(part) {
                            candidates.push(ip);
                        }
                    }
                }
            }
        }
    }
    for ip in candidates.into_iter().rev() {
        if !trusted_proxies.iter().any(|cidr| cidr.contains(ip)) {
            return ip;
        }
    }
    peer_ip
}

const MAX_HTTP_HEAD_BYTES: usize = 8192;

#[derive(Clone, Copy, PartialEq, Eq)]
enum HealthMethod {
    Get,
    Head,
}

pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let avail = &this.prefix[this.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn find_header_end(buf: &[u8], start_search: usize) -> Option<usize> {
    buf[start_search..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|rel| start_search + rel)
}

fn parse_plain_healthz_request(head: &[u8]) -> Option<HealthMethod> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = match parts.next()? {
        "GET" => HealthMethod::Get,
        "HEAD" => HealthMethod::Head,
        _ => return None,
    };
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || target != RELAY_HEALTH_PATH
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        if name.eq_ignore_ascii_case("upgrade") || name.eq_ignore_ascii_case("sec-websocket-key") {
            return None;
        }
        if name.eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        {
            return None;
        }
    }
    Some(method)
}

async fn write_healthz_response(
    io: &mut RelayTcpStream,
    method: HealthMethod,
    unavailable: bool,
    write_timeout: Duration,
) {
    let payload: &[u8] = match (unavailable, method) {
        (false, HealthMethod::Get) => {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nok"
        }
        (false, HealthMethod::Head) => {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        }
        (true, HealthMethod::Get) => {
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 8\r\nCache-Control: no-store\r\nConnection: close\r\n\r\ndraining"
        }
        (true, HealthMethod::Head) => {
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 8\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        }
    };
    let _ = timeout(write_timeout, async {
        io.write_all(payload).await?;
        io.flush().await?;
        io.shutdown().await
    })
    .await;
}

async fn handle_connection(
    stream: TcpStream,
    peer_ip: IpAddr,
    global_guard: GlobalConnGuard,
    pre_acquired_ip: Option<IpConnGuard>,
    pre_upgrade_permit: Option<OwnedSemaphorePermit>,
    tls_acceptor: Option<TlsAcceptor>,
    state: Arc<RelayState>,
) {
    let _ = stream.set_nodelay(true);
    let upgrade_timeout = Duration::from_secs(5).min(state.config.accept_timeout);
    let mut io_stream = match tls_acceptor {
        Some(acceptor) => match timeout(upgrade_timeout, acceptor.accept(stream)).await {
            Ok(Ok(tls_stream)) => RelayTcpStream::Tls(Box::new(tls_stream)),
            Ok(Err(_)) | Err(_) => return,
        },
        None => RelayTcpStream::Plain(stream),
    };

    const MAX_CONTROL_WS_MSG_LEN: usize = 128 * 1024;
    let upgrade_deadline = TokioInstant::now() + upgrade_timeout;
    let mut head_buf = Vec::new();
    let mut head_end = None;
    while head_buf.len() < MAX_HTTP_HEAD_BYTES {
        let prev_len = head_buf.len();
        let mut chunk = [0u8; 1024];
        let max_read = (MAX_HTTP_HEAD_BYTES - prev_len).min(chunk.len());
        let Ok(Ok(n)) = timeout_at(upgrade_deadline, io_stream.read(&mut chunk[..max_read])).await
        else {
            return;
        };
        if n == 0 {
            return;
        }
        head_buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&head_buf, prev_len.saturating_sub(3)) {
            head_end = Some(pos);
            break;
        }
    }

    if let Some(end) = head_end
        && let Some(method) = parse_plain_healthz_request(&head_buf[..end])
    {
        write_healthz_response(
            &mut io_stream,
            method,
            state.is_unavailable(),
            state.config.write_timeout,
        )
        .await;
        return;
    }

    let prefixed_stream = PrefixedStream::new(head_buf, io_stream);
    let ws_config = WebSocketConfig::default()
        .read_buffer_size(8 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_CONTROL_WS_MSG_LEN * 2)
        .max_message_size(Some(MAX_CONTROL_WS_MSG_LEN))
        .max_frame_size(Some(MAX_CONTROL_WS_MSG_LEN));

    let extracted_ip = Arc::new(Mutex::new(None::<IpAddr>));
    let matched_version = Arc::new(Mutex::new(None::<RelayProtocolVersion>));
    let extract_trusted = pre_acquired_ip.is_none() && state.client_ip_header.is_none();
    let trusted_proxies = state.config.trusted_proxies.clone();
    let trusted_header = state.config.trusted_proxy_header;
    let header_guard = Arc::new(Mutex::new(None::<IpConnGuard>));
    let header_slot = Arc::clone(&header_guard);
    let limit_state = Arc::clone(&state);
    let extracted_slot = Arc::clone(&extracted_ip);
    let version_slot = Arc::clone(&matched_version);

    #[allow(clippy::result_large_err)]
    let validate_req = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        let version = match req.uri().path() {
            RELAY_PATH => RelayProtocolVersion::V1,
            RELAY_V2_PATH => RelayProtocolVersion::V2,
            _ => {
                let mut err = ErrorResponse::new(Some("not found".to_owned()));
                *err.status_mut() = StatusCode::NOT_FOUND;
                return Err(err);
            }
        };
        if limit_state.is_unavailable() {
            let mut err = ErrorResponse::new(Some("draining".to_owned()));
            *err.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            return Err(err);
        }
        *version_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(version);
        if extract_trusted {
            let resolved =
                extract_trusted_client_ip(req.headers(), &trusted_proxies, trusted_header, peer_ip);
            *extracted_slot.lock().expect("extracted_ip mutex poisoned") = Some(resolved);
        }
        // Refused before the upgrade, so a client sees a failed connect and tries again. A
        // handshake that fails later drops the slot with `header_guard`.
        if let Some(name) = &limit_state.client_ip_header
            && let Some(ip) = single_header_ip(req.headers(), name)
        {
            let Some(guard) = limit_state.try_acquire_ip(ip) else {
                let mut err = ErrorResponse::new(Some("rate limited".to_owned()));
                *err.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                return Err(err);
            };
            *header_slot.lock().expect("header_guard mutex poisoned") = Some(guard);
        }
        Ok(resp)
    };

    let Ok(Ok(mut ws)) = timeout_at(
        upgrade_deadline,
        accept_hdr_async_with_config(prefixed_stream, validate_req, Some(ws_config)),
    )
    .await
    else {
        return;
    };
    drop(pre_upgrade_permit);

    let version = matched_version
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or(RelayProtocolVersion::V1);

    // Behind a client address header the slot was taken during the upgrade, if at all.
    let pre_acquired_ip =
        pre_acquired_ip.or_else(|| header_guard.lock().expect("header_guard poisoned").take());
    let client_ip = *extracted_ip.lock().expect("extracted_ip mutex poisoned");
    let ip_guard = match client_ip {
        None => pre_acquired_ip,
        Some(ip) => {
            let Some(guard) = state.try_acquire_ip(ip) else {
                match version {
                    RelayProtocolVersion::V1 => {
                        send_error_and_close(&mut ws, "rate_limited", state.config.write_timeout)
                            .await;
                    }
                    RelayProtocolVersion::V2 => {
                        send_v2_error_and_close(
                            &mut ws,
                            "rate_limited",
                            state.config.write_timeout,
                        )
                        .await;
                    }
                }
                return;
            };
            Some(guard)
        }
    };

    if version == RelayProtocolVersion::V2 {
        handle_v2_connection(ws, global_guard, ip_guard, state).await;
        return;
    }

    let Ok(nonce) = random_bytes::<32>() else {
        return;
    };
    let challenge = RelayServerMsg::Challenge {
        nonce: b64url_encode(&nonce),
        host: state.config.host.clone(),
        max_frame: MAX_RELAY_FRAME_LEN,
        auth_required: state.config.challenge_auth_required(),
        fast_open: Some(true),
        standby: Some(true),
    };
    if !send_json(&mut ws, &challenge, state.config.write_timeout).await {
        return;
    }

    let first_msg = match timeout(state.config.accept_timeout, ws.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        Ok(Some(Ok(_))) => {
            send_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
            return;
        }
        Ok(None | Some(Err(_))) => return,
        Err(_) => {
            send_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
            return;
        }
    };

    let Ok(cmd) = serde_json::from_str::<RelayClientMsg>(&first_msg) else {
        send_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
        return;
    };

    match cmd {
        RelayClientMsg::Register {
            pub_key,
            sig,
            auth,
            fast_open,
        } => {
            handle_register(
                ws,
                global_guard,
                ip_guard,
                state,
                &nonce,
                pub_key,
                sig,
                auth,
                fast_open.unwrap_or(false),
            )
            .await;
        }
        RelayClientMsg::Standby { pub_key, sig, auth } => {
            handle_standby(
                ws,
                global_guard,
                ip_guard,
                state,
                &nonce,
                pub_key,
                sig,
                auth,
            )
            .await;
        }
        RelayClientMsg::Dial {
            target_pub,
            conn_id,
            auth,
            init_frame,
        } => {
            handle_dial(
                ws,
                global_guard,
                ip_guard,
                state,
                &nonce,
                target_pub,
                conn_id,
                auth,
                init_frame,
            )
            .await;
        }
        RelayClientMsg::Accept {
            pub_key,
            conn_id,
            sig,
            auth,
        } => {
            handle_accept(
                ws,
                global_guard,
                ip_guard,
                state,
                &nonce,
                pub_key,
                conn_id,
                sig,
                auth,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_register(
    mut ws: RelayWsStream,
    _global_guard: GlobalConnGuard,
    ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    nonce: &[u8; 32],
    pub_key_b64: String,
    sig_b64: String,
    auth: Option<RelayAuthProof>,
    fast_open: bool,
) {
    let Some(verified) = with_crypto_permit(&state, || {
        let Ok(mailbox_pub) =
            verify_relay_register(&pub_key_b64, &sig_b64, &state.config.host, nonce)
        else {
            return None;
        };
        let admission = admit_v1_register_or_accept(
            &state.config,
            "register",
            nonce,
            &mailbox_pub,
            auth.as_ref(),
        )?;
        Some((mailbox_pub, admission))
    })
    .await
    else {
        send_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
        return;
    };
    let Some((mailbox_pub, admission)) = verified else {
        send_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
        return;
    };
    let delegated = match admission {
        V1Admission::Delegated {
            issuer,
            deadline_unix,
        } => Some((issuer, deadline_unix)),
        V1Admission::Standard => None,
    };
    let deadline = delegated.map_or_else(
        || admission_deadline_unix(&state.config, &mailbox_pub, auth.as_ref()),
        |(_, deadline_unix)| Some(deadline_unix),
    );
    // A delegated registration never takes `init_frame` through `incoming`.
    let fast_open = fast_open && delegated.is_none();

    let chan_cap = state
        .config
        .max_pending_per_mailbox
        .saturating_mul(2)
        .max(8);
    let (incoming_tx, mut incoming_rx) = mpsc::channel::<IncomingV1Notification>(chan_cap);
    let ended = Arc::new(Notify::new());
    let displaced = Arc::new(AtomicBool::new(false));
    let meeting_issuer = delegated.map(|(issuer, _)| issuer);

    let (reg_id, local_guard) = if let Some(cluster) = state.cluster.as_ref() {
        match cluster
            .register_v1(
                mailbox_pub,
                fast_open,
                deadline,
                delegated,
                incoming_tx,
                Arc::clone(&ended),
                Arc::clone(&displaced),
            )
            .await
        {
            Ok(id) => (id, None),
            Err(code) => {
                send_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                return;
            }
        }
    } else {
        let now = state.config.now_unix_secs();
        let registered = state.tables.register_v1_mailbox(
            &state.config,
            now,
            RegisterV1Request {
                mailbox_pub,
                fast_open,
                deadline,
                delegated,
                incoming_tx,
                ended: Arc::clone(&ended),
                displaced: Arc::clone(&displaced),
            },
        );
        let reg_id = match registered {
            Ok(reg_id) => reg_id,
            Err(code) => {
                send_error_and_close(&mut ws, code, state.config.write_timeout).await;
                return;
            }
        };
        (
            reg_id,
            Some(MailboxRegGuard {
                state: Arc::clone(&state),
                mailbox_pub,
                reg_id,
                meeting_issuer,
            }),
        )
    };
    let _ip_guard = state.admitted_slot(ip_guard);

    if !send_json(
        &mut ws,
        &RelayServerMsg::Registered {
            pub_key: pub_key_b64,
        },
        state.config.write_timeout,
    )
    .await
    {
        drop(local_guard);
        if let Some(cluster) = state.cluster.as_ref() {
            cluster
                .unregister(false, mailbox_pub, reg_id, meeting_issuer)
                .await;
        }
        return;
    }

    let expiry = unix_deadline(&state.config, deadline);
    tokio::pin!(expiry);
    let idle_sleep = tokio::time::sleep(state.config.idle_timeout.max(Duration::from_millis(1)));
    tokio::pin!(idle_sleep);
    let mut awaiting_pong = false;
    let mut unavailable_close = false;
    loop {
        let drain_wait = state.drain_notify.notified();
        tokio::pin!(drain_wait);
        drain_wait.as_mut().enable();
        if state.is_unavailable() {
            unavailable_close = true;
            break;
        }
        tokio::select! {
            biased;
            () = ended.notified() => break,
            () = &mut drain_wait => {
                if state.is_unavailable() {
                    unavailable_close = true;
                    break;
                }
            }
            () = &mut expiry => {
                test_point!(state.config, RegistrationExpired);
                break;
            }
            () = &mut idle_sleep => {
                if awaiting_pong {
                    break;
                }
                if !timeout(
                    state.config.write_timeout,
                    ws.send(Message::Ping(Vec::new().into())),
                )
                .await
                .is_ok_and(|res| res.is_ok())
                {
                    break;
                }
                awaiting_pong = true;
                idle_sleep
                    .as_mut()
                    .reset(TokioInstant::now() + state.config.pong_timeout.max(Duration::from_millis(1)));
            }
            maybe_note = incoming_rx.recv() => {
                let Some(note) = maybe_note else {
                    break;
                };
                if !send_json(
                    &mut ws,
                    &RelayServerMsg::Incoming {
                        conn_id: note.conn_id,
                        init_frame: note.init_frame,
                    },
                    state.config.write_timeout,
                )
                .await
                {
                    break;
                }
            }
            maybe_ws = ws.next() => {
                match maybe_ws {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        awaiting_pong = false;
                        idle_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + state.config.idle_timeout.max(Duration::from_millis(1)));
                    }
                    _ => break,
                }
            }
        }
    }
    let will_drain_close = !displaced.load(Ordering::Acquire)
        && (unavailable_close || state.is_unavailable())
        && state.draining.load(Ordering::Acquire);
    if will_drain_close {
        state.sleep_drain_jitter().await;
    }
    drop(local_guard);
    drop(incoming_rx);
    if let Some(cluster) = state.cluster.as_ref() {
        cluster
            .unregister(false, mailbox_pub, reg_id, meeting_issuer)
            .await;
    }
    if displaced.load(Ordering::Acquire) {
        send_error_and_close(&mut ws, "replaced", state.config.write_timeout).await;
    } else if unavailable_close || state.is_unavailable() {
        state.close_parked_ws(&mut ws, false).await;
    } else {
        let _ = timeout(state.config.write_timeout, ws.close(None)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn park_standby_socket<N, AckMsg, IncMsg>(
    mut ws: RelayWsStream,
    global_guard: GlobalConnGuard,
    ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    standby_guard: StandbySlotGuard,
    mut dispatch_rx: oneshot::Receiver<StandbyDispatch<N>>,
    ack_msg: &AckMsg,
    deadline_unix: Option<u64>,
    build_incoming: impl FnOnce(N) -> IncMsg,
) where
    AckMsg: Serialize,
    IncMsg: Serialize,
{
    if !send_json(&mut ws, ack_msg, state.config.write_timeout).await {
        return;
    }

    let expiry = unix_deadline(&state.config, deadline_unix);
    tokio::pin!(expiry);
    let idle_sleep = tokio::time::sleep(state.config.idle_timeout.max(Duration::from_millis(1)));
    tokio::pin!(idle_sleep);
    let mut awaiting_pong = false;
    let mut unavailable_close = false;

    loop {
        let drain_wait = state.drain_notify.notified();
        tokio::pin!(drain_wait);
        drain_wait.as_mut().enable();
        if state.is_unavailable() {
            unavailable_close = true;
            break;
        }
        tokio::select! {
            biased;
            () = &mut drain_wait => {
                if state.is_unavailable() {
                    unavailable_close = true;
                    break;
                }
            }
            () = &mut expiry => {
                test_point!(state.config, StandbyExpired);
                break;
            }
            () = &mut idle_sleep => {
                if awaiting_pong {
                    break;
                }
                if !timeout(
                    state.config.write_timeout,
                    ws.send(Message::Ping(Vec::new().into())),
                )
                .await
                .is_ok_and(|res| res.is_ok())
                {
                    break;
                }
                awaiting_pong = true;
                idle_sleep
                    .as_mut()
                    .reset(TokioInstant::now() + state.config.pong_timeout.max(Duration::from_millis(1)));
            }
            dispatch = &mut dispatch_rx => {
                drop(standby_guard);
                let Ok(dispatch) = dispatch else {
                    let _ = timeout(state.config.write_timeout, ws.close(None)).await;
                    return;
                };
                let inc_msg = build_incoming(dispatch.notification);
                if send_json(&mut ws, &inc_msg, state.config.write_timeout).await {
                    let _ = dispatch.transfer_tx.send(AcceptorTransfer {
                        ws,
                        _global_guard: global_guard,
                        _ip_guard: ip_guard,
                        _stream_guard: dispatch.stream_guard,
                        meeting: None,
                    });
                } else {
                    let _ = timeout(state.config.write_timeout, ws.close(None)).await;
                }
                return;
            }
            maybe_ws = ws.next() => {
                match maybe_ws {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        awaiting_pong = false;
                        idle_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + state.config.idle_timeout.max(Duration::from_millis(1)));
                    }
                    _ => break,
                }
            }
        }
    }
    drop(standby_guard);
    if unavailable_close || state.is_unavailable() {
        state
            .close_parked_ws(&mut ws, state.draining.load(Ordering::Acquire))
            .await;
    } else {
        let _ = timeout(state.config.write_timeout, ws.close(None)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn park_clustered_standby_socket<N, AckMsg, IncMsg>(
    mut ws: RelayWsStream,
    _global_guard: GlobalConnGuard,
    _ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    cluster: Arc<ClusterNode>,
    is_v2: bool,
    key: [u8; 32],
    standby_id: u64,
    ended: Arc<Notify>,
    mut dispatch_rx: oneshot::Receiver<ClusterStandbyActivation<N>>,
    ack_msg: &AckMsg,
    deadline_unix: Option<u64>,
    build_incoming: impl FnOnce(N) -> IncMsg,
) where
    AckMsg: Serialize,
    IncMsg: Serialize,
{
    if !send_json(&mut ws, ack_msg, state.config.write_timeout).await {
        cluster.remove_standby(is_v2, key, standby_id).await;
        return;
    }

    let expiry = unix_deadline(&state.config, deadline_unix);
    tokio::pin!(expiry);
    let idle_sleep = tokio::time::sleep(state.config.idle_timeout.max(Duration::from_millis(1)));
    tokio::pin!(idle_sleep);
    let mut awaiting_pong = false;
    let mut unavailable_close = false;

    loop {
        let drain_wait = state.drain_notify.notified();
        tokio::pin!(drain_wait);
        drain_wait.as_mut().enable();
        if state.is_unavailable() {
            unavailable_close = true;
            break;
        }
        tokio::select! {
            biased;
            () = ended.notified() => break,
            () = &mut drain_wait => {
                if state.is_unavailable() {
                    unavailable_close = true;
                    break;
                }
            }
            () = &mut expiry => {
                test_point!(state.config, StandbyExpired);
                break;
            }
            () = &mut idle_sleep => {
                if awaiting_pong {
                    break;
                }
                if !timeout(
                    state.config.write_timeout,
                    ws.send(Message::Ping(Vec::new().into())),
                )
                .await
                .is_ok_and(|res| res.is_ok())
                {
                    break;
                }
                awaiting_pong = true;
                idle_sleep
                    .as_mut()
                    .reset(TokioInstant::now() + state.config.pong_timeout.max(Duration::from_millis(1)));
            }
            activation = &mut dispatch_rx => {
                let Ok(act) = activation else {
                    let _ = timeout(state.config.write_timeout, ws.close(None)).await;
                    return;
                };
                let inc_msg = build_incoming(act.notification);
                if !send_json(&mut ws, &inc_msg, state.config.write_timeout).await {
                    let _ = act.ack_tx.send(false);
                    let _ = timeout(state.config.write_timeout, ws.close(None)).await;
                    return;
                }
                let _ = act.ack_tx.send(true);
                let wait = state.config.write_timeout + Duration::from_secs(3);
                if let Ok(Ok((_peer, mut transport))) = timeout(wait, act.bridge_rx).await
                    && cluster.signal_bridge_ready(&mut transport).await.is_ok()
                {
                    cluster
                        .splice_ws_and_mesh(ws, transport, None, &state.config, None)
                        .await;
                } else {
                    cluster.remove_pending_bridge(&act.bridge_token);
                }
                cluster.notify_stream_ended(is_v2, key, act.stream_id, None).await;
                return;
            }
            maybe_ws = ws.next() => {
                match maybe_ws {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        awaiting_pong = false;
                        idle_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + state.config.idle_timeout.max(Duration::from_millis(1)));
                    }
                    _ => break,
                }
            }
        }
    }
    let will_drain_close =
        (unavailable_close || state.is_unavailable()) && state.draining.load(Ordering::Acquire);
    if will_drain_close {
        state.sleep_drain_jitter().await;
    }
    cluster.remove_standby(is_v2, key, standby_id).await;
    if unavailable_close || state.is_unavailable() {
        state.close_parked_ws(&mut ws, false).await;
    } else {
        let _ = timeout(state.config.write_timeout, ws.close(None)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_standby(
    mut ws: RelayWsStream,
    global_guard: GlobalConnGuard,
    ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    nonce: &[u8; 32],
    pub_key_b64: String,
    sig_b64: String,
    auth: Option<RelayAuthProof>,
) {
    let Some(verified) = with_crypto_permit(&state, || {
        let Ok(mailbox_pub) =
            verify_relay_register(&pub_key_b64, &sig_b64, &state.config.host, nonce)
        else {
            return None;
        };
        if !verify_register_or_accept_admission(
            &state.config,
            "register",
            nonce,
            &mailbox_pub,
            auth.as_ref(),
        ) {
            return None;
        }
        Some(mailbox_pub)
    })
    .await
    else {
        send_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
        return;
    };
    let Some(mailbox_pub) = verified else {
        send_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
        return;
    };
    let deadline = admission_deadline_unix(&state.config, &mailbox_pub, auth.as_ref());

    if let Some(cluster) = state.cluster.as_ref().cloned() {
        let (dispatch_tx, dispatch_rx) = oneshot::channel();
        let ended = Arc::new(Notify::new());
        let standby_id = match cluster
            .park_standby_v1(mailbox_pub, deadline, dispatch_tx, Arc::clone(&ended))
            .await
        {
            Ok(id) => id,
            Err(code) => {
                send_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                return;
            }
        };
        let ip_guard = state.admitted_slot(ip_guard);
        park_clustered_standby_socket(
            ws,
            global_guard,
            ip_guard,
            state,
            cluster,
            false,
            mailbox_pub,
            standby_id,
            ended,
            dispatch_rx,
            &RelayServerMsg::StandbyReady,
            deadline,
            |note| RelayServerMsg::Incoming {
                conn_id: note.conn_id,
                init_frame: note.init_frame,
            },
        )
        .await;
        return;
    }

    let (dispatch_tx, dispatch_rx) = oneshot::channel();
    let now = state.config.now_unix_secs();
    let standby_id = match state
        .tables
        .enqueue_v1_standby(&mailbox_pub, now, deadline, dispatch_tx)
    {
        Ok(id) => id,
        Err(code) => {
            send_error_and_close(&mut ws, code, state.config.write_timeout).await;
            return;
        }
    };
    let guard = StandbySlotGuard {
        state: Arc::clone(&state),
        key: mailbox_pub,
        standby_id,
        is_v2: false,
    };
    let ip_guard = state.admitted_slot(ip_guard);

    park_standby_socket(
        ws,
        global_guard,
        ip_guard,
        state,
        guard,
        dispatch_rx,
        &RelayServerMsg::StandbyReady,
        deadline,
        |note| RelayServerMsg::Incoming {
            conn_id: note.conn_id,
            init_frame: note.init_frame,
        },
    )
    .await;
}

enum DialDispatchResult<N> {
    StandbyHit(Box<AcceptorTransfer>, bool),
    Pending {
        incoming_tx: mpsc::Sender<N>,
        dial_id: u64,
        mailbox_fast_open: bool,
    },
}

async fn deliver_ready_and_bridge<R: Serialize>(
    mut dialer_ws: RelayWsStream,
    mut acceptor: AcceptorTransfer,
    ready_msg: &R,
    binary_inject: Option<Vec<u8>>,
    config: &RelayConfig,
) {
    let (write_timeout, idle_timeout) = (config.write_timeout, config.idle_timeout);
    if !send_json(&mut dialer_ws, ready_msg, write_timeout).await {
        return;
    }
    if let Some(bytes) = binary_inject
        && !timeout(
            write_timeout,
            acceptor.ws.send(Message::Binary(bytes.into())),
        )
        .await
        .is_ok_and(|res| res.is_ok())
    {
        return;
    }
    let cap = acceptor.meeting.as_ref().map(|stream| MeetingCap {
        config,
        deadline_unix: stream
            .claimed_unix
            .saturating_add(MEETING_STREAM_MAX_SECS)
            .min(stream.registration_deadline_unix),
    });
    bridge_streams(
        dialer_ws,
        acceptor.ws,
        config.bridge_write_timeout,
        idle_timeout,
        cap,
    )
    .await;
    drop(acceptor._global_guard);
    drop(acceptor._ip_guard);
    drop(acceptor._stream_guard);
    drop(acceptor.meeting);
}

#[allow(clippy::too_many_arguments)]
async fn handle_dial(
    mut ws: RelayWsStream,
    _global_guard: GlobalConnGuard,
    _ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    nonce: &[u8; 32],
    target_pub_b64: String,
    conn_id_b64: String,
    auth: Option<RelayAuthProof>,
    init_frame_b64: Option<String>,
) {
    let (Ok(target_pub), Ok(conn_id)) = (
        b64url_decode_array::<32>(&target_pub_b64),
        b64url_decode_array::<16>(&conn_id_b64),
    ) else {
        send_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
        return;
    };
    let Some(admitted) = with_crypto_permit(&state, || {
        verify_dial_admission(&state.config, nonce, &target_pub, auth.as_ref())
    })
    .await
    else {
        send_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
        return;
    };
    if !admitted {
        send_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
        return;
    }
    let init_bytes = match decode_init_frame(init_frame_b64.as_deref()) {
        Ok(bytes) => bytes,
        Err(code) => {
            send_error_and_close(&mut ws, code, state.config.write_timeout).await;
            return;
        }
    };

    if let Some(cluster) = state.cluster.as_ref().cloned() {
        let dial_res = cluster
            .dial(
                false,
                target_pub,
                0,
                conn_id,
                conn_id_b64.clone(),
                target_pub_b64,
                None,
                None,
                init_frame_b64,
            )
            .await;
        let (dial_id, fast_open, mut match_rx) = match dial_res {
            Ok((
                _,
                ClusterDialResult::StandbyHit {
                    peer_node,
                    bridge_token,
                    stream_id,
                    fast_open,
                },
                _,
            )) => {
                let Ok(transport) = cluster.connect_data_bridge(&peer_node, bridge_token).await
                else {
                    cluster
                        .notify_stream_ended(false, target_pub, stream_id, None)
                        .await;
                    send_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
                    return;
                };
                if !send_json(
                    &mut ws,
                    &RelayServerMsg::Ready {
                        conn_id: conn_id_b64,
                    },
                    state.config.write_timeout,
                )
                .await
                {
                    cluster
                        .notify_stream_ended(false, target_pub, stream_id, None)
                        .await;
                    return;
                }
                let inject = if fast_open { None } else { init_bytes };
                cluster
                    .splice_ws_and_mesh(ws, transport, inject, &state.config, None)
                    .await;
                cluster
                    .notify_stream_ended(false, target_pub, stream_id, None)
                    .await;
                return;
            }
            Ok((dial_id, ClusterDialResult::Pending { fast_open }, match_rx)) => {
                (dial_id, fast_open, match_rx)
            }
            Err(code) => {
                send_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                return;
            }
        };

        let accept_deadline = tokio::time::sleep(state.config.accept_timeout);
        tokio::pin!(accept_deadline);
        let mut claimed = false;
        let (acceptor_node, bridge_token, stream_id, meeting_cap) = loop {
            tokio::select! {
                biased;
                res = &mut match_rx => match res {
                    Ok(ClusterDialMatch::Claimed {
                        acceptor_node,
                        bridge_token,
                        stream_id,
                        meeting_cap,
                    }) => break (acceptor_node, bridge_token, stream_id, meeting_cap),
                    Ok(ClusterDialMatch::Fail(code)) => {
                        send_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                        return;
                    }
                    Err(_) => {
                        send_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
                        return;
                    }
                },
                () = &mut accept_deadline, if !claimed => {
                    test_point!(state.config, DialTeardown);
                    if cluster.withdraw_local_pending(false, &conn_id, dial_id) {
                        cluster
                            .withdraw_pending_remote(false, target_pub, conn_id, dial_id)
                            .await;
                        send_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
                        return;
                    }
                    claimed = true;
                }
                maybe_ws = ws.next() => {
                    match maybe_ws {
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                        _ => {
                            if cluster.withdraw_local_pending(false, &conn_id, dial_id) {
                                cluster
                                    .withdraw_pending_remote(false, target_pub, conn_id, dial_id)
                                    .await;
                            }
                            return;
                        }
                    }
                }
            }
        };

        let Ok(transport) = cluster
            .connect_data_bridge(&acceptor_node, bridge_token)
            .await
        else {
            cluster
                .notify_stream_ended(false, target_pub, stream_id, meeting_cap.as_ref())
                .await;
            send_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
            return;
        };
        if !send_json(
            &mut ws,
            &RelayServerMsg::Ready {
                conn_id: conn_id_b64,
            },
            state.config.write_timeout,
        )
        .await
        {
            cluster
                .notify_stream_ended(false, target_pub, stream_id, meeting_cap.as_ref())
                .await;
            return;
        }
        let inject = if fast_open { None } else { init_bytes };
        cluster
            .splice_ws_and_mesh(ws, transport, inject, &state.config, meeting_cap.as_ref())
            .await;
        cluster
            .notify_stream_ended(false, target_pub, stream_id, meeting_cap.as_ref())
            .await;
        return;
    }

    let (match_tx, mut match_rx) = oneshot::channel::<AcceptorTransfer>();
    let mut match_tx_opt = Some(match_tx);

    let dispatch_res: Result<DialDispatchResult<IncomingV1Notification>, &'static str> = loop {
        let now = state.config.now_unix_secs();
        let step = state.tables.dial_v1_step(
            &state.config,
            &state,
            target_pub,
            conn_id,
            init_frame_b64.is_some(),
            now,
            &mut match_tx_opt,
        );

        match step {
            DialV1Step::Err(code) => break Err(code),
            DialV1Step::Fallback(incoming_tx, dial_id, mailbox_fast_open) => {
                break Ok(DialDispatchResult::Pending {
                    incoming_tx,
                    dial_id,
                    mailbox_fast_open,
                });
            }
            DialV1Step::TryStandby(
                slot,
                stream_guard,
                transfer_rx,
                transfer_tx,
                mailbox_fast_open,
            ) => {
                let dispatch = StandbyDispatch {
                    notification: IncomingV1Notification {
                        conn_id: conn_id_b64.clone(),
                        init_frame: if mailbox_fast_open {
                            init_frame_b64.clone()
                        } else {
                            None
                        },
                    },
                    stream_guard,
                    transfer_tx,
                };
                if slot.dispatch_tx.send(dispatch).is_err() {
                    continue;
                }
                if let Ok(acceptor) = transfer_rx.await {
                    break Ok(DialDispatchResult::StandbyHit(
                        Box::new(acceptor),
                        mailbox_fast_open,
                    ));
                }
            }
        }
    };

    let (incoming_tx, dial_id, mailbox_fast_open) = match dispatch_res {
        Ok(DialDispatchResult::StandbyHit(acceptor, mailbox_fast_open)) => {
            deliver_ready_and_bridge(
                ws,
                *acceptor,
                &RelayServerMsg::Ready {
                    conn_id: conn_id_b64,
                },
                if mailbox_fast_open { None } else { init_bytes },
                &state.config,
            )
            .await;
            return;
        }
        Ok(DialDispatchResult::Pending {
            incoming_tx,
            dial_id,
            mailbox_fast_open,
        }) => (incoming_tx, dial_id, mailbox_fast_open),
        Err(code) => {
            send_error_and_close(&mut ws, code, state.config.write_timeout).await;
            return;
        }
    };

    let pending_guard = PendingDialGuard {
        state: Arc::clone(&state),
        target_pub,
        conn_id,
        dial_id,
    };

    let note = IncomingV1Notification {
        conn_id: conn_id_b64.clone(),
        init_frame: if mailbox_fast_open {
            init_frame_b64
        } else {
            None
        },
    };
    match incoming_tx.try_send(note) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            send_error_and_close(&mut ws, "rate_limited", state.config.write_timeout).await;
            return;
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            send_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
            return;
        }
    }

    // A claimed dial waits for its acceptor, whose `ready` write is bounded by `write_timeout`.
    let accept_deadline = tokio::time::sleep(state.config.accept_timeout);
    tokio::pin!(accept_deadline);
    let mut claimed = false;
    let acceptor = loop {
        tokio::select! {
            biased;
            res = &mut match_rx => match res {
                Ok(transfer) => break transfer,
                Err(_) => {
                    send_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
                    return;
                }
            },
            () = incoming_tx.closed(), if !claimed => {
                test_point!(state.config, DialTeardown);
                if pending_guard.withdraw() {
                    send_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
                    return;
                }
                claimed = true;
            }
            () = &mut accept_deadline, if !claimed => {
                test_point!(state.config, DialTeardown);
                if pending_guard.withdraw() {
                    send_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
                    return;
                }
                claimed = true;
            }
            maybe_ws = ws.next() => {
                match maybe_ws {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => return,
                }
            }
        }
    };

    let binary_inject = if mailbox_fast_open { None } else { init_bytes };
    deliver_ready_and_bridge(
        ws,
        acceptor,
        &RelayServerMsg::Ready {
            conn_id: conn_id_b64,
        },
        binary_inject,
        &state.config,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_accept(
    mut ws: RelayWsStream,
    global_guard: GlobalConnGuard,
    ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    nonce: &[u8; 32],
    pub_key_b64: String,
    conn_id_b64: String,
    sig_b64: String,
    auth: Option<RelayAuthProof>,
) {
    let Some(verified) = with_crypto_permit(&state, || {
        let Ok((acceptor_pub, conn_id)) = verify_relay_accept(
            &pub_key_b64,
            &conn_id_b64,
            &sig_b64,
            &state.config.host,
            nonce,
        ) else {
            return None;
        };
        let admission = admit_v1_register_or_accept(
            &state.config,
            "accept",
            nonce,
            &acceptor_pub,
            auth.as_ref(),
        )?;
        Some((acceptor_pub, conn_id, admission))
    })
    .await
    else {
        send_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
        return;
    };
    let Some((acceptor_pub, conn_id, admission)) = verified else {
        send_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
        return;
    };
    let accepting_issuer = match admission {
        V1Admission::Delegated { issuer, .. } => Some(issuer),
        V1Admission::Standard => None,
    };

    if let Some(cluster) = state.cluster.as_ref().cloned() {
        let accepted = match cluster
            .accept(false, acceptor_pub, 0, conn_id, accepting_issuer)
            .await
        {
            Ok(a) => a,
            Err(code) => {
                send_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                return;
            }
        };
        test_point!(state.config, AcceptClaimed);
        if !send_json(
            &mut ws,
            &RelayServerMsg::Ready {
                conn_id: conn_id_b64,
            },
            state.config.write_timeout,
        )
        .await
        {
            cluster.remove_pending_bridge(&accepted.bridge_token);
            drop(accepted.bridge_rx);
            cluster
                .notify_stream_ended(
                    false,
                    acceptor_pub,
                    accepted.stream_id,
                    accepted.meeting_cap.as_ref(),
                )
                .await;
            return;
        }
        let wait = state.config.write_timeout + Duration::from_secs(3);
        if let Ok(Ok((peer, mut transport))) = timeout(wait, accepted.bridge_rx).await
            && peer == accepted.dialer_node
            && cluster.signal_bridge_ready(&mut transport).await.is_ok()
        {
            if let Some(cap) = accepted.meeting_cap.as_ref() {
                cluster.track_local_meeting_stream(accepted.stream_id, acceptor_pub, cap);
            }
            cluster
                .splice_ws_and_mesh(
                    ws,
                    transport,
                    None,
                    &state.config,
                    accepted.meeting_cap.as_ref(),
                )
                .await;
        } else {
            cluster.remove_pending_bridge(&accepted.bridge_token);
        }
        cluster
            .notify_stream_ended(
                false,
                acceptor_pub,
                accepted.stream_id,
                accepted.meeting_cap.as_ref(),
            )
            .await;
        drop(global_guard);
        drop(ip_guard);
        return;
    }

    let now = state.config.now_unix_secs();
    let claim = state
        .tables
        .accept_v1(&state.config, acceptor_pub, conn_id, accepting_issuer, now);

    let (target_pub, match_tx, meeting) = match claim {
        V1ClaimResult::Claimed {
            target_pub,
            match_tx,
            meeting,
        } => (target_pub, match_tx, meeting),
        V1ClaimResult::NotFound => {
            send_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
            return;
        }
        V1ClaimResult::WrongOwner => {
            send_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
            return;
        }
        V1ClaimResult::RateLimited => {
            send_error_and_close(&mut ws, "rate_limited", state.config.write_timeout).await;
            return;
        }
    };

    let stream_guard = MailboxStreamGuard::new(Arc::clone(&state), target_pub, false);
    let meeting = meeting.map(
        |(issuer, reg_id, registration_deadline_unix, claimed_unix)| MeetingStream {
            _guard: MeetingStreamGuard {
                state: Arc::clone(&state),
                issuer,
                reg_id,
            },
            registration_deadline_unix,
            claimed_unix,
        },
    );
    test_point!(state.config, AcceptClaimed);

    if !send_json(
        &mut ws,
        &RelayServerMsg::Ready {
            conn_id: conn_id_b64,
        },
        state.config.write_timeout,
    )
    .await
    {
        return;
    }

    let _ = match_tx.send(AcceptorTransfer {
        ws,
        _global_guard: global_guard,
        _ip_guard: ip_guard,
        _stream_guard: stream_guard,
        meeting,
    });
}

async fn handle_v2_connection(
    mut ws: RelayWsStream,
    global_guard: GlobalConnGuard,
    ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
) {
    let Ok(canonical_host) = canonical_relay_host(&state.config.host) else {
        send_v2_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
        return;
    };
    let Ok(nonce) = random_bytes::<32>() else {
        return;
    };
    let server_epoch = epoch_for_unix(state.config.now_unix_secs());
    let challenge = RelayV2ServerMsg::Challenge {
        nonce: b64url_encode(&nonce),
        host: canonical_host.clone(),
        epoch: server_epoch,
        max_frame: MAX_RELAY_FRAME_LEN,
        auth_required: state.config.challenge_auth_required(),
        fast_open: Some(true),
        standby: Some(true),
    };
    if !send_json(&mut ws, &challenge, state.config.write_timeout).await {
        return;
    }

    let first_msg = match timeout(state.config.accept_timeout, ws.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        Ok(Some(Ok(_))) => {
            send_v2_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
            return;
        }
        Ok(None | Some(Err(_))) => return,
        Err(_) => {
            send_v2_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
            return;
        }
    };

    let Ok(cmd) = serde_json::from_str::<RelayV2ClientMsg>(&first_msg) else {
        send_v2_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
        return;
    };

    match cmd {
        RelayV2ClientMsg::Register {
            mailbox_id,
            epoch,
            sig,
            auth,
            fast_open,
        } => {
            handle_v2_register(
                ws,
                global_guard,
                ip_guard,
                state,
                &canonical_host,
                server_epoch,
                &nonce,
                mailbox_id,
                epoch,
                sig,
                auth,
                fast_open.unwrap_or(false),
            )
            .await;
        }
        RelayV2ClientMsg::Standby {
            mailbox_id,
            epoch,
            sig,
            auth,
        } => {
            handle_v2_standby(
                ws,
                global_guard,
                ip_guard,
                state,
                &canonical_host,
                server_epoch,
                &nonce,
                mailbox_id,
                epoch,
                sig,
                auth,
            )
            .await;
        }
        RelayV2ClientMsg::Dial {
            target_mailbox_id,
            epoch,
            conn_id,
            dial_token,
            auth,
            init_frame,
        } => {
            handle_v2_dial(
                ws,
                global_guard,
                ip_guard,
                state,
                server_epoch,
                &nonce,
                target_mailbox_id,
                epoch,
                conn_id,
                dial_token,
                auth,
                init_frame,
            )
            .await;
        }
        RelayV2ClientMsg::Accept {
            mailbox_id,
            epoch,
            conn_id,
            sig,
            auth,
        } => {
            handle_v2_accept(
                ws,
                global_guard,
                ip_guard,
                state,
                &canonical_host,
                server_epoch,
                &nonce,
                mailbox_id,
                epoch,
                conn_id,
                sig,
                auth,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_register(
    mut ws: RelayWsStream,
    _global_guard: GlobalConnGuard,
    ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    canonical_host: &str,
    server_epoch: u64,
    nonce: &[u8; 32],
    mailbox_id_b64: String,
    epoch: u64,
    sig_b64: String,
    auth: Option<RelayAuthProof>,
    fast_open: bool,
) {
    let (Ok(mailbox_id), Ok(sig)) = (
        b64url_decode_array::<32>(&mailbox_id_b64),
        b64url_decode_array::<64>(&sig_b64),
    ) else {
        send_v2_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
        return;
    };
    let Some(admitted) = with_crypto_permit(&state, || {
        epoch_within_skew(server_epoch, epoch)
            && verify_v2_relay_register(&mailbox_id, epoch, canonical_host, nonce, &sig).is_ok()
            && verify_register_or_accept_admission(
                &state.config,
                "register",
                nonce,
                &mailbox_id,
                auth.as_ref(),
            )
    })
    .await
    else {
        send_v2_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
        return;
    };
    if !admitted {
        send_v2_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
        return;
    }
    let deadline = earliest_deadline(
        Some(v2_epoch_deadline_unix(epoch)),
        admission_deadline_unix(&state.config, &mailbox_id, auth.as_ref()),
    );

    let chan_cap = state
        .config
        .max_pending_per_mailbox
        .saturating_mul(2)
        .max(8);
    let (incoming_tx, mut incoming_rx) = mpsc::channel::<IncomingV2Notification>(chan_cap);
    let ended = Arc::new(Notify::new());
    let displaced = Arc::new(AtomicBool::new(false));
    let (reg_id, local_guard) = if let Some(cluster) = state.cluster.as_ref() {
        match cluster
            .register_v2(
                mailbox_id,
                epoch,
                fast_open,
                deadline,
                incoming_tx,
                Arc::clone(&ended),
                Arc::clone(&displaced),
            )
            .await
        {
            Ok(id) => (id, None),
            Err(code) => {
                send_v2_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                return;
            }
        }
    } else {
        let now = state.config.now_unix_secs();
        let registered = state.tables.register_v2_mailbox(
            &state.config,
            now,
            RegisterV2Request {
                mailbox_id,
                epoch,
                fast_open,
                deadline,
                incoming_tx,
                ended: Arc::clone(&ended),
                displaced: Arc::clone(&displaced),
            },
        );
        let reg_id = match registered {
            Ok(id) => id,
            Err(code) => {
                send_v2_error_and_close(&mut ws, code, state.config.write_timeout).await;
                return;
            }
        };
        (
            reg_id,
            Some(MailboxV2RegGuard {
                state: Arc::clone(&state),
                mailbox_id,
                reg_id,
            }),
        )
    };
    let _ip_guard = state.admitted_slot(ip_guard);

    if !send_json(
        &mut ws,
        &RelayV2ServerMsg::Registered {
            mailbox_id: mailbox_id_b64,
            epoch,
        },
        state.config.write_timeout,
    )
    .await
    {
        drop(local_guard);
        if let Some(cluster) = state.cluster.as_ref() {
            cluster.unregister(true, mailbox_id, reg_id, None).await;
        }
        return;
    }

    let expiry = unix_deadline(&state.config, deadline);
    tokio::pin!(expiry);
    let idle_sleep = tokio::time::sleep(state.config.idle_timeout.max(Duration::from_millis(1)));
    tokio::pin!(idle_sleep);
    let mut awaiting_pong = false;
    let mut unavailable_close = false;
    loop {
        let drain_wait = state.drain_notify.notified();
        tokio::pin!(drain_wait);
        drain_wait.as_mut().enable();
        if state.is_unavailable() {
            unavailable_close = true;
            break;
        }
        tokio::select! {
            biased;
            () = ended.notified() => break,
            () = &mut drain_wait => {
                if state.is_unavailable() {
                    unavailable_close = true;
                    break;
                }
            }
            () = &mut expiry => {
                test_point!(state.config, RegistrationExpired);
                break;
            }
            () = &mut idle_sleep => {
                if awaiting_pong {
                    break;
                }
                if !timeout(
                    state.config.write_timeout,
                    ws.send(Message::Ping(Vec::new().into())),
                )
                .await
                .is_ok_and(|res| res.is_ok())
                {
                    break;
                }
                awaiting_pong = true;
                idle_sleep
                    .as_mut()
                    .reset(TokioInstant::now() + state.config.pong_timeout.max(Duration::from_millis(1)));
            }
            maybe_note = incoming_rx.recv() => {
                let Some(note) = maybe_note else {
                    break;
                };
                if !send_json(
                    &mut ws,
                    &RelayV2ServerMsg::Incoming {
                        mailbox_id: note.mailbox_id,
                        epoch: note.epoch,
                        conn_id: note.conn_id,
                        dial_nonce: note.dial_nonce,
                        dial_token: note.dial_token,
                        init_frame: note.init_frame,
                    },
                    state.config.write_timeout,
                )
                .await
                {
                    break;
                }
            }
            maybe_ws = ws.next() => {
                match maybe_ws {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        awaiting_pong = false;
                        idle_sleep
                            .as_mut()
                            .reset(TokioInstant::now() + state.config.idle_timeout.max(Duration::from_millis(1)));
                    }
                    _ => break,
                }
            }
        }
    }
    let will_drain_close = !displaced.load(Ordering::Acquire)
        && (unavailable_close || state.is_unavailable())
        && state.draining.load(Ordering::Acquire);
    if will_drain_close {
        state.sleep_drain_jitter().await;
    }
    drop(local_guard);
    drop(incoming_rx);
    if let Some(cluster) = state.cluster.as_ref() {
        cluster.unregister(true, mailbox_id, reg_id, None).await;
    }
    if displaced.load(Ordering::Acquire) {
        send_v2_error_and_close(&mut ws, "replaced", state.config.write_timeout).await;
    } else if unavailable_close || state.is_unavailable() {
        state.close_parked_ws(&mut ws, false).await;
    } else {
        let _ = timeout(state.config.write_timeout, ws.close(None)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_standby(
    mut ws: RelayWsStream,
    global_guard: GlobalConnGuard,
    ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    canonical_host: &str,
    server_epoch: u64,
    nonce: &[u8; 32],
    mailbox_id_b64: String,
    epoch: u64,
    sig_b64: String,
    auth: Option<RelayAuthProof>,
) {
    let (Ok(mailbox_id), Ok(sig)) = (
        b64url_decode_array::<32>(&mailbox_id_b64),
        b64url_decode_array::<64>(&sig_b64),
    ) else {
        send_v2_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
        return;
    };
    let Some(admitted) = with_crypto_permit(&state, || {
        epoch_within_skew(server_epoch, epoch)
            && verify_v2_relay_register(&mailbox_id, epoch, canonical_host, nonce, &sig).is_ok()
            && verify_register_or_accept_admission(
                &state.config,
                "register",
                nonce,
                &mailbox_id,
                auth.as_ref(),
            )
    })
    .await
    else {
        send_v2_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
        return;
    };
    if !admitted {
        send_v2_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
        return;
    }
    let deadline = earliest_deadline(
        Some(v2_epoch_deadline_unix(epoch)),
        admission_deadline_unix(&state.config, &mailbox_id, auth.as_ref()),
    );

    if let Some(cluster) = state.cluster.as_ref().cloned() {
        let (dispatch_tx, dispatch_rx) = oneshot::channel();
        let ended = Arc::new(Notify::new());
        let standby_id = match cluster
            .park_standby_v2(mailbox_id, epoch, deadline, dispatch_tx, Arc::clone(&ended))
            .await
        {
            Ok(id) => id,
            Err(code) => {
                send_v2_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                return;
            }
        };
        let ip_guard = state.admitted_slot(ip_guard);
        park_clustered_standby_socket(
            ws,
            global_guard,
            ip_guard,
            state,
            cluster,
            true,
            mailbox_id,
            standby_id,
            ended,
            dispatch_rx,
            &RelayV2ServerMsg::StandbyReady {
                mailbox_id: mailbox_id_b64,
                epoch,
            },
            deadline,
            |note| RelayV2ServerMsg::Incoming {
                mailbox_id: note.mailbox_id,
                epoch: note.epoch,
                conn_id: note.conn_id,
                dial_nonce: note.dial_nonce,
                dial_token: note.dial_token,
                init_frame: note.init_frame,
            },
        )
        .await;
        return;
    }

    let (dispatch_tx, dispatch_rx) = oneshot::channel();
    let now = state.config.now_unix_secs();
    let standby_id =
        match state
            .tables
            .enqueue_v2_standby(&mailbox_id, epoch, now, deadline, dispatch_tx)
        {
            Ok(id) => id,
            Err(code) => {
                send_v2_error_and_close(&mut ws, code, state.config.write_timeout).await;
                return;
            }
        };
    let guard = StandbySlotGuard {
        state: Arc::clone(&state),
        key: mailbox_id,
        standby_id,
        is_v2: true,
    };
    let ip_guard = state.admitted_slot(ip_guard);

    park_standby_socket(
        ws,
        global_guard,
        ip_guard,
        state,
        guard,
        dispatch_rx,
        &RelayV2ServerMsg::StandbyReady {
            mailbox_id: mailbox_id_b64,
            epoch,
        },
        deadline,
        |note| RelayV2ServerMsg::Incoming {
            mailbox_id: note.mailbox_id,
            epoch: note.epoch,
            conn_id: note.conn_id,
            dial_nonce: note.dial_nonce,
            dial_token: note.dial_token,
            init_frame: note.init_frame,
        },
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_dial(
    mut ws: RelayWsStream,
    _global_guard: GlobalConnGuard,
    _ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    server_epoch: u64,
    dial_nonce: &[u8; 32],
    target_mailbox_b64: String,
    epoch: u64,
    conn_id_b64: String,
    dial_token_b64: String,
    auth: Option<RelayAuthProof>,
    init_frame_b64: Option<String>,
) {
    let (Ok(target_mailbox), Ok(conn_id), Ok(_dial_token)) = (
        b64url_decode_array::<32>(&target_mailbox_b64),
        b64url_decode_array::<16>(&conn_id_b64),
        b64url_decode_array::<32>(&dial_token_b64),
    ) else {
        send_v2_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
        return;
    };
    let Some(admitted) = with_crypto_permit(&state, || {
        verify_dial_admission(&state.config, dial_nonce, &target_mailbox, auth.as_ref())
    })
    .await
    else {
        send_v2_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
        return;
    };
    if !admitted {
        send_v2_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
        return;
    }
    let init_bytes = match decode_init_frame(init_frame_b64.as_deref()) {
        Ok(bytes) => bytes,
        Err(code) => {
            send_v2_error_and_close(&mut ws, code, state.config.write_timeout).await;
            return;
        }
    };
    if !epoch_within_skew(server_epoch, epoch) {
        send_v2_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
        return;
    }

    let dial_nonce_b64 = b64url_encode(dial_nonce);

    if let Some(cluster) = state.cluster.as_ref().cloned() {
        let dial_res = cluster
            .dial(
                true,
                target_mailbox,
                epoch,
                conn_id,
                conn_id_b64.clone(),
                target_mailbox_b64,
                Some(dial_nonce_b64),
                Some(dial_token_b64),
                init_frame_b64,
            )
            .await;
        let (dial_id, fast_open, mut match_rx) = match dial_res {
            Ok((
                _,
                ClusterDialResult::StandbyHit {
                    peer_node,
                    bridge_token,
                    stream_id,
                    fast_open,
                },
                _,
            )) => {
                let Ok(transport) = cluster.connect_data_bridge(&peer_node, bridge_token).await
                else {
                    cluster
                        .notify_stream_ended(true, target_mailbox, stream_id, None)
                        .await;
                    send_v2_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
                    return;
                };
                if !send_json(
                    &mut ws,
                    &RelayV2ServerMsg::Ready {
                        conn_id: conn_id_b64,
                    },
                    state.config.write_timeout,
                )
                .await
                {
                    cluster
                        .notify_stream_ended(true, target_mailbox, stream_id, None)
                        .await;
                    return;
                }
                let inject = if fast_open { None } else { init_bytes };
                cluster
                    .splice_ws_and_mesh(ws, transport, inject, &state.config, None)
                    .await;
                cluster
                    .notify_stream_ended(true, target_mailbox, stream_id, None)
                    .await;
                return;
            }
            Ok((dial_id, ClusterDialResult::Pending { fast_open }, match_rx)) => {
                (dial_id, fast_open, match_rx)
            }
            Err(code) => {
                send_v2_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                return;
            }
        };

        let accept_deadline = tokio::time::sleep(state.config.accept_timeout);
        tokio::pin!(accept_deadline);
        let mut claimed = false;
        let (acceptor_node, bridge_token, stream_id) = loop {
            tokio::select! {
                biased;
                res = &mut match_rx => match res {
                    Ok(ClusterDialMatch::Claimed {
                        acceptor_node,
                        bridge_token,
                        stream_id,
                        ..
                    }) => break (acceptor_node, bridge_token, stream_id),
                    Ok(ClusterDialMatch::Fail(code)) => {
                        send_v2_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                        return;
                    }
                    Err(_) => {
                        send_v2_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
                        return;
                    }
                },
                () = &mut accept_deadline, if !claimed => {
                    test_point!(state.config, DialTeardown);
                    if cluster.withdraw_local_pending(true, &conn_id, dial_id) {
                        cluster
                            .withdraw_pending_remote(true, target_mailbox, conn_id, dial_id)
                            .await;
                        send_v2_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
                        return;
                    }
                    claimed = true;
                }
                maybe_ws = ws.next() => {
                    match maybe_ws {
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                        _ => {
                            if cluster.withdraw_local_pending(true, &conn_id, dial_id) {
                                cluster
                                    .withdraw_pending_remote(true, target_mailbox, conn_id, dial_id)
                                    .await;
                            }
                            return;
                        }
                    }
                }
            }
        };

        let Ok(transport) = cluster
            .connect_data_bridge(&acceptor_node, bridge_token)
            .await
        else {
            cluster
                .notify_stream_ended(true, target_mailbox, stream_id, None)
                .await;
            send_v2_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
            return;
        };
        if !send_json(
            &mut ws,
            &RelayV2ServerMsg::Ready {
                conn_id: conn_id_b64,
            },
            state.config.write_timeout,
        )
        .await
        {
            cluster
                .notify_stream_ended(true, target_mailbox, stream_id, None)
                .await;
            return;
        }
        let inject = if fast_open { None } else { init_bytes };
        cluster
            .splice_ws_and_mesh(ws, transport, inject, &state.config, None)
            .await;
        cluster
            .notify_stream_ended(true, target_mailbox, stream_id, None)
            .await;
        return;
    }

    let (match_tx, mut match_rx) = oneshot::channel::<AcceptorTransfer>();
    let mut match_tx_opt = Some(match_tx);

    let dispatch_res: Result<DialDispatchResult<IncomingV2Notification>, &'static str> = loop {
        let now = state.config.now_unix_secs();
        let step = state.tables.dial_v2_step(
            &state.config,
            &state,
            target_mailbox,
            epoch,
            conn_id,
            now,
            &mut match_tx_opt,
        );

        match step {
            DialV2Step::Err(code) => break Err(code),
            DialV2Step::Fallback(incoming_tx, dial_id, mailbox_fast_open) => {
                break Ok(DialDispatchResult::Pending {
                    incoming_tx,
                    dial_id,
                    mailbox_fast_open,
                });
            }
            DialV2Step::TryStandby(
                slot,
                stream_guard,
                transfer_rx,
                transfer_tx,
                mailbox_fast_open,
            ) => {
                let dispatch = StandbyDispatch {
                    notification: IncomingV2Notification {
                        mailbox_id: target_mailbox_b64.clone(),
                        epoch,
                        conn_id: conn_id_b64.clone(),
                        dial_nonce: dial_nonce_b64.clone(),
                        dial_token: dial_token_b64.clone(),
                        init_frame: if mailbox_fast_open {
                            init_frame_b64.clone()
                        } else {
                            None
                        },
                    },
                    stream_guard,
                    transfer_tx,
                };
                if slot.dispatch_tx.send(dispatch).is_err() {
                    continue;
                }
                if let Ok(acceptor) = transfer_rx.await {
                    break Ok(DialDispatchResult::StandbyHit(
                        Box::new(acceptor),
                        mailbox_fast_open,
                    ));
                }
            }
        }
    };

    let (incoming_tx, dial_id, mailbox_fast_open) = match dispatch_res {
        Ok(DialDispatchResult::StandbyHit(acceptor, mailbox_fast_open)) => {
            deliver_ready_and_bridge(
                ws,
                *acceptor,
                &RelayV2ServerMsg::Ready {
                    conn_id: conn_id_b64,
                },
                if mailbox_fast_open { None } else { init_bytes },
                &state.config,
            )
            .await;
            return;
        }
        Ok(DialDispatchResult::Pending {
            incoming_tx,
            dial_id,
            mailbox_fast_open,
        }) => (incoming_tx, dial_id, mailbox_fast_open),
        Err(code) => {
            send_v2_error_and_close(&mut ws, code, state.config.write_timeout).await;
            return;
        }
    };

    let pending_guard = PendingV2DialGuard {
        state: Arc::clone(&state),
        target_mailbox,
        conn_id,
        dial_id,
    };

    let note = IncomingV2Notification {
        mailbox_id: target_mailbox_b64,
        epoch,
        conn_id: conn_id_b64.clone(),
        dial_nonce: dial_nonce_b64,
        dial_token: dial_token_b64,
        init_frame: if mailbox_fast_open {
            init_frame_b64
        } else {
            None
        },
    };
    match incoming_tx.try_send(note) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            send_v2_error_and_close(&mut ws, "rate_limited", state.config.write_timeout).await;
            return;
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            send_v2_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
            return;
        }
    }

    // A claimed dial waits for its acceptor, whose `ready` write is bounded by `write_timeout`.
    let accept_deadline = tokio::time::sleep(state.config.accept_timeout);
    tokio::pin!(accept_deadline);
    let mut claimed = false;
    let acceptor = loop {
        tokio::select! {
            biased;
            res = &mut match_rx => match res {
                Ok(transfer) => break transfer,
                Err(_) => {
                    send_v2_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
                    return;
                }
            },
            () = incoming_tx.closed(), if !claimed => {
                test_point!(state.config, DialTeardown);
                if pending_guard.withdraw() {
                    send_v2_error_and_close(&mut ws, "offline", state.config.write_timeout).await;
                    return;
                }
                claimed = true;
            }
            () = &mut accept_deadline, if !claimed => {
                test_point!(state.config, DialTeardown);
                if pending_guard.withdraw() {
                    send_v2_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
                    return;
                }
                claimed = true;
            }
            maybe_ws = ws.next() => {
                match maybe_ws {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => return,
                }
            }
        }
    };

    let binary_inject = if mailbox_fast_open { None } else { init_bytes };
    deliver_ready_and_bridge(
        ws,
        acceptor,
        &RelayV2ServerMsg::Ready {
            conn_id: conn_id_b64,
        },
        binary_inject,
        &state.config,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_accept(
    mut ws: RelayWsStream,
    global_guard: GlobalConnGuard,
    ip_guard: Option<IpConnGuard>,
    state: Arc<RelayState>,
    canonical_host: &str,
    server_epoch: u64,
    nonce: &[u8; 32],
    mailbox_id_b64: String,
    epoch: u64,
    conn_id_b64: String,
    sig_b64: String,
    auth: Option<RelayAuthProof>,
) {
    let (Ok(acceptor_mailbox), Ok(conn_id), Ok(sig)) = (
        b64url_decode_array::<32>(&mailbox_id_b64),
        b64url_decode_array::<16>(&conn_id_b64),
        b64url_decode_array::<64>(&sig_b64),
    ) else {
        send_v2_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
        return;
    };

    let Some(admitted) = with_crypto_permit(&state, || {
        epoch_within_skew(server_epoch, epoch)
            && verify_v2_relay_accept(
                &acceptor_mailbox,
                epoch,
                canonical_host,
                nonce,
                &conn_id,
                &sig,
            )
            .is_ok()
            && verify_register_or_accept_admission(
                &state.config,
                "accept",
                nonce,
                &acceptor_mailbox,
                auth.as_ref(),
            )
    })
    .await
    else {
        send_v2_error_and_close(&mut ws, "timeout", state.config.write_timeout).await;
        return;
    };
    if !admitted {
        send_v2_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
        return;
    }

    if let Some(cluster) = state.cluster.as_ref().cloned() {
        let accepted = match cluster
            .accept(true, acceptor_mailbox, epoch, conn_id, None)
            .await
        {
            Ok(a) => a,
            Err(code) => {
                send_v2_error_and_close(&mut ws, &code, state.config.write_timeout).await;
                return;
            }
        };
        test_point!(state.config, AcceptClaimed);
        if !send_json(
            &mut ws,
            &RelayV2ServerMsg::Ready {
                conn_id: conn_id_b64,
            },
            state.config.write_timeout,
        )
        .await
        {
            cluster.remove_pending_bridge(&accepted.bridge_token);
            drop(accepted.bridge_rx);
            cluster
                .notify_stream_ended(true, acceptor_mailbox, accepted.stream_id, None)
                .await;
            return;
        }
        let wait = state.config.write_timeout + Duration::from_secs(3);
        if let Ok(Ok((peer, mut transport))) = timeout(wait, accepted.bridge_rx).await
            && peer == accepted.dialer_node
            && cluster.signal_bridge_ready(&mut transport).await.is_ok()
        {
            cluster
                .splice_ws_and_mesh(ws, transport, None, &state.config, None)
                .await;
        } else {
            cluster.remove_pending_bridge(&accepted.bridge_token);
        }
        cluster
            .notify_stream_ended(true, acceptor_mailbox, accepted.stream_id, None)
            .await;
        drop(global_guard);
        drop(ip_guard);
        return;
    }

    let now = state.config.now_unix_secs();
    let claim = state
        .tables
        .accept_v2(&state.config, acceptor_mailbox, epoch, conn_id, now);

    let (target_mailbox, match_tx) = match claim {
        V2ClaimResult::Claimed {
            target_mailbox,
            match_tx,
        } => (target_mailbox, match_tx),
        V2ClaimResult::NotFound => {
            send_v2_error_and_close(&mut ws, "invalid_request", state.config.write_timeout).await;
            return;
        }
        V2ClaimResult::WrongOwner => {
            send_v2_error_and_close(&mut ws, "unauthorized", state.config.write_timeout).await;
            return;
        }
        V2ClaimResult::RateLimited => {
            send_v2_error_and_close(&mut ws, "rate_limited", state.config.write_timeout).await;
            return;
        }
    };

    let stream_guard = MailboxStreamGuard::new(Arc::clone(&state), target_mailbox, true);
    test_point!(state.config, AcceptClaimed);

    if !send_json(
        &mut ws,
        &RelayV2ServerMsg::Ready {
            conn_id: conn_id_b64,
        },
        state.config.write_timeout,
    )
    .await
    {
        return;
    }

    let _ = match_tx.send(AcceptorTransfer {
        ws,
        _global_guard: global_guard,
        _ip_guard: ip_guard,
        _stream_guard: stream_guard,
        meeting: None,
    });
}

/// Bounds a delegated meeting stream (`spec/relay-v1.md` Section 2.5.1).
struct MeetingCap<'a> {
    config: &'a RelayConfig,
    /// Unix second at which the stream is cut: the earlier of `ready + 60 s` and the end of the
    /// delegated registration.
    deadline_unix: u64,
}

async fn bridge_streams(
    dialer_ws: RelayWsStream,
    acceptor_ws: RelayWsStream,
    write_timeout: Duration,
    idle_timeout: Duration,
    cap: Option<MeetingCap<'_>>,
) {
    let (mut dialer_tx, mut dialer_rx) = dialer_ws.split();
    let (mut acceptor_tx, mut acceptor_rx) = acceptor_ws.split();
    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let capped = cap.is_some();
    let forwarded_bytes = Arc::new(AtomicU64::new(0));
    let bytes_a = Arc::clone(&forwarded_bytes);
    let bytes_b = Arc::clone(&forwarded_bytes);

    let activity_a = Arc::clone(&last_activity_ms);
    let forward_a_to_b = async move {
        while let Some(item) = dialer_rx.next().await {
            let Ok(msg) = item else {
                break;
            };
            match msg {
                Message::Binary(data) => {
                    if data.is_empty() || data.len() > MAX_RELAY_FRAME_LEN {
                        break;
                    }
                    if capped && exceeds_meeting_bytes(&bytes_a, data.len()) {
                        break;
                    }
                    let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    activity_a.store(elapsed, Ordering::Relaxed);
                    if !timeout(write_timeout, acceptor_tx.send(Message::Binary(data)))
                        .await
                        .is_ok_and(|res| res.is_ok())
                    {
                        break;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Text(_) | Message::Close(_) | Message::Frame(_) => break,
            }
        }
    };

    let activity_b = Arc::clone(&last_activity_ms);
    let forward_b_to_a = async move {
        while let Some(item) = acceptor_rx.next().await {
            let Ok(msg) = item else {
                break;
            };
            match msg {
                Message::Binary(data) => {
                    if data.is_empty() || data.len() > MAX_RELAY_FRAME_LEN {
                        break;
                    }
                    if capped && exceeds_meeting_bytes(&bytes_b, data.len()) {
                        break;
                    }
                    let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    activity_b.store(elapsed, Ordering::Relaxed);
                    if !timeout(write_timeout, dialer_tx.send(Message::Binary(data)))
                        .await
                        .is_ok_and(|res| res.is_ok())
                    {
                        break;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Text(_) | Message::Close(_) | Message::Frame(_) => break,
            }
        }
    };

    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let idle_watchdog = async move {
        loop {
            let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            let elapsed_since = now_ms.saturating_sub(last_ms);
            if elapsed_since >= idle_ms {
                break;
            }
            let remaining = idle_ms - elapsed_since;
            tokio::time::sleep(Duration::from_millis(remaining)).await;
        }
    };

    let stream_cut = async {
        let Some(cap) = &cap else {
            return std::future::pending().await;
        };
        // The wall-clock deadline follows the registration; the monotonic bound holds even
        // when the wall clock steps backwards.
        tokio::select! {
            () = unix_deadline(cap.config, Some(cap.deadline_unix)) => {}
            () = tokio::time::sleep(Duration::from_secs(MEETING_STREAM_MAX_SECS)) => {}
        }
    };

    tokio::select! {
        _ = forward_a_to_b => {}
        _ = forward_b_to_a => {}
        _ = idle_watchdog => {}
        () = stream_cut => {}
    }
}

/// Adds `len` to the stream's byte count and reports whether it passes the meeting cap. A
/// frame that passes the cap is counted but not forwarded, so the count over-charges up to one
/// frame.
fn exceeds_meeting_bytes(forwarded: &AtomicU64, len: usize) -> bool {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    let before = forwarded.fetch_add(len, Ordering::Relaxed);
    before.saturating_add(len) > MEETING_STREAM_MAX_BYTES
}

/// Helper for client-side WebSocket connectors to distinguish TCP vs TLS streams cleanly.
pub type ClientWsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[cfg(test)]
mod meeting_tests {
    use super::*;

    fn quota_one() -> RelayConfig {
        RelayConfig {
            meeting: Some(MeetingTicketConfig {
                issuer_live_quota: 1,
                ..MeetingTicketConfig::default()
            }),
            ..RelayConfig::default()
        }
    }

    fn request(key: [u8; 32], issuer: [u8; 32], deadline: u64) -> RegisterV1Request {
        let (incoming_tx, _rx) = mpsc::channel(8);
        RegisterV1Request {
            mailbox_pub: key,
            fast_open: false,
            deadline: Some(deadline),
            delegated: Some((issuer, deadline)),
            incoming_tx,
            ended: Arc::new(Notify::new()),
            displaced: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn a_stream_past_its_registration_deadline_does_not_count_toward_the_quota() {
        let (issuer, key, other) = ([1; 32], [2; 32], [3; 32]);
        let config = quota_one();
        let tables = ShardedRelayTables::new();
        let reg_id = tables
            .register_v1_mailbox(&config, 1_000, request(key, issuer, 1_500))
            .expect("first registration");
        assert_eq!(
            tables.claim_meeting_stream_for_test(&key, reg_id, 1_000),
            Some((reg_id, 1_500, 1_000))
        );

        // The stream runs, so a second key is over the quota.
        assert_eq!(
            tables.register_v1_mailbox(&config, 1_100, request(other, issuer, 1_600)),
            Err("rate_limited")
        );
        assert_eq!(tables.meeting_live_for_test(&issuer, 1_100, None), 1);

        // Past the deadline the not-yet-cut stream is not counted, and replacing it is free.
        assert_eq!(tables.meeting_live_for_test(&issuer, 1_500, None), 0);
        assert!(
            tables
                .register_v1_mailbox(&config, 1_500, request(key, issuer, 2_000))
                .is_ok()
        );
    }

    #[test]
    fn pruning_drops_registrations_past_their_deadline() {
        let (issuer, key) = ([1; 32], [2; 32]);
        let config = quota_one();
        let tables = ShardedRelayTables::new();
        let reg_id = tables
            .register_v1_mailbox(&config, 1_000, request(key, issuer, 1_500))
            .expect("registration");
        tables.prune_meeting_for_test(&issuer, 1_499);
        assert!(tables.has_meeting_reg_for_test(&issuer, reg_id));
        tables.prune_meeting_for_test(&issuer, 1_500);
        assert!(tables.meeting_regs_empty_for_test(&issuer));
    }
}
