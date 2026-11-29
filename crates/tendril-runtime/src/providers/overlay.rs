//! Tailscale / WireGuard overlay path provider (`overlay`).
//!
//! Supports direct binding/dialing over host tailnet interfaces as well as a scoped helper mode
//! communicating purely over `0o600` Unix domain sockets without exposing localhost TCP ports.
//! The helper mode is Unix-only; other targets build the host mode alone.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use tendril_core::policy::ProviderId;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, timeout};

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(unix)]
use tokio::sync::{Semaphore, mpsc};
#[cfg(unix)]
use tokio::task::JoinHandle;
#[cfg(unix)]
use tokio::time::timeout_at;

use crate::error::RuntimeError;
use crate::provider::{DEFAULT_WRITE_TIMEOUT, IoPathStream, PathDialer, PathListener, PathStream};

#[cfg(unix)]
const HELPER_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(unix)]
const MAX_HELPER_DIAL_BUDGET: Duration = Duration::from_secs(300);
#[cfg(unix)]
const MAX_HELPER_LINE_LEN: usize = 1024;
#[cfg(unix)]
const MAX_CONCURRENT_HELPER_ACCEPTS: usize = 64;

/// Requested overlay resolution strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverlayMode {
    Disabled,
    Host,
    Helper,
    #[default]
    Auto,
}

/// Resolved overlay execution strategy returned by [`select_overlay_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayResolvedMode {
    Unavailable,
    Host,
    Helper,
}

/// Configuration for the overlay rung using file or environment credential indirection only.
#[derive(Debug, Clone, Default)]
pub struct OverlayConfig {
    pub mode: OverlayMode,
    pub helper_bin: Option<PathBuf>,
    pub helper_args: Vec<String>,
    pub auth_key_env: Option<String>,
    pub auth_key_file: Option<PathBuf>,
    pub control_url: Option<String>,
    pub tag: Option<String>,
}

impl OverlayConfig {
    /// Returns true when a scoped helper binary and non-inline credential reference are configured.
    #[must_use]
    pub fn helper_configured(&self) -> bool {
        if self.helper_bin.is_none() {
            return false;
        }
        if self.auth_key_file.is_some() {
            return true;
        }
        self.auth_key_env
            .as_deref()
            .is_some_and(|var| !std::env::var(var).unwrap_or_default().trim().is_empty())
    }
}

/// Resolves whether overlay runs via a scoped helper, host tailnet socket, or stays unavailable.
///
/// The helper speaks over Unix domain sockets, so on targets without them `OverlayMode::Helper`
/// and the helper arm of `OverlayMode::Auto` resolve to [`OverlayResolvedMode::Unavailable`].
#[must_use]
pub fn select_overlay_mode(config: &OverlayConfig, host_reachable: bool) -> OverlayResolvedMode {
    let helper_available = cfg!(unix) && config.helper_configured();
    match config.mode {
        OverlayMode::Disabled => OverlayResolvedMode::Unavailable,
        OverlayMode::Helper => {
            if helper_available {
                OverlayResolvedMode::Helper
            } else {
                OverlayResolvedMode::Unavailable
            }
        }
        OverlayMode::Host => {
            if host_reachable {
                OverlayResolvedMode::Host
            } else {
                OverlayResolvedMode::Unavailable
            }
        }
        OverlayMode::Auto => {
            if helper_available {
                OverlayResolvedMode::Helper
            } else if host_reachable {
                OverlayResolvedMode::Host
            } else {
                OverlayResolvedMode::Unavailable
            }
        }
    }
}

/// Reports whether `ip` belongs to the Tailscale CGNAT (`100.64.0.0/10`) or IPv6 ULA (`fd7a:115c:a1e0::/48`) range.
#[must_use]
pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => (u32::from(v4) & 0xffc0_0000) == 0x6440_0000,
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
        }
    }
}

/// TCP listener representing host overlay connectivity (`overlay`).
pub struct OverlayListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    write_timeout: Duration,
    allow_ips: Option<HashSet<IpAddr>>,
    require_tailnet_ip: bool,
}

impl OverlayListener {
    /// Binds an overlay listener on `addr` (enforcing tailnet source IPs unless `allow_ips` or
    /// [`Self::with_allow_non_tailnet`] overrides it).
    pub async fn bind(
        addr: SocketAddr,
        allow_ips: Option<HashSet<IpAddr>>,
    ) -> Result<Self, RuntimeError> {
        super::egress::check_bind_addr(addr)?;
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let require_tailnet_ip = allow_ips.is_none();
        Ok(Self {
            listener,
            local_addr,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            allow_ips,
            require_tailnet_ip,
        })
    }

    /// Overrides whether non-tailnet source IPs are permitted when `allow_ips` is unset.
    #[must_use]
    pub fn with_allow_non_tailnet(mut self, allow: bool) -> Self {
        self.require_tailnet_ip = !allow;
        self
    }

    /// Overrides the write backpressure timeout applied to accepted streams.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Returns the bound socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

#[async_trait]
impl PathListener for OverlayListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        loop {
            let (stream, peer) = self.listener.accept().await?;
            if let Some(allowed) = &self.allow_ips {
                if !allowed.contains(&peer.ip()) {
                    drop(stream);
                    continue;
                }
            } else if self.require_tailnet_ip && !is_tailnet_ip(peer.ip()) {
                drop(stream);
                continue;
            }
            let _ = stream.set_nodelay(true);
            return Ok(Box::new(IoPathStream::new(
                ProviderId::Overlay,
                Some(peer.ip()),
                self.write_timeout,
                stream,
            )));
        }
    }

    fn local_endpoint(&self) -> String {
        format!("overlay://{}", self.local_addr)
    }
}

/// Resolves `target` (`host:port`, or a comma-separated list of socket address literals) once
/// through the egress policy and returns the checked addresses to connect to. Every answer
/// must pass the policy; a list is refused whole when one entry does not.
async fn resolve_checked_overlay_target(target: &str) -> Result<Vec<SocketAddr>, RuntimeError> {
    if target.contains(',') {
        let literals = target
            .split(',')
            .map(str::parse::<SocketAddr>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                RuntimeError::Protocol("overlay address list holds a non-literal entry".to_owned())
            })?;
        let mut checked = Vec::with_capacity(literals.len());
        for addr in literals {
            checked.extend(
                super::egress::resolve_dial_target(&addr.ip().to_string(), addr.port()).await?,
            );
        }
        return Ok(checked);
    }
    let (host, port) = target
        .rsplit_once(':')
        .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
        .filter(|(host, _)| !host.is_empty())
        .ok_or_else(|| {
            RuntimeError::Protocol(format!(
                "invalid overlay endpoint {}",
                crate::redact::redact_hint(target)
            ))
        })?;
    super::egress::resolve_dial_target(host, port).await
}

/// Dialer connecting to overlay host endpoints (`overlay://host:port` or `host:port`).
#[derive(Debug, Clone)]
pub struct OverlayDialer {
    write_timeout: Duration,
    connect_timeout: Duration,
}

impl Default for OverlayDialer {
    fn default() -> Self {
        Self::new()
    }
}

impl OverlayDialer {
    /// Constructs an `OverlayDialer` with [`DEFAULT_WRITE_TIMEOUT`] and a 10 s connect timeout.
    #[must_use]
    pub fn new() -> Self {
        Self {
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Overrides the per-write backpressure timeout.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Overrides the TCP connect timeout.
    #[must_use]
    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }
}

impl OverlayDialer {
    /// Connects to the first reachable address of `addrs`, which the egress policy checked. The
    /// connect deadline is shared: each attempt gets an equal share of the time left.
    async fn connect_checked_list(&self, addrs: &[SocketAddr]) -> Result<TcpStream, RuntimeError> {
        let deadline = Instant::now() + self.connect_timeout;
        let mut last = RuntimeError::Timeout("overlay tcp connect timed out");
        for (i, addr) in addrs.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let share = remaining / u32::try_from(addrs.len() - i).unwrap_or(1);
            match timeout(share, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => last = err.into(),
                Err(_) => {}
            }
        }
        Err(last)
    }
}

#[async_trait]
impl PathDialer for OverlayDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Overlay
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        let target = endpoint.strip_prefix("overlay://").unwrap_or(endpoint);
        let addrs = resolve_checked_overlay_target(target).await?;
        let stream = self.connect_checked_list(&addrs).await?;
        let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
        let _ = stream.set_nodelay(true);
        Ok(Box::new(IoPathStream::new(
            ProviderId::Overlay,
            peer_ip,
            self.write_timeout,
            stream,
        )))
    }
}

#[cfg(unix)]
#[derive(Debug, Serialize, Deserialize)]
struct HelperControlMsg {
    op: Option<String>,
    target: Option<String>,
    peer_ip: Option<String>,
    ok: Option<bool>,
    error: Option<String>,
}

#[cfg(unix)]
async fn read_line_bounded(
    stream: &mut UnixStream,
    limit: Duration,
) -> Result<Vec<u8>, RuntimeError> {
    let deadline = Instant::now() + limit;
    let mut raw = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        if raw.len() >= MAX_HELPER_LINE_LEN {
            return Err(RuntimeError::Protocol(
                "overlay helper control line exceeded bound".to_owned(),
            ));
        }
        let n = timeout_at(deadline, stream.read(&mut byte))
            .await
            .map_err(|_| RuntimeError::Timeout("overlay helper handshake timed out"))??;
        if n == 0 {
            return Err(RuntimeError::Closed);
        }
        if byte[0] == b'\n' {
            return Ok(raw);
        }
        raw.push(byte[0]);
    }
}

#[cfg(unix)]
async fn accept_one_helper(
    mut stream: UnixStream,
    write_timeout: Duration,
) -> Option<Box<dyn PathStream>> {
    let line = read_line_bounded(&mut stream, HELPER_CONTROL_TIMEOUT)
        .await
        .ok()?;
    let ctrl = serde_json::from_slice::<HelperControlMsg>(&line).ok()?;
    if ctrl.op.as_deref() != Some("accept") {
        return None;
    }
    let peer_ip = ctrl
        .peer_ip
        .as_deref()
        .and_then(|s| s.parse::<IpAddr>().ok());
    let ack = b"{\"ok\":true}\n";
    timeout(write_timeout, stream.write_all(ack))
        .await
        .ok()?
        .ok()?;
    Some(Box::new(IoPathStream::new(
        ProviderId::Overlay,
        peer_ip,
        write_timeout,
        stream,
    )))
}

/// Scoped overlay listener receiving helper-bridged connections over a `0o600` Unix socket.
#[cfg(unix)]
pub struct OverlayHelperListener {
    socket_path: PathBuf,
    accepted_rx: mpsc::Receiver<Box<dyn PathStream>>,
    accept_task: JoinHandle<()>,
}

#[cfg(unix)]
impl OverlayHelperListener {
    /// Binds an IPC socket for inbound overlay helper streams inside a `0o700` parent directory.
    pub fn bind(socket_path: impl AsRef<Path>) -> Result<Self, RuntimeError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        let listener = super::bind_private_unix_listener(&socket_path, true)?;
        let write_timeout = DEFAULT_WRITE_TIMEOUT;
        let (accepted_tx, accepted_rx) = mpsc::channel(MAX_CONCURRENT_HELPER_ACCEPTS);
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HELPER_ACCEPTS));
        let accept_task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _addr)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let tx_c = accepted_tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(path_stream) =
                                accept_one_helper(stream, write_timeout).await
                            {
                                let _ = tx_c.send(path_stream).await;
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "overlay helper unix accept error");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        });
        Ok(Self {
            socket_path,
            accepted_rx,
            accept_task,
        })
    }

    /// Returns the filesystem Unix socket path bound for helper IPC.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

#[cfg(unix)]
impl Drop for OverlayHelperListener {
    fn drop(&mut self) {
        self.accept_task.abort();
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
#[async_trait]
impl PathListener for OverlayHelperListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.accepted_rx.recv().await.ok_or(RuntimeError::Closed)
    }

    fn local_endpoint(&self) -> String {
        format!("overlay-helper://{}", self.socket_path.to_string_lossy())
    }
}

/// Dialer connecting through a scoped overlay helper `0o600` Unix socket (zero localhost TCP ports).
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct OverlayHelperDialer {
    socket_path: PathBuf,
    write_timeout: Duration,
    connect_timeout: Duration,
}

#[cfg(unix)]
impl OverlayHelperDialer {
    /// Creates a dialer targeting the helper's Unix control/stream socket.
    #[must_use]
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Sets the shared budget (default 10 s), floored at 5 s and clamped to 300 s.
    #[must_use]
    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout.min(MAX_HELPER_DIAL_BUDGET);
        self
    }

    /// Asks the helper to dial one checked socket address literal.
    async fn dial_one(
        &self,
        addr: SocketAddr,
        budget: Duration,
    ) -> Result<Box<dyn PathStream>, RuntimeError> {
        let mut stream = UnixStream::connect(&self.socket_path).await?;
        let req = serde_json::json!({
            "op": "dial",
            "target": addr.to_string(),
        })
        .to_string();
        let line = format!("{req}\n");
        timeout(
            self.write_timeout.min(budget),
            stream.write_all(line.as_bytes()),
        )
        .await
        .map_err(|_| RuntimeError::Timeout("overlay helper dial write timed out"))??;

        let reply_bytes = read_line_bounded(&mut stream, budget).await?;
        let reply: HelperControlMsg = serde_json::from_slice(&reply_bytes).map_err(|err| {
            RuntimeError::Protocol(format!("invalid overlay helper reply: {err}"))
        })?;
        if reply.ok != Some(true) {
            return Err(RuntimeError::Protocol(
                reply
                    .error
                    .unwrap_or_else(|| "overlay helper rejected dial".to_owned()),
            ));
        }

        Ok(Box::new(IoPathStream::new(
            ProviderId::Overlay,
            Some(addr.ip()),
            self.write_timeout,
            stream,
        )))
    }
}

#[cfg(unix)]
#[async_trait]
impl PathDialer for OverlayHelperDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Overlay
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        let target = endpoint
            .strip_prefix("overlay-helper://")
            .or_else(|| endpoint.strip_prefix("overlay://"))
            .unwrap_or(endpoint);
        let addrs = resolve_checked_overlay_target(target).await?;
        let deadline = Instant::now() + HELPER_CONTROL_TIMEOUT.max(self.connect_timeout);
        let mut last = RuntimeError::Timeout("overlay helper dial timed out");
        for (i, addr) in addrs.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let share = remaining / u32::try_from(addrs.len() - i).unwrap_or(1);
            match timeout(share, self.dial_one(*addr, share)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => last = err,
                Err(_) => last = RuntimeError::Timeout("overlay helper dial timed out"),
            }
        }
        Err(last)
    }
}
