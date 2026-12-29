//! Direct WebTransport (HTTP/3 over QUIC) path provider (`wt://`).

mod places;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tendril_core::crypto::{b64url_decode_array, b64url_encode};
use tendril_core::pairing::is_valid_pairing_endpoint_hint;
use tendril_core::policy::ProviderId;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use wtransport::config::{DnsLookupFuture, DnsResolver, IpBindConfig};
use wtransport::endpoint::{IncomingSessionFuture, endpoint_side};
use wtransport::error::{ConnectingError, ConnectionError};
use wtransport::proto::error::ErrorCode;
use wtransport::quinn;
use wtransport::tls::Sha256Digest;
use wtransport::tls::self_signed::time::{Duration as TimeDuration, OffsetDateTime};
use wtransport::{
    ClientConfig, Connection, Endpoint, Identity, RecvStream, SendStream, ServerConfig, VarInt,
    config::QuicTransportConfig,
};

use self::places::{Place, Places};
use super::egress::{
    DestClass, EgressAddrPolicy, SkipReason, classify_destination, resolve_checked,
    scoped_addr_policy,
};
use super::ensure_rustls_ring_provider;
use crate::error::RuntimeError;
use crate::provider::{
    DEFAULT_WRITE_TIMEOUT, MAX_OUTER_FRAME_LEN, PathDialer, PathListener, PathReader, PathStream,
    PathWriter,
};
use crate::redact::{redact_text, redact_url_str};

const ACCEPT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_ACCEPTS: usize = 64;
const IDLE_TIMEOUT_MS: u32 = 30_000;
const IDLE_TIMEOUT: Duration = Duration::from_millis(IDLE_TIMEOUT_MS as u64);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const CLOSE_FINISH_TIMEOUT: Duration = Duration::from_millis(200);
/// Stream data a peer can have in flight on one connection before it is authenticated.
const PRE_AUTH_RECEIVE_WINDOW: u32 = 64 * 1024;
/// The HTTP/3 `CONNECT` request and the session's own stream.
const MAX_BIDI_STREAMS: u32 = 2;
/// HTTP/3 control and the two QPACK streams, plus room for the reserved stream types that a
/// browser may open.
const MAX_UNI_STREAMS: u32 = 5;
/// Datagrams are never read, but WebTransport requires that support for them is announced.
const DATAGRAM_RECEIVE_BUFFER: usize = u16::MAX as usize;

fn listener_transport(place: Arc<Place>) -> QuicTransportConfig {
    let mut transport = QuicTransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_BIDI_STREAMS.into())
        .max_concurrent_uni_streams(MAX_UNI_STREAMS.into())
        .receive_window(PRE_AUTH_RECEIVE_WINDOW.into())
        .datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE_BUFFER))
        .max_idle_timeout(Some(quinn::VarInt::from_u32(IDLE_TIMEOUT_MS).into()))
        .keep_alive_interval(Some(KEEP_ALIVE_INTERVAL))
        .congestion_controller_factory(place);
    transport
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedWtUrl {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) https_url: String,
    pub(crate) certhash: Option<[u8; 32]>,
}

pub(crate) fn parse_wt_url(raw: &str) -> Result<ParsedWtUrl, RuntimeError> {
    let invalid = || {
        RuntimeError::Protocol(format!(
            "invalid webtransport endpoint {}",
            redact_url_str(raw)
        ))
    };
    if !is_valid_pairing_endpoint_hint(raw) {
        return Err(invalid());
    }
    let rest = raw.strip_prefix("wt://").ok_or_else(invalid)?;
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(invalid());
    }
    let port_str = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let (inner, after) = bracket_rest.split_once(']').ok_or_else(invalid)?;
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err(invalid());
        }
        after.strip_prefix(':').ok_or_else(invalid)?
    } else {
        let (h, p) = authority.rsplit_once(':').ok_or_else(invalid)?;
        if h.is_empty() || h.contains(':') {
            return Err(invalid());
        }
        p
    };
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(invalid)?;

    let (base_rest, query_opt) = rest
        .split_once('?')
        .map_or((rest, None), |(b, q)| (b, Some(q)));
    let certhash = if let Some(query) = query_opt {
        let val = query.strip_prefix("certhash=").ok_or_else(invalid)?;
        if val.len() != 43
            || !val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(invalid());
        }
        Some(b64url_decode_array::<32>(val).map_err(|_| invalid())?)
    } else {
        None
    };

    let parsed = url::Url::parse(&format!("https://{base_rest}")).map_err(|_| invalid())?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(invalid());
    }

    let (host, authority_host) = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => {
            if classify_destination(IpAddr::V4(v4)) == DestClass::Blocked {
                return Err(RuntimeError::Egress {
                    reason: SkipReason::BlockedAddress,
                    detail: format!("wt host '{v4}' is not permitted"),
                });
            }
            let s = v4.to_string();
            (s.clone(), s)
        }
        Some(url::Host::Ipv6(v6)) => {
            if classify_destination(IpAddr::V6(v6)) == DestClass::Blocked {
                return Err(RuntimeError::Egress {
                    reason: SkipReason::BlockedAddress,
                    detail: format!("wt host '[{v6}]' is not permitted"),
                });
            }
            let s = v6.to_string();
            (s.clone(), format!("[{s}]"))
        }
        Some(url::Host::Domain(domain)) => {
            let trimmed = domain.trim_end_matches('.');
            if trimmed.is_empty() {
                return Err(invalid());
            }
            if trimmed.eq_ignore_ascii_case("metadata.google.internal") {
                return Err(RuntimeError::Egress {
                    reason: SkipReason::BlockedAddress,
                    detail: "cloud metadata hostname is not permitted".into(),
                });
            }
            (trimmed.to_owned(), trimmed.to_owned())
        }
        None => return Err(invalid()),
    };
    let path_suffix = if parsed.path() == "/" && !base_rest[authority.len()..].starts_with('/') {
        ""
    } else {
        parsed.path()
    };
    let https_url = format!("https://{authority_host}:{port}{path_suffix}");

    Ok(ParsedWtUrl {
        host,
        port,
        https_url,
        certhash,
    })
}

fn default_sans_for(addr: SocketAddr) -> Vec<String> {
    let mut sans = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |s: String| {
        if seen.insert(s.clone()) {
            sans.push(s);
        }
    };
    push("localhost".to_owned());
    push("127.0.0.1".to_owned());
    push("::1".to_owned());
    if !addr.ip().is_unspecified() {
        push(addr.ip().to_string());
    }
    sans
}

fn format_host_port(host: &str, port: u16) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

/// WebTransport (HTTP/3 over QUIC) listener implementing the `direct` path provider.
///
/// Not for public networks until `wtransport` has a release after 0.7.2 that ends a connection
/// whose session the listener has not accepted in time. Until then such a connection stays open
/// for as long as its client wants.
///
/// The listener keeps at most 256 connections whose peer is not authenticated, 48 of them from one
/// address (IPv6: one /64), and takes 64 of them through the handshake at a time; it refuses more.
/// Once half of one of these is taken it asks a client to prove its address first, with a QUIC
/// `Retry`, which costs that client one round trip. So a sender of forged source addresses cannot
/// take the other half. A stranger with 2 real addresses can hold every handshake, and one with 6
/// every place, and so keep every new WebTransport client out until it stops or the listener is
/// restarted.
/// Sessions that called [`PathStream::peer_authenticated`] do not count and go on, and other
/// listeners are not affected. Clients behind a proxy or NAT that hides their addresses share the
/// 48. [`WtDialer`] does not try again after a refusal, so the application has to.
pub struct WtListener {
    local_addr: SocketAddr,
    certhash: String,
    advertised_host: Option<String>,
    endpoint: quinn::Endpoint,
    accepted_rx: mpsc::Receiver<Box<dyn PathStream>>,
    accept_task: JoinHandle<()>,
    #[cfg(all(test, target_os = "linux"))]
    places: Arc<Places>,
}

impl WtListener {
    /// Binds a WebTransport listener at `addr` with a 10-day self-signed ECDSA P-256 certificate.
    pub async fn bind(addr: SocketAddr) -> Result<Self, RuntimeError> {
        Self::bind_with_san(addr, default_sans_for(addr)).await
    }

    /// Binds a WebTransport listener at `addr` with explicit certificate SANs.
    pub async fn bind_with_san(addr: SocketAddr, sans: Vec<String>) -> Result<Self, RuntimeError> {
        Self::bind_inner(addr, sans, ACCEPT_HANDSHAKE_TIMEOUT).await
    }

    async fn bind_inner(
        addr: SocketAddr,
        sans: Vec<String>,
        handshake_timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        super::egress::check_bind_addr(addr)?;
        ensure_rustls_ring_provider();
        let not_before = OffsetDateTime::now_utc() - TimeDuration::hours(1);
        let identity = Identity::self_signed_builder()
            .subject_alt_names(sans)
            .not_before(not_before)
            .validity_days(10)
            .build()
            .map_err(|err| RuntimeError::Protocol(format!("invalid webtransport SAN: {err}")))?;
        let cert_hash = identity
            .certificate_chain()
            .as_slice()
            .first()
            .map(wtransport::tls::Certificate::hash)
            .ok_or_else(|| RuntimeError::Protocol("missing self-signed certificate".into()))?;
        let certhash = b64url_encode(cert_hash.as_ref());

        let config = ServerConfig::builder()
            .with_bind_address(addr)
            .with_identity(identity)
            .build();
        let quic_config = config.quic_config().clone();

        // The library's own endpoint cannot give a connection a configuration of its own.
        let endpoint = quinn::Endpoint::new(
            config.quic_endpoint_config().clone(),
            Some(quic_config.clone()),
            std::net::UdpSocket::bind(addr)?,
            Arc::new(quinn::TokioRuntime),
        )?;
        let local_addr = endpoint.local_addr()?;

        let (accepted_tx, accepted_rx) = mpsc::channel::<Box<dyn PathStream>>(32);
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_ACCEPTS));
        let places = Arc::new(Places::default());
        #[cfg(all(test, target_os = "linux"))]
        let places_seen = Arc::clone(&places);
        let ep_loop = endpoint.clone();
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = ep_loop.accept().await {
                let ip = incoming.remote_address().ip();
                // A sender can put any address on a packet, so once half is taken the rest is
                // for those that answer. Places too: an attempt that fails at once frees its
                // slot, but not its place.
                if (sem.available_permits() <= MAX_CONCURRENT_ACCEPTS / 2 || places.half_taken(ip))
                    && !incoming.remote_address_validated()
                {
                    // Cannot fail while the address is not proven.
                    let _ = incoming.retry();
                    continue;
                }
                let place = places.take(ip);
                let permit = Arc::clone(&sem).try_acquire_owned();
                let (Some(place), Ok(permit)) = (place, permit) else {
                    incoming.refuse();
                    continue;
                };
                let mut quic_config = quic_config.clone();
                quic_config.transport_config(Arc::new(listener_transport(Arc::clone(&place))));
                let tx_c = accepted_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let handshake_and_enqueue = async {
                        let connecting = incoming.accept_with(Arc::new(quic_config)).ok()?;
                        let req = IncomingSessionFuture::with_quic_connecting(connecting)
                            .await
                            .ok()?;
                        // Dropping a `Connection` leaves it open while a stream header is
                        // half read, so from here on every way out closes it.
                        let conn = WtConnGuard(req.accept().await.ok()?);
                        let peer_ip = conn.0.remote_address().ip();
                        let (send, recv) = conn.0.accept_bi().await.ok()?;
                        let stream = WtPathStream::new(
                            conn,
                            send,
                            recv,
                            Some(peer_ip),
                            DEFAULT_WRITE_TIMEOUT,
                            Some(place),
                        );
                        let _ = tx_c.send(Box::new(stream)).await;
                        Some(())
                    };
                    let _ = timeout(handshake_timeout, handshake_and_enqueue).await;
                });
            }
        });

        Ok(Self {
            local_addr,
            certhash,
            advertised_host: None,
            endpoint,
            accepted_rx,
            accept_task,
            #[cfg(all(test, target_os = "linux"))]
            places: places_seen,
        })
    }

    /// Overrides the advertised host used by [`PathListener::local_endpoint`].
    #[must_use]
    pub fn with_advertised_host(mut self, host: impl Into<String>) -> Self {
        self.advertised_host = Some(host.into());
        self
    }

    /// Returns the local UDP socket address bound by this listener.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the 43-character base64url SHA-256 certificate hash for `?certhash=`.
    #[must_use]
    pub fn certhash(&self) -> &str {
        &self.certhash
    }

    /// Formats a `wt://` endpoint for a concrete host or IP using this listener's bound port and
    /// certificate hash.
    #[must_use]
    pub fn endpoint_for(&self, host: &str) -> String {
        format!(
            "wt://{}?certhash={}",
            format_host_port(host, self.local_addr.port()),
            self.certhash
        )
    }
}

impl Drop for WtListener {
    fn drop(&mut self) {
        self.accept_task.abort();
        self.endpoint
            .close(quinn::VarInt::from_u32(0), b"listener closed");
    }
}

#[async_trait]
impl PathListener for WtListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.accepted_rx.recv().await.ok_or(RuntimeError::Closed)
    }

    fn local_endpoint(&self) -> String {
        match &self.advertised_host {
            Some(host) => self.endpoint_for(host),
            None => format!("wt://{}?certhash={}", self.local_addr, self.certhash),
        }
    }
}

#[derive(Debug)]
struct PinnedDnsResolver(SocketAddr);

impl DnsResolver for PinnedDnsResolver {
    fn resolve(&self, _host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
        let addr = self.0;
        Box::pin(async move { Ok(Some(addr)) })
    }
}

/// Dialer opening WebTransport bidirectional streams (`wt://`).
///
/// A connection that ends with HTTP/3 code 261, 263 or 266 before its session is open is tried once
/// more, within the connect timeout.
#[derive(Debug, Clone)]
pub struct WtDialer {
    write_timeout: Duration,
    connect_timeout: Duration,
}

impl Default for WtDialer {
    fn default() -> Self {
        Self::new()
    }
}

impl WtDialer {
    /// Constructs a `WtDialer` with [`DEFAULT_WRITE_TIMEOUT`] and a 10 s connect timeout.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Overrides the per-write backpressure timeout.
    #[must_use]
    pub const fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Overrides the WebTransport connect timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    async fn dial_addr(
        &self,
        parsed: &ParsedWtUrl,
        addr: SocketAddr,
        endpoint_display: &str,
    ) -> Result<Box<dyn PathStream>, RuntimeError> {
        let bind_cfg = match addr {
            SocketAddr::V4(_) => IpBindConfig::InAddrAnyV4,
            SocketAddr::V6(_) => IpBindConfig::InAddrAnyV6,
        };
        let builder = ClientConfig::builder().with_bind_config(bind_cfg);
        let builder = match parsed.certhash {
            Some(digest) => builder.with_server_certificate_hashes([Sha256Digest::new(digest)]),
            None => builder.with_native_certs(),
        };
        let config = builder
            .max_idle_timeout(Some(IDLE_TIMEOUT))
            .map_err(|err| RuntimeError::Protocol(format!("invalid idle timeout: {err}")))?
            .keep_alive_interval(Some(KEEP_ALIVE_INTERVAL))
            .dns_resolver(PinnedDnsResolver(addr))
            .build();

        let mut client = DialEndpoint {
            endpoint: Endpoint::client(config)?,
            connected: false,
        };
        let connect_fut = async {
            let mut session = client.endpoint.connect(&parsed.https_url).await;
            // Once more, and only here: no session is open, so nothing of the caller was sent.
            if session.as_ref().is_err_and(is_split_frame_error) {
                tracing::debug!("webtransport settings were misread, trying again");
                session = client.endpoint.connect(&parsed.https_url).await;
            }
            let conn = session.map_err(|err| {
                RuntimeError::Protocol(format!(
                    "webtransport dial {endpoint_display} failed: {}",
                    redact_text(&err.to_string())
                ))
            })?;
            let (send, recv) = conn
                .open_bi()
                .await
                .map_err(|err| {
                    RuntimeError::Protocol(format!(
                        "webtransport open_bi failed: {}",
                        redact_text(&err.to_string())
                    ))
                })?
                .await
                .map_err(|err| {
                    RuntimeError::Protocol(format!(
                        "webtransport bi stream failed: {}",
                        redact_text(&err.to_string())
                    ))
                })?;
            let peer_ip = conn.remote_address().ip();
            Ok::<_, RuntimeError>(WtPathStream::new(
                WtConnGuard(conn),
                send,
                recv,
                Some(peer_ip),
                self.write_timeout,
                None,
            ))
        };

        let stream = timeout(self.connect_timeout, connect_fut)
            .await
            .map_err(|_| RuntimeError::Timeout("webtransport connect timed out"))??;
        client.connected = true;
        Ok(Box::new(stream))
    }
}

#[async_trait]
impl PathDialer for WtDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Direct
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        ensure_rustls_ring_provider();
        let parsed = parse_wt_url(endpoint)?;
        let policy = scoped_addr_policy().unwrap_or_else(|| Arc::new(EgressAddrPolicy::default()));
        let addrs = resolve_checked(&parsed.host, parsed.port, &*policy).await?;
        let display = redact_url_str(endpoint);

        let mut last_err = None;
        for addr in addrs {
            match self.dial_addr(&parsed, addr, &display).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            RuntimeError::Protocol("webtransport dial failed: no resolved address".into())
        }))
    }
}

/// How a connection ends when `wtransport` 0.7.2 misreads the settings of the other end.
///
/// It forgets the part of a frame it has read when something else arrives before the rest, and
/// takes the rest for new frames. Before the session is open only the `SETTINGS` frame is read like
/// that. The library writes its settings in random order, so the rest reads as a frame that is not
/// allowed (261), one that is too long (263) or one that has to come later (266). No order gives
/// another code, but some leave both ends waiting until a timeout. A new connection rarely repeats it.
const SPLIT_FRAME_ERRORS: [ErrorCode; 3] = [
    ErrorCode::FrameUnexpected,
    ErrorCode::ExcessiveLoad,
    ErrorCode::MissingSettings,
];

/// Whether either end closed the connection with one of [`SPLIT_FRAME_ERRORS`].
fn is_split_frame_error(err: &ConnectingError) -> bool {
    SPLIT_FRAME_ERRORS.iter().any(|expected| match err {
        ConnectingError::ConnectionError(ConnectionError::ApplicationClosed(close)) => {
            close.code() == expected.to_code()
        }
        // The library gives no other view of the code of its own end.
        ConnectingError::ConnectionError(ConnectionError::LocalH3Error(err)) => {
            err.to_string() == expected.to_string()
        }
        _ => false,
    })
}

struct WtConnGuard(Connection);

impl Drop for WtConnGuard {
    fn drop(&mut self) {
        self.0.close(VarInt::from_u32(0), b"");
    }
}

/// Until a dial succeeds, the library holds the only handle to its connection and dropping that
/// does not close it. Closing the endpoint does.
struct DialEndpoint {
    endpoint: Endpoint<endpoint_side::Client>,
    connected: bool,
}

impl Drop for DialEndpoint {
    fn drop(&mut self) {
        if !self.connected {
            self.endpoint.close(VarInt::from_u32(0), b"");
        }
    }
}

/// Bidirectional `PathStream` over a single WebTransport HTTP/3 stream.
pub struct WtPathStream {
    conn: Arc<WtConnGuard>,
    send: SendStream,
    recv: RecvStream,
    peer_ip: Option<IpAddr>,
    write_timeout: Duration,
    /// Taken on a listener until the peer is known.
    place: Option<Arc<Place>>,
}

impl WtPathStream {
    fn new(
        conn: WtConnGuard,
        send: SendStream,
        recv: RecvStream,
        peer_ip: Option<IpAddr>,
        write_timeout: Duration,
        place: Option<Arc<Place>>,
    ) -> Self {
        Self {
            conn: Arc::new(conn),
            send,
            recv,
            peer_ip,
            write_timeout,
            place,
        }
    }
}

async fn wt_send_chunk(
    send: &mut SendStream,
    write_timeout: Duration,
    bytes: &[u8],
) -> Result<(), RuntimeError> {
    if bytes.len() > MAX_OUTER_FRAME_LEN {
        return Err(RuntimeError::FrameTooLarge {
            size: bytes.len(),
            max: MAX_OUTER_FRAME_LEN,
        });
    }
    match timeout(write_timeout, send.write_all(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(RuntimeError::Protocol(redact_text(&err.to_string()))),
        Err(_) => Err(RuntimeError::Timeout("webtransport stream write timed out")),
    }
}

async fn wt_recv_chunk(recv: &mut RecvStream, buf: &mut [u8]) -> Result<usize, RuntimeError> {
    if buf.is_empty() {
        return Ok(0);
    }
    match recv.read(buf).await {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Ok(0),
        Err(err) => Err(RuntimeError::Protocol(redact_text(&err.to_string()))),
    }
}

async fn wt_close_stream(send: &mut SendStream, conn: &WtConnGuard) {
    let _ = timeout(CLOSE_FINISH_TIMEOUT, send.finish()).await;
    conn.0.close(VarInt::from_u32(0), b"");
}

struct WtReadHalf {
    recv: RecvStream,
    _conn: Arc<WtConnGuard>,
}

struct WtWriteHalf {
    send: SendStream,
    _conn: Arc<WtConnGuard>,
    write_timeout: Duration,
}

#[async_trait]
impl PathReader for WtReadHalf {
    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        wt_recv_chunk(&mut self.recv, buf).await
    }
}

#[async_trait]
impl PathWriter for WtWriteHalf {
    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        wt_send_chunk(&mut self.send, self.write_timeout, bytes).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        let _ = timeout(CLOSE_FINISH_TIMEOUT, self.send.finish()).await;
        Ok(())
    }

    fn set_write_timeout(&mut self, limit: Duration) {
        self.write_timeout = limit;
    }
}

#[async_trait]
impl PathStream for WtPathStream {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Direct
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.peer_ip
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        wt_send_chunk(&mut self.send, self.write_timeout, bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        wt_recv_chunk(&mut self.recv, buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        wt_close_stream(&mut self.send, &self.conn).await;
        Ok(())
    }

    async fn shutdown_write(&mut self) -> Result<(), RuntimeError> {
        let _ = timeout(CLOSE_FINISH_TIMEOUT, self.send.finish()).await;
        Ok(())
    }

    fn set_write_timeout(&mut self, limit: Duration) {
        self.write_timeout = limit;
    }

    fn peer_authenticated(&mut self) {
        // A dialed connection never had the small window, so there this changes nothing.
        self.conn
            .0
            .quic_connection()
            .set_receive_window(quinn::VarInt::MAX);
        if let Some(place) = self.place.take() {
            place.release();
        }
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        (
            Box::new(WtReadHalf {
                recv: self.recv,
                _conn: Arc::clone(&self.conn),
            }),
            Box::new(WtWriteHalf {
                send: self.send,
                _conn: self.conn,
                write_timeout: self.write_timeout,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::providers::egress::{AddrPolicy, HostResolver, with_addr_policy};

    #[derive(Debug)]
    struct CountingBlockAllPolicy {
        lookups: Arc<AtomicUsize>,
    }

    #[derive(Debug)]
    struct CountingResolver(Arc<AtomicUsize>);

    #[async_trait]
    impl HostResolver for CountingResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, RuntimeError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    impl AddrPolicy for CountingBlockAllPolicy {
        fn check(&self, ip: IpAddr) -> Result<(), SkipReason> {
            if classify_destination(ip) == DestClass::Blocked
                || classify_destination(ip) == DestClass::Loopback
            {
                Err(SkipReason::BlockedAddress)
            } else {
                Ok(())
            }
        }

        fn resolver(&self) -> &dyn HostResolver {
            Box::leak(Box::new(CountingResolver(Arc::clone(&self.lookups))))
        }
    }

    #[tokio::test]
    async fn wt_dialer_rejects_percent_encoded_and_integer_ssrf_without_dns() {
        let lookups = Arc::new(AtomicUsize::new(0));
        let policy: Arc<dyn AddrPolicy> = Arc::new(CountingBlockAllPolicy {
            lookups: Arc::clone(&lookups),
        });
        let dialer = WtDialer::new();

        // Percent-encoded host fails closed at URL validation without touching DNS.
        let pct_err = with_addr_policy(
            Arc::clone(&policy),
            dialer.dial("wt://%31%36%39.254.169.254:4433"),
        )
        .await
        .err()
        .expect("percent-encoded host must be rejected");
        assert!(matches!(pct_err, RuntimeError::Protocol(_)), "{pct_err}");
        assert_eq!(lookups.load(Ordering::SeqCst), 0);

        // Integer loopback obfuscation normalizes to 127.0.0.1 and fails policy without DNS.
        let int_err = with_addr_policy(Arc::clone(&policy), dialer.dial("wt://2130706433:4433"))
            .await
            .err()
            .expect("integer loopback host must fail policy");
        assert_eq!(int_err.skip_reason(), Some(SkipReason::BlockedAddress));
        assert_eq!(lookups.load(Ordering::SeqCst), 0);

        // Integer metadata IP fails closed without DNS even under default policy.
        let meta_err = dialer
            .dial("wt://2852039166:4433")
            .await
            .err()
            .expect("integer metadata IP must be rejected");
        assert!(matches!(meta_err, RuntimeError::Protocol(_)), "{meta_err}");
        assert_eq!(lookups.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn wt_write_half_close_preserves_peer_reads_until_fin() {
        let mut listener = WtListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind");
        let ep = listener.local_endpoint();
        let server_task = tokio::spawn(async move {
            let mut srv = listener.accept().await.expect("accept");
            let mut buf = [0u8; 64];
            let n = srv.recv_chunk(&mut buf).await.expect("recv ping");
            assert_eq!(&buf[..n], b"ping");
            let eof = srv.recv_chunk(&mut buf).await.expect("recv fin");
            assert_eq!(eof, 0);
            srv.send_chunk(b"pong-after-fin")
                .await
                .expect("send after peer half-close");
            srv.close().await.expect("close server");
        });

        let client = WtDialer::new().dial(&ep).await.expect("dial");
        let (mut reader, mut writer) = client.into_split();
        writer.send_chunk(b"ping").await.expect("send ping");
        writer.close().await.expect("close write half");

        let mut buf = [0u8; 64];
        let n = reader.recv_chunk(&mut buf).await.expect("recv pong");
        assert_eq!(&buf[..n], b"pong-after-fin");
        server_task.await.expect("server task");
    }
}

/// A connection is closed on the wire at every end, whatever the peer leaves half open.
#[cfg(test)]
mod close_tests {
    use super::*;

    /// A stream type or a frame type of which only the first byte is sent.
    const HALF: [u8; 1] = [0x40];
    const WAIT: Duration = Duration::from_secs(10);

    type Streams = Vec<(quinn::SendStream, Option<quinn::RecvStream>)>;

    async fn half_headers(conn: &quinn::Connection) -> Streams {
        let mut uni = conn.open_uni().await.expect("open uni");
        uni.write_all(&HALF).await.expect("half a stream type");
        let (mut bi, recv) = conn.open_bi().await.expect("open bi");
        bi.write_all(&HALF).await.expect("half a frame type");
        vec![(uni, None), (bi, Some(recv))]
    }

    fn localhost() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    async fn listener(handshake_timeout: Duration) -> WtListener {
        WtListener::bind_inner(
            localhost(),
            default_sans_for(localhost()),
            handshake_timeout,
        )
        .await
        .expect("bind")
    }

    fn client_config(certhash: &str) -> ClientConfig {
        let digest = b64url_decode_array::<32>(certhash).expect("certhash");
        ClientConfig::builder()
            .with_bind_config(IpBindConfig::InAddrAnyV4)
            .with_server_certificate_hashes([Sha256Digest::new(digest)])
            .keep_alive_interval(Some(KEEP_ALIVE_INTERVAL))
            .build()
    }

    fn raw_server_config() -> (quinn::ServerConfig, String) {
        let identity = Identity::self_signed(["127.0.0.1"]).expect("identity");
        let certhash = b64url_encode(identity.certificate_chain().as_slice()[0].hash().as_ref());
        let config = ServerConfig::builder()
            .with_bind_address(localhost())
            .with_identity(identity)
            .build();
        (config.quic_config().clone(), certhash)
    }

    /// A QUIC server with none of HTTP/3 behind it.
    fn raw_server() -> (quinn::Endpoint, String) {
        let (config, certhash) = raw_server_config();
        let server = quinn::Endpoint::server(config, localhost());
        (server.expect("server"), certhash)
    }

    /// Reads `types` bytes and the frame whose length follows them, however they arrive.
    async fn read_frame(recv: &mut quinn::RecvStream, types: usize) -> Vec<u8> {
        let mut bytes = vec![0; types + 1];
        let mut done = 0;
        for _ in 0..2 {
            let read = timeout(WAIT, recv.read_exact(&mut bytes[done..])).await;
            read.expect("frame in time").expect("frame");
            done = bytes.len();
            let length = usize::from(bytes[types]);
            assert!(length < 64, "the length takes more than one byte");
            bytes.resize(types + 1 + length, 0);
        }
        bytes
    }

    /// The `SETTINGS` and `CONNECT` bytes of the library's client, to send by hand.
    async fn client_bytes() -> (Vec<u8>, Vec<u8>) {
        let (server, certhash) = raw_server();
        let url = format!("https://{}", server.local_addr().expect("addr"));
        let client = Endpoint::client(client_config(&certhash)).expect("client");
        let dial = tokio::spawn(async move {
            let _ = client.connect(&url).await;
        });
        let conn = server
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("quic");
        let mut control = conn.accept_uni().await.expect("control");
        // The type of the stream and of the frame.
        let settings = read_frame(&mut control, 2).await;
        // The client only asks once it has the server's settings, which are the same.
        let mut own = conn.open_uni().await.expect("open uni");
        own.write_all(&settings).await.expect("settings");
        let (_send, mut recv) = conn.accept_bi().await.expect("connect stream");
        let request = read_frame(&mut recv, 1).await;
        dial.abort();
        (settings, request)
    }

    async fn closed(count: impl Fn() -> usize) -> bool {
        timeout(WAIT, async {
            while count() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn a_listener_closes_a_connection_that_opens_no_session_stream() {
        ensure_rustls_ring_provider();
        let (settings, request) = client_bytes().await;
        let listener = listener(Duration::from_secs(3)).await;

        // The library's own client would close by itself, so this one is driven by hand.
        let mut endpoint = quinn::Endpoint::client(localhost()).expect("client");
        endpoint
            .set_default_client_config(client_config(listener.certhash()).quic_config().clone());
        let conn = endpoint
            .connect(listener.local_addr(), "127.0.0.1")
            .expect("connect")
            .await
            .expect("quic");
        let mut control = conn.open_uni().await.expect("control");
        control.write_all(&settings).await.expect("settings");
        let (mut send, mut recv) = conn.open_bi().await.expect("connect stream");
        send.write_all(&request).await.expect("request");
        recv.read_chunk(1024, true)
            .await
            .expect("read")
            .expect("response");
        let _streams = half_headers(&conn).await;
        assert_eq!(listener.endpoint.open_connections(), 1);

        assert!(
            closed(|| listener.endpoint.open_connections()).await,
            "the listener kept the connection"
        );
    }

    #[tokio::test]
    async fn a_failed_dial_closes_its_connection() {
        ensure_rustls_ring_provider();
        let (server, certhash) = raw_server();
        let url = format!(
            "wt://{}?certhash={certhash}",
            server.local_addr().expect("addr")
        );
        let dial = tokio::spawn(async move {
            WtDialer::new()
                .with_connect_timeout(Duration::from_secs(2))
                .dial(&url)
                .await
                .map(|_| ())
        });
        let conn = server
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("quic");
        let _streams = half_headers(&conn).await;
        dial.await.expect("join").expect_err("nothing answers");

        assert!(
            closed(|| server.open_connections()).await,
            "the dialer kept the connection"
        );
    }

    #[tokio::test]
    async fn a_dropped_session_closes_its_connection() {
        let mut listener = WtListener::bind(localhost()).await.expect("bind");
        let endpoint = Endpoint::client(client_config(listener.certhash())).expect("client");
        let url = format!("https://{}", listener.local_addr());
        let conn = endpoint.connect(&url).await.expect("connect");
        let (_first, _recv) = conn.open_bi().await.expect("open").await.expect("stream");
        let stream = listener.accept().await.expect("accept");
        // The session stream takes the last bidirectional one.
        let mut uni = conn.quic_connection().open_uni().await.expect("open uni");
        uni.write_all(&HALF).await.expect("half a stream type");
        tokio::time::sleep(Duration::from_millis(100)).await;

        drop(stream);

        assert!(
            closed(|| listener.endpoint.open_connections()).await,
            "the listener kept the connection"
        );
    }

    /// Loopback has other addresses to connect from on Linux only.
    #[cfg(target_os = "linux")]
    mod places;
    mod redial;
}
