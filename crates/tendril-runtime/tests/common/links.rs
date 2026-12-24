//! Paired Wire v1 and v2 sessions over a direct TCP link, with a stream wrapper that can gate,
//! hang or fail the client's writes.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::grants::{Grant, GrantUnsigned, sign_grant};
use tendril_core::identity::EndpointIdentity;
use tendril_core::policy::ProviderId;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_runtime::{
    ConcurrentSession, ConcurrentV2Session, DirectDialer, DirectListener, PathDialer, PathListener,
    PathReader, PathStream, PathWriter, RouteSetSink, RuntimeError, SessionDriver, SessionEvent,
    V2ResponderState, V2SessionDriver,
};
use tokio::sync::watch;
use tokio::time::timeout;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn identities() -> (EndpointIdentity, EndpointIdentity) {
    let host = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x61; 32]),
        SigningKeypair::from_seed([0x62; 32]),
    )
    .with_host_id("host-write-limits");
    let cli = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([0x71; 32]),
        SigningKeypair::from_seed([0x72; 32]),
    );
    (host, cli)
}

fn rosters(
    host: &EndpointIdentity,
    cli: &EndpointIdentity,
    secrets: Option<&V2PeerSecrets>,
) -> (Roster, Roster) {
    let mut host_roster = Roster::new();
    host_roster
        .record_pending_pair(
            *cli.static_key().public_bytes(),
            None,
            "Cli".to_owned(),
            "cli".to_owned(),
            "1234".to_owned(),
        )
        .unwrap();
    host_roster
        .confirm_peer(&cli.device_id(), Some("1234"))
        .unwrap();
    let mut cli_roster = Roster::new();
    cli_roster
        .insert_pinned_host(
            host.host_id().to_owned(),
            "Host".to_owned(),
            *host.static_key().public_bytes(),
            Some(host.signing_key().public_key().clone()),
            host.rotation_seq(),
            vec![],
        )
        .unwrap();
    if let Some(secrets) = secrets {
        host_roster
            .upgrade_peer_to_v2(&cli.device_id(), secrets.clone())
            .unwrap();
        cli_roster
            .upgrade_peer_to_v2(host.host_id(), secrets.clone())
            .unwrap();
    }
    (host_roster, cli_roster)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    V1,
    V2,
}

/// An established concurrent session of either wire version.
pub enum Session {
    V1(Arc<ConcurrentSession>),
    V2(Arc<ConcurrentV2Session>),
}

impl Session {
    pub fn route_sink(&self) -> Arc<dyn RouteSetSink> {
        match self {
            Self::V1(s) => Arc::clone(s) as Arc<dyn RouteSetSink>,
            Self::V2(s) => Arc::clone(s) as Arc<dyn RouteSetSink>,
        }
    }

    pub fn shutdown(&self) {
        match self {
            Self::V1(s) => s.shutdown(),
            Self::V2(s) => s.shutdown(),
        }
    }

    pub async fn send_close(&self, code: u16, reason: &str) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_close(code, reason).await,
            Self::V2(s) => s.send_close(code, reason).await,
        }
    }

    pub async fn send(&self, payload: &[u8]) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_data(payload).await,
            Self::V2(s) => s.send_data(payload).await,
        }
    }

    pub async fn tick_group_v2(&self) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.tick_group_v2().await,
            Self::V2(s) => s.tick_group_v2().await,
        }
    }

    pub async fn tick(&self, now_unix: u64, roster: &Mutex<Roster>) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.tick_locked(now_unix, roster).await,
            Self::V2(s) => s.tick_locked(now_unix, roster).await,
        }
    }

    pub async fn next(&self, roster: &Mutex<Roster>) -> Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::V1(s) => s.next_event_locked_now(roster).await,
            Self::V2(s) => s.next_event_locked_now(roster).await,
        }
    }

    /// Reads application data until `total` bytes have arrived.
    pub async fn receive(&self, roster: &Mutex<Roster>, total: usize) {
        let mut got = 0;
        while got < total {
            match self.next(roster).await {
                Ok(Some(SessionEvent::AppData(data))) => got += data.len(),
                Ok(Some(_)) => {}
                other => panic!("session ended after {got} of {total} bytes: {other:?}"),
            }
        }
    }
}

pub struct Peer {
    pub session: Arc<Session>,
    pub roster: Mutex<Roster>,
}

impl Peer {
    fn new(session: Session, roster: Roster) -> Self {
        Self {
            session: Arc::new(session),
            roster: Mutex::new(roster),
        }
    }
}

/// What the client's writes do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writes {
    Pass,
    /// Fail without sending, like a write into a closed pipe.
    Fail,
    /// Send half of the bytes, then fail.
    FailHalf,
    /// Send half of the bytes, then never finish.
    HangHalf,
    /// Wait until the gate changes.
    Hold,
}

/// Controls how the client's writes behave.
#[derive(Clone)]
pub struct Gate {
    mode: Arc<watch::Sender<Writes>>,
    /// Whether a write waits at the gate.
    holding: Arc<watch::Sender<bool>>,
}

impl Default for Gate {
    fn default() -> Self {
        Self {
            mode: Arc::new(watch::channel(Writes::Pass).0),
            holding: Arc::new(watch::channel(false).0),
        }
    }
}

impl Gate {
    pub fn set(&self, writes: Writes) {
        self.holding.send_replace(false);
        self.mode.send_replace(writes);
    }

    /// Returns once a write has started and waits at the gate.
    pub async fn held(&self) {
        let mut holding = self.holding.subscribe();
        timeout(
            Duration::from_secs(10),
            holding.wait_for(|holding| *holding),
        )
        .await
        .expect("a write reaches the gate")
        .expect("the gate holds the sender");
    }

    async fn writes(&self) -> Writes {
        let mut changed = self.mode.subscribe();
        if *changed.borrow() == Writes::Hold {
            self.holding.send_replace(true);
        }
        *changed
            .wait_for(|writes| *writes != Writes::Hold)
            .await
            .expect("the gate holds the sender")
    }
}

struct GatedStream {
    inner: Box<dyn PathStream>,
    gate: Gate,
}

struct GatedWriter {
    inner: Box<dyn PathWriter>,
    gate: Gate,
}

macro_rules! gated_send {
    ($self:ident, $bytes:ident) => {
        match $self.gate.writes().await {
            Writes::Fail => Err(RuntimeError::Timeout("broken pipe")),
            Writes::FailHalf => {
                $self.inner.send_chunk(&$bytes[..$bytes.len() / 2]).await?;
                Err(RuntimeError::Timeout("partial write"))
            }
            Writes::HangHalf => {
                $self.inner.send_chunk(&$bytes[..$bytes.len() / 2]).await?;
                std::future::pending().await
            }
            Writes::Pass | Writes::Hold => $self.inner.send_chunk($bytes).await,
        }
    };
}

#[async_trait]
impl PathWriter for GatedWriter {
    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        gated_send!(self, bytes)
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }
}

#[async_trait]
impl PathStream for GatedStream {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        gated_send!(self, bytes)
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.inner.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        let (reader, writer) = self.inner.into_split();
        (
            reader,
            Box::new(GatedWriter {
                inner: writer,
                gate: self.gate,
            }),
        )
    }
}

/// Establishes a session over TCP. `route` maps the host's listen address to the address the
/// client dials, so a proxy can sit in between. Returns the host and the client.
pub async fn connect(
    wire: Wire,
    gate: Option<&Gate>,
    route: impl FnOnce(SocketAddr) -> SocketAddr,
) -> (Peer, Peer) {
    let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let listen: SocketAddr = listener.local_endpoint().parse().unwrap();
    let dial = route(listen);
    let raw = DirectDialer::new().dial(&dial.to_string()).await.unwrap();
    let stream: Box<dyn PathStream> = match gate {
        Some(gate) => Box::new(GatedStream {
            inner: raw,
            gate: gate.clone(),
        }),
        None => raw,
    };
    establish(wire, listener, stream).await
}

/// A grant from the host to the client that runs out at [`AFTER_THE_GRANT`].
pub fn grant() -> Grant {
    let (host, cli) = identities();
    sign_grant(
        GrantUnsigned {
            v: 1,
            issuer: host.host_id().to_owned(),
            subject: cli.device_id(),
            caps: vec!["files.read".to_owned()],
            not_before: "2026-01-01T00:00:00Z".to_owned(),
            not_after: "2030-01-01T00:00:00Z".to_owned(),
            nonce: b64url_encode(&[0x44; 16]),
            delegated_from: vec![],
            uses: None,
            machine: None,
        },
        host.signing_key(),
    )
    .unwrap()
}

/// 2031-01-01, past the end of [`grant`].
pub const AFTER_THE_GRANT: u64 = 1_924_992_000;

/// [`connect`] with `gate` on the host's writes and the client presenting `grant`.
pub async fn connect_gated_host(wire: Wire, gate: &Gate, grant: Option<&Grant>) -> (Peer, Peer) {
    let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let stream = DirectDialer::new()
        .dial(&listener.local_endpoint())
        .await
        .unwrap();
    establish_with(wire, listener, stream, Some(gate.clone()), grant).await
}

/// Establishes a session from the dialed `stream` to whatever `listener` accepts.
pub async fn establish(
    wire: Wire,
    listener: impl PathListener + 'static,
    stream: Box<dyn PathStream>,
) -> (Peer, Peer) {
    establish_with(wire, listener, stream, None, None).await
}

async fn establish_with(
    wire: Wire,
    listener: impl PathListener + 'static,
    stream: Box<dyn PathStream>,
    host_gate: Option<Gate>,
    grant: Option<&Grant>,
) -> (Peer, Peer) {
    let (host, driver, roster) = handshake(wire, listener, stream, host_gate, grant).await;
    (host, Peer::new(driver.into_session(), roster))
}

/// A client session that has not been split.
pub enum Driver {
    V1(Box<SessionDriver>),
    V2(Box<V2SessionDriver>),
}

impl Driver {
    pub fn into_session(self) -> Session {
        match self {
            Self::V1(d) => Session::V1(Arc::new(d.into_concurrent())),
            Self::V2(d) => Session::V2(Arc::new(d.into_concurrent())),
        }
    }

    pub fn set_write_timeout(&mut self, limit: Duration) {
        match self {
            Self::V1(d) => d.set_write_timeout(limit),
            Self::V2(d) => d.set_write_timeout(limit),
        }
    }

    pub async fn send_close(&mut self, code: u16, reason: &str) -> Result<(), RuntimeError> {
        match self {
            Self::V1(d) => d.send_close(code, reason).await,
            Self::V2(d) => d.send_close(code, reason).await,
        }
    }

    pub async fn send(&mut self, payload: &[u8]) -> Result<(), RuntimeError> {
        match self {
            Self::V1(d) => d.send_data(payload).await,
            Self::V2(d) => d.send_data(payload).await,
        }
    }

    pub async fn next(
        &mut self,
        roster: &mut Roster,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::V1(d) => d.next_event_now(roster).await,
            Self::V2(d) => d.next_event_now(roster).await,
        }
    }
}

/// [`connect`] with a gated client that keeps its driver. Returns the host, the client and the
/// client's roster.
pub async fn connect_sequential(wire: Wire, gate: &Gate) -> (Peer, Driver, Roster) {
    let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let inner = DirectDialer::new()
        .dial(&listener.local_endpoint())
        .await
        .unwrap();
    let stream = Box::new(GatedStream {
        inner,
        gate: gate.clone(),
    });
    handshake(wire, listener, stream, None, None).await
}

async fn handshake(
    wire: Wire,
    mut listener: impl PathListener + 'static,
    stream: Box<dyn PathStream>,
    host_gate: Option<Gate>,
    grant: Option<&Grant>,
) -> (Peer, Driver, Roster) {
    let (host_id, cli_id) = identities();
    let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
    let (host_roster, mut cli_roster) =
        rosters(&host_id, &cli_id, (wire == Wire::V2).then_some(&secrets));

    let host = tokio::spawn(async move {
        let state = V2ResponderState::new();
        // A foreign loopback connection fails the handshake; wait for the client's.
        loop {
            let mut stream = listener.accept().await.unwrap();
            if let Some(gate) = &host_gate {
                stream = Box::new(GatedStream {
                    inner: stream,
                    gate: gate.clone(),
                });
            }
            let mut roster = host_roster.clone();
            let session = match wire {
                Wire::V1 => SessionDriver::accept(stream, &host_id, &mut roster, now(), None)
                    .await
                    .map(|d| Session::V1(Arc::new(d.into_concurrent()))),
                Wire::V2 => {
                    V2SessionDriver::accept(stream, &host_id, &mut roster, now(), &state, None)
                        .await
                        .map(|d| Session::V2(Arc::new(d.into_concurrent())))
                }
            };
            if let Ok(session) = session {
                return Peer::new(session, roster);
            }
        }
    });

    let host_id = identities().0.host_id().to_owned();
    let driver = match wire {
        Wire::V1 => Driver::V1(Box::new(
            SessionDriver::connect(
                stream,
                &cli_id,
                &host_id,
                grant.cloned(),
                &mut cli_roster,
                now(),
            )
            .await
            .unwrap(),
        )),
        Wire::V2 => Driver::V2(Box::new(
            V2SessionDriver::connect(
                stream,
                &cli_id,
                &host_id,
                grant.cloned(),
                &mut cli_roster,
                now(),
            )
            .await
            .unwrap(),
        )),
    };
    (host.await.unwrap(), driver, cli_roster)
}
