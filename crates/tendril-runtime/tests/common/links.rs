//! Paired Wire v1 and v2 sessions over a direct TCP link, with a stream wrapper that can gate,
//! hang or fail the client's writes.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::grants::{
    Grant, GrantUnsigned, RevocationList, RevocationListUnsigned, sign_crl, sign_grant,
};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::RoutePolicy;
use tendril_core::policy::ProviderId;
use tendril_core::roster::{Roster, V2PeerSecrets};
#[cfg(feature = "webrtc")]
use tendril_core::{UPGRADE_CAP_WEBRTC_V1, wire::PathUpgradeMsg};
use tendril_runtime::{
    ConcurrentSession, ConcurrentV2Session, DirectDialer, DirectListener, PathDialer, PathListener,
    PathReader, PathStream, PathWriter, PrefixedPathStream, RosterAccess, RouteSetSink,
    RuntimeError, SessionDriver, SessionEvent, StateStore, V2ResponderState, V2SessionDriver,
    peek_exact,
};
use tokio::sync::{Mutex as AsyncMutex, watch};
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

/// The host's and the client's rosters of a paired client.
pub fn rosters(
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
    pub fn is_stream(&self) -> bool {
        match self {
            Self::V1(s) => s.is_stream(),
            Self::V2(s) => s.is_stream(),
        }
    }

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

    pub fn set_write_timeout(&self, limit: Duration) {
        match self {
            Self::V1(s) => s.set_write_timeout(limit),
            Self::V2(s) => s.set_write_timeout(limit),
        }
    }

    pub async fn ping(&self, cookie: u64) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_ping(cookie).await,
            Self::V2(s) => s.send_ping(cookie).await,
        }
    }

    pub async fn rekey(&self) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_rekey().await,
            Self::V2(s) => s.send_rekey().await,
        }
    }

    pub async fn revoke(&self, crl: &RevocationList) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_revocation(crl).await,
            Self::V2(s) => s.send_revocation(crl).await,
        }
    }

    pub async fn grant(
        &self,
        access: &RosterAccess,
        identity: &EndpointIdentity,
        caps: &[&str],
        ttl_secs: u64,
    ) -> Result<Grant, RuntimeError> {
        let caps = caps.iter().map(|cap| (*cap).to_owned()).collect();
        match self {
            Self::V1(s) => s.grant(access, identity, caps, ttl_secs).await,
            Self::V2(s) => s.grant(access, identity, caps, ttl_secs).await,
        }
    }

    pub async fn deliver_grant(
        &self,
        grant: &Grant,
        roster: &Mutex<Roster>,
    ) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.deliver_grant(grant, roster).await,
            Self::V2(s) => s.deliver_grant(grant, roster).await,
        }
    }

    /// Sends `grant` without making it this session's own.
    pub async fn send_grant(&self, grant: &Grant) -> Result<(), RuntimeError> {
        match self {
            Self::V1(s) => s.send_grant(grant).await,
            Self::V2(s) => s.send_grant(grant).await,
        }
    }

    pub fn authorizes(&self, cap: &str, roster: &Mutex<Roster>) -> bool {
        self.authorizes_at(now(), cap, roster)
    }

    pub fn authorizes_at(&self, now_unix: u64, cap: &str, roster: &Mutex<Roster>) -> bool {
        let (verdict, _) = match self {
            Self::V1(s) => s.authorize_locked(cap, now_unix, roster),
            Self::V2(s) => s.authorize_locked(cap, now_unix, roster),
        };
        verdict.is_ok()
    }

    #[cfg(feature = "webrtc")]
    pub async fn offer(&self, upgrade_id: u64, sdp: &str) -> Result<(), RuntimeError> {
        let msg = PathUpgradeMsg::Offer {
            upgrade_id,
            protocol: UPGRADE_CAP_WEBRTC_V1.to_owned(),
            sdp: sdp.to_owned(),
        };
        match self {
            Self::V1(s) => s.send_path_upgrade(&msg).await,
            Self::V2(s) => s.send_path_upgrade(&msg).await,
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

    pub fn follow_roster(&self, access: &RosterAccess) {
        match self {
            Self::V1(s) => s.follow_roster(access),
            Self::V2(s) => s.follow_roster(access),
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
    pub fn new(session: Session, roster: Roster) -> Self {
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
    /// Take 5 ms each.
    Slow,
    Panic,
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
            Writes::Slow => {
                tokio::time::sleep(Duration::from_millis(5)).await;
                $self.inner.send_chunk($bytes).await
            }
            Writes::Panic => panic!("the writer panics as the test asks"),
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

/// A list from the host that revokes `devices`.
pub fn revocation(seq: u64, devices: &[&str]) -> RevocationList {
    let (host, _) = identities();
    sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: host.host_id().to_owned(),
            seq,
            revoked_devices: devices.iter().map(|id| (*id).to_owned()).collect(),
            revoked_nonces: vec![],
            ts: "2026-11-20T00:00:00Z".to_owned(),
        },
        host.signing_key(),
    )
    .unwrap()
}

/// [`connect`] with a client that stores the lists it receives in `store`: a Wire v1 client
/// through its route ingest, a Wire v2 client through its own store.
pub async fn connect_storing(wire: Wire, store: &Arc<StateStore>) -> (Peer, Peer) {
    let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
    let (host_id, cli_id) = identities();
    let (host_roster, cli_roster) =
        rosters(&host_id, &cli_id, (wire == Wire::V2).then_some(&secrets));
    store
        .update_roster(|roster| {
            *roster = cli_roster.clone();
            Ok(())
        })
        .unwrap();
    let (listener, stream) = direct_pair().await;
    let host = accept(wire, listener, host_roster, HostSide::default());
    let driver = match wire {
        Wire::V1 => dial(wire, stream, None, &mut cli_roster.clone()).await,
        Wire::V2 => Driver::V2(Box::new(
            V2SessionDriver::connect_with_store(
                stream,
                &cli_id,
                host_id.host_id(),
                None,
                store,
                &AsyncMutex::new(()),
                now(),
            )
            .await
            .unwrap(),
        )),
    };
    let session = driver.into_session();
    if let Session::V1(session) = &session {
        let access = RosterAccess::from_store(Arc::clone(store)).unwrap();
        session.set_route_ingest(access, RoutePolicy::AllSigned);
    }
    (host.await.unwrap(), Peer::new(session, cli_roster))
}

/// A link that negotiated in-band WebRTC upgrades, with `gate` on the host's writes. The host
/// answers offers through `handle`.
#[cfg(feature = "webrtc")]
pub async fn connect_upgradable(
    wire: Wire,
    gate: &Gate,
    handle: tendril_runtime::WebRtcUpgradeHandle,
) -> (Peer, Peer) {
    let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
    let (host_id, cli_id) = identities();
    let (host_roster, mut cli_roster) =
        rosters(&host_id, &cli_id, (wire == Wire::V2).then_some(&secrets));
    let caps = vec![UPGRADE_CAP_WEBRTC_V1.to_owned()];
    let (listener, stream) = direct_pair().await;
    let host = accept(
        wire,
        listener,
        host_roster,
        HostSide {
            gate: Some(gate.clone()),
            webrtc: Some(handle),
        },
    );
    let session = match wire {
        Wire::V1 => Session::V1(Arc::new(
            SessionDriver::connect_with_upgrade_caps(
                stream,
                &cli_id,
                host_id.host_id(),
                None,
                &mut cli_roster,
                now(),
                caps,
            )
            .await
            .unwrap()
            .into_concurrent(),
        )),
        Wire::V2 => Session::V2(Arc::new(
            V2SessionDriver::connect_with_upgrade_caps(
                stream,
                &cli_id,
                host_id.host_id(),
                None,
                &mut cli_roster,
                now(),
                caps,
            )
            .await
            .unwrap()
            .into_concurrent(),
        )),
    };
    (host.await.unwrap(), Peer::new(session, cli_roster))
}

/// A session that has not been split.
pub enum Driver {
    V1(Box<SessionDriver>),
    V2(Box<V2SessionDriver>),
}

impl Driver {
    pub fn is_stream(&self) -> bool {
        match self {
            Self::V1(d) => d.is_stream(),
            Self::V2(d) => d.is_stream(),
        }
    }

    pub fn into_session(self) -> Session {
        match self {
            Self::V1(d) => Session::V1(Arc::new(d.into_concurrent())),
            Self::V2(d) => Session::V2(Arc::new(d.into_concurrent())),
        }
    }

    #[must_use]
    pub fn with_idle_timeout(self, limit: Duration) -> Self {
        match self {
            Self::V1(d) => Self::V1(Box::new(d.with_idle_timeout(Some(limit)))),
            Self::V2(d) => Self::V2(Box::new(d.with_idle_timeout(Some(limit)))),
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

    pub async fn ping(&mut self, cookie: u64) -> Result<(), RuntimeError> {
        match self {
            Self::V1(d) => d.send_ping(cookie).await,
            Self::V2(d) => d.send_ping(cookie).await,
        }
    }

    pub async fn tick(&mut self, now_unix: u64, roster: &Roster) -> Result<(), RuntimeError> {
        match self {
            Self::V1(d) => d.tick(now_unix, roster).await,
            Self::V2(d) => d.tick(now_unix, roster).await,
        }
    }

    pub async fn send(&mut self, payload: &[u8]) -> Result<(), RuntimeError> {
        match self {
            Self::V1(d) => d.send_data(payload).await,
            Self::V2(d) => d.send_data(payload).await,
        }
    }

    pub fn set_route_ingest(&mut self, access: &RosterAccess) {
        let policy = RoutePolicy::AllSigned;
        match self {
            Self::V1(d) => d.set_route_ingest(access.clone(), policy),
            Self::V2(d) => d.set_route_ingest(access.clone(), policy),
        }
    }

    pub async fn next_locked(
        &mut self,
        roster: &Mutex<Roster>,
    ) -> Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::V1(d) => d.next_event_locked_now(roster).await,
            Self::V2(d) => d.next_event_locked_now(roster).await,
        }
    }

    pub fn active_grant(&self) -> Option<&Grant> {
        match self {
            Self::V1(d) => d.active_grant(),
            Self::V2(d) => d.active_grant(),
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

pub async fn direct_pair() -> (DirectListener, Box<dyn PathStream>) {
    let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let stream = DirectDialer::new()
        .dial(&listener.local_endpoint())
        .await
        .unwrap();
    (listener, stream)
}

async fn handshake(
    wire: Wire,
    listener: impl PathListener + 'static,
    stream: Box<dyn PathStream>,
    host_gate: Option<Gate>,
    grant: Option<&Grant>,
) -> (Peer, Driver, Roster) {
    let (host_id, cli_id) = identities();
    let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
    let (host_roster, mut cli_roster) =
        rosters(&host_id, &cli_id, (wire == Wire::V2).then_some(&secrets));
    let host = accept(
        wire,
        listener,
        host_roster,
        HostSide {
            gate: host_gate,
            #[cfg(feature = "webrtc")]
            webrtc: None,
        },
    );
    let driver = dial(wire, stream, grant, &mut cli_roster).await;
    (host.await.unwrap(), driver, cli_roster)
}

#[derive(Clone, Default)]
struct HostSide {
    gate: Option<Gate>,
    #[cfg(feature = "webrtc")]
    webrtc: Option<tendril_runtime::WebRtcUpgradeHandle>,
}

impl HostSide {
    #[cfg(feature = "webrtc")]
    fn upgrades(&self) -> (Vec<String>, V2ResponderState) {
        let config = tendril_runtime::V2ResponderConfig {
            webrtc_upgrade_handle: self.webrtc.clone(),
            ..Default::default()
        };
        let caps = self.webrtc.iter().map(|_| UPGRADE_CAP_WEBRTC_V1.to_owned());
        (caps.collect(), V2ResponderState::with_config(config))
    }

    #[cfg(not(feature = "webrtc"))]
    fn upgrades(&self) -> (Vec<String>, V2ResponderState) {
        (Vec::new(), V2ResponderState::new())
    }
}

fn accept(
    wire: Wire,
    mut listener: impl PathListener + 'static,
    host_roster: Roster,
    side: HostSide,
) -> tokio::task::JoinHandle<Peer> {
    let host_id = identities().0;
    tokio::spawn(async move {
        let (caps, state) = side.upgrades();
        // A foreign loopback connection fails the handshake; wait for the client's.
        loop {
            let mut stream = listener.accept().await.unwrap();
            if let Some(gate) = &side.gate {
                stream = Box::new(GatedStream {
                    inner: stream,
                    gate: gate.clone(),
                });
            }
            let mut roster = host_roster.clone();
            let session = match wire {
                Wire::V1 => SessionDriver::accept_with_upgrade_caps(
                    stream,
                    &host_id,
                    &mut roster,
                    now(),
                    None,
                    None,
                    tendril_runtime::DEFAULT_PRE_AUTH_TIMEOUT,
                    caps.clone(),
                )
                .await
                .map(|d| Session::V1(Arc::new(d.into_concurrent()))),
                Wire::V2 => {
                    V2SessionDriver::accept(stream, &host_id, &mut roster, now(), &state, None)
                        .await
                        .map(|d| Session::V2(Arc::new(d.into_concurrent())))
                }
            };
            if let Ok(session) = session {
                #[cfg(feature = "webrtc")]
                if let Session::V1(session) = &session {
                    session.set_webrtc_upgrade_handle(side.webrtc.clone());
                }
                return Peer::new(session, roster);
            }
        }
    })
}

async fn dial(
    wire: Wire,
    stream: Box<dyn PathStream>,
    grant: Option<&Grant>,
    roster: &mut Roster,
) -> Driver {
    let (host_id, cli_id) = identities();
    let host_id = host_id.host_id();
    let grant = grant.cloned();
    match wire {
        Wire::V1 => Driver::V1(Box::new(
            SessionDriver::connect(stream, &cli_id, host_id, grant, roster, now())
                .await
                .unwrap(),
        )),
        Wire::V2 => Driver::V2(Box::new(
            V2SessionDriver::connect(stream, &cli_id, host_id, grant, roster, now())
                .await
                .unwrap(),
        )),
    }
}

/// A host that accepts through `state`, which holds its stream switch and limits.
pub struct StateHost {
    pub access: RosterAccess,
    pub state: V2ResponderState,
    /// The upgrade capabilities it is told to offer.
    pub caps: Vec<String>,
    /// Controls the writes of the sessions it accepts from now on.
    pub gate: Option<Gate>,
    /// Whether it tells a known peer why it is refused. A group listener does not.
    pub refuses: bool,
}

impl StateHost {
    /// A host that accepts streams, and the roster of the client it is paired with.
    pub fn new(wire: Wire) -> (Self, RosterAccess) {
        Self::with_config(wire, tendril_runtime::V2ResponderConfig::default())
    }

    pub fn with_config(
        wire: Wire,
        config: tendril_runtime::V2ResponderConfig,
    ) -> (Self, RosterAccess) {
        let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
        let (host_id, cli_id) = identities();
        let (host, client) = rosters(&host_id, &cli_id, (wire == Wire::V2).then_some(&secrets));
        let caps = config.upgrade_caps.clone();
        let state = V2ResponderState::with_config(config);
        state.set_accept_streams(true);
        let host = Self {
            access: RosterAccess::memory(host),
            state,
            caps,
            gate: None,
            refuses: true,
        };
        (host, RosterAccess::memory(client))
    }

    pub async fn accept(
        &self,
        wire: Wire,
        stream: Box<dyn PathStream>,
    ) -> Result<Driver, RuntimeError> {
        let host_id = identities().0;
        let limit = tendril_runtime::DEFAULT_PRE_AUTH_TIMEOUT;
        let (roster, state) = (self.access.roster(), &self.state);
        let refusal = self.refuses.then(|| state.refusal_state());
        let stream = match &self.gate {
            Some(gate) => Box::new(GatedStream {
                inner: stream,
                gate: gate.clone(),
            }),
            None => stream,
        };
        match wire {
            Wire::V1 => SessionDriver::accept_locked_with_state(
                stream,
                &host_id,
                roster,
                now(),
                state,
                None,
                None,
                limit,
                self.caps.clone(),
                refusal,
            )
            .await
            .map(|d| Driver::V1(Box::new(d))),
            Wire::V2 => V2SessionDriver::accept_locked_with_refusal(
                stream,
                &host_id,
                roster,
                now(),
                state,
                None,
                None,
                limit,
                refusal,
            )
            .await
            .map(|d| Driver::V2(Box::new(d))),
        }
    }

    /// Both ends of one connection whose client asks for `ask`.
    pub async fn meet(
        &self,
        wire: Wire,
        client: &RosterAccess,
        ask: &[&str],
    ) -> (Result<Driver, RuntimeError>, Result<Driver, RuntimeError>) {
        self.meet_with_grant(wire, client, ask, None).await
    }

    /// [`Self::meet`] with a client that presents `grant`.
    pub async fn meet_with_grant(
        &self,
        wire: Wire,
        client: &RosterAccess,
        ask: &[&str],
        grant: Option<&Grant>,
    ) -> (Result<Driver, RuntimeError>, Result<Driver, RuntimeError>) {
        let (mut listener, stream) = direct_pair().await;
        let accept = async { self.accept(wire, accept_tendril(&mut listener).await).await };
        tokio::join!(accept, dial_presenting(wire, stream, client, ask, grant))
    }
}

/// The next connection that speaks Tendril. A local daemon may probe a new loopback port.
pub async fn accept_tendril(listener: &mut impl PathListener) -> Box<dyn PathStream> {
    loop {
        let mut stream = listener.accept().await.unwrap();
        let peeked = timeout(Duration::from_secs(2), peek_exact(stream.as_mut(), 3)).await;
        if let Ok(Ok(prefix)) = peeked
            && prefix.starts_with(b"TND")
        {
            return Box::new(PrefixedPathStream::new(stream, prefix));
        }
    }
}

/// Dials the host of [`identities`] and asks for the upgrades `ask`.
pub async fn dial_asking(
    wire: Wire,
    stream: Box<dyn PathStream>,
    client: &RosterAccess,
    ask: &[&str],
) -> Result<Driver, RuntimeError> {
    dial_presenting(wire, stream, client, ask, None).await
}

async fn dial_presenting(
    wire: Wire,
    stream: Box<dyn PathStream>,
    client: &RosterAccess,
    ask: &[&str],
    grant: Option<&Grant>,
) -> Result<Driver, RuntimeError> {
    let grant = grant.cloned();
    let (host_id, cli_id) = identities();
    let (host_id, roster) = (host_id.host_id(), client.roster());
    let caps = ask.iter().map(|cap| (*cap).to_owned()).collect();
    match wire {
        Wire::V1 => SessionDriver::connect_locked_with_upgrade_caps(
            stream,
            &cli_id,
            host_id,
            grant,
            roster,
            now(),
            caps,
        )
        .await
        .map(|d| Driver::V1(Box::new(d))),
        Wire::V2 => V2SessionDriver::connect_locked_with_upgrade_caps(
            stream,
            &cli_id,
            host_id,
            grant,
            roster,
            now(),
            caps,
        )
        .await
        .map(|d| Driver::V2(Box::new(d))),
    }
}
