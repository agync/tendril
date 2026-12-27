//! What a P2P peer can make the other side hold before and after it is authenticated.

#![cfg(feature = "p2p-iroh")]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::Authenticated;
use common::links::{Wire, establish, identities, now, rosters};
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, TransportAddr};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{PairingCodeKind, PairingConfig, PairingManager, PairingPathKind};
use tendril_core::policy::ProviderId;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_runtime::{
    P2pBindAddrs, P2pDialer, P2pListener, P2pOptions, P2pRelayMode, P2pV2Listener, PathDialer,
    PathListener, PathReader, PathStream, PathWriter, RuntimeError, SessionDriver,
    TENDRIL_P2P_ALPN, V2ResponderState, V2SessionDriver, drive_pair_responder,
    parse_p2p_relay_modes,
};
use tokio::time::timeout;
use zeroize::Zeroizing;

/// The first byte of a P2P stream (`P2P_STREAM_MAGIC`).
const MAGIC: u8 = 0x54;
/// What a listener takes unread from an unauthenticated peer.
const PRE_AUTH_WINDOW: usize = 64 * 1024;
/// The library's window of one stream, which bounds a dialer.
const STREAM_WINDOW: usize = 1_250_000;
const WAIT: Duration = Duration::from_secs(10);
const BLOCKED: Duration = Duration::from_millis(300);

fn loopback() -> P2pBindAddrs {
    P2pBindAddrs::Only {
        v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        v6: None,
    }
}

async fn listener() -> P2pListener {
    let options = P2pOptions::for_listener(P2pRelayMode::Disabled)
        .with_port_mapping(false)
        .with_bind_addrs(loopback());
    P2pListener::bind_with_options(options, None)
        .await
        .expect("bind listener")
}

async fn dialer() -> P2pDialer {
    let options = P2pOptions::for_dialer(P2pRelayMode::Disabled)
        .with_port_mapping(false)
        .with_allow_private_addrs(true)
        .with_bind_addrs(loopback());
    P2pDialer::bind_with_options(options)
        .await
        .expect("bind dialer")
}

/// An endpoint with the library's default limits, as earlier releases built theirs.
async fn raw_endpoint(relay_mode: RelayMode) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .relay_mode(relay_mode)
        .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
        .clear_ip_transports()
        .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind address")
        .alpns(vec![TENDRIL_P2P_ALPN.to_vec()])
        .bind()
        .await
        .expect("bind raw endpoint")
}

fn socket_of(listener: &P2pListener) -> EndpointAddr {
    EndpointAddr::from_parts(
        listener.endpoint_id(),
        listener.bound_sockets().into_iter().map(TransportAddr::Ip),
    )
}

/// Writes into `stream` until the peer stops taking bytes.
async fn fill(stream: &mut SendStream) -> usize {
    let chunk = [0u8; 16 * 1024];
    let mut taken = 0;
    while taken < 4 * STREAM_WINDOW {
        match timeout(BLOCKED, stream.write(&chunk)).await {
            Ok(Ok(n)) => taken += n,
            _ => break,
        }
    }
    taken
}

/// Fills `first` and every further stream `conn` lets us open, and returns the bytes taken.
async fn fill_all(conn: &Connection, first: &mut SendStream) -> usize {
    let mut taken = fill(first).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        if let Ok(Ok((mut send, recv))) = timeout(BLOCKED, conn.open_bi()).await {
            taken += fill(&mut send).await;
            held.push((send, Some(recv)));
        }
        if let Ok(Ok(mut send)) = timeout(BLOCKED, conn.open_uni()).await {
            taken += fill(&mut send).await;
            held.push((send, None));
        }
    }
    taken
}

async fn assert_no_extra_streams_or_datagrams(conn: &Connection) {
    assert!(
        timeout(BLOCKED, conn.open_bi()).await.is_err(),
        "a further bidirectional stream opened"
    );
    assert!(
        timeout(BLOCKED, conn.open_uni()).await.is_err(),
        "a unidirectional stream opened"
    );
    assert_eq!(conn.max_datagram_size(), None, "datagrams are accepted");
    assert!(conn.send_datagram(vec![0u8].into()).is_err());
}

/// A raw peer of `addr` that opened the one stream but never starts the Tendril handshake.
async fn raw_client(ep: &Endpoint, addr: EndpointAddr) -> (Connection, SendStream, RecvStream) {
    let conn = timeout(WAIT, ep.connect(addr, TENDRIL_P2P_ALPN))
        .await
        .expect("connect in time")
        .expect("connect");
    let (mut send, recv) = conn.open_bi().await.expect("open the first stream");
    send.write_all(&[MAGIC]).await.expect("opener");
    (conn, send, recv)
}

#[tokio::test]
async fn a_listener_takes_one_stream_and_no_datagrams() {
    let listener = listener().await;
    let ep = raw_endpoint(RelayMode::Disabled).await;
    let (conn, _send, _recv) = raw_client(&ep, socket_of(&listener)).await;
    assert_no_extra_streams_or_datagrams(&conn).await;
    ep.close().await;
}

#[tokio::test]
async fn an_unauthenticated_peer_cannot_make_a_listener_hold_more_than_its_window() {
    let listener = listener().await;
    let ep = raw_endpoint(RelayMode::Disabled).await;
    let (conn, mut send, _recv) = raw_client(&ep, socket_of(&listener)).await;
    let taken = fill_all(&conn, &mut send).await;
    assert!(taken <= PRE_AUTH_WINDOW, "the listener took {taken} bytes");
    ep.close().await;
}

#[tokio::test]
async fn a_v2_listener_has_the_same_limits() {
    let mut relay = iroh_relay::server::ServerConfig::default();
    relay.relay = Some(iroh_relay::server::RelayConfig::new(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        0,
    ))));
    let relay = iroh_relay::server::Server::spawn(relay)
        .await
        .expect("spawn relay");
    let url = format!("http://{}", relay.http_addr().expect("relay address"));
    let options = P2pOptions::for_v2_listener(
        parse_p2p_relay_modes(std::slice::from_ref(&url)).expect("relay mode"),
    )
    .with_allow_private_addrs(true)
    .with_port_mapping(false)
    .with_bind_addrs(loopback());
    let listener = P2pV2Listener::bind(options, Arc::new(|| Some(Zeroizing::new([0x33; 32]))))
        .await
        .expect("bind v2 listener");

    let url: RelayUrl = url.parse().expect("relay url");
    let ep = raw_endpoint(RelayMode::Custom(RelayMap::from(url.clone()))).await;
    let id = listener.active_endpoint_ids()[0];
    let addr = EndpointAddr::from_parts(id, [TransportAddr::Relay(url)]);
    let (conn, mut send, _recv) = raw_client(&ep, addr).await;
    assert_no_extra_streams_or_datagrams(&conn).await;
    let taken = fill_all(&conn, &mut send).await;
    assert!(taken <= PRE_AUTH_WINDOW, "the listener took {taken} bytes");
    ep.close().await;
    listener.close().await;
}

#[tokio::test]
async fn a_host_cannot_open_streams_or_send_datagrams_to_a_dialer() {
    let host = raw_endpoint(RelayMode::Disabled).await;
    let endpoint = format!("iroh://{}?addr={}", host.id(), host.bound_sockets()[0]);
    let dialer = dialer().await;
    let (dialed, accepted) = tokio::join!(dialer.dial(&endpoint), async {
        let conn = host
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("accept");
        let (send, recv) = conn.accept_bi().await.expect("the dialer's stream");
        (conn, send, recv)
    });
    let _dialed = dialed.expect("dial");
    let (conn, mut send, _recv) = accepted;
    assert_no_extra_streams_or_datagrams(&conn).await;
    let taken = fill_all(&conn, &mut send).await;
    assert!(taken <= STREAM_WINDOW, "the dialer took {taken} bytes");
    host.close().await;
}

#[tokio::test]
async fn an_accepted_session_takes_more_than_the_pre_auth_window_unread() {
    for wire in [Wire::V1, Wire::V2] {
        let listener = listener().await;
        let dialer = dialer().await;
        let stream = dialer.dial(&listener.local_endpoint()).await.expect("dial");
        let (_host, client) = establish(wire, listener, stream).await;
        // The host reads nothing, so only its window can take these.
        for sent in 0..8 {
            timeout(WAIT, client.session.send(&[0u8; 48 * 1024]))
                .await
                .unwrap_or_else(|_| panic!("{wire:?}: the window stayed small after {sent}"))
                .expect("send");
        }
    }
}

/// Keeps what a dialer sends first and then fails its read.
struct FirstMessage(Arc<Mutex<Vec<u8>>>);

#[async_trait]
impl PathStream for FirstMessage {
    fn provider_id(&self) -> ProviderId {
        ProviderId::P2p
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        None
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.0.lock().expect("sent").extend_from_slice(bytes);
        Ok(())
    }

    async fn recv_chunk(&mut self, _buf: &mut [u8]) -> Result<usize, RuntimeError> {
        Err(RuntimeError::Closed)
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        tendril_runtime::split_path_stream_fallback(self)
    }
}

async fn connect(
    wire: Wire,
    stream: Box<dyn PathStream>,
    client: &EndpointIdentity,
    roster: &mut Roster,
) -> Result<(), RuntimeError> {
    let host = identities().0.host_id().to_owned();
    match wire {
        Wire::V1 => SessionDriver::connect(stream, client, &host, None, roster, now())
            .await
            .map(drop),
        Wire::V2 => V2SessionDriver::connect(stream, client, &host, None, roster, now())
            .await
            .map(drop),
    }
}

async fn accept(
    wire: Wire,
    stream: Box<dyn PathStream>,
    roster: &mut Roster,
) -> Result<(), RuntimeError> {
    let host = identities().0;
    match wire {
        Wire::V1 => SessionDriver::accept(stream, &host, roster, now(), None)
            .await
            .map(drop),
        Wire::V2 => {
            let state = V2ResponderState::new();
            V2SessionDriver::accept(stream, &host, roster, now(), &state, None)
                .await
                .map(drop)
        }
    }
}

#[tokio::test]
async fn a_listener_keeps_the_small_window_until_the_peer_is_accepted() {
    for wire in [Wire::V1, Wire::V2] {
        let (host, client) = identities();
        let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
        let (mut host_roster, mut client_roster) =
            rosters(&host, &client, (wire == Wire::V2).then_some(&secrets));

        // A paired peer's first message, and then silence: the handshake never completes.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let capture = Box::new(FirstMessage(Arc::clone(&sent)));
        let _ = connect(wire, capture, &client, &mut client_roster).await;
        let hello = sent.lock().expect("sent").clone();

        let mut listener = listener().await;
        let mut peer = OldPeer::dial(socket_of(&listener)).await;
        let stream = listener.accept().await.expect("accept");
        let accepting = accept(wire, stream, &mut host_roster);
        tokio::pin!(accepting);
        peer.send_chunk(&hello).await.expect("first message");
        let mut reply = [0u8; 1];
        timeout(WAIT, async {
            tokio::select! {
                ended = &mut accepting => panic!("{wire:?}: accept ended early: {ended:?}"),
                got = peer.recv_chunk(&mut reply) => assert!(got.expect("reply") > 0),
            }
        })
        .await
        .expect("the host replies");

        // The accept is no longer polled, so the host reads nothing more. The peer can have the
        // window plus the credit for what was read, which is at most one handshake frame
        // (64 KiB). A window lifted too early would give it the 1.25 MB of the stream.
        let taken = fill(&mut peer.send).await;
        assert!(
            taken <= 2 * PRE_AUTH_WINDOW,
            "{wire:?}: the listener took {taken} bytes before accepting the peer"
        );

        // A peer that is not in the roster completes its side and is refused.
        let count = Arc::new(AtomicUsize::new(0));
        let mut listener = Authenticated {
            inner: self::listener().await,
            count: Arc::clone(&count),
        };
        let dialer = dialer().await;
        let stream = dialer.dial(&listener.local_endpoint()).await.expect("dial");
        let mut unknown = Roster::new();
        let (_, refused) = timeout(WAIT, async {
            tokio::join!(connect(wire, stream, &client, &mut client_roster), async {
                let stream = listener.accept().await.expect("accept");
                accept(wire, stream, &mut unknown).await
            })
        })
        .await
        .expect("refused in time");
        assert!(refused.is_err(), "{wire:?}: an unknown peer was accepted");
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "{wire:?}: a refused peer was reported as authenticated"
        );
    }
}

/// One side of a P2P stream as a peer with the library's default limits holds it.
struct OldPeer {
    _endpoint: Endpoint,
    _conn: Connection,
    send: SendStream,
    recv: RecvStream,
}

impl OldPeer {
    async fn dial(addr: EndpointAddr) -> Self {
        let endpoint = raw_endpoint(RelayMode::Disabled).await;
        let (conn, send, recv) = raw_client(&endpoint, addr).await;
        Self {
            _endpoint: endpoint,
            _conn: conn,
            send,
            recv,
        }
    }
}

#[async_trait]
impl PathStream for OldPeer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::P2p
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        None
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.send
            .write_all(bytes)
            .await
            .map_err(|e| RuntimeError::Protocol(e.to_string()))
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        let read = self
            .recv
            .read(buf)
            .await
            .map_err(|e| RuntimeError::Protocol(e.to_string()))?;
        Ok(read.unwrap_or(0))
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        let _ = self.send.finish();
        let _ = timeout(BLOCKED, self.send.stopped()).await;
        Ok(())
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        tendril_runtime::split_path_stream_fallback(self)
    }
}

struct OldListener(Endpoint);

#[async_trait]
impl PathListener for OldListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        let incoming = self.0.accept().await.ok_or(RuntimeError::Closed)?;
        let conn = incoming
            .await
            .map_err(|e| RuntimeError::Protocol(e.to_string()))?;
        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| RuntimeError::Protocol(e.to_string()))?;
        let mut magic = [0u8; 1];
        recv.read_exact(&mut magic)
            .await
            .map_err(|e| RuntimeError::Protocol(e.to_string()))?;
        Ok(Box::new(OldPeer {
            _endpoint: self.0.clone(),
            _conn: conn,
            send,
            recv,
        }))
    }

    fn local_endpoint(&self) -> String {
        format!("iroh://{}?addr={}", self.0.id(), self.0.bound_sockets()[0])
    }
}

async fn pair_over(mut host: Box<dyn PathStream>, mut client: Box<dyn PathStream>) {
    let (host_id, cli_id) = identities();
    let manager = Mutex::new(PairingManager::new(PairingConfig::default()));
    let code = manager
        .lock()
        .expect("manager")
        .issue_code(PairingCodeKind::Remote3Group, now())
        .expect("code");
    let roster = Mutex::new(Roster::new());
    #[allow(deprecated)]
    let (host_out, client_out) = timeout(WAIT, async {
        tokio::join!(
            drive_pair_responder(
                host.as_mut(),
                &host_id,
                &manager,
                &roster,
                PairingPathKind::Remote,
                now(),
                None,
            ),
            tendril_runtime::drive_pair_initiator(
                client.as_mut(),
                &cli_id,
                "laptop".to_owned(),
                "cli".to_owned(),
                code,
                None,
            )
        )
    })
    .await
    .expect("pairing in time");
    host_out.expect("host pairs");
    client_out.expect("client pairs");
}

/// Moves more than the pre-auth window each way over an established pair.
async fn exchange(wire: Wire, listener: impl PathListener + 'static, stream: Box<dyn PathStream>) {
    let (host, client) = establish(wire, listener, stream).await;
    let payload = [0u8; 48 * 1024];
    for (from, to) in [(&client, &host), (&host, &client)] {
        timeout(WAIT, async {
            tokio::join!(
                async {
                    for _ in 0..4 {
                        from.session.send(&payload).await.expect("send");
                    }
                },
                to.session.receive(&to.roster, 4 * payload.len())
            )
        })
        .await
        .unwrap_or_else(|_| panic!("{wire:?}: transfer stalled"));
    }
}

#[tokio::test]
async fn a_dialer_with_library_defaults_still_pairs_and_connects() {
    let mut new = listener().await;
    let old = OldPeer::dial(socket_of(&new)).await;
    let accepted = new.accept().await.expect("accept");
    pair_over(accepted, Box::new(old)).await;
    for wire in [Wire::V1, Wire::V2] {
        let new = listener().await;
        let old = OldPeer::dial(socket_of(&new)).await;
        exchange(wire, new, Box::new(old)).await;
    }
}

#[tokio::test]
async fn a_listener_with_library_defaults_still_pairs_and_connects() {
    let dialer = dialer().await;
    let mut old = OldListener(raw_endpoint(RelayMode::Disabled).await);
    let endpoint = old.local_endpoint();
    let (dialed, accepted) = tokio::join!(dialer.dial(&endpoint), old.accept());
    pair_over(accepted.expect("accept"), dialed.expect("dial")).await;
    for wire in [Wire::V1, Wire::V2] {
        let old = OldListener(raw_endpoint(RelayMode::Disabled).await);
        let endpoint = old.local_endpoint();
        // The old side accepts while the dial runs; `establish` takes the stream afterwards.
        let mut acceptor = OldListener(old.0.clone());
        let (dialed, accepted) = tokio::join!(dialer.dial(&endpoint), acceptor.accept());
        let accepted = Accepted(Some(accepted.expect("accept")));
        exchange(wire, accepted, dialed.expect("dial")).await;
    }
}

/// Hands out one stream that was accepted earlier.
struct Accepted(Option<Box<dyn PathStream>>);

#[async_trait]
impl PathListener for Accepted {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        self.0.take().ok_or(RuntimeError::Closed)
    }

    fn local_endpoint(&self) -> String {
        String::new()
    }
}
