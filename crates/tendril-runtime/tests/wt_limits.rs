//! What a WebTransport listener lets a peer open and buffer before the peer is authenticated.

#![cfg(feature = "webtransport")]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use common::links::{Wire, establish};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use subtle::ConstantTimeEq;
use tendril_core::crypto::b64url_decode_array;
use tendril_runtime::{PathDialer, PathListener, PathStream, RuntimeError, WtDialer, WtListener};
use tokio::time::timeout;

/// The listener's connection window before the peer is authenticated.
const PRE_AUTH_WINDOW: usize = 64 * 1024;
const WAIT: Duration = Duration::from_secs(10);
/// Long enough on loopback for a peer to be given more credit, if it is going to be.
const BLOCKED: Duration = Duration::from_millis(500);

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

#[derive(Debug)]
struct PinVerifier {
    expected: [u8; 32],
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        if bool::from(digest.as_ref().ct_eq(&self.expected)) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Client HTTP/3 control stream opener (`0x00`) + `SETTINGS` frame (`0x04`, 20 B payload).
const CLIENT_SETTINGS_FRAME: [u8; 23] = [
    0x00, 0x04, 20, // uni control, SETTINGS, len 20
    0x01, 0x00, // QPACK_MAX_TABLE_CAPACITY = 0
    0x07, 0x00, // QPACK_BLOCKED_STREAMS = 0
    0x33, 0x01, // H3_DATAGRAM = 1
    0xab, 0x60, 0x37, 0x42, 0x01, // ENABLE_WEBTRANSPORT = 1
    0xc0, 0x00, 0x00, 0x00, 0xc6, 0x71, 0x70, 0x6a, 0x01, // WT_MAX_SESSIONS = 1
];

fn encode_connect_headers(authority: &str) -> Vec<u8> {
    let mut block = Vec::with_capacity(64);
    block.extend_from_slice(&[0x00, 0x00]); // QPACK prefix: RIC = 0, Base = 0
    block.push(0xc0 | 15); // :method = CONNECT
    block.push(0xc0 | 23); // :scheme = https
    block.push(0xc0 | 1); // :path = /
    // :authority (static index 0), literal value
    assert!(authority.len() < 127);
    block.push(0x50);
    block.push(authority.len() as u8);
    block.extend_from_slice(authority.as_bytes());
    // :protocol (len 9 -> 3-bit prefix 7 + continuation 2) = webtransport (len 12)
    block.extend_from_slice(&[0x27, 0x02]);
    block.extend_from_slice(b":protocol");
    block.push(b"webtransport".len() as u8);
    block.extend_from_slice(b"webtransport");

    assert!(block.len() < 64);
    let mut frame = Vec::with_capacity(2 + block.len());
    frame.push(0x01); // HEADERS
    frame.push(block.len() as u8);
    frame.extend_from_slice(&block);
    frame
}

/// A WebTransport client with default Quinn limits and no Tendril handshake.
struct RawPeer {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _control_send: quinn::SendStream,
    _control_recv: quinn::RecvStream,
    _connect_send: quinn::SendStream,
    _connect_recv: quinn::RecvStream,
    first: quinn::SendStream,
    _first_recv: quinn::RecvStream,
}

async fn listener() -> WtListener {
    WtListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind")
}

/// Connects a raw peer and returns it with the listener's side of its stream.
async fn raw_peer(listener: &mut WtListener) -> (RawPeer, Box<dyn PathStream>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let hash = b64url_decode_array::<32>(listener.certhash()).expect("certhash");
    let verifier = Arc::new(PinVerifier {
        expected: hash,
        algorithms: provider.signature_verification_algorithms,
    });
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls");
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let mut endpoint =
        quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
    endpoint.set_default_client_config(client_cfg);

    let addr = listener.local_addr();
    let authority = addr.to_string();
    let (peer, stream) = timeout(WAIT, async {
        let conn = endpoint
            .connect(addr, "127.0.0.1")
            .expect("connect")
            .await
            .expect("quic");
        let mut control_send = conn.open_uni().await.expect("control");
        control_send
            .write_all(&CLIENT_SETTINGS_FRAME)
            .await
            .expect("settings");
        let mut control_recv = conn.accept_uni().await.expect("server control");
        let _ = control_recv
            .read_chunk(1024, true)
            .await
            .expect("srv settings");

        let (mut connect_send, mut connect_recv) = conn.open_bi().await.expect("connect bi");
        let session_id = u64::from(connect_send.id());
        assert_eq!(session_id, 0);
        connect_send
            .write_all(&encode_connect_headers(&authority))
            .await
            .expect("connect headers");
        let _ = connect_recv
            .read_chunk(1024, true)
            .await
            .expect("connect resp")
            .expect("non-empty resp");

        let (mut first, first_recv) = conn.open_bi().await.expect("wt bi");
        // WebTransport bidirectional stream signal 0x41 (2-byte varint) + session_id 0.
        first.write_all(&[0x40, 0x41, 0x00]).await.expect("wt hdr");
        let stream = listener.accept().await.expect("accept");
        let peer = RawPeer {
            _endpoint: endpoint,
            conn,
            _control_send: control_send,
            _control_recv: control_recv,
            _connect_send: connect_send,
            _connect_recv: connect_recv,
            first,
            _first_recv: first_recv,
        };
        (peer, stream)
    })
    .await
    .expect("connected in time");
    (peer, stream)
}

/// Writes until the listener has taken `target` bytes, waiting for each write, and returns how
/// much it took. Less than `target` means that a write never went through.
async fn write_until(stream: &mut quinn::SendStream, target: usize) -> usize {
    let chunk = [0u8; 16 * 1024];
    let mut taken = 0;
    while taken < target {
        match timeout(WAIT, stream.write(&chunk)).await {
            Ok(Ok(n)) => taken += n,
            _ => break,
        }
    }
    taken
}

/// Writes until the listener grants no more credit, and returns how much it took.
async fn fill(stream: &mut quinn::SendStream) -> usize {
    let chunk = [0u8; 16 * 1024];
    let mut taken = 0;
    while taken < 4 * 1024 * 1024 {
        match timeout(BLOCKED, stream.write(&chunk)).await {
            Ok(Ok(n)) => taken += n,
            _ => break,
        }
    }
    taken
}

#[tokio::test]
async fn an_unauthenticated_peer_cannot_make_a_listener_hold_more_than_its_window() {
    let mut listener = listener().await;
    let (mut peer, _stream) = raw_peer(&mut listener).await;

    let second = timeout(BLOCKED, async { peer.conn.open_bi().await.ok() }).await;
    assert!(
        !matches!(second, Ok(Some(_))),
        "a second bidirectional stream was granted"
    );
    // The client's HTTP/3 layer holds one of the five, and a browser needs three.
    let mut streams = Vec::new();
    for granted in 0..4 {
        let stream = timeout(WAIT, async { peer.conn.open_uni().await.ok() })
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| panic!("only {granted} extra unidirectional streams"));
        streams.push(stream);
    }
    let fifth = timeout(BLOCKED, async { peer.conn.open_uni().await.ok() }).await;
    assert!(
        !matches!(fifth, Ok(Some(_))),
        "a fifth extra unidirectional stream was granted"
    );

    // Headers and HTTP/3 use a little of the window.
    let mut taken = write_until(&mut peer.first, PRE_AUTH_WINDOW - 4096).await;
    taken += fill(&mut peer.first).await;
    for stream in &mut streams {
        taken += fill(stream).await;
    }
    assert!(
        taken >= PRE_AUTH_WINDOW - 4096,
        "the listener took only {taken} bytes"
    );
    // The HTTP/3 layer reads a few hundred bytes of its own, which are credited again.
    assert!(
        taken <= PRE_AUTH_WINDOW + 4096,
        "the listener took {taken} bytes"
    );
    // WebTransport over HTTP/3 has to keep announcing datagrams.
    assert!(peer.conn.max_datagram_size().is_some());
}

#[tokio::test]
async fn an_authenticated_peer_gets_the_full_window_back() {
    let mut listener = listener().await;
    let (mut peer, mut stream) = raw_peer(&mut listener).await;
    stream.peer_authenticated();
    let taken = write_until(&mut peer.first, 1024 * 1024).await;
    assert!(taken >= 1024 * 1024, "the listener took only {taken} bytes");
}

#[tokio::test]
async fn a_native_session_moves_more_than_the_pre_auth_window_unread() {
    for wire in [Wire::V1, Wire::V2] {
        // Dropping a `WtListener` closes its connections, so it outlives the session.
        let mut listener = listener().await;
        let stream = WtDialer::new()
            .dial(&listener.local_endpoint())
            .await
            .expect("dial");
        let accepted = Accepted(Some(listener.accept().await.expect("accept")));
        let (_host, client) = establish(wire, accepted, stream).await;
        // The host reads nothing, so only its window can take these.
        for sent in 0..8 {
            timeout(WAIT, client.session.send(&[0u8; 48 * 1024]))
                .await
                .unwrap_or_else(|_| panic!("{wire:?}: the window stayed small after {sent}"))
                .expect("send");
        }
    }
}
