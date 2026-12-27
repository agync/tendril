//! What a WebTransport listener lets a peer open and buffer before the peer is authenticated.

#![cfg(feature = "webtransport")]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use common::links::{Wire, establish};
use tendril_core::crypto::b64url_decode_array;
use tendril_runtime::{PathDialer, PathListener, PathStream, RuntimeError, WtDialer, WtListener};
use tokio::time::timeout;
use wtransport::tls::Sha256Digest;
use wtransport::{ClientConfig, Connection, Endpoint, SendStream, endpoint::endpoint_side};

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

/// A WebTransport client with the library's default limits and no Tendril handshake.
struct RawPeer {
    _endpoint: Endpoint<endpoint_side::Client>,
    conn: Connection,
    first: SendStream,
}

async fn listener() -> WtListener {
    WtListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind")
}

/// Connects a raw peer and returns it with the listener's side of its stream.
async fn raw_peer(listener: &mut WtListener) -> (RawPeer, Box<dyn PathStream>) {
    let hash = b64url_decode_array::<32>(listener.certhash()).expect("certhash");
    let config = ClientConfig::builder()
        .with_bind_default()
        .with_server_certificate_hashes([Sha256Digest::new(hash)])
        .build();
    let endpoint = Endpoint::client(config).expect("client");
    let url = format!("https://{}", listener.local_addr());
    let (conn, first, stream) = timeout(WAIT, async {
        let conn = endpoint.connect(&url).await.expect("connect");
        let (first, _recv) = conn.open_bi().await.expect("open").await.expect("stream");
        let stream = listener.accept().await.expect("accept");
        (conn, first, stream)
    })
    .await
    .expect("connected in time");
    let peer = RawPeer {
        _endpoint: endpoint,
        conn,
        first,
    };
    (peer, stream)
}

/// Writes until the listener has taken `target` bytes, waiting for each write, and returns how
/// much it took. Less than `target` means that a write never went through.
async fn write_until(stream: &mut SendStream, target: usize) -> usize {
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
async fn fill(stream: &mut SendStream) -> usize {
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

    let second = timeout(BLOCKED, async {
        peer.conn.open_bi().await.ok()?.await.ok()
    })
    .await;
    assert!(
        !matches!(second, Ok(Some(_))),
        "a second bidirectional stream was granted"
    );
    // The client's HTTP/3 layer holds one of the five, and a browser needs three.
    let mut streams = Vec::new();
    for granted in 0..4 {
        let stream = timeout(WAIT, async { peer.conn.open_uni().await.ok()?.await.ok() })
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| panic!("only {granted} extra unidirectional streams"));
        streams.push(stream);
    }
    let fifth = timeout(BLOCKED, async {
        peer.conn.open_uni().await.ok()?.await.ok()
    })
    .await;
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
