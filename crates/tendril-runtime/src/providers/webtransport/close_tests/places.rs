//! What a listener lets connections without a session take up.

use std::net::Ipv4Addr;

use tokio::net::UdpSocket;

use super::super::places::{MAX_PLACES, MAX_PLACES_PER_ADDRESS, Places};
use super::*;

const HANDSHAKE: Duration = Duration::from_secs(1);

fn raw_client(host: u8, certhash: &str) -> quinn::Endpoint {
    let mut endpoint = quinn::Endpoint::client(([127, 0, 0, host], 0).into()).expect("client");
    endpoint.set_default_client_config(client_config(certhash).quic_config().clone());
    endpoint
}

struct Lingering {
    from: usize,
    conn: quinn::Connection,
    _streams: Streams,
}

/// Connects and never asks for a session, with headers half sent.
async fn linger(
    from: usize,
    endpoint: quinn::Endpoint,
    to: SocketAddr,
    settings: Vec<u8>,
) -> Option<Lingering> {
    let conn = endpoint.connect(to, "127.0.0.1").ok()?.await.ok()?;
    let mut control = conn.open_uni().await.ok()?;
    control.write_all(&settings).await.ok()?;
    let mut streams = half_headers(&conn).await;
    streams.push((control, None));
    Some(Lingering {
        from,
        conn,
        _streams: streams,
    })
}

/// Leaves `count` connections from each address, past their handshake timeout.
async fn linger_from(
    hosts: std::ops::RangeInclusive<u8>,
    count: usize,
    listener: &WtListener,
    settings: &[u8],
) -> Vec<Lingering> {
    let mut held: Vec<Lingering> = Vec::new();
    let endpoints: Vec<_> = hosts
        .map(|host| raw_client(host, listener.certhash()))
        .collect();
    timeout(WAIT * 2, async {
        while held.len() < count * endpoints.len() {
            for (from, endpoint) in endpoints.iter().enumerate() {
                while let missing @ 1.. =
                    count - held.iter().filter(|peer| peer.from == from).count()
                {
                    // In small waves, so that no handshake of a burst times out.
                    let mut wave = tokio::task::JoinSet::new();
                    for _ in 0..missing.min(MAX_CONCURRENT_ACCEPTS / 4) {
                        let (endpoint, settings) = (endpoint.clone(), settings.to_vec());
                        wave.spawn(linger(from, endpoint, listener.local_addr(), settings));
                    }
                    held.extend(wave.join_all().await.into_iter().flatten());
                    tokio::time::sleep(HANDSHAKE / 4).await;
                }
            }
            tokio::time::sleep(HANDSHAKE * 3 / 2).await;
            // On a busy machine a header can come too late to keep its connection.
            held.retain(|peer| peer.conn.close_reason().is_none());
        }
    })
    .await
    .expect("connected in time");
    held
}

/// Closes one after the other: a burst can overflow the listener's socket buffer, and a
/// lost close is only noticed by the idle timeout.
async fn leave(held: Vec<Lingering>) {
    for peer in held {
        drop(peer);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn is_refused(host: u8, listener: &WtListener) -> bool {
    let endpoint = raw_client(host, listener.certhash());
    let dial = endpoint.connect(listener.local_addr(), "127.0.0.1");
    dial.expect("connect").await.is_err()
}

struct Session {
    _endpoint: Endpoint<endpoint_side::Client>,
    _conn: Connection,
    send: SendStream,
    _recv: RecvStream,
    stream: Box<dyn PathStream>,
}

impl Session {
    async fn from(host: u8, listener: &mut WtListener) -> Self {
        let digest = b64url_decode_array::<32>(listener.certhash()).expect("certhash");
        let config = ClientConfig::builder()
            .with_bind_address(([127, 0, 0, host], 0).into())
            .with_server_certificate_hashes([Sha256Digest::new(digest)])
            .build();
        let endpoint = Endpoint::client(config).expect("client");
        let url = format!("https://{}", listener.local_addr());
        timeout(WAIT, async {
            let conn = endpoint.connect(&url).await.expect("connect");
            let (send, recv) = conn.open_bi().await.expect("open").await.expect("stream");
            let stream = listener.accept().await.expect("accept");
            Self {
                _endpoint: endpoint,
                _conn: conn,
                send,
                _recv: recv,
                stream,
            }
        })
        .await
        .expect("session in time")
    }

    async fn assert_alive(&mut self) {
        self.send.write_all(b"ping").await.expect("send");
        let mut buf = [0; 4];
        let read = timeout(WAIT, self.stream.recv_chunk(&mut buf)).await;
        assert_eq!(read.expect("in time").expect("read"), 4);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_address_cannot_take_every_place() {
    ensure_rustls_ring_provider();
    let (settings, _) = client_bytes().await;
    let mut listener = listener(HANDSHAKE).await;
    let held = linger_from(1..=1, MAX_PLACES_PER_ADDRESS, &listener, &settings).await;
    assert_eq!(listener.endpoint.open_connections(), held.len());

    assert!(is_refused(1, &listener).await, "one more was let in");
    Session::from(2, &mut listener).await.assert_alive().await;

    leave(held).await;
    assert!(
        closed(|| listener.places.total()).await,
        "{} places kept for {} connections",
        listener.places.total(),
        listener.endpoint.open_connections()
    );
    Session::from(1, &mut listener).await.assert_alive().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_address_cannot_take_every_handshake() {
    ensure_rustls_ring_provider();
    let mut listener = listener(WAIT * 2).await;
    let endpoint = raw_client(1, listener.certhash());
    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_ACCEPTS {
        let dial = endpoint.connect(listener.local_addr(), "127.0.0.1");
        held.extend(dial.expect("connect").await);
    }
    assert_eq!(listener.places.total(), MAX_PLACES_PER_ADDRESS);
    assert!(is_refused(1, &listener).await, "one more was let in");
    Session::from(2, &mut listener).await.assert_alive().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_listener_keeps_its_sessions_and_recovers() {
    ensure_rustls_ring_provider();
    let (settings, _) = client_bytes().await;
    let mut listener = listener(HANDSHAKE).await;
    let mut known = Session::from(1, &mut listener).await;
    assert_eq!(listener.places.total(), 1);
    known.stream.peer_authenticated();
    assert_eq!(listener.places.total(), 0, "a known peer takes a place");

    let hosts = (MAX_PLACES / MAX_PLACES_PER_ADDRESS) as u8;
    let mut held = linger_from(1..=hosts, MAX_PLACES_PER_ADDRESS, &listener, &settings).await;
    let rest = MAX_PLACES - held.len();
    held.extend(linger_from(hosts + 1..=hosts + 1, rest, &listener, &settings).await);
    assert_eq!(listener.endpoint.open_connections(), MAX_PLACES + 1);

    assert!(is_refused(9, &listener).await, "one more was let in");
    known.assert_alive().await;

    leave(held).await;
    assert!(
        closed(|| listener.places.total()).await,
        "{} places kept for {} connections",
        listener.places.total(),
        listener.endpoint.open_connections()
    );
    Session::from(9, &mut listener).await.assert_alive().await;
    known.assert_alive().await;
}

#[tokio::test]
async fn a_place_is_held_exactly_as_long_as_its_connection() {
    ensure_rustls_ring_provider();
    let (settings, _) = client_bytes().await;
    let listener = listener(HANDSHAKE).await;
    let held = linger_from(1..=1, 1, &listener, &settings).await;
    // Its handshake timeout has passed.
    assert_eq!(listener.endpoint.open_connections(), 1);
    assert_eq!(listener.places.total(), 1);

    // The library may keep handles to a closed connection for a moment.
    held[0].conn.close(quinn::VarInt::from_u32(0), b"");
    assert!(closed(|| listener.endpoint.open_connections()).await);
    assert!(closed(|| listener.places.total()).await);
}

/// A client driven by hand, which closes nothing by itself.
async fn quic_peer(host: u8, listener: &WtListener) -> (quinn::Connection, Streams) {
    let dial = raw_client(host, listener.certhash()).connect(listener.local_addr(), "127.0.0.1");
    let conn = dial.expect("connect").await.expect("quic");
    (conn, Vec::new())
}

/// Waits for `want` places to be taken, and for none to be given back after that.
async fn settles(places: &Places, want: usize, what: &str) {
    let reached = timeout(WAIT, async {
        while places.total() != want {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let _ = reached.await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(places.total(), want, "{what}");
}

#[tokio::test]
async fn a_connection_without_a_session_frees_its_place_once() {
    ensure_rustls_ring_provider();
    let (settings, request) = client_bytes().await;
    let mut listener = listener(HANDSHAKE).await;
    let places = Arc::clone(&listener.places);
    // Its place would go if another one of the same address was freed twice.
    let mut other = Session::from(1, &mut listener).await;

    let silent = quic_peer(1, &listener).await;
    assert_eq!(places.total(), 2);
    settles(&places, 1, "timeout before CONNECT").await;
    drop(silent);

    let (conn, _) = quic_peer(1, &listener).await;
    assert_eq!(places.total(), 2);
    conn.close(quinn::VarInt::from_u32(0), b"");
    settles(&places, 1, "closed by the client").await;

    let wrong_pin = raw_client(1, &b64url_encode(&[7; 32]));
    let dial = wrong_pin.connect(listener.local_addr(), "127.0.0.1");
    assert!(dial.expect("connect").await.is_err());
    settles(&places, 1, "failed TLS handshake").await;

    let (conn, mut streams) = quic_peer(1, &listener).await;
    let mut control = conn.open_uni().await.expect("control");
    control.write_all(&settings).await.expect("settings");
    let (mut send, mut recv) = conn.open_bi().await.expect("connect stream");
    send.write_all(&request).await.expect("request");
    let answer = recv.read_chunk(1024, true).await.expect("read");
    answer.expect("answer");
    streams.extend([(control, None), (send, Some(recv))]);
    streams.extend(half_headers(&conn).await);
    assert_eq!(places.total(), 2);
    settles(&places, 1, "timeout after CONNECT").await;

    other.assert_alive().await;
}

#[tokio::test]
async fn a_session_frees_its_place_once() {
    ensure_rustls_ring_provider();
    let mut listener = listener(WAIT).await;
    let places = Arc::clone(&listener.places);
    let mut other = Session::from(1, &mut listener).await;

    let unknown = Session::from(1, &mut listener).await;
    assert_eq!(places.total(), 2);
    drop(unknown.stream);
    settles(&places, 1, "unknown, ended here").await;

    let mut known = Session::from(1, &mut listener).await;
    known.stream.peer_authenticated();
    known.stream.peer_authenticated();
    assert_eq!(places.total(), 1, "authenticated");
    drop(known.stream);
    settles(&places, 1, "authenticated, ended here").await;

    let mut known = Session::from(1, &mut listener).await;
    known.stream.peer_authenticated();
    known._conn.close(VarInt::from_u32(0), b"");
    settles(&places, 1, "authenticated, ended by the client").await;
    drop(known);
    settles(&places, 1, "authenticated, ended by the client, dropped").await;

    other.assert_alive().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_refused_during_other_handshakes_keeps_no_place() {
    ensure_rustls_ring_provider();
    let listener = listener(WAIT * 2).await;
    let mut held = Vec::new();
    for taken in 0..MAX_CONCURRENT_ACCEPTS {
        let host = if taken < MAX_PLACES_PER_ADDRESS { 1 } else { 2 };
        held.push(quic_peer(host, &listener).await);
    }
    for _ in 0..MAX_PLACES_PER_ADDRESS + 1 {
        assert!(is_refused(3, &listener).await);
    }
    assert_eq!(listener.places.total(), MAX_CONCURRENT_ACCEPTS);
}

#[tokio::test]
async fn a_dropped_listener_frees_every_place() {
    ensure_rustls_ring_provider();
    let (settings, _) = client_bytes().await;
    let mut listener = listener(HANDSHAKE).await;
    let places = Arc::clone(&listener.places);
    let _lingering = linger_from(1..=1, 1, &listener, &settings).await;
    let unknown = Session::from(1, &mut listener).await;
    let mut known = Session::from(1, &mut listener).await;
    known.stream.peer_authenticated();
    let _handshake = quic_peer(1, &listener).await;
    assert_eq!(places.total(), 3);

    drop(listener);
    settles(&places, 1, "only the stream that is still held").await;
    drop(unknown);
    settles(&places, 0, "that stream dropped").await;
    drop(known);
    settles(&places, 0, "the authenticated one dropped").await;
}

/// Reads the next packet that `from` sent. The system can give `sink` the port of an earlier one, to
/// which the closing packet of the client before may still be on its way.
async fn packet_from(from: SocketAddr, sink: &UdpSocket, packet: &mut [u8]) -> usize {
    timeout(WAIT, async {
        loop {
            let (length, sender) = sink.recv_from(packet).await.expect("packet");
            if sender == from {
                return length;
            }
        }
    })
    .await
    .expect("in time")
}

/// An attempt whose address is never proven: the first packets of a real client, sent again from
/// `host` by a socket that answers nothing. With `gives_up` the client's own packet that ends the
/// attempt follows. Returns the socket, and whether the listener answered with a `Retry`.
async fn unproven(host: u8, listener: &WtListener, gives_up: bool) -> (UdpSocket, bool) {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("sink");
    let client = raw_client(1, listener.certhash());
    let _connecting = client
        .connect(sink.local_addr().expect("addr"), "127.0.0.1")
        .expect("connect");
    let socket = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, host), 0))
        .await
        .expect("bind");
    let from = client.local_addr().expect("addr");
    let mut packet = vec![0; 65536];
    let length = packet_from(from, &sink, &mut packet).await;
    socket
        .send_to(&packet[..length], listener.local_addr())
        .await
        .expect("send");
    let mut answer = vec![0; 65536];
    let read = timeout(WAIT, socket.recv(&mut answer)).await;
    read.expect("in time").expect("answer");
    // A long header of the type `Retry`.
    let asked = answer[0] & 0xb0 == 0xb0;
    if gives_up && !asked {
        // A slow answer lets the client send its first packets again. Nothing else runs between
        // here and the close, so the next packet is the closing one.
        while sink.try_recv(&mut packet).is_ok() {}
        client.close(quinn::VarInt::from_u32(0), b"");
        let length = packet_from(from, &sink, &mut packet).await;
        socket
            .send_to(&packet[..length], listener.local_addr())
            .await
            .expect("send");
    }
    (socket, asked)
}

/// Dials the listener through a relay, and returns how many `Retry` packets the listener sent.
async fn retries_for_a_dial(listener: &mut WtListener) -> usize {
    let any = (Ipv4Addr::LOCALHOST, 0);
    let front = UdpSocket::bind(any).await.expect("front");
    let back = UdpSocket::bind(any).await.expect("back");
    back.connect(listener.local_addr()).await.expect("connect");
    let url = format!(
        "wt://{}?certhash={}",
        front.local_addr().expect("addr"),
        listener.certhash()
    );
    let mut retries = 0;
    let relay = async {
        let (mut up, mut down) = (vec![0; 65536], vec![0; 65536]);
        let mut client = None;
        loop {
            tokio::select! {
                read = front.recv_from(&mut up) => {
                    let (length, from) = read.expect("from the client");
                    client = Some(from);
                    back.send(&up[..length]).await.expect("to the listener");
                }
                read = back.recv(&mut down) => {
                    let length = read.expect("from the listener");
                    retries += usize::from(down[0] & 0xb0 == 0xb0);
                    let to = client.expect("the client spoke first");
                    front.send_to(&down[..length], to).await.expect("to the client");
                }
            }
        }
    };
    let session = async {
        let mut dialed = WtDialer::new().dial(&url).await.expect("dial");
        let mut accepted = listener.accept().await.expect("accept");
        dialed.send_chunk(b"ping").await.expect("send");
        let mut buf = [0; 4];
        assert_eq!(accepted.recv_chunk(&mut buf).await.expect("read"), 4);
    };
    tokio::select! {
        () = relay => {}
        read = timeout(WAIT, session) => read.expect("session in time"),
    }
    retries
}

#[tokio::test]
async fn a_proven_client_gets_in_while_unproven_attempts_hold_half() {
    ensure_rustls_ring_provider();
    let mut listener = listener(WAIT * 2).await;
    let attempts = MAX_CONCURRENT_ACCEPTS * 2;
    let (mut held, mut asked) = (Vec::new(), 0);
    for attempt in 0..attempts {
        let host = 2 + (attempt % 2) as u8;
        let (socket, retry) = unproven(host, &listener, false).await;
        held.push(socket);
        asked += usize::from(retry);
    }
    Session::from(4, &mut listener).await.assert_alive().await;
    assert_eq!(asked, attempts - MAX_CONCURRENT_ACCEPTS / 2);
}

#[tokio::test]
async fn a_listener_asks_for_proof_only_once_it_is_half_full() {
    ensure_rustls_ring_provider();
    let mut listener = listener(WAIT * 6).await;
    let below = MAX_CONCURRENT_ACCEPTS / 2 - 1;
    let mut held = Vec::new();
    for attempt in 0..below {
        // Two addresses, so that neither has half of its share.
        let (socket, retry) = unproven(2 + (attempt % 2) as u8, &listener, false).await;
        assert!(!retry, "asked at {attempt} attempts");
        held.push(socket);
    }
    assert_eq!(retries_for_a_dial(&mut listener).await, 0);
    assert!(
        closed(|| listener.places.held_by(localhost().ip())).await,
        "the session stayed"
    );

    let (socket, retry) = unproven(4, &listener, false).await;
    assert!(!retry);
    held.push(socket);
    assert_eq!(retries_for_a_dial(&mut listener).await, 1);
}

#[tokio::test]
async fn attempts_that_give_up_do_not_take_the_places_of_proven_clients() {
    ensure_rustls_ring_provider();
    let mut listener = listener(WAIT * 2).await;
    // Each frees its handshake slot at once, and its place a few seconds later.
    for _ in 0..MAX_PLACES_PER_ADDRESS * 2 {
        unproven(2, &listener, true).await;
    }
    Session::from(2, &mut listener).await.assert_alive().await;
    assert!(listener.places.total() <= MAX_PLACES_PER_ADDRESS / 2 + 1);

    for attempt in 0..MAX_PLACES * 2 {
        unproven(3 + (attempt % 10) as u8, &listener, true).await;
    }
    Session::from(3, &mut listener).await.assert_alive().await;
    assert!(listener.places.total() <= MAX_PLACES / 2 + 2);
}
