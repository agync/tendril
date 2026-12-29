//! A dial whose connection ends before its session is open, because one end misread the settings.

use std::collections::BTreeSet;

use wtransport::proto::bytes::{BufferReader, BytesReader};
use wtransport::proto::frame::FrameKind;
use wtransport::proto::stream::uniremote::{MaybeUpgradeH3, StreamUniRemoteQuic};

use super::*;

/// `H3_FRAME_UNEXPECTED`.
const FRAME_UNEXPECTED: quinn::VarInt = quinn::VarInt::from_u32(261);

/// A `SETTINGS` frame of the library, how much of it gets lost, and the code that the rest ends in.
struct Split {
    settings: [u8; 24],
    lost: usize,
    code: quinn::VarInt,
}

const SPLITS: [Split; 3] = [
    // The rest has `HEADERS` without content.
    Split {
        settings: [
            4, 22, 1, 0, 7, 0, 8, 1, 0x33, 1, 0xab, 0x60, 0x37, 0x42, 1, 0xc0, 0, 0, 0, 0xc6, 0x71,
            0x70, 0x6a, 1,
        ],
        lost: 1,
        code: FRAME_UNEXPECTED,
    },
    // The rest has `DATA` of 727 MB.
    Split {
        settings: [
            4, 22, 7, 0, 0xab, 0x60, 0x37, 0x42, 1, 1, 0, 8, 1, 0x33, 1, 0xc0, 0, 0, 0, 0xc6, 0x71,
            0x70, 0x6a, 1,
        ],
        lost: 1,
        code: quinn::VarInt::from_u32(263),
    },
    // The rest has a frame of a reserved type, which is allowed only after the settings.
    Split {
        settings: [
            4, 22, 0xc0, 0, 0, 0, 0xc6, 0x71, 0x70, 0x6a, 1, 1, 0, 0x33, 1, 7, 0, 8, 1, 0xab, 0x60,
            0x37, 0x42, 1,
        ],
        lost: 6,
        code: quinn::VarInt::from_u32(266),
    },
];

/// A host whose connections the test serves one by one.
fn host() -> (quinn::Endpoint, String) {
    host_with(raw_server_config())
}

fn host_with((config, certhash): (quinn::ServerConfig, String)) -> (quinn::Endpoint, String) {
    let server = quinn::Endpoint::server(config, localhost()).expect("server");
    let addr = server.local_addr().expect("addr");
    (server, format!("wt://{addr}?certhash={certhash}"))
}

async fn connection(server: &quinn::Endpoint) -> quinn::Connection {
    let incoming = timeout(WAIT, server.accept()).await.expect("in time");
    incoming.expect("incoming").await.expect("quic")
}

async fn request(server: &quinn::Endpoint) -> wtransport::endpoint::SessionRequest {
    let incoming = timeout(WAIT, server.accept()).await.expect("in time");
    let connecting = incoming.expect("incoming").accept().expect("accept");
    let request = IncomingSessionFuture::with_quic_connecting(connecting).await;
    request.expect("request")
}

/// Serves the next connection as a listener does, and reads `ping` from its stream.
async fn serve(server: &quinn::Endpoint) -> (Connection, SendStream, RecvStream) {
    let conn = request(server).await.accept().await.expect("session");
    let (send, mut recv) = conn.accept_bi().await.expect("stream");
    let mut buf = [0; 4];
    recv.read_exact(&mut buf).await.expect("ping");
    assert_eq!(&buf, b"ping");
    (conn, send, recv)
}

async fn no_more_connections(server: &quinn::Endpoint) -> bool {
    let next = timeout(Duration::from_millis(500), server.accept());
    next.await.is_err()
}

type Dial = JoinHandle<Result<Box<dyn PathStream>, RuntimeError>>;

fn dial(url: String, limit: Duration) -> Dial {
    tokio::spawn(async move {
        let dialer = WtDialer::new().with_connect_timeout(limit);
        dialer.dial(&url).await
    })
}

async fn failure(dial: Dial) -> RuntimeError {
    // Shorter than the connect timeout.
    let done = timeout(WAIT / 2, dial).await.expect("in time");
    done.expect("join").err().expect("the dial went through")
}

/// Makes the library at the other end drop what it was reading, and returns once it has. A stream of
/// a reserved type is all that takes: the library lets go of it, which the sender is told.
async fn interrupt(conn: &quinn::Connection) {
    let mut stream = conn.open_uni().await.expect("open uni");
    stream.write_all(&[0x21]).await.expect("reserved type");
    let stopped = timeout(WAIT, stream.stopped()).await.expect("in time");
    stopped.expect("stopped");
}

/// Sends the settings so that the other end loses the first part of them. Returns the control
/// stream, which has to stay open.
async fn split_settings(conn: &quinn::Connection, split: &Split) -> quinn::SendStream {
    let (lost, rest) = split.settings.split_at(split.lost);
    let mut control = conn.open_uni().await.expect("control");
    let first = [&[0], lost].concat();
    control.write_all(&first).await.expect("first part");
    // By the end of the first one the other end has read that part, if it had not before.
    interrupt(conn).await;
    interrupt(conn).await;
    control.write_all(rest).await.expect("rest");
    control
}

/// The code with which the other end closed `conn`.
async fn closed_with(conn: &quinn::Connection) -> quinn::VarInt {
    match timeout(WAIT / 2, conn.closed()).await.expect("stays open") {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code,
        other => panic!("{other}"),
    }
}

async fn assert_carries_data(dial: Dial, server: &quinn::Endpoint) {
    let session = async {
        let mut stream = timeout(WAIT, dial).await.expect("in time").expect("join");
        let stream = stream.as_mut().expect("dial");
        stream.send_chunk(b"ping").await.expect("send");
        // Kept until the host has read it.
        tokio::time::sleep(WAIT).await;
    };
    tokio::select! {
        () = session => panic!("the host read nothing"),
        _ = serve(server) => {}
    }
}

/// What the library makes of `rest` in place of a `SETTINGS` frame: the code it closes with, or
/// `None` while it waits for more.
fn misread(rest: &[u8]) -> Option<ErrorCode> {
    let stream = StreamUniRemoteQuic::accept_uni().upgrade(&mut BufferReader::new(&[0]));
    let Ok(MaybeUpgradeH3::H3(mut control)) = stream else {
        panic!("not a control stream");
    };
    match control.read_frame_from_buffer(&mut BufferReader::new(rest)) {
        Ok(None) => None,
        Ok(Some(frame)) => {
            assert!(!matches!(frame.kind(), FrameKind::Settings), "{rest:?}");
            // As the library's `RemoteSettingsStream` does.
            Some(ErrorCode::MissingSettings)
        }
        Err(code) => Some(code),
    }
}

fn each_order(entries: &mut [Vec<u8>], from: usize, visit: &mut impl FnMut(&[u8])) {
    if from == entries.len() {
        visit(&entries.concat());
    }
    for next in from..entries.len() {
        entries.swap(from, next);
        each_order(entries, from + 1, visit);
        entries.swap(from, next);
    }
}

#[tokio::test]
async fn no_order_of_the_settings_ends_in_another_code() {
    ensure_rustls_ring_provider();
    let (stream, _) = client_bytes().await;
    let (head, payload) = stream[1..].split_at(2);
    let mut reader = BufferReader::new(payload);
    let mut entries = Vec::new();
    while reader.capacity() > 0 {
        let start = reader.offset();
        reader.get_varint().expect("id");
        reader.get_varint().expect("value");
        entries.push(payload[start..reader.offset()].to_vec());
    }
    assert_eq!(entries.len(), 6);

    let mut codes = BTreeSet::new();
    each_order(&mut entries, 0, &mut |payload| {
        let frame = [head, payload].concat();
        // However often it is interrupted, the last time decides where it goes on.
        for lost in 1..frame.len() {
            codes.extend(misread(&frame[lost..]).map(|code| code.to_code().into_inner()));
        }
    });
    let retried = SPLIT_FRAME_ERRORS.map(|code| code.to_code().into_inner());
    assert_eq!(codes, BTreeSet::from(retried));
}

#[tokio::test]
async fn a_new_dial_works_after_the_listener_misread_the_settings() {
    ensure_rustls_ring_provider();
    let mut listener = listener(WAIT * 2).await;
    let mut client = quinn::Endpoint::client(localhost()).expect("client");
    client.set_default_client_config(client_config(listener.certhash()).quic_config().clone());
    for split in &SPLITS {
        let conn = client
            .connect(listener.local_addr(), "127.0.0.1")
            .expect("connect")
            .await
            .expect("quic");
        let _control = split_settings(&conn, split).await;
        assert_eq!(closed_with(&conn).await, split.code);

        let mut dialed = WtDialer::new()
            .dial(&listener.local_endpoint())
            .await
            .expect("dial");
        let mut accepted = listener.accept().await.expect("accept");
        dialed.send_chunk(b"ping").await.expect("send");
        let mut buf = [0; 4];
        assert_eq!(accepted.recv_chunk(&mut buf).await.expect("read"), 4);
    }
}

#[tokio::test]
async fn a_dial_is_tried_again_after_the_host_misread_the_settings() {
    ensure_rustls_ring_provider();
    for split in &SPLITS {
        let (server, url) = host();
        let dial = dial(url, WAIT);
        connection(&server).await.close(split.code, b"");
        assert_carries_data(dial, &server).await;
    }
}

#[tokio::test]
async fn a_dial_is_tried_again_after_it_misread_the_settings() {
    ensure_rustls_ring_provider();
    for split in &SPLITS {
        let (server, url) = host();
        let dial = dial(url, WAIT);
        let conn = connection(&server).await;
        let _control = split_settings(&conn, split).await;
        assert_eq!(closed_with(&conn).await, split.code);
        assert_carries_data(dial, &server).await;
    }
}

#[tokio::test]
async fn a_dial_is_tried_again_only_once() {
    ensure_rustls_ring_provider();
    let (server, url) = host();
    let dial = dial(url, WAIT);
    for _ in 0..2 {
        connection(&server).await.close(FRAME_UNEXPECTED, b"");
    }
    let err = failure(dial).await;
    assert!(err.to_string().contains("closed by peer: 261"), "{err}");
    assert!(no_more_connections(&server).await, "a third try");
}

#[tokio::test]
async fn a_dial_is_not_tried_again_after_another_close() {
    ensure_rustls_ring_provider();
    // None, `H3_NO_ERROR`, `H3_FRAME_ERROR` and `H3_REQUEST_REJECTED`.
    for code in [0u32, 256, 262, 267] {
        let (server, url) = host();
        let dial = dial(url, WAIT);
        connection(&server).await.close(code.into(), b"");
        let err = failure(dial).await.to_string();
        assert!(err.contains(&format!("closed by peer: {code}")), "{err}");
        assert!(no_more_connections(&server).await, "a second try");
    }
}

#[tokio::test]
async fn a_refused_dial_is_not_tried_again() {
    ensure_rustls_ring_provider();
    let (server, url) = host();
    let dial = dial(url, WAIT);
    request(&server).await.not_found().await;
    let err = failure(dial).await;
    assert!(err.to_string().contains("rejected"), "{err}");
    assert!(no_more_connections(&server).await, "a second try");
}

#[tokio::test]
async fn a_dial_refused_by_a_full_listener_is_not_tried_again() {
    ensure_rustls_ring_provider();
    let (server, url) = host();
    let dial = dial(url, WAIT);
    let incoming = timeout(WAIT, server.accept()).await.expect("in time");
    incoming.expect("incoming").refuse();
    failure(dial).await;
    assert!(no_more_connections(&server).await, "a second try");
}

#[tokio::test]
async fn a_dial_with_a_wrong_certificate_hash_is_not_tried_again() {
    ensure_rustls_ring_provider();
    let (server, _) = host();
    let addr = server.local_addr().expect("addr");
    let wrong = b64url_encode(&[7; 32]);
    let dial = dial(format!("wt://{addr}?certhash={wrong}"), WAIT);
    let incoming = timeout(WAIT, server.accept()).await.expect("in time");
    assert!(incoming.expect("incoming").await.is_err());
    failure(dial).await;
    assert!(no_more_connections(&server).await, "a second try");
}

#[tokio::test]
async fn a_dial_is_not_tried_again_once_its_session_is_open() {
    ensure_rustls_ring_provider();
    let (mut config, certhash) = raw_server_config();
    let mut transport = quinn::TransportConfig::default();
    // The session takes it, so the dial waits for the stream of the caller.
    transport.max_concurrent_bidi_streams(1u32.into());
    config.transport_config(Arc::new(transport));
    let (server, url) = host_with((config, certhash));
    let dial = dial(url, WAIT);
    let conn = request(&server).await.accept().await.expect("session");
    // Until the dial has read the answer.
    interrupt(conn.quic_connection()).await;
    interrupt(conn.quic_connection()).await;
    conn.quic_connection().close(FRAME_UNEXPECTED, b"");
    let err = failure(dial).await;
    assert!(err.to_string().contains("open_bi failed"), "{err}");
    assert!(no_more_connections(&server).await, "a second try");
}

#[tokio::test]
async fn the_new_try_stays_within_the_connect_timeout() {
    ensure_rustls_ring_provider();
    async fn pass(time: Duration) {
        tokio::time::pause();
        tokio::time::advance(time).await;
        tokio::time::resume();
    }
    // More than half of the limit, twice.
    let more_than_half = WAIT + Duration::from_secs(1);
    let (server, url) = host();
    let dial = dial(url, WAIT * 2);
    let first = connection(&server).await;
    pass(more_than_half).await;
    first.close(FRAME_UNEXPECTED, b"");
    // The second one is never answered.
    let _second = connection(&server).await;
    pass(more_than_half).await;
    let err = failure(dial).await;
    assert!(matches!(err, RuntimeError::Timeout(_)), "{err}");
}

#[tokio::test]
async fn a_dial_cancelled_during_the_new_try_keeps_no_connection() {
    ensure_rustls_ring_provider();
    let (server, url) = host();
    let dial = dial(url, WAIT);
    connection(&server).await.close(FRAME_UNEXPECTED, b"");
    let second = connection(&server).await;
    let _streams = half_headers(&second).await;
    dial.abort();
    assert!(
        closed(|| server.open_connections()).await,
        "the dialer kept a connection"
    );
}

#[tokio::test]
async fn the_new_try_goes_to_the_same_address_without_a_lookup() {
    ensure_rustls_ring_provider();
    let (server, url) = host();
    let addr = server.local_addr().expect("addr");
    // No resolver knows this name.
    let url = url.replace("127.0.0.1", "host.invalid");
    let dial = tokio::spawn(async move {
        let parsed = parse_wt_url(&url).expect("url");
        WtDialer::new().dial_addr(&parsed, addr, "host").await
    });
    connection(&server).await.close(FRAME_UNEXPECTED, b"");
    assert_carries_data(dial, &server).await;
}
