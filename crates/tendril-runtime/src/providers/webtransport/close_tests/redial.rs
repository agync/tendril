//! Split-frame tolerance and fail-closed HTTP/3 framing checks for `WtListener` and `WtDialer`.

use super::super::h3;
use super::*;

/// A host whose connections the test serves one by one.
fn host() -> (quinn::Endpoint, String) {
    let (config, certhash) = raw_server_config();
    let server = quinn::Endpoint::server(config, localhost()).expect("server");
    let addr = server.local_addr().expect("addr");
    (server, format!("wt://{addr}?certhash={certhash}"))
}

async fn connection(server: &quinn::Endpoint) -> quinn::Connection {
    let incoming = timeout(WAIT, server.accept()).await.expect("in time");
    incoming.expect("incoming").await.expect("quic")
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
    let done = timeout(WAIT / 2, dial).await.expect("in time");
    done.expect("join").err().expect("the dial went through")
}

/// The application close code with which the peer closed `conn`.
async fn closed_with(conn: &quinn::Connection) -> quinn::VarInt {
    match timeout(WAIT / 2, conn.closed()).await.expect("stays open") {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code,
        other => panic!("expected ApplicationClosed, got {other}"),
    }
}

async fn write_byte_by_byte(stream: &mut quinn::SendStream, bytes: &[u8]) {
    for &b in bytes {
        stream.write_all(&[b]).await.expect("write byte");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test]
async fn listener_accepts_one_byte_split_settings_and_connect_on_first_connection() {
    ensure_rustls_ring_provider();
    let mut listener = listener(WAIT).await;
    let mut client = quinn::Endpoint::client(localhost()).expect("client");
    client.set_default_client_config(client_config(listener.certhash()));

    let conn = client
        .connect(listener.local_addr(), "127.0.0.1")
        .expect("connect")
        .await
        .expect("quic");

    // Open GREASE uni stream (must be stopped with H3_STREAM_CREATION_ERROR) and QPACK 0x02/0x03
    // streams (must stay open) before the control stream.
    let mut grease = conn.open_uni().await.expect("grease");
    grease.write_all(&[0x21]).await.expect("grease type");
    let mut qpack_enc = conn.open_uni().await.expect("qpack enc");
    qpack_enc.write_all(&[0x02]).await.expect("qpack enc type");
    let mut qpack_dec = conn.open_uni().await.expect("qpack dec");
    qpack_dec.write_all(&[0x03]).await.expect("qpack dec type");

    let (settings, request) = client_bytes();
    let mut control = conn.open_uni().await.expect("control");
    write_byte_by_byte(&mut control, &settings).await;

    let (mut connect_send, mut connect_recv) = conn.open_bi().await.expect("connect");
    let session_id = u64::from(connect_send.id());
    write_byte_by_byte(&mut connect_send, &request).await;

    // Listener must answer 200 on the very first connection.
    let mut resp_buf = [0u8; 64];
    let n = timeout(WAIT, connect_recv.read(&mut resp_buf))
        .await
        .expect("resp in time")
        .expect("read")
        .expect("non-empty resp");
    assert!(n >= 5, "expected HEADERS 200 response, got {n} bytes");

    // GREASE stream was stopped with STOP_SENDING(H3_STREAM_CREATION_ERROR); QPACK streams stay
    // alive.
    let grease_stop = timeout(WAIT, grease.stopped())
        .await
        .expect("grease stopped in time")
        .expect("stopped");
    assert_eq!(
        grease_stop,
        Some(quinn::VarInt::from_u32(h3::H3_STREAM_CREATION_ERROR))
    );
    assert!(
        timeout(Duration::from_millis(50), qpack_enc.stopped())
            .await
            .is_err(),
        "listener stopped peer QPACK encoder stream"
    );
    assert!(
        timeout(Duration::from_millis(50), qpack_dec.stopped())
            .await
            .is_err(),
        "listener stopped peer QPACK decoder stream"
    );

    // Open WT bidi stream with 0x41 + session_id split across writes and carry payload.
    let (mut wt_send, _wt_recv) = conn.open_bi().await.expect("wt bi");
    let mut hdr = Vec::new();
    h3::encode_varint(&mut hdr, h3::WT_BIDI_SIGNAL).unwrap();
    h3::encode_varint(&mut hdr, session_id).unwrap();
    write_byte_by_byte(&mut wt_send, &hdr).await;
    wt_send.write_all(b"ping").await.expect("ping");

    let mut accepted = timeout(WAIT, listener.accept())
        .await
        .expect("accept in time")
        .expect("accept");
    let mut buf = [0u8; 4];
    let got = timeout(WAIT, accepted.recv_chunk(&mut buf))
        .await
        .expect("recv in time")
        .expect("recv");
    assert_eq!(&buf[..got], b"ping");
}

#[tokio::test]
async fn dialer_accepts_one_byte_split_settings_and_response_on_first_connection() {
    ensure_rustls_ring_provider();
    let (server, url) = host();
    let dial_task = dial(url, WAIT);

    let conn = connection(&server).await;

    // Server sends GREASE uni stream, QPACK streams, then 1-byte-split SETTINGS.
    let mut grease = conn.open_uni().await.expect("grease");
    grease.write_all(&[0x21]).await.expect("grease type");
    let mut qpack_enc = conn.open_uni().await.expect("qpack enc");
    qpack_enc.write_all(&[0x02]).await.expect("qpack enc type");
    let mut qpack_dec = conn.open_uni().await.expect("qpack dec");
    qpack_dec.write_all(&[0x03]).await.expect("qpack dec type");

    let srv_settings = h3::encode_control_settings(true);
    let mut srv_ctrl = conn.open_uni().await.expect("srv ctrl");
    write_byte_by_byte(&mut srv_ctrl, &srv_settings).await;

    // Read client control stream and CONNECT stream.
    let mut cli_ctrl = conn.accept_uni().await.expect("cli ctrl");
    assert_eq!(
        h3::read_varint(&mut cli_ctrl).await.unwrap(),
        Some(h3::UNI_CONTROL)
    );
    let (ft, flen) = h3::read_frame_header(&mut cli_ctrl).await.unwrap().unwrap();
    assert_eq!(ft, h3::FRAME_SETTINGS);
    let mut payload = vec![0u8; flen as usize];
    cli_ctrl.read_exact(&mut payload).await.unwrap();
    h3::parse_and_validate_settings(&payload, h3::PeerRole::Client).unwrap();

    let (mut connect_send, mut connect_recv) = conn.accept_bi().await.expect("connect");
    let session_id = u64::from(connect_send.id());
    let (hft, hlen) = h3::read_frame_header(&mut connect_recv)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hft, h3::FRAME_HEADERS);
    let mut hbuf = vec![0u8; hlen as usize];
    connect_recv.read_exact(&mut hbuf).await.unwrap();
    let req = h3::decode_qpack_headers(&hbuf).unwrap();
    h3::validate_connect_request(&req).unwrap();

    // Send 200 HEADERS response byte-by-byte.
    let resp = h3::encode_connect_response_frame(false).unwrap();
    write_byte_by_byte(&mut connect_send, &resp).await;

    let (_wt_send, mut wt_recv) = conn.accept_bi().await.expect("wt bi");
    assert_eq!(
        h3::read_varint(&mut wt_recv).await.unwrap(),
        Some(h3::WT_BIDI_SIGNAL)
    );
    assert_eq!(
        h3::read_varint(&mut wt_recv).await.unwrap(),
        Some(session_id)
    );

    let mut dialed = timeout(WAIT, dial_task)
        .await
        .expect("dial in time")
        .expect("join")
        .expect("dial succeeded on first try");
    dialed.send_chunk(b"ping").await.expect("send");
    let mut got = [0u8; 4];
    wt_recv.read_exact(&mut got).await.expect("ping");
    assert_eq!(&got, b"ping");

    assert!(
        no_more_connections(&server).await,
        "dialer opened a second connection"
    );
}

#[tokio::test]
async fn listener_closes_promptly_on_invalid_control_frames() {
    ensure_rustls_ring_provider();
    let listener = listener(WAIT).await;
    let mut client = quinn::Endpoint::client(localhost()).expect("client");
    client.set_default_client_config(client_config(listener.certhash()));

    // Non-SETTINGS first frame (DATA) -> H3_MISSING_SETTINGS (0x010a).
    let conn = client
        .connect(listener.local_addr(), "127.0.0.1")
        .expect("connect")
        .await
        .expect("quic");
    let mut ctrl = conn.open_uni().await.expect("ctrl");
    ctrl.write_all(&[h3::UNI_CONTROL as u8, h3::FRAME_DATA as u8, 0x00])
        .await
        .expect("write");
    assert_eq!(
        closed_with(&conn).await,
        quinn::VarInt::from_u32(h3::H3_MISSING_SETTINGS)
    );

    // Oversized SETTINGS payload (> 4096 B) -> H3_EXCESSIVE_LOAD (0x0107) without sending payload.
    let conn = client
        .connect(listener.local_addr(), "127.0.0.1")
        .expect("connect")
        .await
        .expect("quic");
    let mut ctrl = conn.open_uni().await.expect("ctrl");
    let mut oversized = Vec::new();
    h3::encode_varint(&mut oversized, h3::UNI_CONTROL).unwrap();
    h3::encode_varint(&mut oversized, h3::FRAME_SETTINGS).unwrap();
    h3::encode_varint(&mut oversized, (h3::MAX_SETTINGS_PAYLOAD + 1) as u64).unwrap();
    ctrl.write_all(&oversized).await.expect("write");
    assert_eq!(
        closed_with(&conn).await,
        quinn::VarInt::from_u32(h3::H3_EXCESSIVE_LOAD)
    );

    // Truncated SETTINGS frame closed with FIN -> H3_FRAME_ERROR (0x0106).
    let conn = client
        .connect(listener.local_addr(), "127.0.0.1")
        .expect("connect")
        .await
        .expect("quic");
    let mut ctrl = conn.open_uni().await.expect("ctrl");
    ctrl.write_all(&[h3::UNI_CONTROL as u8, h3::FRAME_SETTINGS as u8, 10, 1, 0])
        .await
        .expect("write");
    ctrl.finish().expect("finish");
    assert_eq!(
        closed_with(&conn).await,
        quinn::VarInt::from_u32(h3::H3_FRAME_ERROR)
    );
}

#[tokio::test]
async fn dialer_closes_promptly_without_retry_on_bad_server_or_rejection() {
    ensure_rustls_ring_provider();

    // Non-SETTINGS first frame from server -> dialer closes with H3_MISSING_SETTINGS, no retry.
    let (server, url) = host();
    let dial_task = dial(url, WAIT);
    let conn = connection(&server).await;
    let mut ctrl = conn.open_uni().await.expect("ctrl");
    ctrl.write_all(&[h3::UNI_CONTROL as u8, h3::FRAME_DATA as u8, 0x00])
        .await
        .expect("write");
    assert_eq!(
        closed_with(&conn).await,
        quinn::VarInt::from_u32(h3::H3_MISSING_SETTINGS)
    );
    let _ = failure(dial_task).await;
    assert!(no_more_connections(&server).await, "unexpected retry");

    // 404 rejection on CONNECT -> dialer fails with "rejected", no retry.
    let (server, url) = host();
    let dial_task = dial(url, WAIT);
    let conn = connection(&server).await;
    let mut ctrl = conn.open_uni().await.expect("ctrl");
    ctrl.write_all(&h3::encode_control_settings(true))
        .await
        .expect("settings");
    let _cli_ctrl = conn.accept_uni().await.expect("cli ctrl");
    let (mut connect_send, mut connect_recv) = conn.accept_bi().await.expect("connect");
    let _ = h3::read_frame_header(&mut connect_recv).await;
    let block = h3::encode_qpack_headers(&[(":status", "404")]);
    let mut frame = Vec::new();
    h3::encode_varint(&mut frame, h3::FRAME_HEADERS).unwrap();
    h3::encode_varint(&mut frame, block.len() as u64).unwrap();
    frame.extend_from_slice(&block);
    connect_send.write_all(&frame).await.expect("404");
    let err = failure(dial_task).await;
    assert!(err.to_string().contains("rejected"), "{err}");
    assert!(no_more_connections(&server).await, "unexpected retry");

    // Refused by a full listener -> no retry.
    let (server, url) = host();
    let dial_task = dial(url, WAIT);
    let incoming = timeout(WAIT, server.accept()).await.expect("in time");
    incoming.expect("incoming").refuse();
    let _ = failure(dial_task).await;
    assert!(no_more_connections(&server).await, "unexpected retry");

    // Wrong certificate hash -> no retry.
    let (server, _) = host();
    let addr = server.local_addr().expect("addr");
    let wrong = b64url_encode(&[7; 32]);
    let dial_task = dial(format!("wt://{addr}?certhash={wrong}"), WAIT);
    let incoming = timeout(WAIT, server.accept()).await.expect("in time");
    assert!(incoming.expect("incoming").await.is_err());
    let _ = failure(dial_task).await;
    assert!(no_more_connections(&server).await, "unexpected retry");
}

#[tokio::test]
async fn a_cancelled_dial_keeps_no_connection() {
    ensure_rustls_ring_provider();
    let (server, url) = host();
    let dial_task = dial(url, WAIT);
    let conn = connection(&server).await;
    // Dialers grant 0 peer-initiated bidi streams, so test with a half-open uni stream.
    let _streams = half_uni_header(&conn).await;
    dial_task.abort();
    assert!(
        closed(|| server.open_connections()).await,
        "the dialer kept a connection"
    );
}

#[tokio::test]
async fn dial_addr_uses_pinned_address_without_dns_lookup() {
    ensure_rustls_ring_provider();
    let mut listener = listener(WAIT).await;
    let addr = listener.local_addr();
    // No resolver knows this name.
    let url = format!(
        "wt://host.invalid:{}?certhash={}",
        addr.port(),
        listener.certhash()
    );
    let parsed = parse_wt_url(&url).expect("url");
    let dial_task =
        tokio::spawn(async move { WtDialer::new().dial_addr(&parsed, addr, "host").await });
    let mut accepted = timeout(WAIT, listener.accept())
        .await
        .expect("accept in time")
        .expect("accept");
    let mut dialed = timeout(WAIT, dial_task)
        .await
        .expect("dial in time")
        .expect("join")
        .expect("dial");
    dialed.send_chunk(b"ping").await.expect("send");
    let mut buf = [0u8; 4];
    assert_eq!(accepted.recv_chunk(&mut buf).await.expect("read"), 4);
}
