//! Delegated meeting tickets on `/v1/relay` (`spec/relay-v1.md` Section 2.5.1).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use tendril_core::crypto::{b64url_decode_array, b64url_encode};
use tendril_core::meeting::{MeetingRelayHost, mint_meeting_ticket};
use tendril_core::relay_auth::{
    RelayAuthRole, RelayTicket, compute_relay_auth_hmac_b64, mint_relay_ticket,
};
use tendril_relay::server::{ClientWsStream, MeetingTicketConfig};
use tendril_relay::{
    RelayAuthProof, RelayAuthScope, RelayClientMsg, RelayConfig, RelayError, RelayHandle,
    RelayServer, RelayServerMsg, RelayTestHook, RelayTestPoint, sign_relay_accept,
    sign_relay_register,
};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const BOUND: Duration = Duration::from_secs(5);
const NOW: u64 = 1_800_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pub_of(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn pub_b64(key: &SigningKey) -> String {
    b64url_encode(&pub_of(key))
}

fn issuer_a() -> SigningKey {
    key(0xA1)
}

fn issuer_b() -> SigningKey {
    key(0xA2)
}

fn error(code: &str) -> Option<RelayServerMsg> {
    Some(RelayServerMsg::Error {
        code: code.to_owned(),
    })
}

async fn recv_text(ws: &mut ClientWsStream) -> Option<RelayServerMsg> {
    let next = async {
        while let Some(item) = ws.next().await {
            match item {
                Ok(Message::Text(text)) => return serde_json::from_str(&text).ok(),
                Ok(Message::Ping(_) | Message::Pong(_)) => continue,
                _ => return None,
            }
        }
        None
    };
    tokio::time::timeout(BOUND, next)
        .await
        .expect("control frame within bound")
}

async fn send_text(ws: &mut ClientWsStream, msg: &RelayClientMsg) {
    let text = serde_json::to_string(msg).expect("serialize client msg");
    ws.send(Message::Text(text.into()))
        .await
        .expect("send text msg");
}

async fn assert_closes(ws: &mut ClientWsStream, what: &str) {
    loop {
        let next = tokio::time::timeout(BOUND, ws.next())
            .await
            .unwrap_or_else(|_| panic!("{what} stayed open"));
        match next {
            None | Some(Ok(Message::Close(_)) | Err(_)) => return,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(other)) => panic!("{what} must close, got {other:?}"),
        }
    }
}

struct Clock(Arc<AtomicU64>);

impl Clock {
    fn set(&self, unix: u64) {
        self.0.store(unix, Ordering::Release);
    }
}

fn base_config(clock: &Arc<AtomicU64>) -> RelayConfig {
    let read = Arc::clone(clock);
    RelayConfig {
        allowed_mailboxes: vec![pub_of(&issuer_a()), pub_of(&issuer_b())],
        auth_scope: RelayAuthScope::RegisterOnly,
        meeting: Some(MeetingTicketConfig::default()),
        clock: Some(Arc::new(move || read.load(Ordering::Acquire))),
        accept_timeout: Duration::from_secs(300),
        ..RelayConfig::default()
    }
}

async fn spawn_relay(tweak: impl FnOnce(&mut RelayConfig)) -> (RelayHandle, Clock) {
    let clock = Arc::new(AtomicU64::new(NOW));
    let mut config = base_config(&clock);
    tweak(&mut config);
    let server = RelayServer::bind(config).await.expect("bind relay");
    (server.spawn(), Clock(clock))
}

fn host() -> MeetingRelayHost {
    MeetingRelayHost::new("localhost").expect("host")
}

fn ticket(
    issuer: &SigningKey,
    target: &SigningKey,
    not_before: u64,
    not_after: u64,
) -> RelayTicket {
    mint_meeting_ticket(issuer, &host(), &pub_of(target), not_before, not_after)
        .expect("mint meeting ticket")
}

fn proof(ticket: RelayTicket) -> Option<RelayAuthProof> {
    Some(RelayAuthProof::Ticket { ticket })
}

/// A valid delegated ticket for `target`, `600 s` long and open now.
fn auth(issuer: &SigningKey, target: &SigningKey) -> Option<RelayAuthProof> {
    proof(ticket(issuer, target, NOW - 100, NOW + 500))
}

/// Opens a control socket and sends `register`; returns the socket and the first reply.
async fn register_with(
    url: &str,
    k: &SigningKey,
    auth: Option<RelayAuthProof>,
    fast_open: Option<bool>,
) -> (ClientWsStream, Option<RelayServerMsg>) {
    let (mut ws, _) = connect_async(url).await.expect("connect");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_text(&mut ws).await else {
        panic!("expected challenge");
    };
    let nonce = b64url_decode_array::<32>(&nonce).expect("nonce");
    let (pub_key, sig) = sign_relay_register(k, &host, &nonce);
    send_text(
        &mut ws,
        &RelayClientMsg::Register {
            pub_key,
            sig,
            auth,
            fast_open,
        },
    )
    .await;
    let reply = recv_text(&mut ws).await;
    (ws, reply)
}

async fn register_ok(url: &str, k: &SigningKey, auth: Option<RelayAuthProof>) -> ClientWsStream {
    let (ws, reply) = register_with(url, k, auth, None).await;
    assert!(
        matches!(reply, Some(RelayServerMsg::Registered { .. })),
        "{reply:?}"
    );
    ws
}

async fn register_err(url: &str, k: &SigningKey, auth: Option<RelayAuthProof>, code: &str) {
    let (_ws, reply) = register_with(url, k, auth, None).await;
    assert_eq!(reply, error(code));
}

async fn dial_with(
    url: &str,
    target: &SigningKey,
    conn_id: [u8; 16],
    init_frame: Option<String>,
) -> ClientWsStream {
    let (mut ws, _) = connect_async(url).await.expect("connect dialer");
    assert!(matches!(
        recv_text(&mut ws).await,
        Some(RelayServerMsg::Challenge { .. })
    ));
    send_text(
        &mut ws,
        &RelayClientMsg::Dial {
            target_pub: pub_b64(target),
            conn_id: b64url_encode(&conn_id),
            auth: None,
            init_frame,
        },
    )
    .await;
    ws
}

async fn dial(url: &str, target: &SigningKey, conn_id: [u8; 16]) -> ClientWsStream {
    dial_with(url, target, conn_id, None).await
}

async fn accept_with(
    url: &str,
    k: &SigningKey,
    conn_id: [u8; 16],
    auth: Option<RelayAuthProof>,
) -> ClientWsStream {
    let (mut ws, _) = connect_async(url).await.expect("connect acceptor");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_text(&mut ws).await else {
        panic!("expected challenge");
    };
    let nonce = b64url_decode_array::<32>(&nonce).expect("nonce");
    send_text(
        &mut ws,
        &RelayClientMsg::Accept {
            pub_key: pub_b64(k),
            conn_id: b64url_encode(&conn_id),
            sig: sign_relay_accept(k, &host, &nonce, &conn_id),
            auth,
        },
    )
    .await;
    ws
}

async fn standby_reply(
    url: &str,
    k: &SigningKey,
    auth: Option<RelayAuthProof>,
) -> Option<RelayServerMsg> {
    let (mut ws, _) = connect_async(url).await.expect("connect");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_text(&mut ws).await else {
        panic!("expected challenge");
    };
    let nonce = b64url_decode_array::<32>(&nonce).expect("nonce");
    let (pub_key, sig) = sign_relay_register(k, &host, &nonce);
    send_text(&mut ws, &RelayClientMsg::Standby { pub_key, sig, auth }).await;
    recv_text(&mut ws).await
}

/// Registers `k`, dials it and accepts, returning `(control, dialer, acceptor)` once both
/// sides saw `ready`.
async fn open_stream(
    url: &str,
    issuer: &SigningKey,
    k: &SigningKey,
    conn_id: [u8; 16],
) -> (ClientWsStream, ClientWsStream, ClientWsStream) {
    let mut control = register_ok(url, k, auth(issuer, k)).await;
    let (dialer, acceptor) = dial_and_accept(url, issuer, k, &mut control, conn_id).await;
    (control, dialer, acceptor)
}

/// Like [`open_stream`], with an explicit proof for the registration and the accept.
async fn open_stream_with(
    url: &str,
    k: &SigningKey,
    conn_id: [u8; 16],
    proof: Option<RelayAuthProof>,
) -> (ClientWsStream, ClientWsStream, ClientWsStream) {
    let mut control = register_ok(url, k, proof.clone()).await;
    let mut dialer = dial(url, k, conn_id).await;
    assert!(matches!(
        recv_text(&mut control).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    let mut acceptor = accept_with(url, k, conn_id, proof).await;
    assert!(matches!(
        recv_text(&mut acceptor).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_text(&mut dialer).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    (control, dialer, acceptor)
}

async fn dial_and_accept(
    url: &str,
    issuer: &SigningKey,
    k: &SigningKey,
    control: &mut ClientWsStream,
    conn_id: [u8; 16],
) -> (ClientWsStream, ClientWsStream) {
    let mut dialer = dial(url, k, conn_id).await;
    assert!(matches!(
        recv_text(control).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    let mut acceptor = accept_with(url, k, conn_id, auth(issuer, k)).await;
    assert!(matches!(
        recv_text(&mut acceptor).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_text(&mut dialer).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    (dialer, acceptor)
}

async fn assert_bridged(a: &mut ClientWsStream, b: &mut ClientWsStream, payload: &[u8]) {
    a.send(Message::Binary(payload.to_vec().into()))
        .await
        .expect("send bridged frame");
    let got = tokio::time::timeout(BOUND, b.next())
        .await
        .expect("bridged frame in time")
        .expect("bridge open")
        .expect("frame");
    assert_eq!(got, Message::Binary(payload.to_vec().into()));
}

async fn bind_err(tweak: impl FnOnce(&mut RelayConfig)) -> String {
    let clock = Arc::new(AtomicU64::new(NOW));
    let mut config = base_config(&clock);
    tweak(&mut config);
    match RelayServer::bind(config).await {
        Err(RelayError::InvalidConfig(msg)) => msg,
        Err(other) => panic!("expected InvalidConfig, got {other:?}"),
        Ok(_) => panic!("bind must refuse"),
    }
}

#[tokio::test]
async fn r1_startup_refuses_unsafe_meeting_configurations() {
    let msg = bind_err(|c| c.allowed_mailboxes.clear()).await;
    assert!(msg.contains("mailbox allowlist"), "{msg}");

    let overlap = pub_of(&issuer_a());
    let msg = bind_err(|c| c.trusted_issuers = vec![overlap]).await;
    assert!(
        msg.contains("both allowlisted and a trusted issuer")
            && msg.contains(&b64url_encode(&overlap)),
        "{msg}"
    );

    for ttl in [0u64, 1, 1_139, 86_401] {
        bind_err(|c| {
            c.meeting = Some(MeetingTicketConfig {
                max_ttl: Duration::from_secs(ttl),
                ..MeetingTicketConfig::default()
            });
        })
        .await;
    }
    bind_err(|c| {
        c.meeting = Some(MeetingTicketConfig {
            issuer_live_quota: 0,
            ..MeetingTicketConfig::default()
        });
    })
    .await;
    bind_err(|c| {
        c.meeting = Some(MeetingTicketConfig {
            issuer_window_admits: 0,
            ..MeetingTicketConfig::default()
        });
    })
    .await;

    for ttl in [1_140u64, 86_400] {
        let (handle, _clock) = spawn_relay(|c| {
            c.meeting = Some(MeetingTicketConfig {
                max_ttl: Duration::from_secs(ttl),
                ..MeetingTicketConfig::default()
            });
        })
        .await;
        handle.stop().await.expect("stop");
    }
}

#[tokio::test]
async fn r12_non_canonical_host_refuses_an_allowlist_only_meeting_relay() {
    let msg = bind_err(|c| c.host = "Relay.Example.COM:443".to_owned()).await;
    assert!(!msg.is_empty());
    let (handle, _clock) = spawn_relay(|c| c.host = "relay.example.com".to_owned()).await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r2_delegated_register_is_admitted_and_malformed_tickets_are_refused() {
    let (handle, _clock) = spawn_relay(|_| {}).await;
    let url = handle.ws_url();
    let k = key(0x01);
    let issuer = issuer_a();

    let mut control = register_ok(&url, &k, auth(&issuer, &k)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), control.next())
            .await
            .is_err(),
        "registration stays open"
    );

    let target = |seed: u8| key(seed);
    let mint = |role: RelayAuthRole, target_pub: &str, ttl: u64, signer: &SigningKey| {
        proof(
            mint_relay_ticket(signer, "localhost", role, target_pub, NOW - 100, ttl).expect("mint"),
        )
    };
    let t2 = target(0x02);
    let t2_b64 = pub_b64(&t2);
    register_err(
        &url,
        &t2,
        mint(RelayAuthRole::Any, &t2_b64, 600, &issuer),
        "unauthorized",
    )
    .await;
    register_err(
        &url,
        &t2,
        mint(RelayAuthRole::Dial, &t2_b64, 600, &issuer),
        "unauthorized",
    )
    .await;
    register_err(
        &url,
        &t2,
        mint(RelayAuthRole::Register, "*", 600, &issuer),
        "unauthorized",
    )
    .await;
    register_err(
        &url,
        &t2,
        mint(RelayAuthRole::Register, &t2_b64, 1_201, &issuer),
        "unauthorized",
    )
    .await;
    // Ticket for another key, and an issuer that is not allowlisted.
    register_err(&url, &t2, auth(&issuer, &target(0x03)), "unauthorized").await;
    register_err(&url, &t2, auth(&key(0x77), &t2), "unauthorized").await;
    // No proof at all.
    register_err(&url, &t2, None, "unauthorized").await;
    // A ticket exactly at the default cap is admitted.
    let _at_cap = register_ok(
        &url,
        &t2,
        mint(RelayAuthRole::Register, &t2_b64, 1_200, &issuer),
    )
    .await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r2_ticket_above_the_configured_cap_is_refused_and_at_the_cap_is_admitted() {
    let (handle, _clock) = spawn_relay(|c| {
        c.meeting = Some(MeetingTicketConfig {
            max_ttl: Duration::from_secs(1_140),
            ..MeetingTicketConfig::default()
        });
    })
    .await;
    let url = handle.ws_url();
    let k = key(0x04);
    let long = mint_relay_ticket(
        &issuer_a(),
        "localhost",
        RelayAuthRole::Register,
        &pub_b64(&k),
        NOW - 100,
        1_141,
    )
    .expect("mint");
    register_err(&url, &k, proof(long), "unauthorized").await;
    let _ok = register_ok(
        &url,
        &k,
        proof(ticket(&issuer_a(), &k, NOW - 100, NOW + 1_040)),
    )
    .await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r9_a_relay_without_the_feature_refuses_delegated_tickets() {
    let (handle, _clock) = spawn_relay(|c| c.meeting = None).await;
    let url = handle.ws_url();
    let k = key(0x05);
    register_err(&url, &k, auth(&issuer_a(), &k), "unauthorized").await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r3_issuer_binding_holds_while_live_and_as_a_tombstone_until_the_deadline() {
    let (handle, clock) = spawn_relay(|_| {}).await;
    let url = handle.ws_url();
    let k = key(0x06);
    let (a, b) = (issuer_a(), issuer_b());
    // not_after = NOW + 500; the registration ends at not_after + 31.
    let deadline = NOW + 500 + 31;

    let control = register_ok(&url, &k, auth(&a, &k)).await;
    register_err(&url, &k, auth(&b, &k), "unauthorized").await;

    drop(control);
    tokio::time::sleep(Duration::from_millis(200)).await;
    register_err(&url, &k, auth(&b, &k), "unauthorized").await;

    let again = register_ok(&url, &k, auth(&a, &k)).await;
    drop(again);
    tokio::time::sleep(Duration::from_millis(200)).await;

    clock.set(deadline - 1);
    register_err(&url, &k, auth(&b, &k), "unauthorized").await;

    clock.set(deadline);
    let fresh = proof(ticket(&b, &k, deadline - 100, deadline + 400));
    let _taken = register_ok(&url, &k, fresh).await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r4_standby_on_a_delegated_registration_is_unauthorized_whatever_the_proof() {
    let secret = b"relay-shared-secret".to_vec();
    let (handle, _clock) = spawn_relay(move |c| {
        c.auth_secret = Some(zeroize::Zeroizing::new(secret));
    })
    .await;
    let url = handle.ws_url();
    let k = key(0x08);
    let _control = register_ok(&url, &k, auth(&issuer_a(), &k)).await;

    assert_eq!(standby_reply(&url, &k, None).await, error("unauthorized"));
    assert_eq!(
        standby_reply(&url, &k, auth(&issuer_a(), &k)).await,
        error("unauthorized")
    );

    // A valid shared-secret proof admits the standby socket itself, then the delegated check fires.
    let (mut ws, _) = connect_async(&url).await.expect("connect");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_text(&mut ws).await else {
        panic!("expected challenge");
    };
    let nonce_bytes = b64url_decode_array::<32>(&nonce).expect("nonce");
    let mac = compute_relay_auth_hmac_b64(
        b"relay-shared-secret",
        "register",
        &host,
        &nonce_bytes,
        &pub_of(&k),
    )
    .expect("mac");
    let (pub_key, sig) = sign_relay_register(&k, &host, &nonce_bytes);
    send_text(
        &mut ws,
        &RelayClientMsg::Standby {
            pub_key,
            sig,
            auth: Some(RelayAuthProof::Hmac { mac }),
        },
    )
    .await;
    assert_eq!(recv_text(&mut ws).await, error("unauthorized"));
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r5_one_stream_per_registration_and_accept_must_match_the_issuer() {
    let (handle, _clock) = spawn_relay(|_| {}).await;
    let url = handle.ws_url();
    let k = key(0x09);
    let (a, b) = (issuer_a(), issuer_b());
    let mut control = register_ok(&url, &k, auth(&a, &k)).await;

    let mut d1 = dial(&url, &k, [1; 16]).await;
    let mut d2 = dial(&url, &k, [2; 16]).await;
    let mut d3 = dial(&url, &k, [3; 16]).await;
    for _ in 0..3 {
        assert!(matches!(
            recv_text(&mut control).await,
            Some(RelayServerMsg::Incoming { .. })
        ));
    }

    // Another issuer's ticket, a missing proof, and a non-delegated proof are all refused.
    let mut wrong_issuer = accept_with(&url, &k, [1; 16], auth(&b, &k)).await;
    assert_eq!(recv_text(&mut wrong_issuer).await, error("unauthorized"));
    let mut no_proof = accept_with(&url, &k, [1; 16], None).await;
    assert_eq!(recv_text(&mut no_proof).await, error("unauthorized"));

    let mut acceptor = accept_with(&url, &k, [1; 16], auth(&a, &k)).await;
    assert!(matches!(
        recv_text(&mut acceptor).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_text(&mut d1).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    // Every other pending dial fails at the claim.
    assert_eq!(recv_text(&mut d2).await, error("offline"));
    assert_eq!(recv_text(&mut d3).await, error("offline"));

    // A late accept for a dial the claim failed.
    let mut late_accept = accept_with(&url, &k, [2; 16], auth(&a, &k)).await;
    assert_eq!(recv_text(&mut late_accept).await, error("invalid_request"));

    // The spent registration takes no further dial.
    let mut again = dial(&url, &k, [4; 16]).await;
    assert_eq!(recv_text(&mut again).await, error("offline"));
    handle.stop().await.expect("stop");
}

/// Registers `k` under the relay's shared secret (a non-delegated Tier 2 registration).
async fn register_hmac(url: &str, k: &SigningKey, secret: &[u8]) -> ClientWsStream {
    let (mut ws, _) = connect_async(url).await.expect("connect");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_text(&mut ws).await else {
        panic!("expected challenge");
    };
    let nonce = b64url_decode_array::<32>(&nonce).expect("nonce");
    let mac =
        compute_relay_auth_hmac_b64(secret, "register", &host, &nonce, &pub_of(k)).expect("mac");
    let (pub_key, sig) = sign_relay_register(k, &host, &nonce);
    send_text(
        &mut ws,
        &RelayClientMsg::Register {
            pub_key,
            sig,
            auth: Some(RelayAuthProof::Hmac { mac }),
            fast_open: None,
        },
    )
    .await;
    let reply = recv_text(&mut ws).await;
    assert!(
        matches!(reply, Some(RelayServerMsg::Registered { .. })),
        "{reply:?}"
    );
    ws
}

#[tokio::test]
async fn r3_r5_delegated_tickets_never_touch_a_live_non_delegated_registration() {
    const SECRET: &[u8] = b"relay-shared-secret";
    let (handle, _clock) = spawn_relay(|c| {
        c.auth_secret = Some(zeroize::Zeroizing::new(SECRET.to_vec()));
    })
    .await;
    let url = handle.ws_url();
    let k = key(0x0D);
    let a = issuer_a();
    let mut control = register_hmac(&url, &k, SECRET).await;

    // A delegated register cannot displace it.
    register_err(&url, &k, auth(&a, &k), "unauthorized").await;

    // A delegated accept cannot claim a dial on it.
    let _dialer = dial(&url, &k, [5; 16]).await;
    assert!(matches!(
        recv_text(&mut control).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    let mut acceptor = accept_with(&url, &k, [5; 16], auth(&a, &k)).await;
    assert_eq!(recv_text(&mut acceptor).await, error("unauthorized"));
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r6_stream_is_cut_after_sixty_seconds() {
    let (handle, clock) = spawn_relay(|_| {}).await;
    let url = handle.ws_url();
    let k = key(0x0A);
    let (_control, mut dialer, mut acceptor) = open_stream(&url, &issuer_a(), &k, [9; 16]).await;
    assert_bridged(&mut dialer, &mut acceptor, b"hello").await;
    assert_bridged(&mut acceptor, &mut dialer, b"world").await;
    clock.set(NOW + 59);
    assert_bridged(&mut dialer, &mut acceptor, b"still").await;
    clock.set(NOW + 60);
    assert_closes(&mut dialer, "dialer at 60 s").await;
    assert_closes(&mut acceptor, "acceptor at 60 s").await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r6_stream_is_cut_at_the_registration_deadline() {
    let (handle, clock) = spawn_relay(|_| {}).await;
    let url = handle.ws_url();
    let k = key(0x0B);
    // not_after = NOW + 20, so the registration ends at NOW + 51, after the 60 s cap would apply
    // only when ready_at is later. Start the stream near the deadline.
    let mut control = register_ok(
        &url,
        &k,
        proof(ticket(&issuer_a(), &k, NOW - 100, NOW + 20)),
    )
    .await;
    clock.set(NOW + 40);
    let (mut dialer, mut acceptor) =
        dial_and_accept(&url, &issuer_a(), &k, &mut control, [10; 16]).await;
    assert_bridged(&mut dialer, &mut acceptor, b"before").await;
    clock.set(NOW + 51);
    assert_closes(&mut dialer, "dialer at deadline").await;
    assert_closes(&mut acceptor, "acceptor at deadline").await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r6_stream_is_cut_at_the_byte_cap_and_the_exceeding_frame_is_not_forwarded() {
    let (handle, _clock) = spawn_relay(|_| {}).await;
    let url = handle.ws_url();
    let k = key(0x0C);
    let (_control, mut dialer, mut acceptor) = open_stream(&url, &issuer_a(), &k, [11; 16]).await;

    let frame = vec![0xAB; 65_521];
    for _ in 0..4 {
        assert_bridged(&mut dialer, &mut acceptor, &frame).await;
    }
    // 4 * 65521 = 262084; 60 more bytes reach the 262144 cap exactly.
    assert_bridged(&mut acceptor, &mut dialer, &[0xCD; 60]).await;
    dialer
        .send(Message::Binary(vec![0xEF].into()))
        .await
        .expect("send exceeding frame");
    loop {
        let next = tokio::time::timeout(BOUND, acceptor.next())
            .await
            .expect("acceptor reacts within bound");
        match next {
            None | Some(Ok(Message::Close(_)) | Err(_)) => break,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(other)) => panic!("exceeding frame was forwarded: {other:?}"),
        }
    }
    assert_closes(&mut dialer, "dialer at byte cap").await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r7_live_quota_counts_open_registrations_and_running_streams() {
    let (handle, _clock) = spawn_relay(|c| {
        c.meeting = Some(MeetingTicketConfig {
            issuer_live_quota: 2,
            issuer_window_admits: 100,
            ..MeetingTicketConfig::default()
        });
    })
    .await;
    let url = handle.ws_url();
    let a = issuer_a();
    let (k1, k2, k3) = (key(0x11), key(0x12), key(0x13));

    let mut c1 = register_ok(&url, &k1, auth(&a, &k1)).await;
    let c2 = register_ok(&url, &k2, auth(&a, &k2)).await;
    register_err(&url, &k3, auth(&a, &k3), "rate_limited").await;
    // Another issuer has its own quota.
    let k4 = key(0x14);
    let _other = register_ok(&url, &k4, auth(&issuer_b(), &k4)).await;

    // Closing a control socket with no stream frees its slot.
    drop(c2);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let c3 = register_ok(&url, &k3, auth(&a, &k3)).await;
    drop(c3);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A running stream keeps counting after its control socket closed.
    let (mut dialer, acceptor) = dial_and_accept(&url, &a, &k1, &mut c1, [12; 16]).await;
    drop(c1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let k5 = key(0x15);
    let c5 = register_ok(&url, &k5, auth(&a, &k5)).await;
    let k6 = key(0x16);
    register_err(&url, &k6, auth(&a, &k6), "rate_limited").await;
    drop(c5);

    // Once the stream ends, the slot is free again.
    let _ = dialer.close(None).await;
    drop(dialer);
    drop(acceptor);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _c6 = register_ok(&url, &k6, auth(&a, &k6)).await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r7_rolling_window_limits_admissions_even_when_live_is_low() {
    let (handle, clock) = spawn_relay(|c| {
        c.meeting = Some(MeetingTicketConfig {
            issuer_live_quota: 12,
            issuer_window_admits: 3,
            ..MeetingTicketConfig::default()
        });
    })
    .await;
    let url = handle.ws_url();
    let a = issuer_a();
    for seed in 0x20..0x23 {
        let k = key(seed);
        let control = register_ok(&url, &k, auth(&a, &k)).await;
        drop(control);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let k = key(0x30);
    register_err(&url, &k, auth(&a, &k), "rate_limited").await;

    let later = || proof(ticket(&a, &k, NOW + 700, NOW + 1_300));
    clock.set(NOW + 899);
    register_err(&url, &k, later(), "rate_limited").await;
    clock.set(NOW + 900);
    let _ok = register_ok(&url, &k, later()).await;
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r7_replacing_a_spent_free_registration_does_not_count_twice() {
    let (handle, _clock) = spawn_relay(|c| {
        c.meeting = Some(MeetingTicketConfig {
            issuer_live_quota: 1,
            issuer_window_admits: 100,
            ..MeetingTicketConfig::default()
        });
    })
    .await;
    let url = handle.ws_url();
    let a = issuer_a();
    let k = key(0x31);
    let mut first = register_ok(&url, &k, auth(&a, &k)).await;
    let _second = register_ok(&url, &k, auth(&a, &k)).await;
    assert_eq!(recv_text(&mut first).await, error("replaced"));
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r11_fast_open_is_ignored_and_init_frames_are_refused() {
    let (handle, _clock) = spawn_relay(|_| {}).await;
    let url = handle.ws_url();
    let k = key(0x40);
    let (mut control, reply) = register_with(&url, &k, auth(&issuer_a(), &k), Some(true)).await;
    assert!(matches!(reply, Some(RelayServerMsg::Registered { .. })));

    let mut with_init = dial_with(&url, &k, [20; 16], Some(b64url_encode(&[1, 2, 3]))).await;
    assert_eq!(recv_text(&mut with_init).await, error("bad_request"));

    let _plain = dial(&url, &k, [21; 16]).await;
    let Some(RelayServerMsg::Incoming { init_frame, .. }) = recv_text(&mut control).await else {
        panic!("expected incoming");
    };
    assert_eq!(init_frame, None);
    handle.stop().await.expect("stop");
}

fn block_at(points: &'static [RelayTestPoint]) -> RelayTestHook {
    Arc::new(move |point| {
        Box::pin(async move {
            if points.contains(&point) {
                std::future::pending::<()>().await;
            }
        })
    })
}

#[tokio::test]
async fn r13_expired_bindings_and_spent_entries_are_dropped_eagerly() {
    let (handle, clock) = spawn_relay(|c| {
        c.test_hook = Some(block_at(&[RelayTestPoint::RegistrationExpired]));
    })
    .await;
    let url = handle.ws_url();
    let k = key(0x50);
    let (a, b) = (issuer_a(), issuer_b());
    let deadline = NOW + 500 + 31;

    let (control, _dialer, _acceptor) = open_stream(&url, &a, &k, [30; 16]).await;
    let _keep_parked = control;

    clock.set(deadline);
    // The hook parks the old handler, so the table still holds the spent registration.
    let mut spent = dial(&url, &k, [31; 16]).await;
    assert_eq!(recv_text(&mut spent).await, error("offline"));

    let fresh = proof(ticket(&b, &k, deadline - 100, deadline + 400));
    let _taken = register_ok(&url, &k, fresh).await;
    handle.stop().await.expect("stop");
}

/// Registers `k` under the relay's shared secret and returns the first reply.
async fn register_hmac_reply(
    url: &str,
    k: &SigningKey,
    secret: &[u8],
) -> (ClientWsStream, Option<RelayServerMsg>) {
    let (mut ws, _) = connect_async(url).await.expect("connect");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_text(&mut ws).await else {
        panic!("expected challenge");
    };
    let nonce = b64url_decode_array::<32>(&nonce).expect("nonce");
    let mac =
        compute_relay_auth_hmac_b64(secret, "register", &host, &nonce, &pub_of(k)).expect("mac");
    let (pub_key, sig) = sign_relay_register(k, &host, &nonce);
    send_text(
        &mut ws,
        &RelayClientMsg::Register {
            pub_key,
            sig,
            auth: Some(RelayAuthProof::Hmac { mac }),
            fast_open: None,
        },
    )
    .await;
    let reply = recv_text(&mut ws).await;
    (ws, reply)
}

#[tokio::test]
async fn r3_other_admission_tiers_cannot_take_a_delegated_key_before_its_deadline() {
    const SECRET: &[u8] = b"relay-shared-secret";
    let tier3 = key(0xA3);
    let (handle, clock) = spawn_relay(|c| {
        c.auth_secret = Some(zeroize::Zeroizing::new(SECRET.to_vec()));
        c.trusted_issuers = vec![pub_of(&tier3)];
    })
    .await;
    let url = handle.ws_url();
    let k = key(0x0E);
    let deadline = NOW + 500 + 31;
    let tier3_ticket = || {
        proof(
            mint_relay_ticket(
                &tier3,
                "localhost",
                RelayAuthRole::Register,
                &pub_b64(&k),
                NOW - 100,
                1_000,
            )
            .expect("mint"),
        )
    };

    let control = register_ok(&url, &k, auth(&issuer_a(), &k)).await;
    let (_hmac_ws, reply) = register_hmac_reply(&url, &k, SECRET).await;
    assert_eq!(reply, error("unauthorized"));
    register_err(&url, &k, tier3_ticket(), "unauthorized").await;

    // The binding outlives the control socket.
    drop(control);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (_hmac_ws, reply) = register_hmac_reply(&url, &k, SECRET).await;
    assert_eq!(reply, error("unauthorized"));
    register_err(&url, &k, tier3_ticket(), "unauthorized").await;

    clock.set(deadline - 1);
    let (_hmac_ws, reply) = register_hmac_reply(&url, &k, SECRET).await;
    assert_eq!(reply, error("unauthorized"));

    clock.set(deadline);
    let (_taken, reply) = register_hmac_reply(&url, &k, SECRET).await;
    assert!(
        matches!(reply, Some(RelayServerMsg::Registered { .. })),
        "{reply:?}"
    );
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r7_held_registrations_cannot_burst_streams_past_the_window() {
    let (handle, clock) = spawn_relay(|c| {
        c.meeting = Some(MeetingTicketConfig {
            issuer_window_admits: 3,
            ..MeetingTicketConfig::default()
        });
    })
    .await;
    let url = handle.ws_url();
    let a = issuer_a();
    let long = |k: &SigningKey| proof(ticket(&a, k, NOW - 100, NOW + 1_040));
    let keys: Vec<SigningKey> = (0x60..0x66).map(key).collect();

    // Admit 3 keys, hold them until those admissions leave the window, then admit 3 more.
    let mut controls = Vec::new();
    for k in &keys[..3] {
        controls.push(register_ok(&url, k, long(k)).await);
    }
    clock.set(NOW + 900);
    for k in &keys[3..] {
        controls.push(register_ok(&url, k, long(k)).await);
    }

    // Six held registrations, but only 3 streams may be claimed in 900 s.
    let mut streams = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let conn_id = [0x70 + u8::try_from(i).expect("small"); 16];
        let mut dialer = dial(&url, k, conn_id).await;
        assert!(matches!(
            recv_text(&mut controls[i]).await,
            Some(RelayServerMsg::Incoming { .. })
        ));
        let mut acceptor = accept_with(&url, k, conn_id, long(k)).await;
        if i < 3 {
            assert!(matches!(
                recv_text(&mut acceptor).await,
                Some(RelayServerMsg::Ready { .. })
            ));
            assert!(matches!(
                recv_text(&mut dialer).await,
                Some(RelayServerMsg::Ready { .. })
            ));
            streams.push((dialer, acceptor));
        } else {
            assert_eq!(recv_text(&mut acceptor).await, error("rate_limited"));
        }
    }

    // The claims leave the window 960 s later, and a fresh registration streams again.
    clock.set(NOW + 1_860);
    let k = key(0x66);
    let fresh = proof(ticket(&a, &k, NOW + 1_700, NOW + 2_300));
    let mut control = register_ok(&url, &k, fresh).await;
    let (mut dialer, _) = (dial(&url, &k, [0x77; 16]).await, ());
    assert!(matches!(
        recv_text(&mut control).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    let mut acceptor = accept_with(
        &url,
        &k,
        [0x77; 16],
        proof(ticket(&a, &k, NOW + 1_700, NOW + 2_300)),
    )
    .await;
    assert!(matches!(
        recv_text(&mut acceptor).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_text(&mut dialer).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    handle.stop().await.expect("stop");
}

#[tokio::test]
async fn r7_a_claim_stays_in_the_window_for_the_stream_lifetime_after_it() {
    let (handle, clock) = spawn_relay(|c| {
        c.meeting = Some(MeetingTicketConfig {
            issuer_window_admits: 3,
            ..MeetingTicketConfig::default()
        });
    })
    .await;
    let url = handle.ws_url();
    let a = issuer_a();
    let long = |k: &SigningKey| proof(ticket(&a, k, NOW - 100, NOW + 1_040));
    let late = |k: &SigningKey| proof(ticket(&a, k, NOW + 800, NOW + 1_400));
    let first: Vec<SigningKey> = (0x80..0x83).map(key).collect();

    // Claim 3 streams at T-59 (T = NOW + 59); each lives until T+1.
    let mut streams = Vec::new();
    for (i, k) in first.iter().enumerate() {
        let conn_id = [0x90 + u8::try_from(i).expect("small"); 16];
        let (_control, dialer, acceptor) = open_stream_with(&url, k, conn_id, long(k)).await;
        streams.push((_control, dialer, acceptor));
    }
    clock.set(NOW + 59);
    for (_, dialer, acceptor) in &mut streams {
        assert_bridged(dialer, acceptor, b"inside").await;
    }
    clock.set(NOW + 60);
    for (_, dialer, acceptor) in &mut streams {
        assert_closes(dialer, "stream at claim + 60 s").await;
        assert_closes(acceptor, "stream at claim + 60 s").await;
    }

    // Claims made in [T+841, T+900] are refused, because the first claims can still have sent
    // bytes within 900 s of them. They leave the window 960 s after the claims.
    clock.set(NOW + 900);
    let k = key(0x84);
    let mut control = register_ok(&url, &k, late(&k)).await;
    let mut dialer = dial(&url, &k, [0x95; 16]).await;
    assert!(matches!(
        recv_text(&mut control).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    for at in [NOW + 900, NOW + 959] {
        clock.set(at);
        let mut refused = accept_with(&url, &k, [0x95; 16], late(&k)).await;
        assert_eq!(recv_text(&mut refused).await, error("rate_limited"));
    }
    clock.set(NOW + 960);
    let mut acceptor = accept_with(&url, &k, [0x95; 16], late(&k)).await;
    assert!(matches!(
        recv_text(&mut acceptor).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_text(&mut dialer).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    handle.stop().await.expect("stop");
}
