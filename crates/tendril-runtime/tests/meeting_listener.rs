//! The registration options a meeting host relies on: no standby pool, no `fast_open`, the
//! refusal of an open relay before any frame, and the report of attached admission.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use tendril_core::crypto::b64url_encode;
use tendril_core::error::CoreError;
use tendril_core::meeting::MeetingFailure;
use tendril_relay::{MAX_RELAY_FRAME_LEN, RelayClientMsg, RelayServerMsg};
use tendril_runtime::{
    EmbeddedRelay, RelayClientAuth, RelayListener, RelayListenerConfig, RuntimeError,
};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn without_standby_opens_no_standby_socket_on_a_standby_relay() {
    let relay = EmbeddedRelay::bind_local("127.0.0.1").await.expect("relay");
    let default = RelayListener::bind_with_config(
        relay.ws_url(),
        None,
        SigningKey::from_bytes(&[0x62; 32]),
        RelayClientAuth::None,
        RelayListenerConfig::new(),
    )
    .await
    .expect("bind default listener");
    assert!(default.active_standby_socket_count() > 0);
    let without = RelayListener::bind_with_config(
        relay.ws_url(),
        None,
        SigningKey::from_bytes(&[0x63; 32]),
        RelayClientAuth::None,
        RelayListenerConfig::new().without_standby(),
    )
    .await
    .expect("bind listener without standby");
    assert_eq!(without.active_standby_socket_count(), 0);
    drop((default, without));
    relay.shutdown().await.expect("stop relay");
}

/// A one-shot relay that advertises `fast_open`, requires no admission and reports the
/// `register` frame it receives.
async fn mock_register_relay(
    auth_required: Option<Vec<String>>,
) -> (String, oneshot::Receiver<RelayClientMsg>) {
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let url = format!("ws://{}/v1/relay", tcp.local_addr().expect("addr"));
    let (frame_tx, frame_rx) = oneshot::channel();
    tokio::spawn(async move {
        let Ok((stream, _)) = tcp.accept().await else {
            return;
        };
        let Ok(mut ws) = accept_async(stream).await else {
            return;
        };
        let challenge = RelayServerMsg::Challenge {
            nonce: b64url_encode(&[0x64; 32]),
            host: "127.0.0.1".to_owned(),
            max_frame: MAX_RELAY_FRAME_LEN,
            auth_required,
            fast_open: Some(true),
            standby: Some(true),
        };
        let text = serde_json::to_string(&challenge).expect("json");
        ws.send(Message::Text(text.into()))
            .await
            .expect("challenge");
        let Some(Ok(Message::Text(msg))) = ws.next().await else {
            return;
        };
        let Ok(frame) = serde_json::from_str::<RelayClientMsg>(&msg) else {
            return;
        };
        if let RelayClientMsg::Register { pub_key, .. } = &frame {
            let reply = serde_json::to_string(&RelayServerMsg::Registered {
                pub_key: pub_key.clone(),
            })
            .expect("json");
            ws.send(Message::Text(reply.into()))
                .await
                .expect("registered");
        }
        let _ = frame_tx.send(frame);
        while let Some(Ok(_)) = ws.next().await {}
    });
    (url, frame_rx)
}

#[tokio::test]
async fn fast_open_is_sent_only_when_the_config_keeps_it() {
    for (keep, want) in [(true, Some(true)), (false, None)] {
        let (url, frame_rx) = mock_register_relay(None).await;
        let _listener = RelayListener::bind_with_config(
            url,
            None,
            SigningKey::from_bytes(&[0x65; 32]),
            RelayClientAuth::None,
            RelayListenerConfig::new()
                .without_standby()
                .with_fast_open(keep),
        )
        .await
        .expect("bind listener");
        let RelayClientMsg::Register { fast_open, .. } = timeout(Duration::from_secs(5), frame_rx)
            .await
            .expect("register frame in time")
            .expect("mock relay saw a frame")
        else {
            panic!("first frame must be register");
        };
        assert_eq!(fast_open, want, "keep fast_open = {keep}");
    }
}

#[tokio::test]
async fn require_register_auth_refuses_an_open_relay_before_register() {
    let (url, frame_rx) = mock_register_relay(None).await;
    let err = RelayListener::bind_with_config(
        url,
        None,
        SigningKey::from_bytes(&[0x66; 32]),
        RelayClientAuth::None,
        RelayListenerConfig::new()
            .without_standby()
            .with_require_register_auth(true),
    )
    .await
    .err()
    .expect("an open relay must be refused");
    assert!(
        matches!(
            err,
            RuntimeError::Core(CoreError::Meeting(MeetingFailure::AdmissionRequired))
        ),
        "{err:?}"
    );
    assert_eq!(err.code(), "meeting_admission_required");
    assert!(
        timeout(Duration::from_secs(5), frame_rx)
            .await
            .expect("mock relay saw the socket close")
            .is_err(),
        "the refusal sends no frame"
    );
}

#[tokio::test]
async fn register_authenticated_reports_whether_auth_was_attached() {
    use tendril_core::relay_auth::RelayAuthRole;

    let issuer = SigningKey::from_bytes(&[0x67; 32]);
    let key = SigningKey::from_bytes(&[0x68; 32]);
    let ticket = tendril_core::relay_auth::mint_relay_ticket(
        &issuer,
        "127.0.0.1",
        RelayAuthRole::Register,
        &b64url_encode(&key.verifying_key().to_bytes()),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
        600,
    )
    .expect("ticket");
    let (url, _frame_rx) = mock_register_relay(Some(vec!["register".to_owned()])).await;
    let listener = RelayListener::bind_with_config(
        url,
        None,
        key,
        RelayClientAuth::Ticket(ticket),
        RelayListenerConfig::new().without_standby(),
    )
    .await
    .expect("bind with a ticket");
    assert!(listener.register_authenticated());

    let (url, _frame_rx) = mock_register_relay(None).await;
    let open = RelayListener::bind_with_config(
        url,
        None,
        SigningKey::from_bytes(&[0x69; 32]),
        RelayClientAuth::None,
        RelayListenerConfig::new().without_standby(),
    )
    .await
    .expect("bind to an open relay");
    assert!(!open.register_authenticated());
}
