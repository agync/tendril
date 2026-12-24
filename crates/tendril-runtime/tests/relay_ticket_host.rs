//! A relay ticket is sent only to the relay it names.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use tendril_core::crypto::b64url_encode;
use tendril_core::relay_auth::{RelayAuthRole, RelayTicket, mint_relay_ticket};
use tendril_relay::{RelayAuthProof, RelayClientMsg, RelayServerMsg, RelayV2ClientMsg};
use tendril_runtime::{
    DEFAULT_WRITE_TIMEOUT, RelayClientAuth, RelayDialer, RelayListener, RelayV2Dialer,
    RelayV2Listener,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

/// A relay that calls itself `localhost`, asks for admission on every operation, and reports
/// whether each request carried a ticket.
async fn relay() -> (u16, mpsc::UnboundedReceiver<bool>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = tcp.local_addr().expect("addr").port();
    let (seen_tx, seen_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            let seen = seen_tx.clone();
            tokio::spawn(async move {
                let mut v2 = false;
                let callback =
                    |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp| {
                        v2 = req.uri().path() == "/v2/relay";
                        Ok(resp)
                    };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, callback).await else {
                    return;
                };
                let mut challenge = serde_json::json!({
                    "op": "challenge",
                    "nonce": b64url_encode(&[7u8; 32]),
                    "host": "localhost",
                    "max_frame": 65536,
                    "auth_required": ["register", "dial"],
                });
                if v2 {
                    challenge["epoch"] = 1.into();
                }
                let _ = ws.send(Message::Text(challenge.to_string().into())).await;
                let Some(Ok(Message::Text(text))) = ws.next().await else {
                    return;
                };
                let auth = if v2 {
                    match serde_json::from_str::<RelayV2ClientMsg>(&text) {
                        Ok(
                            RelayV2ClientMsg::Register { auth, .. }
                            | RelayV2ClientMsg::Dial { auth, .. },
                        ) => auth,
                        _ => return,
                    }
                } else {
                    match serde_json::from_str::<RelayClientMsg>(&text) {
                        Ok(
                            RelayClientMsg::Register { auth, .. }
                            | RelayClientMsg::Dial { auth, .. },
                        ) => auth,
                        _ => return,
                    }
                };
                let _ = seen.send(matches!(auth, Some(RelayAuthProof::Ticket { .. })));
                let refused = serde_json::to_string(&RelayServerMsg::Error {
                    code: "unauthorized".into(),
                })
                .expect("json");
                let _ = ws.send(Message::Text(refused.into())).await;
            });
        }
    });
    (port, seen_rx)
}

fn ticket(host: &str) -> RelayClientAuth {
    let issuer = SigningKey::from_bytes(&[0x31; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let ticket: RelayTicket =
        mint_relay_ticket(&issuer, host, RelayAuthRole::Any, "*", now, 600).expect("ticket");
    RelayClientAuth::Ticket(ticket)
}

/// Runs a v1 register, a v1 dial, a v2 register and a v2 dial against `relay`, returning for
/// each whether the ticket went along.
async fn tickets_sent(ticket_host: &str) -> Vec<bool> {
    let (port, mut seen) = relay().await;
    let v1 = format!("ws://localhost:{port}/v1/relay");
    let v2 = format!("ws://localhost:{port}/v2/relay");
    let auth = ticket(ticket_host);
    let key = SigningKey::from_bytes(&[0x32; 32]);
    let target = key.verifying_key().to_bytes();
    let mut out = Vec::new();
    let next = |seen: &mut mpsc::UnboundedReceiver<bool>| seen.try_recv().expect("request seen");

    let bound =
        RelayListener::bind_with_auth(&v1, None, key, DEFAULT_WRITE_TIMEOUT, auth.clone()).await;
    assert!(bound.is_err());
    out.push(next(&mut seen));
    let dialed = RelayDialer::new()
        .with_auth(auth.clone())
        .connect(&v1, &target)
        .await;
    assert!(dialed.is_err());
    out.push(next(&mut seen));
    let bound = timeout(
        Duration::from_secs(5),
        RelayV2Listener::bind_with_auth(&v2, None, [9; 32], DEFAULT_WRITE_TIMEOUT, auth.clone()),
    )
    .await
    .expect("v2 bind ends");
    assert!(bound.is_err());
    out.push(next(&mut seen));
    while seen.try_recv().is_ok() {}
    let dialed = RelayV2Dialer::new([9; 32])
        .with_auth(auth)
        .connect(&v2)
        .await;
    assert!(dialed.is_err());
    out.push(next(&mut seen));
    out
}

#[tokio::test]
async fn ticket_for_another_relay_is_not_sent() {
    assert_eq!(tickets_sent("relay.example").await, [false; 4]);
    assert_eq!(tickets_sent("127.0.0.1").await, [false; 4]);
}

#[tokio::test]
async fn ticket_for_this_relay_is_sent_whatever_the_spelling() {
    assert_eq!(tickets_sent("localhost").await, [true; 4]);
    assert_eq!(tickets_sent("LocalHost.").await, [true; 4]);
}
