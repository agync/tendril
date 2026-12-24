//! Per-address socket limits: what counts toward them and which address they use.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tendril_core::crypto::{b64url_decode_array, b64url_encode};
use tendril_core::relay_auth::{RelayAuthProof, compute_relay_auth_hmac_b64};
use tendril_core::v2::{derive_epoch_mailbox, sign_v2_relay_register};
use tendril_relay::server::ClientWsStream;
use tendril_relay::{
    RelayClientMsg, RelayConfig, RelayHandle, RelayServer, RelayServerMsg, RelayV2ClientMsg,
    RelayV2ServerMsg, sign_relay_register,
};
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const SECRET: &str = "a-shared-secret-for-the-limit-tests";
const WAIT: Duration = Duration::from_secs(5);

/// A config whose rate bucket never runs dry, so only the socket caps refuse.
fn limits(max_active_per_ip: usize, secret: Option<&str>) -> RelayConfig {
    RelayConfig {
        max_active_per_ip,
        ip_burst_capacity: 1000,
        auth_secret: secret.map(|s| s.as_bytes().to_vec().into()),
        ..RelayConfig::default()
    }
}

async fn start(config: RelayConfig) -> RelayHandle {
    RelayServer::bind(config).await.expect("bind relay").spawn()
}

async fn next_text(ws: &mut ClientWsStream) -> String {
    loop {
        match timeout(WAIT, ws.next()).await.expect("relay reply in time") {
            Some(Ok(Message::Text(text))) => return text.to_string(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("relay closed before replying: {other:?}"),
        }
    }
}

/// Opens a socket and reads its challenge. `None` means the relay refused it.
async fn try_open(url: &str) -> Option<ClientWsStream> {
    let (mut ws, _) = timeout(WAIT, connect_async(url)).await.ok()?.ok()?;
    let first = timeout(WAIT, ws.next()).await.ok()??.ok()?;
    first.to_text().ok()?.contains("challenge").then_some(ws)
}

/// Retries while a slot frees up, or while an unrelated local connection holds one.
async fn connect_with_slot(url: &str) -> (ClientWsStream, String) {
    for _ in 0..40 {
        if let Ok((mut ws, _)) = connect_async(url).await
            && let Some(Ok(Message::Text(challenge))) = ws.next().await
        {
            return (ws, challenge.to_string());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("relay kept refusing {url}");
}

/// Parks a `/v2/relay` control or standby socket for the mailbox of `seed`.
async fn park_v2(
    relay: &RelayHandle,
    seed: u8,
    secret: Option<&str>,
    standby: bool,
) -> ClientWsStream {
    let (mut ws, challenge) = connect_with_slot(&relay.ws_v2_url()).await;
    let RelayV2ServerMsg::Challenge {
        nonce, host, epoch, ..
    } = serde_json::from_str(&challenge).expect("v2 challenge")
    else {
        panic!("expected v2 challenge: {challenge}");
    };
    let nonce = b64url_decode_array::<32>(&nonce).unwrap();
    let mailbox = derive_epoch_mailbox(&[seed; 32], epoch);
    let mailbox_id = mailbox.mailbox_id_b64url();
    let sig = b64url_encode(&sign_v2_relay_register(&mailbox, &host, &nonce).unwrap());
    let auth = secret.map(|s| RelayAuthProof::Hmac {
        mac: compute_relay_auth_hmac_b64(
            s.as_bytes(),
            "register",
            &host,
            &nonce,
            &mailbox.mailbox_id,
        )
        .unwrap(),
    });
    let msg = if standby {
        RelayV2ClientMsg::Standby {
            mailbox_id,
            epoch,
            sig,
            auth,
        }
    } else {
        RelayV2ClientMsg::Register {
            mailbox_id,
            epoch,
            sig,
            auth,
            fast_open: None,
        }
    };
    ws.send(Message::Text(serde_json::to_string(&msg).unwrap().into()))
        .await
        .unwrap();
    let reply = next_text(&mut ws).await;
    assert!(
        reply.contains("registered") || reply.contains("standby_ready"),
        "{reply}"
    );
    ws
}

/// Parks a `/v1/relay` control or standby socket, proving the shared secret.
async fn park_v1(relay: &RelayHandle, seed: u8, standby: bool) -> ClientWsStream {
    let (mut ws, challenge) = connect_with_slot(&relay.ws_url()).await;
    let RelayServerMsg::Challenge { nonce, host, .. } =
        serde_json::from_str(&challenge).expect("v1 challenge")
    else {
        panic!("expected v1 challenge: {challenge}");
    };
    let nonce = b64url_decode_array::<32>(&nonce).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let (pub_key, sig) = sign_relay_register(&key, &host, &nonce);
    let auth = Some(RelayAuthProof::Hmac {
        mac: compute_relay_auth_hmac_b64(
            SECRET.as_bytes(),
            "register",
            &host,
            &nonce,
            &key.verifying_key().to_bytes(),
        )
        .unwrap(),
    });
    let msg = if standby {
        RelayClientMsg::Standby { pub_key, sig, auth }
    } else {
        RelayClientMsg::Register {
            pub_key,
            sig,
            auth,
            fast_open: None,
        }
    };
    ws.send(Message::Text(serde_json::to_string(&msg).unwrap().into()))
        .await
        .unwrap();
    let reply = next_text(&mut ws).await;
    assert!(
        reply.contains("registered") || reply.contains("standby_ready"),
        "{reply}"
    );
    ws
}

#[tokio::test]
async fn admitted_listener_sockets_do_not_count_toward_the_address_cap() {
    let relay = start(limits(2, Some(SECRET))).await;

    let mut held = Vec::new();
    for seed in 1..=3 {
        held.push(park_v2(&relay, seed, Some(SECRET), false).await);
        held.push(park_v2(&relay, seed, Some(SECRET), true).await);
    }
    held.push(park_v1(&relay, 9, false).await);
    held.push(park_v1(&relay, 9, true).await);

    let url = relay.ws_v2_url();
    let _first = connect_with_slot(&url).await;
    let _second = connect_with_slot(&url).await;
    assert!(
        try_open(&url).await.is_none(),
        "sockets that have not passed admission stay capped"
    );
    relay.stop().await.unwrap();
}

#[tokio::test]
async fn an_open_relay_counts_every_socket_toward_the_address_cap() {
    let relay = start(limits(2, None)).await;
    let _control = park_v2(&relay, 1, None, false).await;
    let _standby = park_v2(&relay, 1, None, true).await;
    assert!(try_open(&relay.ws_v2_url()).await.is_none());
    relay.stop().await.unwrap();
}

#[tokio::test]
async fn admitted_sockets_still_count_toward_the_global_cap() {
    let relay = start(RelayConfig {
        max_total_connections: 2,
        ..limits(64, Some(SECRET))
    })
    .await;
    let _control = park_v2(&relay, 1, Some(SECRET), false).await;
    let _standby = park_v2(&relay, 1, Some(SECRET), true).await;
    assert!(try_open(&relay.ws_v2_url()).await.is_none());
    relay.stop().await.unwrap();
}

struct Relay {
    child: Child,
    url: String,
    _stdout: BufReader<std::process::ChildStdout>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn relay_command(args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tendril-relay"));
    command
        .args(args)
        .env_clear()
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info")
        .env("TENDRIL_RELAY_LISTEN", "127.0.0.1:0")
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn spawn_binary(args: &[&str], env: &[(&str, &str)]) -> Relay {
    let mut child = relay_command(args, env).spawn().expect("spawn relay");
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let url = loop {
        let mut line = String::new();
        assert!(
            stdout.read_line(&mut line).unwrap() > 0,
            "relay exited before listening"
        );
        if let Some(pos) = line.find("ws://") {
            break line[pos..].split_whitespace().next().unwrap().to_owned();
        }
    };
    Relay {
        child,
        url,
        _stdout: stdout,
    }
}

async fn sockets_before_refusal(relay: &Relay, limit: usize) -> usize {
    let mut held = Vec::new();
    while held.len() < limit {
        let Some(ws) = try_open(&relay.url).await else {
            break;
        };
        held.push(ws);
    }
    held.len()
}

#[tokio::test]
async fn the_address_cap_is_set_by_flag_or_environment() {
    let cap_env = "TENDRIL_RELAY_MAX_CONNS_PER_IP";

    let by_flag = spawn_binary(&["--max-conns-per-ip", "2"], &[]);
    assert_eq!(sockets_before_refusal(&by_flag, 4).await, 2);

    let by_env = spawn_binary(&[], &[(cap_env, "3")]);
    assert_eq!(sockets_before_refusal(&by_env, 5).await, 3);

    let flag_wins = spawn_binary(&["--max-conns-per-ip", "1"], &[(cap_env, "3")]);
    assert_eq!(sockets_before_refusal(&flag_wins, 3).await, 1);

    for bad in ["0", "many", ""] {
        let status = relay_command(&[], &[(cap_env, bad)])
            .stdout(Stdio::null())
            .status()
            .expect("run relay");
        assert!(!status.success(), "{cap_env}={bad:?} must be refused");
    }
}
