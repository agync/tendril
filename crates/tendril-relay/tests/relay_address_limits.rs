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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::http::HeaderName;
use tokio_tungstenite::tungstenite::{Error, Message};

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

/// Opens a socket and reads its challenge. `None` means the relay refused it more than once, so
/// an unrelated local connection that held a slot for a moment does not count.
async fn try_open(request: impl IntoClientRequest + Unpin) -> Option<ClientWsStream> {
    let request = request.into_client_request().expect("relay request");
    for _ in 0..3 {
        if let Ok(Ok((mut ws, _))) = timeout(WAIT, connect_async(request.clone())).await
            && let Ok(Some(Ok(first))) = timeout(WAIT, ws.next()).await
            && first.to_text().is_ok_and(|text| text.contains("challenge"))
        {
            return Some(ws);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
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

const PLATFORMS: [(&str, &str, &str); 3] = [
    ("FLY_APP_NAME", "my-relay", "Fly-Client-IP"),
    (
        "RENDER_EXTERNAL_HOSTNAME",
        "relay.onrender.com",
        "CF-Connecting-IP",
    ),
    ("RAILWAY_PUBLIC_DOMAIN", "relay.up.railway.app", "X-Real-IP"),
];

const CAP_TWO: [&str; 2] = ["--max-conns-per-ip", "2"];

fn request_with(relay: &Relay, headers: &[(&str, &str)]) -> Request {
    let mut request = relay.url.as_str().into_client_request().unwrap();
    for (name, value) in headers {
        request.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    request
}

/// Holds every socket the relay grants out of `tries` requests carrying `headers`.
async fn hold(relay: &Relay, headers: &[(&str, &str)], tries: usize) -> Vec<ClientWsStream> {
    let mut held = Vec::new();
    for _ in 0..tries {
        held.extend(try_open(request_with(relay, headers)).await);
    }
    held
}

fn authority(relay: &Relay) -> &str {
    relay
        .url
        .strip_prefix("ws://")
        .and_then(|rest| rest.split('/').next())
        .unwrap()
}

async fn healthz_answers(relay: &Relay) -> bool {
    let mut tcp = TcpStream::connect(authority(relay)).await.unwrap();
    tcp.write_all(b"GET /healthz HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, tcp.read_to_end(&mut reply)).await;
    reply.starts_with(b"HTTP/1.1 200")
}

#[tokio::test]
async fn behind_a_platform_proxy_each_client_has_its_own_cap() {
    for (env, value, header) in PLATFORMS {
        let relay = spawn_binary(&CAP_TWO, &[(env, value)]);

        let busy = hold(&relay, &[(header, "203.0.113.1")], 3).await;
        assert_eq!(busy.len(), 2, "{env}");
        let other = hold(&relay, &[(header, "203.0.113.2")], 2).await;
        assert_eq!(other.len(), 2, "{env}: a second client has its own cap");
        assert!(healthz_answers(&relay).await, "{env}");

        let first_v6 = hold(&relay, &[(header, "2001:db8::1")], 2).await;
        assert_eq!(first_v6.len(), 2, "{env}");
        let same_prefix = hold(&relay, &[(header, "2001:db8::2")], 1).await;
        assert!(same_prefix.is_empty(), "{env}: one IPv6 /64 shares a cap");
    }
}

#[tokio::test]
async fn an_over_limit_client_behind_a_platform_is_refused_before_the_upgrade() {
    let relay = spawn_binary(
        &["--max-conns-per-ip", "1"],
        &[("FLY_APP_NAME", "my-relay")],
    );
    let headers = [("Fly-Client-IP", "203.0.113.1")];
    let held = hold(&relay, &headers, 1).await;
    assert_eq!(held.len(), 1);

    for url_path in ["/v1/relay", "/v2/relay"] {
        let mut request = request_with(&relay, &headers);
        *request.uri_mut() = format!("ws://{}{url_path}", authority(&relay))
            .parse()
            .unwrap();
        match timeout(WAIT, connect_async(request)).await.unwrap() {
            Err(Error::Http(response)) => assert_eq!(response.status(), 429, "{url_path}"),
            other => panic!("expected HTTP 429 on {url_path}, got {other:?}"),
        }
    }

    drop(held);
    assert_eq!(hold(&relay, &headers, 1).await.len(), 1, "closed socket");
}

#[tokio::test]
async fn a_failed_handshake_gives_the_client_address_slot_back() {
    let relay = spawn_binary(
        &["--max-conns-per-ip", "1"],
        &[("FLY_APP_NAME", "my-relay")],
    );
    let headers = [("Fly-Client-IP", "203.0.113.1")];
    let upgrade = "GET /v1/relay HTTP/1.1\r\nHost: relay\r\nConnection: Upgrade\r\n\
                   Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                   Fly-Client-IP: 203.0.113.1\r\n";
    let key = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

    // Refused as a handshake: no key.
    let mut tcp = TcpStream::connect(authority(&relay)).await.unwrap();
    tcp.write_all(format!("{upgrade}\r\n").as_bytes())
        .await
        .unwrap();
    let _ = timeout(WAIT, tcp.read_to_end(&mut Vec::new())).await;
    assert_eq!(hold(&relay, &headers, 1).await.len(), 1);

    // Hung up as soon as the request is sent.
    for _ in 0..3 {
        let mut tcp = TcpStream::connect(authority(&relay)).await.unwrap();
        tcp.write_all(format!("{upgrade}{key}\r\n").as_bytes())
            .await
            .unwrap();
        drop(tcp);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(hold(&relay, &headers, 1).await.len(), 1);
    }
}

#[tokio::test]
async fn an_unusable_client_address_leaves_only_the_global_cap() {
    let relay = spawn_binary(
        &["--max-conns-per-ip", "1", "--max-connections", "12"],
        &[("FLY_APP_NAME", "my-relay")],
    );
    let header = "Fly-Client-IP";
    let cases: [&[(&str, &str)]; 4] = [
        &[],
        &[(header, "not-an-address")],
        &[(header, "203.0.113.1, 203.0.113.2")],
        &[(header, "203.0.113.1"), (header, "203.0.113.1")],
    ];
    let mut held = Vec::new();
    for headers in cases {
        let sockets = hold(&relay, headers, 3).await;
        assert_eq!(sockets.len(), 3, "{headers:?}");
        held.extend(sockets);
    }
    assert!(hold(&relay, &[], 1).await.is_empty(), "global cap holds");
}

#[tokio::test]
async fn a_client_address_header_is_ignored_off_platform() {
    let relay = spawn_binary(&CAP_TWO, &[]);
    let mut held = Vec::new();
    for (n, (_, _, header)) in PLATFORMS.into_iter().enumerate() {
        let claimed = format!("203.0.113.{n}");
        held.extend(hold(&relay, &[(header, &claimed)], 1).await);
    }
    assert_eq!(held.len(), 2, "claimed addresses share the real one's cap");
}

#[tokio::test]
async fn the_client_address_header_is_set_by_flag_or_environment() {
    let env_name = "TENDRIL_RELAY_CLIENT_IP_HEADER";
    let header = "X-Client-Address";
    let by_flag = ["--max-conns-per-ip", "1", "--client-ip-header", header];
    for relay in [
        spawn_binary(&by_flag, &[]),
        spawn_binary(&["--max-conns-per-ip", "1"], &[(env_name, header)]),
    ] {
        let first = hold(&relay, &[(header, "203.0.113.1")], 2).await;
        let second = hold(&relay, &[(header, "203.0.113.2")], 2).await;
        assert_eq!((first.len(), second.len()), (1, 1));
    }

    let off = spawn_binary(
        &["--max-conns-per-ip", "1", "--client-ip-header", "none"],
        &[("FLY_APP_NAME", "my-relay")],
    );
    let first = hold(&off, &[("Fly-Client-IP", "203.0.113.1")], 1).await;
    let second = hold(&off, &[("Fly-Client-IP", "203.0.113.2")], 1).await;
    assert_eq!((first.len(), second.len()), (1, 0));

    for (args, value) in [
        (&["--trusted-proxy", "127.0.0.1/32"][..], header),
        (&[][..], ""),
        (&[][..], "two words"),
    ] {
        let status = relay_command(args, &[(env_name, value)])
            .stdout(Stdio::null())
            .status()
            .expect("run relay");
        assert!(!status.success(), "{args:?} {env_name}={value:?}");
    }
}

#[tokio::test]
async fn a_trusted_proxy_setup_keeps_its_behaviour_on_a_platform() {
    let relay = spawn_binary(
        &["--max-conns-per-ip", "1", "--trusted-proxy", "127.0.0.1/32"],
        &[("FLY_APP_NAME", "my-relay")],
    );
    let forwarded = |client, claimed| [("X-Forwarded-For", client), ("Fly-Client-IP", claimed)];
    let first = hold(&relay, &forwarded("203.0.113.1", "198.51.100.1"), 1).await;
    let again = hold(&relay, &forwarded("203.0.113.1", "198.51.100.2"), 1).await;
    let other = hold(&relay, &forwarded("203.0.113.2", "198.51.100.1"), 1).await;
    assert_eq!((first.len(), again.len(), other.len()), (1, 0, 1));
}

#[tokio::test]
async fn silent_connections_stay_bounded_before_their_headers() {
    let relay = spawn_binary(&["--max-connections", "8"], &[("FLY_APP_NAME", "my-relay")]);
    let mut silent = Vec::new();
    for _ in 0..4 {
        silent.push(TcpStream::connect(authority(&relay)).await.unwrap());
    }
    // Two of the eight global slots may wait for headers; the rest are closed at accept.
    let mut closed = 0;
    for tcp in &mut silent {
        let mut byte = [0u8; 1];
        let read = timeout(Duration::from_millis(500), tcp.read(&mut byte)).await;
        closed += usize::from(matches!(read, Ok(Ok(0) | Err(_))));
    }
    assert!(closed >= 2, "only {closed} closed at accept");
}
