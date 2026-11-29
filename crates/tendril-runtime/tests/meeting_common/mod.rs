//! Shared helpers of the meeting end-to-end tests: a real in-process relay with delegated
//! meeting tickets, a frame-recording WebSocket proxy, and raw meeting dials.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tendril_core::identity::EndpointIdentity;
use tendril_core::meeting::{
    MeetingCode, MeetingRelayHost, derive_meeting_mailbox, meeting_dial_plan,
};
use tendril_core::roster::Roster;
use tendril_relay::server::MeetingTicketConfig;
use tendril_relay::{
    RelayAuthScope, RelayClientMsg, RelayConfig, RelayHandle, RelayServer, RelayServerMsg,
};
use tendril_runtime::{
    MeetingBudget, MeetingHost, MeetingHostOptions, PathDialer, PathStream, RelayClientAuth,
    RelayDialer, RosterAccess, RuntimeError,
};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, connect_async};

/// The `challenge.host` of every test relay, and so the `expected_host` of every test peer.
pub const RELAY_HOST: &str = "localhost";

pub fn identity() -> Arc<EndpointIdentity> {
    Arc::new(EndpointIdentity::generate().expect("identity"))
}

pub fn memory_roster() -> RosterAccess {
    RosterAccess::memory(Roster::new())
}

pub fn issuer_pub(identity: &EndpointIdentity) -> [u8; 32] {
    *identity.signing_key().ed25519_public_bytes()
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// A relay that admits `issuer` and accepts its delegated meeting tickets. Typed-code dials stay
/// open (`register-only` scope).
pub async fn meeting_relay(issuer: [u8; 32]) -> RelayHandle {
    meeting_relay_with(issuer, MeetingTicketConfig::default()).await
}

pub async fn meeting_relay_with(issuer: [u8; 32], meeting: MeetingTicketConfig) -> RelayHandle {
    RelayServer::bind(RelayConfig {
        host: RELAY_HOST.to_owned(),
        allowed_mailboxes: vec![issuer],
        auth_scope: RelayAuthScope::RegisterOnly,
        meeting: Some(meeting),
        ..RelayConfig::default()
    })
    .await
    .expect("bind meeting relay")
    .spawn()
}

/// A relay with no admission control at all.
pub async fn open_relay() -> RelayHandle {
    RelayServer::bind(RelayConfig {
        host: RELAY_HOST.to_owned(),
        ..RelayConfig::default()
    })
    .await
    .expect("bind open relay")
    .spawn()
}

/// An allowlist relay without the meeting feature.
pub async fn old_relay(issuer: [u8; 32]) -> RelayHandle {
    RelayServer::bind(RelayConfig {
        host: RELAY_HOST.to_owned(),
        allowed_mailboxes: vec![issuer],
        auth_scope: RelayAuthScope::RegisterOnly,
        ..RelayConfig::default()
    })
    .await
    .expect("bind old relay")
    .spawn()
}

pub fn host_options(relay_url: &str) -> MeetingHostOptions {
    MeetingHostOptions {
        expected_host: Some(RELAY_HOST.to_owned()),
        ..MeetingHostOptions::new(relay_url)
    }
}

pub fn new_host(
    identity: &Arc<EndpointIdentity>,
    roster: &RosterAccess,
    options: MeetingHostOptions,
) -> MeetingHost {
    MeetingHost::new(Arc::clone(identity), roster.clone(), options)
}

pub fn new_host_with_budget(
    identity: &Arc<EndpointIdentity>,
    roster: &RosterAccess,
    options: MeetingHostOptions,
    budget: MeetingBudget,
) -> MeetingHost {
    new_host(identity, roster, options).with_budget(budget)
}

/// A WebSocket proxy that forwards a client to a relay and records every control frame the
/// client sends.
pub struct RecordingProxy {
    pub url: String,
    frames: Arc<Mutex<Vec<RelayClientMsg>>>,
}

impl RecordingProxy {
    pub async fn start(upstream_url: String) -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let url = format!("ws://{}/v1/relay", tcp.local_addr().expect("addr"));
        let frames = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&frames);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = tcp.accept().await {
                let upstream_url = upstream_url.clone();
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let Ok(mut client) = accept_async(tcp).await else {
                        return;
                    };
                    let Ok((mut relay, _)) = connect_async(&upstream_url).await else {
                        return;
                    };
                    loop {
                        tokio::select! {
                            msg = client.next() => {
                                let Some(Ok(msg)) = msg else { break };
                                if let Message::Text(text) = &msg
                                    && let Ok(frame) = serde_json::from_str::<RelayClientMsg>(text)
                                {
                                    recorded.lock().expect("frames").push(frame);
                                }
                                if relay.send(msg).await.is_err() {
                                    break;
                                }
                            }
                            msg = relay.next() => {
                                let Some(Ok(msg)) = msg else { break };
                                if client.send(msg).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Self { url, frames }
    }

    pub fn frames(&self) -> Vec<RelayClientMsg> {
        self.frames.lock().expect("frames").clone()
    }
}

/// Dials the mailbox of `epoch` for `code` through `url`, retrying while the host has no
/// registration there (between a stream and the next registration).
pub async fn dial_meeting_mailbox(
    url: &str,
    code: &str,
    epoch: u64,
    within: Duration,
) -> Box<dyn PathStream> {
    let code = MeetingCode::parse_typed(code).expect("code");
    let host = MeetingRelayHost::new(RELAY_HOST).expect("host");
    let mailbox = derive_meeting_mailbox(&code, &host, epoch).expect("mailbox");
    let endpoint = format!(
        "{url}#{}",
        tendril_core::crypto::b64url_encode(&mailbox.mailbox_pub)
    );
    let dialer = RelayDialer::new()
        .with_allow_insecure_ws(true)
        .with_expected_host(RELAY_HOST)
        .with_auth(RelayClientAuth::None);
    let deadline = Instant::now() + within;
    loop {
        match dialer.dial(&endpoint).await {
            Ok(stream) => return stream,
            Err(RuntimeError::RelayOffline(_)) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => panic!("dial meeting mailbox: {err:?}"),
        }
    }
}

/// The epoch a client dials first right now.
pub fn current_epoch() -> u64 {
    meeting_dial_plan(now()).first
}

/// A scripted v1 relay for tests that need an exact sequence of replies.
pub struct ScriptedRelay {
    pub url: String,
    upgrade: Arc<std::sync::atomic::AtomicU8>,
    drop_first: tokio::sync::watch::Sender<bool>,
    wrong_host: Arc<std::sync::atomic::AtomicBool>,
}

/// What a [`ScriptedRelay`] sends to a `register`. The script is given the order in which the
/// mailbox key was first seen (from 0) and how often this key has registered (from 1).
pub enum RegisterReply {
    Registered,
    Error(&'static str),
    /// Reads the frame and never answers, so the host waits for its registration.
    Silent,
}

/// How a [`ScriptedRelay`] answers a new connection.
#[derive(Clone, Copy)]
pub enum UpgradeMode {
    /// A normal WebSocket upgrade.
    Normal = 0,
    /// A `503` instead of the upgrade, as a proxy in front of a restarting relay would answer.
    ServiceUnavailable = 1,
    /// A reset in the middle of the handshake.
    Reset = 2,
}

impl ScriptedRelay {
    /// Sets how the next connections are answered.
    pub fn set_upgrade_mode(&self, mode: UpgradeMode) {
        self.upgrade
            .store(mode as u8, std::sync::atomic::Ordering::SeqCst);
    }

    /// From now on every challenge names a host other than [`RELAY_HOST`].
    pub fn announce_wrong_host(&self) {
        self.wrong_host
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Ends the control socket of the first registration of the first key seen.
    pub fn drop_first_registration(&self) {
        let _ = self.drop_first.send(true);
    }

    pub async fn start(
        auth_required: Option<Vec<String>>,
        script: impl Fn(usize, usize) -> RegisterReply + Send + Sync + 'static,
        registers: Arc<Mutex<Vec<(usize, Instant)>>>,
    ) -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let url = format!("ws://{}/v1/relay", tcp.local_addr().expect("addr"));
        let script = Arc::new(script);
        let keys = Arc::new(Mutex::new(Vec::<String>::new()));
        let (drop_first, drop_rx) = tokio::sync::watch::channel(false);
        let wrong_host = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let announced = Arc::clone(&wrong_host);
        let upgrade = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let upgrade_mode = Arc::clone(&upgrade);
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = tcp.accept().await {
                match upgrade_mode.load(std::sync::atomic::Ordering::SeqCst) {
                    1 => {
                        use tokio::io::AsyncWriteExt;
                        let _ = tcp
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        continue;
                    }
                    2 => continue,
                    _ => {}
                }
                let auth_required = auth_required.clone();
                let script = Arc::clone(&script);
                let registers = Arc::clone(&registers);
                let keys = Arc::clone(&keys);
                let mut drop_rx = drop_rx.clone();
                let announced = Arc::clone(&announced);
                tokio::spawn(async move {
                    let Ok(mut ws) = accept_async(tcp).await else {
                        return;
                    };
                    let challenge = RelayServerMsg::Challenge {
                        nonce: tendril_core::crypto::b64url_encode(&[0x71; 32]),
                        host: if announced.load(std::sync::atomic::Ordering::SeqCst) {
                            "wrong.example".to_owned()
                        } else {
                            RELAY_HOST.to_owned()
                        },
                        max_frame: tendril_relay::MAX_RELAY_FRAME_LEN,
                        auth_required,
                        fast_open: None,
                        standby: None,
                    };
                    let text = serde_json::to_string(&challenge).expect("json");
                    if ws.send(Message::Text(text.into())).await.is_err() {
                        return;
                    }
                    let Some(Ok(Message::Text(msg))) = ws.next().await else {
                        return;
                    };
                    let Ok(RelayClientMsg::Register { pub_key, .. }) =
                        serde_json::from_str::<RelayClientMsg>(&msg)
                    else {
                        return;
                    };
                    let (key_index, nth) = {
                        let mut seen = registers.lock().expect("registers");
                        let mut keys = keys.lock().expect("keys");
                        let key_index =
                            keys.iter().position(|k| *k == pub_key).unwrap_or_else(|| {
                                keys.push(pub_key.clone());
                                keys.len() - 1
                            });
                        seen.push((key_index, Instant::now()));
                        let nth = seen.iter().filter(|(k, _)| *k == key_index).count();
                        (key_index, nth)
                    };
                    match script(key_index, nth) {
                        RegisterReply::Silent => while let Some(Ok(_)) = ws.next().await {},
                        RegisterReply::Error(code) => {
                            let reply = RelayServerMsg::Error {
                                code: code.to_owned(),
                            };
                            let _ = ws
                                .send(Message::Text(
                                    serde_json::to_string(&reply).expect("json").into(),
                                ))
                                .await;
                        }
                        RegisterReply::Registered => {
                            let ok = RelayServerMsg::Registered { pub_key };
                            let _ = ws
                                .send(Message::Text(
                                    serde_json::to_string(&ok).expect("json").into(),
                                ))
                                .await;
                            let first_of_first_key = key_index == 0 && nth == 1;
                            loop {
                                tokio::select! {
                                    frame = ws.next() => {
                                        if !matches!(frame, Some(Ok(_))) {
                                            break;
                                        }
                                    }
                                    _ = drop_rx.changed(), if first_of_first_key => break,
                                }
                            }
                        }
                    }
                });
            }
        });
        Self {
            url,
            upgrade,
            drop_first,
            wrong_host,
        }
    }
}
