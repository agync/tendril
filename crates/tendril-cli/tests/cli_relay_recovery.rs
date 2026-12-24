//! `tendril serve` keeps its other routes while a relay route cannot be registered.

use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::V2PeerSecrets;
use tendril_core::v2::V2PairOutcome;
use tendril_relay::{IpCidr, RelayConfig, RelayServer};
use tendril_runtime::{
    DEFAULT_WRITE_TIMEOUT, PathDialer, RelayDialer, RelayV2Dialer, RelayV2Listener, StateStore,
};
use tokio::time::{Instant, sleep, timeout};

const WAIT: Duration = Duration::from_secs(12);

struct Serve {
    child: Child,
    lines: Receiver<serde_json::Value>,
    stderr: Arc<Mutex<String>>,
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("serve stderr:\n{}", self.log());
        }
    }
}

impl Serve {
    fn start(state_dir: &Path, args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tendril"))
            .arg("--state-dir")
            .arg(state_dir)
            .args(["serve", "--listen", "127.0.0.1:0"])
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve");
        let stdout = child.stdout.take().expect("stdout");
        let mut errors = child.stderr.take().expect("stderr");
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(value) = serde_json::from_str(&line) {
                    let _ = tx.send(value);
                }
            }
        });
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&stderr);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 1024];
            while let Ok(n) = errors.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                sink.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        });
        Self {
            child,
            lines,
            stderr,
        }
    }

    /// What `serve` wrote to stderr so far. A copy, so a failing assertion holds no lock.
    fn log(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    fn listening(&self) -> serde_json::Value {
        let line = self
            .lines
            .recv_timeout(WAIT)
            .unwrap_or_else(|_| panic!("no listening line: {}", self.log()));
        assert_eq!(line["event"], "listening", "{line}");
        line
    }

    fn exit(&mut self) -> ExitStatus {
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().expect("child state") {
                return status;
            }
            assert!(std::time::Instant::now() < deadline, "serve kept running");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A state directory holding an identity.
fn host() -> TempDir {
    let dir = TempDir::new().expect("state dir");
    let out = Command::new(env!("CARGO_BIN_EXE_tendril"))
        .arg("--state-dir")
        .arg(dir.path())
        .arg("init")
        .output()
        .expect("init");
    assert!(out.status.success());
    dir
}

/// Records an active `/v2/relay` peer and returns its mailbox secret.
fn add_v2_peer(state_dir: &Path, n: u8) -> [u8; 32] {
    let peer = EndpointIdentity::generate().expect("peer identity");
    let secret = [n; 32];
    let peer_id = format!("peer-{n}");
    StateStore::open_or_create(state_dir)
        .expect("store")
        .update_roster(|roster| {
            roster.apply_v2_pair_initiator_outcome(
                &V2PairOutcome::InitiatorPending {
                    device_id: peer.device_id(),
                    host_id: peer_id.clone(),
                    host_static_pub: *peer.static_key().public_bytes(),
                    host_signing_pub: peer.signing_key().public_key().clone(),
                    pairing_sas: "123456".to_owned(),
                    host_rotation_seq: 0,
                    v2_secrets: V2PeerSecrets::new([n ^ 0xff; 32], secret),
                    host_pin_verified: false,
                },
                peer_id.clone(),
                Vec::new(),
            )?;
            roster.confirm_peer(&peer_id, Some("123456"))?;
            Ok(())
        })
        .expect("add peer");
    secret
}

/// A port held for the whole test. Connections go to the relay named with `point_at`, and are
/// dropped while there is none.
struct Door {
    addr: SocketAddr,
    relay: Arc<Mutex<Option<SocketAddr>>>,
}

impl Door {
    async fn shut() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind door");
        let addr = listener.local_addr().expect("door addr");
        let relay = Arc::new(Mutex::new(None));
        let to = Arc::clone(&relay);
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let Some(relay) = *to.lock().unwrap() else {
                    continue;
                };
                tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(relay).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });
        Self { addr, relay }
    }

    fn point_at(&self, relay: SocketAddr) {
        *self.relay.lock().unwrap() = Some(relay);
    }
}

fn any_port() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// A relay whose clock is `ahead` seconds in front of this host's.
fn clock_ahead(ahead: &Arc<AtomicU64>) -> RelayConfig {
    let ahead = Arc::clone(ahead);
    RelayConfig {
        clock: Some(Arc::new(move || {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("time");
            now.as_secs() + ahead.load(Ordering::SeqCst)
        })),
        ..relay_config(any_port())
    }
}

fn relay_config(listen_addr: SocketAddr) -> RelayConfig {
    RelayConfig {
        listen_addr,
        host: "127.0.0.1".to_owned(),
        ..RelayConfig::default()
    }
}

async fn reach(dialer: &dyn PathDialer, endpoint: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        let dialed = timeout(Duration::from_secs(2), dialer.dial(endpoint)).await;
        let Err(failure) = dialed.map(|res| res.map(drop)).map_or_else(
            |elapsed| Err(elapsed.to_string()),
            |res| res.map_err(|err| err.to_string()),
        ) else {
            return;
        };
        assert!(
            Instant::now() < deadline,
            "no host at {endpoint}: {failure}"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_away_at_start_is_registered_once_it_answers() {
    let dir = host();
    let door = Door::shut().await;
    let addr = door.addr;
    let url = format!("ws://{addr}/v1/relay");
    let serve = Serve::start(dir.path(), &["--relay", &url, "--wire-v2", "--relay-v2"]);
    let listening = serve.listening();
    let v1 = listening["relay_endpoint"].as_str().expect("relay route");
    assert_eq!(listening["pending_endpoints"], serde_json::json!([v1]));
    assert!(serve.log().contains("retrying"));
    TcpStream::connect(listening["direct_endpoint"].as_str().expect("direct"))
        .expect("direct listener is up");

    // A peer added while the relay is away gets its route too.
    let secret = add_v2_peer(dir.path(), 1);
    let relay = RelayServer::bind(relay_config(any_port()))
        .await
        .expect("relay")
        .spawn();
    door.point_at(relay.local_addr());

    reach(&RelayDialer::new(), v1).await;
    let v2 = format!("ws://{addr}/v2/relay");
    reach(&RelayV2Dialer::new(secret), &v2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_routes_past_the_relay_cap_leave_the_other_routes_up() {
    let dir = host();
    let secrets: Vec<_> = (1..=4).map(|n| add_v2_peer(dir.path(), n)).collect();
    let relay = RelayServer::bind(RelayConfig {
        max_active_per_ip: 8,
        ..relay_config("127.0.0.1:0".parse().unwrap())
    })
    .await
    .expect("relay")
    .spawn();
    let url = format!("ws://{}/v2/relay", relay.local_addr());

    let mut serve = Serve::start(dir.path(), &["--relay", &url, "--wire-v2", "--relay-v2"]);
    let listening = serve.listening();
    let all = listening["relay_v2_endpoints"].as_array().expect("routes");
    assert_eq!(all.len(), secrets.len(), "{listening}");
    let pending = listening["pending_endpoints"].as_array().expect("pending");
    assert!(
        !pending.is_empty() && pending.len() < all.len(),
        "{listening}"
    );
    TcpStream::connect(listening["direct_endpoint"].as_str().expect("direct"))
        .expect("direct listener is up");
    assert!(serve.child.try_wait().expect("child state").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_added_while_the_relay_is_full_is_retried_until_it_fits() {
    let dir = host();
    let relay = RelayServer::bind(RelayConfig {
        max_active_per_ip: 8,
        ..relay_config("127.0.0.1:0".parse().unwrap())
    })
    .await
    .expect("relay")
    .spawn();
    let url = relay.ws_v2_url();
    let serve = Serve::start(dir.path(), &["--relay", &url, "--wire-v2", "--relay-v2"]);
    serve.listening();

    // Other hosts behind this address use up the relay's cap.
    let mut others = Vec::new();
    for n in 0x80..=0xffu8 {
        match RelayV2Listener::bind(url.clone(), None, [n; 32], DEFAULT_WRITE_TIMEOUT).await {
            Ok(listener) => others.push(listener),
            Err(_) => break,
        }
    }
    let secret = add_v2_peer(dir.path(), 1);
    let deadline = Instant::now() + WAIT;
    while !serve.log().contains("not registered yet") {
        assert!(Instant::now() < deadline, "no warning for the new peer");
        sleep(Duration::from_millis(50)).await;
    }
    drop(others);

    reach(&RelayV2Dialer::new(secret), &url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_refused_in_a_frame_is_retried_until_the_relay_takes_it() {
    let dir = host();
    let secret = add_v2_peer(dir.path(), 1);
    let door = Door::shut().await;
    // Behind a trusted proxy the relay upgrades first and refuses in a frame.
    let full = RelayServer::bind(RelayConfig {
        trusted_proxies: vec!["127.0.0.1/32".parse::<IpCidr>().expect("cidr")],
        max_active_per_ip: 0,
        ..relay_config(any_port())
    })
    .await
    .expect("relay")
    .spawn();
    door.point_at(full.local_addr());
    let url = format!("ws://{}/v2/relay", door.addr);

    let mut serve = Serve::start(dir.path(), &["--relay", &url, "--wire-v2", "--relay-v2"]);
    let listening = serve.listening();
    assert_eq!(
        listening["pending_endpoints"].as_array().map(Vec::len),
        Some(1),
        "{listening}"
    );
    // Long enough for several tries, each answered by the same frame.
    sleep(Duration::from_millis(1500)).await;
    assert!(serve.child.try_wait().expect("child state").is_none());
    assert!(!serve.log().contains("route stopped"), "{}", serve.log());

    let open = RelayServer::bind(relay_config(any_port()))
        .await
        .expect("relay")
        .spawn();
    door.point_at(open.local_addr());
    full.stop().await.expect("stop relay");
    reach(&RelayV2Dialer::new(secret), &url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_hours_apart_from_the_host_clock_is_waited_for() {
    let dir = host();
    let secret = add_v2_peer(dir.path(), 1);
    let ahead = Arc::new(AtomicU64::new(5 * 3600));
    let relay = RelayServer::bind(clock_ahead(&ahead))
        .await
        .expect("relay")
        .spawn();
    let url = relay.ws_v2_url();

    let serve = Serve::start(dir.path(), &["--relay", &url, "--wire-v2", "--relay-v2"]);
    let listening = serve.listening();
    assert_eq!(
        listening["pending_endpoints"].as_array().map(Vec::len),
        Some(1),
        "{listening}"
    );
    assert!(serve.log().contains("clock"), "{}", serve.log());

    ahead.store(0, Ordering::SeqCst);
    reach(&RelayV2Dialer::new(secret), &url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clock_is_named_when_a_relay_that_was_away_answers() {
    let dir = host();
    add_v2_peer(dir.path(), 1);
    let door = Door::shut().await;
    let url = format!("ws://{}/v2/relay", door.addr);
    let serve = Serve::start(dir.path(), &["--relay", &url, "--wire-v2", "--relay-v2"]);
    serve.listening();
    assert!(!serve.log().contains("clock"), "{}", serve.log());

    let ahead = Arc::new(AtomicU64::new(5 * 3600));
    let relay = RelayServer::bind(clock_ahead(&ahead))
        .await
        .expect("relay")
        .spawn();
    door.point_at(relay.local_addr());

    let deadline = Instant::now() + WAIT;
    while !serve.log().contains("epoch_skew") {
        assert!(Instant::now() < deadline, "no word of the clock");
        sleep(Duration::from_millis(50)).await;
    }
    // Later tries fail the same way and say no more.
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        serve.log().matches("epoch_skew").count(),
        1,
        "{}",
        serve.log()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_credential_or_wrong_relay_still_ends_serve() {
    let dir = host();
    let relay = RelayServer::bind(RelayConfig {
        auth_secret: Some(vec![0x11; 32].into()),
        ..relay_config("127.0.0.1:0".parse().unwrap())
    })
    .await
    .expect("relay")
    .spawn();
    let url = relay.ws_url();
    assert!(
        !Serve::start(dir.path(), &["--relay", &url])
            .exit()
            .success()
    );
    let wrong_host = ["--relay", &url, "--relay-host", "relay.example"];
    assert!(!Serve::start(dir.path(), &wrong_host).exit().success());
    let bad_url = ["--relay", "http://127.0.0.1:1/v1/relay"];
    assert!(!Serve::start(dir.path(), &bad_url).exit().success());
}
