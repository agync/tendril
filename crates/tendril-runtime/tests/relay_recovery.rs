//! Relay listeners stay reachable after they lose the relay.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use tendril_core::relay_auth::RelayAuthSecret;
use tendril_relay::IpCidr;
use tendril_relay::server::{RelayConfig, RelayHandle, RelayServer};
use tendril_runtime::{
    DEFAULT_WRITE_TIMEOUT, PathDialer, PathListener, RelayClientAuth, RelayDialer, RelayListener,
    RelayListenerConfig, RelayV2Dialer, RelayV2Listener, RuntimeError,
};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{Instant, sleep, timeout};

const WAIT: Duration = Duration::from_secs(10);

/// A loopback forwarder standing in for the network between a host and its relay.
struct Link {
    addr: SocketAddr,
    target: Arc<Mutex<SocketAddr>>,
    up: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<AbortHandle>>>,
    attempts: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

/// `true` for a request to a relay path, so a stray local `GET /` is not counted as a try.
async fn asks_for_a_relay(conn: &TcpStream) -> bool {
    let mut head = [0u8; "GET /v1/relay".len()];
    let all_of_it = timeout(Duration::from_secs(1), async {
        loop {
            match conn.peek(&mut head).await {
                Ok(n) if n == head.len() => return true,
                Ok(0) | Err(_) => return false,
                Ok(_) => sleep(Duration::from_millis(1)).await,
            }
        }
    });
    matches!(all_of_it.await, Ok(true))
        && (head.starts_with(b"GET /v1/relay") || head.starts_with(b"GET /v2/relay"))
}

impl Link {
    async fn to(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind link");
        let addr = listener.local_addr().expect("link addr");
        let target = Arc::new(Mutex::new(target));
        let up = Arc::new(AtomicBool::new(true));
        let conns: Arc<Mutex<Vec<AbortHandle>>> = Arc::default();
        let attempts = Arc::new(AtomicUsize::new(0));
        let (target_c, up_c, conns_c, attempts_c) = (
            Arc::clone(&target),
            Arc::clone(&up),
            Arc::clone(&conns),
            Arc::clone(&attempts),
        );
        let task = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let (up, to) = (up_c.load(Ordering::SeqCst), *target_c.lock().unwrap());
                let attempts = Arc::clone(&attempts_c);
                let conn = tokio::spawn(async move {
                    if asks_for_a_relay(&inbound).await {
                        attempts.fetch_add(1, Ordering::SeqCst);
                    }
                    if up && let Ok(mut outbound) = TcpStream::connect(to).await {
                        let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                conns_c.lock().unwrap().push(conn.abort_handle());
            }
        });
        Self {
            addr,
            target,
            up,
            conns,
            attempts,
            task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("ws://{}{path}", self.addr)
    }

    /// Closes every open connection; new ones still get through.
    fn cut(&self) {
        for conn in self.conns.lock().unwrap().drain(..) {
            conn.abort();
        }
    }

    fn down(&self) {
        self.up.store(false, Ordering::SeqCst);
        self.cut();
    }

    fn restore(&self) {
        self.up.store(true, Ordering::SeqCst);
    }

    fn point_at(&self, target: SocketAddr) {
        *self.target.lock().unwrap() = target;
        self.cut();
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.cut();
        self.task.abort();
    }
}

async fn relay(config: RelayConfig) -> RelayHandle {
    RelayServer::bind(config).await.expect("bind relay").spawn()
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x71; 32])
}

async fn v1_listener(url: String, auth: RelayClientAuth) -> RelayListener {
    RelayListener::bind_with_auth(
        url,
        Some("localhost".into()),
        key(),
        DEFAULT_WRITE_TIMEOUT,
        auth,
    )
    .await
    .expect("bind v1 listener")
}

/// Dials until the host answers, then takes the stream from the listener.
async fn reach(dialer: &dyn PathDialer, endpoint: &str, listener: &mut dyn PathListener) {
    let deadline = Instant::now() + WAIT;
    loop {
        let dialed = timeout(Duration::from_secs(2), dialer.dial(endpoint)).await;
        if let Ok(Ok(stream)) = dialed {
            timeout(WAIT, listener.accept())
                .await
                .expect("accept in time")
                .expect("accepted stream");
            drop(stream);
            return;
        }
        assert!(Instant::now() < deadline, "host never became reachable");
        sleep(Duration::from_millis(50)).await;
    }
}

fn v1_dialer() -> RelayDialer {
    RelayDialer::new().with_expected_host("localhost")
}

const SECRET_V2: [u8; 32] = [0x72; 32];

fn v2_dialer() -> RelayV2Dialer {
    RelayV2Dialer::new(SECRET_V2).with_expected_host("localhost")
}

async fn v2_listener(url: String) -> RelayV2Listener {
    RelayV2Listener::bind(
        url,
        Some("localhost".into()),
        SECRET_V2,
        DEFAULT_WRITE_TIMEOUT,
    )
    .await
    .expect("bind v2 listener")
}

#[tokio::test]
async fn v1_listener_is_reachable_again_after_its_connections_are_cut() {
    let server = relay(RelayConfig::default()).await;
    let link = Link::to(server.local_addr()).await;
    let mut listener = v1_listener(link.url("/v1/relay"), RelayClientAuth::None).await;
    let endpoint = listener.local_endpoint();
    reach(&v1_dialer(), &endpoint, &mut listener).await;

    link.cut();
    sleep(Duration::from_millis(300)).await;
    reach(&v1_dialer(), &endpoint, &mut listener).await;
    assert!(!listener.was_replaced());
}

#[tokio::test]
async fn v2_listener_is_reachable_again_after_its_connections_are_cut() {
    let server = relay(RelayConfig::default()).await;
    let link = Link::to(server.local_addr()).await;
    let mut listener = v2_listener(link.url("/v2/relay")).await;
    let endpoint = listener.local_endpoint();
    reach(&v2_dialer(), &endpoint, &mut listener).await;

    link.cut();
    sleep(Duration::from_millis(300)).await;
    reach(&v2_dialer(), &endpoint, &mut listener).await;
}

#[tokio::test]
async fn listeners_return_after_the_relay_restarts_on_its_port() {
    let server = relay(RelayConfig::default()).await;
    let port = server.local_addr();
    let link = Link::to(port).await;
    let mut v1 = v1_listener(link.url("/v1/relay"), RelayClientAuth::None).await;
    let mut v2 = v2_listener(link.url("/v2/relay")).await;
    let (ep1, ep2) = (v1.local_endpoint(), v2.local_endpoint());

    link.down();
    server.stop().await.expect("stop relay");
    sleep(Duration::from_millis(600)).await;
    let _server = relay(RelayConfig {
        listen_addr: port,
        ..RelayConfig::default()
    })
    .await;
    link.restore();

    reach(&v1_dialer(), &ep1, &mut v1).await;
    reach(&v2_dialer(), &ep2, &mut v2).await;
}

#[tokio::test]
async fn temporary_refusal_does_not_stop_the_listener() {
    let open = relay(RelayConfig::default()).await;
    let full = relay(RelayConfig {
        max_active_per_ip: 0,
        ..RelayConfig::default()
    })
    .await;
    let link = Link::to(open.local_addr()).await;
    let mut listener = v1_listener(link.url("/v1/relay"), RelayClientAuth::None).await;
    let endpoint = listener.local_endpoint();

    let before = link.attempts.load(Ordering::SeqCst);
    link.point_at(full.local_addr());
    assert!(
        timeout(Duration::from_millis(800), listener.accept())
            .await
            .is_err(),
        "a rate limited listener keeps trying"
    );
    assert!(link.attempts.load(Ordering::SeqCst) >= before + 2);

    link.point_at(open.local_addr());
    reach(&v1_dialer(), &endpoint, &mut listener).await;
}

#[tokio::test]
async fn over_limit_answer_does_not_stop_a_running_listener() {
    let open = relay(RelayConfig::default()).await;
    // Behind a trusted proxy the relay refuses in a frame, after the upgrade.
    let full = relay(RelayConfig {
        trusted_proxies: vec!["127.0.0.1/32".parse::<IpCidr>().expect("cidr")],
        max_active_per_ip: 0,
        ..RelayConfig::default()
    })
    .await;
    let link = Link::to(open.local_addr()).await;
    let mut v1 = v1_listener(link.url("/v1/relay"), RelayClientAuth::None).await;
    let mut v2 = v2_listener(link.url("/v2/relay")).await;
    let (ep1, ep2) = (v1.local_endpoint(), v2.local_endpoint());

    link.point_at(full.local_addr());
    sleep(Duration::from_millis(800)).await;
    link.point_at(open.local_addr());

    reach(&v1_dialer(), &ep1, &mut v1).await;
    reach(&v2_dialer(), &ep2, &mut v2).await;
}

#[tokio::test]
async fn refused_credential_closes_the_listener() {
    let secret = |byte: u8| RelayConfig {
        auth_secret: Some(vec![byte; 32].into()),
        ..RelayConfig::default()
    };
    let first = relay(secret(0x11)).await;
    let rotated = relay(secret(0x22)).await;
    let link = Link::to(first.local_addr()).await;
    let auth = RelayClientAuth::HmacSecret(RelayAuthSecret::new(vec![0x11; 32]).unwrap());
    let mut listener = v1_listener(link.url("/v1/relay"), auth).await;

    link.point_at(rotated.local_addr());
    let ended = timeout(WAIT, listener.accept())
        .await
        .expect("a refused listener closes");
    assert!(matches!(ended, Err(RuntimeError::Closed)));
    assert!(!listener.was_replaced());
    let after = link.attempts.load(Ordering::SeqCst);
    sleep(Duration::from_millis(600)).await;
    assert_eq!(link.attempts.load(Ordering::SeqCst), after, "no more tries");
}

#[tokio::test]
async fn replaced_listener_stays_closed_and_leaves_the_newer_one_alone() {
    let server = relay(RelayConfig::default()).await;
    let link = Link::to(server.local_addr()).await;
    let mut old = v1_listener(link.url("/v1/relay"), RelayClientAuth::None).await;
    let mut new = v1_listener(server.ws_url(), RelayClientAuth::None).await;
    let ended = timeout(WAIT, old.accept()).await.expect("old closes");
    assert!(matches!(ended, Err(RuntimeError::Closed)));
    assert!(old.was_replaced());

    let after = link.attempts.load(Ordering::SeqCst);
    sleep(Duration::from_millis(600)).await;
    assert_eq!(link.attempts.load(Ordering::SeqCst), after, "no more tries");
    let endpoint = new.local_endpoint();
    reach(&v1_dialer(), &endpoint, &mut new).await;
    assert!(!new.was_replaced());
}

#[tokio::test]
async fn supervised_listener_closes_when_its_connection_drops() {
    let server = relay(RelayConfig::default()).await;
    let link = Link::to(server.local_addr()).await;
    let mut listener = RelayListener::bind_with_config(
        link.url("/v1/relay"),
        Some("localhost".into()),
        key(),
        RelayClientAuth::None,
        RelayListenerConfig::new().without_reconnect(),
    )
    .await
    .expect("bind");

    link.cut();
    let ended = timeout(WAIT, listener.accept()).await.expect("closes");
    assert!(matches!(ended, Err(RuntimeError::Closed)));
}

#[tokio::test]
async fn dropped_listener_stops_trying_to_reconnect() {
    let server = relay(RelayConfig::default()).await;
    let link = Link::to(server.local_addr()).await;
    let listener = v1_listener(link.url("/v1/relay"), RelayClientAuth::None).await;

    link.down();
    sleep(Duration::from_millis(500)).await;
    drop(listener);
    sleep(Duration::from_millis(100)).await;
    let after = link.attempts.load(Ordering::SeqCst);
    sleep(Duration::from_millis(1200)).await;
    assert_eq!(link.attempts.load(Ordering::SeqCst), after);
}
