//! Half-open handshake slots held on one path do not use up another path's.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use tendril_core::policy::ProviderId;
use tendril_core::wire::{Intent, Preamble};
use tendril_runtime::{
    DEFAULT_WRITE_TIMEOUT, EmbeddedRelay, HalfOpenGuard, InboundRouter, PathListener, PathReader,
    PathStream, PathWriter, PreAuthConfig, PreAuthRateLimiter, RelayDialer, RelayListener,
    RelayV2Dialer, RelayV2Listener, RuntimeError,
};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};

fn hold(
    limiter: &PreAuthRateLimiter,
    provider: ProviderId,
    peer: &str,
) -> Result<HalfOpenGuard, RuntimeError> {
    limiter.try_acquire_for_stream(provider, None, Some(peer))
}

/// Fills the partition of `provider` with four peers of eight slots each.
fn fill(limiter: &PreAuthRateLimiter, provider: ProviderId) -> Vec<HalfOpenGuard> {
    (0..32)
        .map(|i| hold(limiter, provider, &format!("{provider:?}-{}", i / 8)).expect("slot"))
        .collect()
}

#[test]
fn p2p_and_direct_keep_their_own_slots() {
    let limiter = PreAuthRateLimiter::new(PreAuthConfig::default());
    let _p2p = fill(&limiter, ProviderId::P2p);
    assert!(
        hold(&limiter, ProviderId::P2p, "late").is_err(),
        "p2p is bounded"
    );
    let _lan = fill(&limiter, ProviderId::Direct);
    assert!(
        hold(&limiter, ProviderId::Direct, "late").is_err(),
        "lan is bounded"
    );
    hold(&limiter, ProviderId::Relay, "relay-peer").expect("relay is untouched");

    let limiter = PreAuthRateLimiter::new(PreAuthConfig::default());
    let _lan = fill(&limiter, ProviderId::Direct);
    hold(&limiter, ProviderId::P2p, "p2p-peer").expect("p2p is untouched by lan");
}

#[test]
fn new_p2p_ids_leave_a_relay_mailbox_its_burst() {
    let config = PreAuthConfig::default();
    let limiter = PreAuthRateLimiter::new(config.clone());
    // More ids than the bucket map and its overflow allowance hold.
    for i in 0..config.max_entries + 2 * config.peer_burst as usize {
        drop(hold(&limiter, ProviderId::P2p, &format!("stranger-{i}")));
    }
    for attempt in 0..config.peer_burst {
        hold(&limiter, ProviderId::Relay, "relay-mailbox:peer")
            .unwrap_or_else(|err| panic!("attempt {attempt}: {err}"));
    }
}

async fn accept(listener: &mut dyn PathListener) -> Box<dyn PathStream> {
    timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("accept in time")
        .expect("stream")
}

#[tokio::test]
async fn v2_relay_streams_do_not_share_the_v1_relay_slots() {
    let relay = EmbeddedRelay::bind_local("127.0.0.1").await.expect("relay");
    let key = SigningKey::from_bytes(&[0x41; 32]);
    let target = key.verifying_key().to_bytes();
    let secret = [0x42; 32];
    let mut v1 = RelayListener::bind(relay.ws_url(), None, key, DEFAULT_WRITE_TIMEOUT)
        .await
        .expect("v1");
    let mut v2 = RelayV2Listener::bind(relay.ws_v2_url(), None, secret, DEFAULT_WRITE_TIMEOUT)
        .await
        .expect("v2");
    let limiter = PreAuthRateLimiter::new(PreAuthConfig::default());
    let slot = |stream: &dyn PathStream| {
        limiter.try_acquire_for_stream(
            stream.provider_id(),
            stream.peer_ip(),
            stream.peer_transport_id().as_deref(),
        )
    };

    let mut held = Vec::new();
    let mut dials = Vec::new();
    // As many as one key may hold, so a v2 stream under the same key would be refused.
    for _ in 0..PreAuthConfig::default().max_half_open_per_key {
        dials.push(
            RelayDialer::new()
                .connect(&relay.ws_url(), &target)
                .await
                .expect("v1 dial"),
        );
        let stream = accept(&mut v1).await;
        held.push(slot(stream.as_ref()).expect("v1 slot"));
    }
    dials.push(
        RelayV2Dialer::new(secret)
            .connect(&relay.ws_v2_url())
            .await
            .expect("v2 dial"),
    );
    let stream = accept(&mut v2).await;
    let id = stream.peer_transport_id().expect("v2 stream has a key");
    assert!(!id.contains(&v2.current_mailbox_id_b64()), "{id}");
    slot(stream.as_ref()).expect("the v2 peer still gets a slot");
}

#[tokio::test]
async fn one_v2_relay_listener_has_one_allowance_for_all_its_epochs() {
    let relay = EmbeddedRelay::bind_local("127.0.0.1").await.expect("relay");
    let secrets = [[0x43; 32], [0x44; 32]];
    let mut listeners = Vec::new();
    for secret in secrets {
        listeners.push(
            RelayV2Listener::bind(relay.ws_v2_url(), None, secret, DEFAULT_WRITE_TIMEOUT)
                .await
                .expect("v2"),
        );
    }
    let config = PreAuthConfig::default();
    let limiter = PreAuthRateLimiter::new(config.clone());
    let slot = |stream: &dyn PathStream| {
        limiter.try_acquire_for_stream(
            stream.provider_id(),
            stream.peer_ip(),
            stream.peer_transport_id().as_deref(),
        )
    };

    let center = listeners[0].epoch_window().center_epoch;
    let epochs = [center - 1, center, center + 1];
    let mut held = Vec::new();
    let mut dials = Vec::new();
    for epoch in epochs.iter().cycle().take(config.max_half_open_per_key + 1) {
        dials.push(
            RelayV2Dialer::new(secrets[0])
                .connect_for_epoch(&relay.ws_v2_url(), *epoch)
                .await
                .expect("v2 dial"),
        );
        let stream = accept(&mut listeners[0]).await;
        held.extend(slot(stream.as_ref()).ok());
    }
    assert_eq!(held.len(), config.max_half_open_per_key);

    dials.push(
        RelayV2Dialer::new(secrets[1])
            .connect(&relay.ws_v2_url())
            .await
            .expect("v2 dial"),
    );
    let stream = accept(&mut listeners[1]).await;
    slot(stream.as_ref()).expect("another peer still gets a slot");
}

/// An inbound stream that sends a session preamble and then nothing.
struct Waiting {
    provider: ProviderId,
    peer: Option<String>,
    sent: bool,
    /// Counts the preambles the router has read.
    read: Arc<AtomicUsize>,
}

#[async_trait]
impl PathStream for Waiting {
    fn provider_id(&self) -> ProviderId {
        self.provider
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        None
    }

    fn peer_transport_id(&self) -> Option<String> {
        self.peer.clone()
    }

    async fn send_chunk(&mut self, _bytes: &[u8]) -> Result<(), RuntimeError> {
        Ok(())
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        if self.sent {
            return std::future::pending().await;
        }
        self.sent = true;
        self.read.fetch_add(1, Ordering::SeqCst);
        let preamble = Preamble::v1(Intent::Session).encode();
        buf[..preamble.len()].copy_from_slice(&preamble);
        Ok(preamble.len())
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        unreachable!("the router does not split a stream")
    }
}

/// Waits until the router has read `count` preambles. It queues a stream in the same task step, so
/// on this single-threaded runtime those streams are queued too.
async fn read_by_the_router(read: &AtomicUsize, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while read.load(Ordering::SeqCst) < count {
        assert!(Instant::now() < deadline, "the router stopped reading");
        sleep(Duration::from_millis(5)).await;
    }
}

struct Feed(mpsc::UnboundedReceiver<Waiting>);

#[async_trait]
impl PathListener for Feed {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        let stream = self.0.recv().await.ok_or(RuntimeError::Closed)?;
        Ok(Box::new(stream))
    }

    fn local_endpoint(&self) -> String {
        "feed".to_owned()
    }
}

#[tokio::test]
async fn a_full_p2p_path_leaves_room_in_the_queue_for_a_lan_stream() {
    let router = InboundRouter::new();
    let (feed, streams) = mpsc::unbounded_channel();
    router.spawn_listener(&Handle::current(), Box::new(Feed(streams)));
    let read = Arc::new(AtomicUsize::new(0));
    let send = |provider, peer| {
        feed.send(Waiting {
            provider,
            peer,
            sent: false,
            read: Arc::clone(&read),
        })
        .unwrap_or_else(|_| panic!("router stopped listening"));
    };

    // The app does not accept until every stream has arrived.
    let p2p = PreAuthConfig::default().max_half_open;
    for i in 0..p2p {
        send(ProviderId::P2p, Some(format!("p2p-{i}")));
    }
    read_by_the_router(&read, p2p).await;
    send(ProviderId::Direct, None);
    read_by_the_router(&read, p2p + 1).await;

    let mut queued = Vec::new();
    let mut guards = Vec::new();
    while let Ok(Some((stream, guard))) = router.recv_session(Duration::from_secs(1)).await {
        queued.push(stream.provider_id());
        guards.push(guard);
    }
    assert!(queued.contains(&ProviderId::Direct), "{queued:?}");
    assert_eq!(queued.len(), p2p + 1);
}
