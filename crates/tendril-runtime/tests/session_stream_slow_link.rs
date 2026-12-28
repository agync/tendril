//! Transfers over links that are slower than the write limits allow for a message session. Each
//! case first sends messages and sees the limit cut them, then sends the same bytes on a stream.
//!
//! Linux only: how long a write waits depends on the buffers of the kernel.

#![cfg(target_os = "linux")]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::links::{Session, StateHost, Wire, accept_tendril, dial_asking, identities};
use common::slow_link::{Slow, fixed_send_buffer, slow_link};
use tendril_relay::RelayConfig;
use tendril_runtime::{
    DirectDialer, DirectListener, EmbeddedRelay, PathDialer, PathListener, PathStream, RelayDialer,
    RelayListener, RosterAccess, RuntimeError, SessionEvent, SessionStream, SessionStreamConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const CHUNK: usize = 32 * KIB;
const RELAY: &str = "relay.example";
/// Several times what the longest transfer takes.
const HANGS: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    /// The kernel is asked for a send buffer of this size.
    DirectWithBuffer(u32),
    Direct,
    /// The sender's side is fast, the relay's side towards the host is slow.
    Relay,
}

#[derive(Debug, Clone, Copy)]
struct Link {
    path: Path,
    bytes_per_sec: u32,
    /// For every write of both sessions and of the relay.
    limit: Duration,
    window: u32,
    total: usize,
}

/// One session that sends from the client to the host.
struct Ends {
    host: Session,
    host_access: RosterAccess,
    client: Session,
    client_access: RosterAccess,
    _relay: Option<EmbeddedRelay>,
}

impl Link {
    async fn establish(self, wire: Wire, ask: &[&str]) -> Ends {
        match self.path {
            Path::Relay => {
                let relay = EmbeddedRelay::start(RelayConfig {
                    host: RELAY.to_owned(),
                    bridge_write_timeout: self.limit,
                    ..RelayConfig::default()
                })
                .await
                .unwrap();
                let direct = relay.local_addr().to_string();
                let slowed = slow_link(relay.local_addr(), Slow::FromServer, self.bytes_per_sec);
                let slowed = slowed.to_string();
                let listener = RelayListener::bind(
                    relay.ws_url().replace(&direct, &slowed),
                    Some(RELAY.to_owned()),
                    identities().0.signing_key().ed25519_signing_key(),
                    Duration::from_secs(1),
                )
                .await
                .unwrap();
                let endpoint = listener.local_endpoint().replace(&slowed, &direct);
                let stream = RelayDialer::new()
                    .with_expected_host(RELAY)
                    .dial(&endpoint)
                    .await
                    .unwrap();
                self.meet(wire, listener, stream, ask, Some(relay)).await
            }
            Path::Direct | Path::DirectWithBuffer(_) => {
                let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
                    .await
                    .unwrap();
                let addr = slow_link(listener.local_addr(), Slow::FromClient, self.bytes_per_sec);
                let stream = match self.path {
                    Path::DirectWithBuffer(bytes) => fixed_send_buffer(addr, bytes).await,
                    _ => DirectDialer::new().dial(&addr.to_string()).await.unwrap(),
                };
                self.meet(wire, listener, stream, ask, None).await
            }
        }
    }

    async fn meet(
        self,
        wire: Wire,
        mut listener: impl PathListener,
        stream: Box<dyn PathStream>,
        ask: &[&str],
        relay: Option<EmbeddedRelay>,
    ) -> Ends {
        let (host, client_access) = StateHost::new(wire);
        let accept = async {
            let stream = accept_tendril(&mut listener).await;
            host.accept(wire, stream).await
        };
        let (accepted, dialed) =
            tokio::join!(accept, dial_asking(wire, stream, &client_access, ask));
        let ends = Ends {
            host: accepted
                .unwrap_or_else(|err| panic!("{err}"))
                .into_session(),
            host_access: host.access,
            client: dialed.unwrap_or_else(|err| panic!("{err}")).into_session(),
            client_access,
            _relay: relay,
        };
        ends.host.set_write_timeout(self.limit);
        ends.client.set_write_timeout(self.limit);
        ends
    }

    /// Sends the bytes as messages. Returns what arrived, and the error of the sender.
    async fn messages(self, wire: Wire) -> (usize, Option<RuntimeError>) {
        let ends = self.establish(wire, &[]).await;
        let host = async {
            let mut got = 0;
            while got < self.total {
                match ends.host.next(ends.host_access.roster()).await {
                    Ok(Some(SessionEvent::AppData(data))) => got += data.len(),
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            got
        };
        let client = async {
            let chunk = vec![0x5A; CHUNK];
            for _ in 0..self.total / CHUNK {
                if let Err(err) = ends.client.send(&chunk).await {
                    return Some(err);
                }
            }
            None
        };
        timeout(HANGS, async { tokio::join!(host, client) })
            .await
            .expect("the message session ends")
    }

    async fn stream(self, wire: Wire) {
        let ends = self.establish(wire, &["stream/v1"]).await;
        let cfg = || SessionStreamConfig::new().window(self.window);
        let (at_host, at_client) = tokio::join!(
            open(&ends.host, &ends.host_access, cfg()),
            open(&ends.client, &ends.client_access, cfg()),
        );
        let (mut at_host, mut at_client) = (at_host.unwrap(), at_client.unwrap());
        let sent: Arc<Vec<u8>> = Arc::new((0..self.total).map(|i| (i % 251) as u8).collect());
        let copy = Arc::clone(&sent);
        let sender = tokio::spawn(async move {
            at_client.write_all(&copy).await.unwrap();
            at_client.close(HANGS).await.unwrap();
        });
        let mut got = Vec::with_capacity(self.total);
        let read = timeout(HANGS, at_host.read_to_end(&mut got)).await;
        read.expect("the transfer ends")
            .unwrap_or_else(|err| panic!("{wire:?} {self:?}: {err} after {}", got.len()));
        assert!(got == *sent, "{wire:?} {self:?}");
        at_host.close(HANGS).await.unwrap();
        sender.await.unwrap();
    }

    async fn only_a_stream_passes(self, wire: Wire) {
        let started = Instant::now();
        let (arrived, failed) = self.messages(wire).await;
        println!(
            "{wire:?} {self:?}: messages ended after {:?}, {arrived} B, {failed:?}",
            started.elapsed()
        );
        assert!(
            arrived < self.total,
            "{wire:?} {self:?}: the limit cut nothing"
        );
        if self.path != Path::Relay {
            // On a relay path it is the relay that gives up.
            assert!(
                matches!(failed, Some(RuntimeError::Timeout(_))),
                "{wire:?} {self:?}: {failed:?}"
            );
        }
        let started = Instant::now();
        self.stream(wire).await;
        println!("{wire:?} {self:?}: the stream took {:?}", started.elapsed());
    }
}

async fn open(
    session: &Session,
    access: &RosterAccess,
    cfg: SessionStreamConfig,
) -> Result<SessionStream, RuntimeError> {
    match session {
        Session::V1(session) => session.open_stream(access.clone(), cfg).await,
        Session::V2(session) => session.open_stream(access.clone(), cfg).await,
    }
}

const FIXED_BUFFER: Link = Link {
    path: Path::DirectWithBuffer(256 * 1024),
    bytes_per_sec: 125_000,
    limit: Duration::from_secs(1),
    window: 128 * 1024,
    total: MIB,
};

const FIVE_MBIT: Link = Link {
    path: Path::Direct,
    bytes_per_sec: 625_000,
    limit: Duration::from_secs(1),
    window: 1024 * 1024,
    total: 10 * MIB,
};

#[tokio::test]
async fn a_stream_passes_a_slow_link_with_a_fixed_buffer_v1() {
    FIXED_BUFFER.only_a_stream_passes(Wire::V1).await;
}

#[tokio::test]
async fn a_stream_passes_a_slow_link_with_a_fixed_buffer_v2() {
    FIXED_BUFFER.only_a_stream_passes(Wire::V2).await;
}

#[tokio::test]
async fn a_stream_passes_a_slow_direct_link_v1() {
    FIVE_MBIT.only_a_stream_passes(Wire::V1).await;
}

#[tokio::test]
async fn a_stream_passes_a_slow_direct_link_v2() {
    FIVE_MBIT.only_a_stream_passes(Wire::V2).await;
}

#[tokio::test]
async fn a_stream_passes_a_slow_relay_v1() {
    let path = Path::Relay;
    Link { path, ..FIVE_MBIT }
        .only_a_stream_passes(Wire::V1)
        .await;
}

#[tokio::test]
async fn a_stream_passes_a_slow_relay_v2() {
    let path = Path::Relay;
    Link { path, ..FIVE_MBIT }
        .only_a_stream_passes(Wire::V2)
        .await;
}

/// The default limits and 32 MiB, about a minute for each path.
#[tokio::test]
#[ignore = "takes minutes; run it by hand with --nocapture"]
async fn a_long_stream_passes_a_slow_link_at_the_defaults() {
    for path in [Path::Direct, Path::Relay] {
        for wire in [Wire::V1, Wire::V2] {
            let started = Instant::now();
            let link = Link {
                path,
                limit: Duration::from_secs(30),
                total: 32 * MIB,
                ..FIVE_MBIT
            };
            link.stream(wire).await;
            println!("{wire:?} {path:?}: {:?}", started.elapsed());
        }
    }
}
