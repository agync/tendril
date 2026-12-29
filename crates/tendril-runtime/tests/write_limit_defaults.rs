//! The write limits that apply when nobody sets one: 1 s during a handshake, 30 s on an
//! established split session.

mod common;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use common::links::{Gate, Wire, Writes, connect, identities, now, rosters};
use tendril_core::policy::ProviderId;
use tendril_core::roster::V2PeerSecrets;
use tendril_runtime::{
    DirectDialer, DirectListener, PathDialer, PathListener, PathReader, PathStream, PathWriter,
    RuntimeError, SessionDriver, V2ResponderState, V2SessionDriver, split_path_stream_fallback,
};
use tokio::time::{Instant, timeout};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];

/// A stream that reads and never finishes a write, and keeps no limit of its own.
struct Stuck(Box<dyn PathStream>);

#[async_trait]
impl PathStream for Stuck {
    fn provider_id(&self) -> ProviderId {
        self.0.provider_id()
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.0.peer_ip()
    }

    async fn send_chunk(&mut self, _bytes: &[u8]) -> Result<(), RuntimeError> {
        std::future::pending().await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.0.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.0.close().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        split_path_stream_fallback(self)
    }
}

#[tokio::test]
async fn a_handshake_write_is_given_up_after_1_s() {
    for wire in WIRES {
        let (host_id, cli_id) = identities();
        let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
        let (mut host_roster, mut cli_roster) =
            rosters(&host_id, &cli_id, (wire == Wire::V2).then_some(&secrets));
        let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let dialed = DirectDialer::new()
            .dial(&listener.local_endpoint())
            .await
            .unwrap();
        let host = host_id.host_id().to_owned();
        let client = tokio::spawn(async move {
            if wire == Wire::V2 {
                V2SessionDriver::connect(dialed, &cli_id, &host, None, &mut cli_roster, now())
                    .await
                    .is_ok()
            } else {
                SessionDriver::connect(dialed, &cli_id, &host, None, &mut cli_roster, now())
                    .await
                    .is_ok()
            }
        });
        let stream = Box::new(Stuck(listener.accept().await.unwrap()));

        let started = Instant::now();
        let accepted = async {
            if wire == Wire::V2 {
                let state = V2ResponderState::new();
                V2SessionDriver::accept(stream, &host_id, &mut host_roster, now(), &state, None)
                    .await
                    .map(drop)
            } else {
                SessionDriver::accept(stream, &host_id, &mut host_roster, now(), None)
                    .await
                    .map(drop)
            }
        };
        let accepted = timeout(Duration::from_secs(20), accepted)
            .await
            .unwrap_or_else(|_| panic!("{wire:?}: the write is still waiting"));
        assert!(
            matches!(accepted, Err(RuntimeError::Timeout(_))),
            "{wire:?}: {accepted:?}"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "{wire:?}: {:?}",
            started.elapsed()
        );
        assert!(!client.await.unwrap(), "{wire:?}");
    }
}

#[tokio::test]
async fn an_established_session_gives_a_write_up_after_30_s() {
    for wire in WIRES {
        let gate = Gate::default();
        let (_host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::Hold);
        let session = Arc::clone(&client.session);
        let send = tokio::spawn(async move { session.send(b"held").await });
        gate.held().await;

        // Nothing but timers is left, so the paused clock jumps from one to the next.
        tokio::time::pause();
        let held = Instant::now();
        let sent = send.await.unwrap();
        let waited = held.elapsed();
        tokio::time::resume();
        assert!(
            matches!(sent, Err(RuntimeError::Timeout(_))),
            "{wire:?}: {sent:?}"
        );
        assert!(
            waited > Duration::from_secs(28) && waited < Duration::from_secs(31),
            "{wire:?}: {waited:?}"
        );
        assert!(
            matches!(
                client.session.send(b"late").await,
                Err(RuntimeError::Closed)
            ),
            "{wire:?}"
        );
    }
}
