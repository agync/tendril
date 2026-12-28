//! The write limit setters, and the ways a blocked write ends early.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use common::links::establish;
use common::links::{Gate, Peer, Session, Wire, Writes, connect, connect_sequential, identities};
use tendril_relay::RelayConfig;
#[cfg(target_os = "linux")]
use tendril_runtime::DirectListener;
use tendril_runtime::{
    EmbeddedRelay, PathDialer, PathListener, RelayDialer, RelayListener, RuntimeError,
};
use tokio::task::JoinHandle;
use tokio::time::timeout;

fn set_limit(session: &Session, limit: Duration) {
    match session {
        Session::V1(s) => s.set_write_timeout(limit),
        Session::V2(s) => s.set_write_timeout(limit),
    }
}

/// A client whose next send is blocked for good.
async fn blocked(wire: Wire) -> (Peer, Peer, JoinHandle<Result<(), RuntimeError>>) {
    let gate = Gate::default();
    let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
    gate.set(Writes::Hold);
    let session = Arc::clone(&client.session);
    let send = tokio::spawn(async move { session.send(b"stuck").await });
    gate.held().await;
    (host, client, send)
}

#[tokio::test]
async fn shutdown_ends_a_blocked_write_at_once() {
    for wire in [Wire::V1, Wire::V2] {
        let (_host, client, send) = blocked(wire).await;
        match &*client.session {
            Session::V1(s) => s.shutdown(),
            Session::V2(s) => s.shutdown(),
        }
        let res = timeout(Duration::from_secs(2), send)
            .await
            .unwrap_or_else(|_| panic!("{wire:?}: the write is still blocked"))
            .unwrap();
        assert!(
            matches!(res, Err(RuntimeError::Closed)),
            "{wire:?}: {res:?}"
        );
        assert!(matches!(
            client.session.send(b"after").await,
            Err(RuntimeError::Closed)
        ));
        let event = timeout(Duration::from_secs(2), client.session.next(&client.roster))
            .await
            .expect("the poll returns");
        assert_eq!(event.unwrap(), None);
    }
}

async fn shutdown_is_remembered(wire: Wire) {
    let gate = Gate::default();
    let (_host, client) = connect(wire, Some(&gate), |listen| listen).await;
    match &*client.session {
        Session::V1(s) => s.shutdown(),
        Session::V2(s) => s.shutdown(),
    }
    let event = timeout(Duration::from_secs(2), client.session.next(&client.roster))
        .await
        .unwrap_or_else(|_| panic!("{wire:?}: the poll still waits"));
    assert_eq!(event.unwrap(), None, "{wire:?}");
    gate.set(Writes::Hold);
    let res = timeout(Duration::from_secs(2), client.session.send(b"after"))
        .await
        .unwrap_or_else(|_| panic!("{wire:?}: the send still waits"));
    assert!(
        matches!(res, Err(RuntimeError::Closed)),
        "{wire:?}: {res:?}"
    );
}

#[tokio::test]
async fn a_v1_shutdown_with_nothing_in_flight_is_remembered() {
    shutdown_is_remembered(Wire::V1).await;
}

#[tokio::test]
async fn a_v2_shutdown_with_nothing_in_flight_is_remembered() {
    shutdown_is_remembered(Wire::V2).await;
}

#[tokio::test]
async fn close_does_not_wait_for_a_blocked_write() {
    for wire in [Wire::V1, Wire::V2] {
        let (_host, client, send) = blocked(wire).await;
        let started = Instant::now();
        let closed = timeout(Duration::from_secs(5), async {
            match &*client.session {
                Session::V1(s) => s.send_close(1000, "done").await,
                Session::V2(s) => s.send_close(1000, "done").await,
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{wire:?}: close waits for the blocked write"));
        assert!(
            closed.is_err(),
            "{wire:?}: no CLOSE can follow a lost write"
        );
        assert!(started.elapsed() < Duration::from_secs(3), "{wire:?}");
        assert!(send.await.unwrap().is_err(), "{wire:?}");
    }
}

#[tokio::test]
async fn a_zero_limit_is_raised_to_one_second() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (_host, client) = connect(wire, Some(&gate), |listen| listen).await;
        set_limit(&client.session, Duration::ZERO);
        gate.set(Writes::Hold);
        let started = Instant::now();
        let res = timeout(Duration::from_secs(10), client.session.send(b"stuck"))
            .await
            .expect("the limit applies");
        assert!(
            matches!(res, Err(RuntimeError::Timeout(_))),
            "{wire:?}: {res:?}"
        );
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
            "{wire:?}: {waited:?}"
        );
    }
}

/// The counterpart of the slow-link transfers: with the limit pinned to 1 s a slow link fails,
/// so the setter is known to reach the write. The client's send buffer is set, so the kernel
/// defaults do not decide how long a write waits.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_slow_link_fails_a_transfer_pinned_to_one_second() {
    use common::slow_link::{Slow, fixed_send_buffer, slow_link};

    for wire in [Wire::V1, Wire::V2] {
        let listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        // 16 kB/s: one full record takes 2 s once the buffers are full.
        let addr = slow_link(listener.local_addr(), Slow::FromClient, 16_000);
        let stream = fixed_send_buffer(addr, 64 * 1024).await;
        let (host, client) = establish(wire, listener, stream).await;
        set_limit(&client.session, Duration::from_secs(1));
        let receiver = tokio::spawn(async move {
            loop {
                if !matches!(host.session.next(&host.roster).await, Ok(Some(_))) {
                    break;
                }
            }
        });
        let chunk = vec![0x5A; 32 * 1024];
        let failed = timeout(Duration::from_secs(10), async {
            loop {
                if let Err(err) = client.session.send(&chunk).await {
                    break err;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{wire:?}: every send passed"));
        assert!(
            matches!(failed, RuntimeError::Timeout(_)),
            "{wire:?}: {failed}"
        );
        receiver.abort();
    }
}

/// A CLOSE keeps the 1 s close limit although the session allows longer writes.
#[tokio::test]
async fn a_sequential_close_keeps_the_close_limit() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (_host, mut client, _roster) = connect_sequential(wire, &gate).await;
        client.set_write_timeout(Duration::from_secs(30));
        gate.set(Writes::Hold);

        let res = timeout(Duration::from_secs(5), client.send_close(1000, "done"))
            .await
            .unwrap_or_else(|_| panic!("{wire:?}: the close still waits"));

        assert!(res.is_err(), "{wire:?}");
    }
}

/// A provider that ignores `set_write_timeout` cannot hang a driver that was not split.
#[tokio::test]
async fn a_sequential_driver_bounds_a_write_its_provider_does_not() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (_host, mut client, _roster) = connect_sequential(wire, &gate).await;
        gate.set(Writes::Hold);

        let res = timeout(Duration::from_secs(5), client.send(b"stuck"))
            .await
            .unwrap_or_else(|_| panic!("{wire:?}: the send still waits"));

        assert!(
            matches!(res, Err(RuntimeError::Timeout(_))),
            "{wire:?}: {res:?}"
        );
    }
}

#[tokio::test]
async fn a_relay_bridge_limit_cuts_a_receiver_that_stops_reading() {
    let relay = EmbeddedRelay::start(RelayConfig {
        host: "relay.example".to_owned(),
        bridge_write_timeout: Duration::from_secs(1),
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let (host_id, _) = identities();
    let mut listener = RelayListener::bind(
        relay.ws_url(),
        Some("relay.example".to_owned()),
        host_id.signing_key().ed25519_signing_key(),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let mut sender = RelayDialer::new()
        .with_expected_host("relay.example")
        .with_write_timeout(Duration::from_secs(10))
        .dial(&listener.local_endpoint())
        .await
        .unwrap();
    let _receiver = listener.accept().await.unwrap();
    let chunk = vec![0x5A; 32 * 1024];
    let cut = timeout(Duration::from_secs(8), async {
        loop {
            if sender.send_chunk(&chunk).await.is_err() {
                break;
            }
        }
    })
    .await;
    assert!(cut.is_ok(), "the bridge stayed up past its limit");
    relay.shutdown().await.unwrap();
}
