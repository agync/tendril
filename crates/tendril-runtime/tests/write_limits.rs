//! Write limits of established sessions and relay bridges, through the public API at its
//! defaults.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::links::{Gate, Session, Wire, Writes, connect, identities};
use tendril_core::session::SessionCloseCode;
use tendril_runtime::{
    EmbeddedRelay, PathDialer, PathListener, PathStream, RelayDialer, RelayListener, RuntimeError,
    SessionEvent,
};
use tokio::time::{sleep, timeout};

const CHUNK: usize = 32 * 1024;

/// 5 Mbit/s: the longest single write measured on such a link is about 1.5 s.
#[cfg(target_os = "linux")]
const LINK_BYTES_PER_SEC: u32 = 625_000;
#[cfg(target_os = "linux")]
const SLOW_TRANSFER: usize = 10 * 1024 * 1024;

#[cfg(target_os = "linux")]
async fn send_over_slow_link(wire: Wire) {
    use common::slow_link::{Slow, slow_link};

    let (host, client) = connect(wire, None, |listen| {
        slow_link(listen, Slow::FromClient, LINK_BYTES_PER_SEC)
    })
    .await;
    let receiver = tokio::spawn(async move {
        host.session.receive(&host.roster, SLOW_TRANSFER).await;
    });
    let chunk = vec![0x5A; CHUNK];
    for sent in 0..SLOW_TRANSFER / CHUNK {
        client
            .session
            .send(&chunk)
            .await
            .unwrap_or_else(|err| panic!("send {sent} failed: {err}"));
    }
    receiver.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_slow_direct_link_carries_a_v1_transfer() {
    send_over_slow_link(Wire::V1).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_slow_direct_link_carries_a_v2_transfer() {
    send_over_slow_link(Wire::V2).await;
}

/// Sender to relay is fast; the relay's side towards the host is slow.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_slow_relay_link_carries_a_transfer() {
    use common::slow_link::{Slow, slow_link};

    let relay = EmbeddedRelay::bind_local("relay.example").await.unwrap();
    let direct = relay.ws_url();
    let authority = direct
        .trim_start_matches("ws://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let slowed = slow_link(
        authority.parse().unwrap(),
        Slow::FromServer,
        LINK_BYTES_PER_SEC,
    )
    .to_string();
    let (host_id, _) = identities();
    let mut listener = RelayListener::bind(
        direct.replace(&authority, &slowed),
        Some("relay.example".to_owned()),
        host_id.signing_key().ed25519_signing_key(),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let endpoint = listener.local_endpoint().replace(&slowed, &authority);
    let mut sender = RelayDialer::new()
        .with_expected_host("relay.example")
        .with_write_timeout(Duration::from_secs(30))
        .dial(&endpoint)
        .await
        .unwrap();
    let receiver = listener.accept().await.unwrap();
    bridge_transfer(&mut *sender, receiver, SLOW_TRANSFER, Duration::ZERO).await;
    relay.shutdown().await.unwrap();
}

/// Writes `total` raw bytes into `sender` while `receiver` starts reading after `stall`.
async fn bridge_transfer(
    sender: &mut dyn PathStream,
    mut receiver: Box<dyn PathStream>,
    total: usize,
    stall: Duration,
) {
    let reader = tokio::spawn(async move {
        sleep(stall).await;
        let mut buf = vec![0u8; 65_521];
        let mut got = 0;
        while got < total {
            let n = receiver.recv_chunk(&mut buf).await.unwrap();
            assert!(n > 0, "the relay ended the stream after {got} of {total}");
            got += n;
        }
    });
    let chunk = vec![0x5A; CHUNK];
    for _ in 0..total / CHUNK {
        // A cut bridge shows up as the receiver ending short, which reports the count.
        if sender.send_chunk(&chunk).await.is_err() {
            break;
        }
    }
    reader.await.unwrap();
}

/// Longer than the 1 s control limit, far below the bridge limit; 16 MiB outruns the buffers.
const STALL: Duration = Duration::from_millis(2500);
const STALLED_TRANSFER: usize = 16 * 1024 * 1024;

#[tokio::test]
async fn a_relay_v1_bridge_waits_for_a_stalled_receiver() {
    let relay = EmbeddedRelay::bind_local("relay.example").await.unwrap();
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
        .with_write_timeout(Duration::from_secs(30))
        .dial(&listener.local_endpoint())
        .await
        .unwrap();
    let receiver = listener.accept().await.unwrap();
    bridge_transfer(&mut *sender, receiver, STALLED_TRANSFER, STALL).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_relay_v2_bridge_waits_for_a_stalled_receiver() {
    use tendril_runtime::{RelayV2Dialer, RelayV2Listener};

    let relay = EmbeddedRelay::bind_local("relay.example").await.unwrap();
    let mailbox_secret = [0x91; 32];
    let mut listener = RelayV2Listener::bind(
        relay.ws_v2_url(),
        Some("relay.example".to_owned()),
        mailbox_secret,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let mut sender = RelayV2Dialer::new(mailbox_secret)
        .with_expected_host("relay.example")
        .with_write_timeout(Duration::from_secs(30))
        .dial(&relay.ws_v2_url())
        .await
        .unwrap();
    let receiver = listener.accept().await.unwrap();
    bridge_transfer(&mut *sender, receiver, STALLED_TRANSFER, STALL).await;
    relay.shutdown().await.unwrap();
}

async fn assert_closed_by_write_failure(
    session: &Session,
    roster: &std::sync::Mutex<tendril_core::roster::Roster>,
) {
    let next = session.send(b"after").await;
    assert!(
        matches!(next, Err(RuntimeError::Closed)),
        "a send after a lost write returned {next:?}"
    );
    let event = timeout(Duration::from_secs(5), session.next(roster))
        .await
        .expect("the poll returns");
    assert_eq!(
        event.unwrap(),
        Some(SessionEvent::Closed {
            code: SessionCloseCode::INTERNAL_ERROR,
            reason: "write failed".to_owned(),
        })
    );
    let again = timeout(Duration::from_secs(5), session.next(roster))
        .await
        .expect("the poll returns");
    assert_eq!(again.unwrap(), None);
}

#[tokio::test]
async fn a_partial_write_closes_the_session() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (_host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::FailHalf);
        assert!(client.session.send(b"half").await.is_err(), "{wire:?}");
        gate.set(Writes::Pass);
        assert_closed_by_write_failure(&client.session, &client.roster).await;
    }
}

#[tokio::test]
async fn a_send_dropped_mid_frame_closes_the_session() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (_host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::HangHalf);
        assert!(
            timeout(Duration::from_millis(200), client.session.send(b"half"))
                .await
                .is_err(),
            "{wire:?}: the send hangs"
        );
        gate.set(Writes::Pass);
        assert_closed_by_write_failure(&client.session, &client.roster).await;
    }
}

#[tokio::test]
async fn a_write_that_stalls_for_five_seconds_completes() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        gate.set(Writes::Hold);
        let session = Arc::clone(&client.session);
        let send = tokio::spawn(async move { session.send(b"late").await });
        sleep(Duration::from_secs(5)).await;
        gate.set(Writes::Pass);
        send.await
            .unwrap()
            .unwrap_or_else(|err| panic!("{wire:?}: {err}"));
        host.session.receive(&host.roster, 4).await;
    }
}
