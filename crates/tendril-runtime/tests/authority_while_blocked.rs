//! A revoked peer ends a session while a write is blocked, and an expired grant ends only the
//! grant.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::links::{
    AFTER_THE_GRANT, Gate, Peer, Wire, Writes, connect_gated_host, grant, identities, now,
};
use tendril_core::error::CoreError;
use tendril_core::roster::Roster;
use tendril_runtime::{RuntimeError, SessionEvent};
use tokio::time::{sleep, timeout};

/// Reads `peer` until its session ends, failing on application data.
async fn ends_without_data(peer: &Peer, what: &str) {
    timeout(Duration::from_secs(5), async {
        loop {
            match peer.session.next(&peer.roster).await {
                Ok(Some(SessionEvent::AppData(data))) => panic!("{what}: got {data:?}"),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: the session stays up"));
}

/// Blocks a host write, ticks against a roster changed by `change`, and returns the tick's
/// error.
async fn tick_past_a_blocked_write(
    wire: Wire,
    change: impl FnOnce(&Mutex<Roster>),
) -> RuntimeError {
    let gate = Gate::default();
    let grant = grant();
    let (host, client) = connect_gated_host(wire, &gate, Some(&grant)).await;
    host.session.tick(now(), &host.roster).await.unwrap();
    gate.set(Writes::Hold);
    let session = Arc::clone(&host.session);
    let send = tokio::spawn(async move { session.send(b"blocked").await });
    gate.held().await;
    change(&host.roster);

    let err = timeout(
        Duration::from_secs(3),
        host.session.tick(now(), &host.roster),
    )
    .await
    .unwrap_or_else(|_| panic!("{wire:?}: the tick waits for the blocked write"))
    .unwrap_err();
    let blocked = timeout(Duration::from_secs(1), send)
        .await
        .unwrap_or_else(|_| panic!("{wire:?}: the write is still blocked"))
        .unwrap();
    assert!(blocked.is_err(), "{wire:?}");

    gate.set(Writes::Pass);
    assert!(host.session.send(b"after").await.is_err(), "{wire:?}");
    let _ = client.session.send(b"from the client").await;
    ends_without_data(&host, "host").await;
    ends_without_data(&client, "client").await;
    err
}

#[tokio::test]
async fn a_revoked_peer_is_cut_while_a_write_is_blocked() {
    for wire in [Wire::V1, Wire::V2] {
        let client = identities().1.device_id();
        let err = tick_past_a_blocked_write(wire, |roster| {
            roster.lock().unwrap().revoke_peer(&client).unwrap();
        })
        .await;
        assert!(
            matches!(err, RuntimeError::Core(CoreError::PeerRevoked(_))),
            "{wire:?}: {err:?}"
        );
    }
}

#[tokio::test]
async fn an_expired_grant_is_dropped_while_a_write_is_blocked() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let grant = grant();
        let (host, client) = connect_gated_host(wire, &gate, Some(&grant)).await;
        assert!(host.session.authorizes("files.read", &host.roster));
        gate.set(Writes::Hold);
        let session = Arc::clone(&host.session);
        let send = tokio::spawn(async move { session.send(b"blocked").await });
        gate.held().await;

        let limit = Duration::from_secs(3);
        timeout(limit, host.session.tick(AFTER_THE_GRANT, &host.roster))
            .await
            .unwrap_or_else(|_| panic!("{wire:?}: the tick waits for the blocked write"))
            .unwrap();
        assert!(!host.session.authorizes("files.read", &host.roster));
        let event = timeout(limit, host.session.next(&host.roster)).await;
        assert_eq!(
            event.unwrap().unwrap(),
            Some(SessionEvent::GrantRejected {
                reason: "grant_denied"
            }),
            "{wire:?}"
        );

        gate.set(Writes::Pass);
        timeout(limit, send).await.unwrap().unwrap().unwrap();
        let event = timeout(limit, client.session.next(&client.roster)).await;
        assert_eq!(
            event.unwrap().unwrap(),
            Some(SessionEvent::AppData(b"blocked".to_vec())),
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn a_dropped_tick_still_cuts_a_revoked_peer() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let grant = grant();
        let (host, client) = connect_gated_host(wire, &gate, Some(&grant)).await;
        gate.set(Writes::Hold);
        let session = Arc::clone(&host.session);
        let send = tokio::spawn(async move { session.send(b"blocked").await });
        gate.held().await;
        let cli = identities().1.device_id();
        host.roster.lock().unwrap().revoke_peer(&cli).unwrap();

        // A caller that bounds its tick drops it before the abort is due.
        for _ in 0..10 {
            let tick = host.session.tick(now(), &host.roster);
            let _ = timeout(Duration::from_millis(500), tick).await;
            sleep(Duration::from_millis(50)).await;
        }
        gate.set(Writes::Pass);

        ends_without_data(&client, "client").await;
        assert!(send.await.unwrap().is_err(), "{wire:?}");
    }
}

#[tokio::test]
async fn a_peer_close_ends_a_blocked_write_and_a_tick_returns_at_once() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (host, client) = connect_gated_host(wire, &gate, None).await;
        gate.set(Writes::Hold);
        let session = Arc::clone(&host.session);
        let send = tokio::spawn(async move { session.send(b"blocked").await });
        gate.held().await;
        client.session.send_close(1000, "bye").await.unwrap();

        let poll = timeout(Duration::from_millis(900), host.session.next(&host.roster));
        let polled = poll.await.expect("the poll does not wait for the write");
        assert!(
            matches!(&polled, Ok(Some(SessionEvent::Closed { code: 1000, reason })) if reason == "bye"),
            "{wire:?}: {polled:?}"
        );
        timeout(
            Duration::from_millis(900),
            host.session.tick(now(), &host.roster),
        )
        .await
        .expect("the tick does not wait for the write")
        .unwrap();
        let blocked = timeout(Duration::from_secs(3), send)
            .await
            .unwrap()
            .unwrap();
        assert!(blocked.is_err(), "{wire:?}");
    }
}

#[tokio::test]
async fn a_group_tick_does_not_wait_for_a_blocked_write() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (host, _client) = connect_gated_host(wire, &gate, None).await;
        gate.set(Writes::Hold);
        let session = Arc::clone(&host.session);
        let send = tokio::spawn(async move { session.send(b"blocked").await });
        gate.held().await;

        timeout(Duration::from_secs(2), host.session.tick_group_v2())
            .await
            .unwrap_or_else(|_| panic!("{wire:?}: the tick waits for the blocked write"))
            .unwrap();
        send.abort();
    }
}
