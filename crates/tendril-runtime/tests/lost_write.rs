//! What a session still does after a lost write or `shutdown`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::links::{
    Driver, Gate, Wire, Writes, connect, connect_gated_host, connect_sequential, identities, now,
};
use tendril_runtime::{
    AddressSource, AdvertiseInputs, AdvertiseMode, AnnounceEvent, RosterAccess, RouteAnnouncer,
    SessionEvent,
};
use tokio::time::{sleep, timeout};

const WAIT: Duration = Duration::from_secs(5);

fn data_and_close(event: SessionEvent, got: &mut Vec<String>) {
    match event {
        SessionEvent::AppData(data) => got.push(String::from_utf8_lossy(&data).into_owned()),
        SessionEvent::Closed { code, reason } => got.push(format!("closed {code} {reason}")),
        _ => {}
    }
}

/// The host sends data and its CLOSE and leaves, then the client's next write fails.
#[tokio::test]
async fn a_lost_write_keeps_what_the_peer_sent() {
    for wire in [Wire::V1, Wire::V2] {
        for split in [true, false] {
            let gate = Gate::default();
            let (host, mut client, mut roster) = connect_sequential(wire, &gate).await;
            host.session.send(b"last").await.unwrap();
            host.session.send_close(4001, "bye").await.unwrap();
            drop(host);
            sleep(Duration::from_millis(100)).await;
            gate.set(Writes::Fail);
            assert!(client.send(b"late").await.is_err(), "{wire:?}");
            gate.set(Writes::Pass);

            let mut got = Vec::new();
            timeout(WAIT, async {
                if split {
                    let client = client.into_session();
                    let roster = std::sync::Mutex::new(roster);
                    while let Ok(Some(event)) = client.next(&roster).await {
                        data_and_close(event, &mut got);
                    }
                } else {
                    while let Ok(Some(event)) = client.next(&mut roster).await {
                        data_and_close(event, &mut got);
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{wire:?} split={split}: the session stays up"));

            assert_eq!(got, ["last", "closed 4001 bye"], "{wire:?} split={split}");
        }
    }
}

/// The polling variant drains and reports the close like the other polls, also when the peer
/// stays silent.
#[tokio::test]
async fn a_refreshing_poll_ends_after_a_lost_write() {
    for peer_closes in [true, false] {
        let gate = Gate::default();
        let (host, client, mut roster) = connect_sequential(Wire::V1, &gate).await;
        let Driver::V1(mut client) = client else {
            unreachable!("a v1 link has a v1 driver");
        };
        if peer_closes {
            host.session.send(b"last").await.unwrap();
            host.session.send_close(4001, "bye").await.unwrap();
        }
        gate.set(Writes::Fail);
        assert!(client.send_data(b"late").await.is_err());
        gate.set(Writes::Pass);

        let mut got = Vec::new();
        timeout(WAIT, async {
            let poll = Duration::from_millis(50);
            while let Ok(Some(event)) = client
                .next_event_with_refresh(&mut roster, poll, |_| Ok(false))
                .await
            {
                data_and_close(event, &mut got);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("peer_closes={peer_closes}: the session stays up"));

        if peer_closes {
            assert_eq!(got, ["last", "closed 4001 bye"]);
        } else {
            assert_eq!(got, ["closed 1011 write failed"]);
        }
    }
}

/// A poll holds bytes it has read while the write that will fail holds the writer.
#[tokio::test]
async fn a_lost_write_keeps_the_bytes_a_poll_has_read() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
        let client = Arc::new(client);
        let poll = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.session.next(&client.roster).await }
        });
        gate.set(Writes::Hold);
        let send = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.session.send(b"blocked").await }
        });
        gate.held().await;
        host.session.send(b"one").await.unwrap();
        sleep(Duration::from_millis(100)).await;
        gate.set(Writes::Fail);

        assert!(send.await.unwrap().is_err(), "{wire:?}");
        let event = timeout(WAIT, poll).await.unwrap().unwrap();
        assert!(
            matches!(&event, Ok(Some(SessionEvent::AppData(data))) if data.as_slice() == b"one"),
            "{wire:?}: {event:?}"
        );
    }
}

/// The peer's CLOSE ends the session while our own write is blocked, and the caller drops the
/// poll that is waiting for the writer.
#[tokio::test]
async fn a_dropped_poll_keeps_the_last_frames_of_a_v2_peer() {
    let gate = Gate::default();
    let (host, client) = connect(Wire::V2, Some(&gate), |listen| listen).await;
    gate.set(Writes::Hold);
    let session = Arc::clone(&client.session);
    let send = tokio::spawn(async move { session.send(b"blocked").await });
    gate.held().await;
    host.session.send(b"last").await.unwrap();
    host.session.send_close(4001, "bye").await.unwrap();

    let mut got = Vec::new();
    timeout(WAIT, async {
        while got.len() < 2 {
            let poll = client.session.next(&client.roster);
            match timeout(Duration::from_millis(300), poll).await {
                Ok(Ok(Some(event))) => data_and_close(event, &mut got),
                Ok(_) => break,
                Err(_) => {}
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(got, ["last", "closed 4001 bye"]);
    send.abort();
}

#[tokio::test]
async fn nothing_is_sealed_after_shutdown() {
    for wire in [Wire::V1, Wire::V2] {
        let (host, client) = connect(wire, None, |listen| listen).await;
        client.session.shutdown();

        assert!(client.session.send(b"late").await.is_err(), "{wire:?}");
        let closed = client.session.send_close(4001, "late").await;
        assert!(closed.is_err(), "{wire:?}: a CLOSE was sealed");

        let mut got = Vec::new();
        let next = host.session.next(&host.roster);
        if let Ok(Ok(Some(event))) = timeout(Duration::from_millis(500), next).await {
            data_and_close(event, &mut got);
        }
        assert!(got.is_empty(), "{wire:?}: {got:?}");
    }
}

fn explicit(endpoint: &str) -> AdvertiseInputs {
    AdvertiseInputs {
        mode: AdvertiseMode::Explicit,
        advertised_endpoints: vec![endpoint.to_owned()],
        ..AdvertiseInputs::default()
    }
}

/// A route set must not reach a peer that is revoked while it waits for the writer.
#[tokio::test]
async fn a_route_set_is_not_sent_to_a_peer_revoked_while_it_waited() {
    for wire in [Wire::V1, Wire::V2] {
        let gate = Gate::default();
        let (host, _client) = connect_gated_host(wire, &gate, None).await;
        let access = RosterAccess::memory(host.roster.lock().unwrap().clone());
        let announcer = Arc::new(RouteAnnouncer::new(
            identities().0,
            access.clone(),
            explicit("192.168.4.1:9100"),
            AddressSource::Native,
        ));
        let now_ms = now() * 1_000;
        let seq = announcer.publish(now_ms).unwrap().seq();
        announcer
            .on_session_established(&host.session.route_sink(), Some(seq), now_ms)
            .await
            .unwrap();
        gate.set(Writes::Hold);
        let session = Arc::clone(&host.session);
        let send = tokio::spawn(async move { session.send(b"blocked").await });
        gate.held().await;
        announcer.set_inputs(explicit("192.168.4.2:9100"));
        announcer.publish(now_ms + 1_000).unwrap();
        let flush = tokio::spawn({
            let announcer = Arc::clone(&announcer);
            async move { announcer.flush(now_ms + 3_600_000).await }
        });
        sleep(Duration::from_millis(100)).await;
        let cli = identities().1.device_id();
        access
            .update(|roster| Ok(roster.revoke_peer(&cli)?))
            .unwrap();
        gate.set(Writes::Pass);
        timeout(WAIT, flush).await.unwrap().unwrap();
        send.await.unwrap().unwrap();

        let events = announcer.take_events();
        assert!(
            matches!(events.last(), Some(AnnounceEvent::PeerInactive { .. })),
            "{wire:?}: {events:?}"
        );
    }
}
