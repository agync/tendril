//! Integration tests for `RelayV2RosterSync` pending mailboxes and `await_host_confirmation`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tendril_core::RefusalReason;
use tendril_core::error::CoreError;
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_runtime::PathDialer;
use tendril_runtime::driver::AttemptError;
use tendril_runtime::error::RuntimeError;
use tendril_runtime::pending_retry::await_host_confirmation;
use tendril_runtime::providers::{
    EmbeddedRelay, RelayV2Dialer, RelayV2RosterSync, RelayV2SlotOptions, validate_relay_v2_url,
};
use tendril_runtime::router::{InboundRouter, recv_routed};
use tendril_runtime::v2_driver::{V2ResponderState, V2SessionDriver};
use tokio::runtime::Handle;
use tokio::time::{Instant, timeout};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[tokio::test]
async fn zero_peer_start_pending_refusal_confirm_continuity_and_revoke_stop() {
    let relay = EmbeddedRelay::bind_local("127.0.0.1").await.unwrap();
    let v2_url = relay.ws_v2_url();

    // Invalid URL fails synchronously even with 0 peers.
    assert!(validate_relay_v2_url("ftp://bad.example/v2/relay", None, false).is_err());

    let host = Arc::new(
        EndpointIdentity::generate()
            .unwrap()
            .try_with_host_id("pnd-host")
            .unwrap(),
    );
    let client = Arc::new(EndpointIdentity::generate().unwrap());
    let host_roster = Arc::new(Mutex::new(Roster::new()));
    let client_roster = Arc::new(Mutex::new(Roster::new()));

    let sync = Arc::new(RelayV2RosterSync::new());
    let router = Arc::new(InboundRouter::new());
    let read_roster = {
        let host_roster = Arc::clone(&host_roster);
        Arc::new(move || host_roster.lock().unwrap().clone())
    };
    let (canonical, returned) = sync
        .register_dynamic_and_sync(
            &v2_url,
            RelayV2SlotOptions {
                expected_host: Some("127.0.0.1".to_owned()),
                ..RelayV2SlotOptions::default()
            },
            Arc::clone(&router),
            Handle::current(),
            None,
            None,
            read_roster,
        )
        .await
        .unwrap();
    assert_eq!(canonical, v2_url);
    assert_eq!(returned, v2_url);
    assert_eq!(sync.active_listener_count(), 0);

    // Pair v2 peer as Pending with fresh paired_at.
    let secrets = V2PeerSecrets::new([0x42; 32], [0x99; 32]);
    let client_id = client.device_id();
    let now = now_unix();
    {
        let mut r = host_roster.lock().unwrap();
        r.record_pending_pair_at(
            *client.static_key().public_bytes(),
            Some(client.signing_key().public_key().clone()),
            "Client".into(),
            "cli".into(),
            "1234".into(),
            now,
        )
        .unwrap();
        r.upgrade_peer_to_v2(&client_id, secrets.clone()).unwrap();
    }
    {
        let mut r = client_roster.lock().unwrap();
        r.insert_pinned_host(
            "pnd-host".into(),
            "Host".into(),
            *host.static_key().public_bytes(),
            Some(host.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();
        r.upgrade_peer_to_v2("pnd-host", secrets.clone()).unwrap();
    }
    sync.notify();

    timeout(Duration::from_secs(5), async {
        while !sync.has_alive_listener(&client_id) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("pending peer mailbox should auto-bind");
    assert_eq!(sync.bind_count(), 1);

    // Host accept loop over routed v2 session queue.
    let (_, sess_q) = router.split_v2_queues();
    let host_c = Arc::clone(&host);
    let hr_c = Arc::clone(&host_roster);
    let v2_state = Arc::new(V2ResponderState::default());
    let server_task = tokio::spawn(async move {
        while let Ok(Some((stream, guard))) = recv_routed(&sess_q, Duration::from_secs(10)).await {
            let _ = V2SessionDriver::accept_locked(
                stream,
                &host_c,
                &hr_c,
                now_unix(),
                &v2_state,
                None,
                Some(guard),
                Duration::from_secs(10),
            )
            .await;
        }
    });

    // First dial while Pending returns refused_pending (4004).
    let dial_once = || {
        let v2_url = v2_url.clone();
        let secrets = secrets.clone();
        let client = Arc::clone(&client);
        let client_roster = Arc::clone(&client_roster);
        async move {
            let dialer =
                RelayV2Dialer::new(*secrets.mailbox_secret()).with_expected_host("127.0.0.1");
            let stream = dialer.dial(&v2_url).await.map_err(AttemptError::from)?;
            let mut roster = client_roster.lock().unwrap().clone();
            V2SessionDriver::connect(stream, &client, "pnd-host", None, &mut roster, now_unix())
                .await
                .map_err(AttemptError::from)
        }
    };
    let Err(first_err) = dial_once().await else {
        panic!("expected refused_pending while peer is Pending");
    };
    assert_eq!(
        first_err.error.refusal(),
        Some(RefusalReason::Pending),
        "expected refused_pending, got {first_err:?}"
    );

    // Promote Pending -> Active shortly after await_host_confirmation begins.
    let hr_confirm = Arc::clone(&host_roster);
    let sync_confirm = Arc::clone(&sync);
    let cid_confirm = client_id.clone();
    let confirm_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        hr_confirm
            .lock()
            .unwrap()
            .confirm_peer(&cid_confirm, Some("1234"))
            .unwrap();
        sync_confirm.notify();
    });

    let _sess = await_host_confirmation(Instant::now() + Duration::from_secs(10), dial_once)
        .await
        .expect("await_host_confirmation should succeed after confirm");
    confirm_task.await.unwrap();
    // Pending -> Active keeps the exact same listener without rebinding.
    assert_eq!(sync.bind_count(), 1);
    assert!(sync.has_alive_listener(&client_id));
    let _ = timeout(Duration::from_secs(5), server_task).await;

    // Revoking stops the listener synchronously and subsequent dials fail offline (not refused_pending).
    host_roster.lock().unwrap().revoke_peer(&client_id).unwrap();
    sync.stop_unusable_with(|| host_roster.lock().unwrap().clone());
    assert_eq!(sync.active_listener_count(), 0);

    tokio::time::sleep(Duration::from_millis(150)).await;
    let after_revoke = RelayV2Dialer::new(*secrets.mailbox_secret())
        .with_expected_host("127.0.0.1")
        .dial(&v2_url)
        .await;
    assert!(
        matches!(after_revoke, Err(RuntimeError::RelayOffline(_))),
        "expected RelayOffline after revoke, got {}",
        after_revoke
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    );
    assert!(
        RuntimeError::Core(CoreError::PeerRevoked(client_id))
            .refusal()
            .is_none()
    );

    sync.stop_all();
    router.close();
}
