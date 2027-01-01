//! Hermetic loopback E2E tests for revocable public and scoped share links (`ADR-0008`).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tendril_core::error::CoreError;
use tendril_core::grants::{GrantUnsigned, RevocationListUnsigned, sign_crl, sign_grant};
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::{PeerState, Roster};
use tendril_core::share::ShareAudience;
use tendril_relay::{RelayAuthScope, RelayConfig};
use tendril_runtime::{
    ConnectShareOptions, DEFAULT_PRE_AUTH_TIMEOUT, DirectListener, EmbeddedRelay, GroupHub,
    GroupPoolConfig, InboundRouter, InboundSession, IssueShareOptions, RelayDialer, RosterAccess,
    RuntimeError, SessionEvent, SessionStreamConfig, ShareGuestQuota, ShareHostSupervisor,
    ShareRelayConfig, StateStore, V2ResponderState, V2SessionDriver, connect_share,
    format_rfc3339_utc, group_create,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::{sleep, timeout};

const WAIT: Duration = Duration::from_secs(15);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn recv_app_data(
    driver: &mut V2SessionDriver,
    roster: &mut Roster,
) -> Result<Vec<u8>, RuntimeError> {
    loop {
        match timeout(WAIT, driver.next_event_now(roster))
            .await
            .expect("recv_app_data timed out")?
        {
            Some(SessionEvent::AppData(data)) => return Ok(data),
            Some(_) => {}
            None => return Err(RuntimeError::Closed),
        }
    }
}

async fn recv_app_data_locked(
    driver: &mut V2SessionDriver,
    roster: &Mutex<Roster>,
) -> Result<Vec<u8>, RuntimeError> {
    loop {
        match timeout(WAIT, driver.next_event_locked_now(roster))
            .await
            .expect("recv_app_data_locked timed out")?
        {
            Some(SessionEvent::AppData(data)) => return Ok(data),
            Some(_) => {}
            None => return Err(RuntimeError::Closed),
        }
    }
}

async fn recv_close_code(driver: &mut V2SessionDriver, roster: &mut Roster) -> u16 {
    loop {
        match timeout(WAIT, driver.next_event_now(roster))
            .await
            .expect("recv_close_code timed out")
        {
            Ok(Some(SessionEvent::Closed { code, .. })) => return code,
            Ok(Some(_)) => {}
            other => panic!("expected SessionEvent::Closed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn share_any_direct_messages_and_stream_leaves_visitor_roster_empty() {
    let host_id = EndpointIdentity::generate().expect("host identity");
    let visitor_id = EndpointIdentity::generate().expect("visitor identity");
    let host_roster = Arc::new(Mutex::new(Roster::new()));
    let router = Arc::new(InboundRouter::new());
    let direct = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct");
    let direct_addr = direct.local_addr();
    router.spawn_listener(&Handle::current(), Box::new(direct));

    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());
    v2_state.set_accept_streams(true);

    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        None,
        Arc::clone(&host_roster),
        Arc::clone(&router),
        quota,
    );

    let issued = supervisor
        .issue_share_uri(
            IssueShareOptions::new(vec!["fs.read:/pub/*".to_owned()])
                .with_label("public-docs")
                .with_advertise_local(true),
            vec![format!("direct:{direct_addr}")],
        )
        .await
        .expect("issue share");

    let redacted = issued.parsed.to_redacted_json().expect("redacted json");
    assert!(!redacted.contains("\"sk\""), "redacted JSON must omit sk");
    let listed = supervisor.list_shares().expect("list shares");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].share_id, issued.share_id);
    assert_eq!(listed[0].label.as_deref(), Some("public-docs"));
    assert_eq!(listed[0].audience, "any");

    // 1. Message session over direct TCP.
    let accept_task = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("router wait")
                .expect("inbound stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };

    let mut guest = connect_share(&visitor_id, &issued.uri, ConnectShareOptions::default())
        .await
        .expect("guest connect");
    let mut host = accept_task
        .await
        .expect("accept join")
        .expect("host accept");

    assert!(host.is_share_session());
    assert_eq!(host.matched_share_sid(), Some(issued.share_id.as_str()));
    assert!(guest.is_share_session());
    assert_eq!(guest.matched_share_sid(), Some(issued.share_id.as_str()));
    // Default `Any` share uses an ephemeral identity distinct from visitor_id.
    assert_ne!(host.peer_device_id(), visitor_id.device_id());

    {
        let r = host_roster.lock().expect("roster lock");
        assert!(
            host.authorize("fs.read:/pub/readme.txt", now_unix(), &r)
                .0
                .is_ok()
        );
        assert!(
            host.authorize("fs.write:/pub/readme.txt", now_unix(), &r)
                .0
                .is_err()
        );
    }

    let mut visitor_roster = Roster::new();
    guest.send_data(b"hello-host").await.expect("guest send");
    assert_eq!(
        recv_app_data_locked(&mut host, &host_roster)
            .await
            .expect("host recv"),
        b"hello-host"
    );
    host.send_data(b"hello-guest").await.expect("host send");
    assert_eq!(
        recv_app_data(&mut guest, &mut visitor_roster)
            .await
            .expect("guest recv"),
        b"hello-guest"
    );
    assert_eq!(
        visitor_roster.entries().count(),
        0,
        "visitor roster must remain empty"
    );
    drop(host);
    drop(guest);

    // 2. ByteStream (`stream/v1`) session over the same share link.
    let accept_stream_task = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("router wait")
                .expect("inbound stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };

    let guest_stream_driver = connect_share(
        &visitor_id,
        &issued.uri,
        ConnectShareOptions {
            stream: true,
            ..ConnectShareOptions::default()
        },
    )
    .await
    .expect("guest stream connect");
    let host_stream_driver = accept_stream_task
        .await
        .expect("accept stream join")
        .expect("host stream accept");
    assert!(guest_stream_driver.is_stream());
    assert!(host_stream_driver.is_stream());

    let host_conc = Arc::new(host_stream_driver.into_concurrent());
    let guest_conc = Arc::new(guest_stream_driver.into_concurrent());
    let host_access = supervisor.roster_access().clone();
    let guest_access = RosterAccess::memory(Roster::new());

    let (host_bs, guest_bs) = tokio::join!(
        host_conc.open_stream(
            host_access,
            SessionStreamConfig::new().required_cap("fs.read:/pub/file.bin"),
        ),
        guest_conc.open_stream(guest_access.clone(), SessionStreamConfig::new()),
    );
    let mut host_bs = host_bs.expect("host open_stream");
    let mut guest_bs = guest_bs.expect("guest open_stream");

    guest_bs.write_all(b"stream-payload").await.expect("write");
    guest_bs.flush().await.expect("flush");
    let mut buf = [0u8; 14];
    timeout(WAIT, host_bs.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("read exact");
    assert_eq!(&buf, b"stream-payload");
    assert_eq!(
        guest_access.load().expect("guest roster").entries().count(),
        0
    );

    drop(host_bs);
    drop(guest_bs);
    supervisor.shutdown().await;
    router.close();
}

#[tokio::test]
async fn share_any_over_embedded_relay_and_withdrawal_returns_offline() {
    let relay = EmbeddedRelay::bind_local("127.0.0.1")
        .await
        .expect("start embedded relay");
    let host_id = EndpointIdentity::generate().expect("host identity");
    let visitor_id = EndpointIdentity::generate().expect("visitor identity");
    let host_roster = Arc::new(Mutex::new(Roster::new()));
    let router = Arc::new(InboundRouter::new());
    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());

    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        None,
        Arc::clone(&host_roster),
        Arc::clone(&router),
        quota,
    )
    .with_relay(
        ShareRelayConfig::new(relay.ws_url()).with_expected_host(Some("127.0.0.1".to_owned())),
    );

    let issued = supervisor
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()]),
            Vec::new(),
        )
        .await
        .expect("issue relay share");

    let share_rp = issued.parsed.relay_pub.expect("share rp present");
    assert_ne!(
        &share_rp,
        host_id.signing_key().public_key().ed25519_bytes(),
        "share mailbox key must be isolated from host identity key"
    );
    assert_eq!(supervisor.active_relay_listener_count(), 1);

    // Connect using an https://...# fragment wrapper.
    let wrapped_uri = format!("https://share.example/open#{}", issued.uri);
    let accept_task = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("router wait")
                .expect("inbound relay stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };

    let mut guest = connect_share(&visitor_id, &wrapped_uri, ConnectShareOptions::default())
        .await
        .expect("relay guest connect");
    let mut host = accept_task
        .await
        .expect("accept join")
        .expect("host accept");

    guest.send_data(b"via-relay").await.expect("send via relay");
    assert_eq!(
        recv_app_data_locked(&mut host, &host_roster)
            .await
            .expect("host recv"),
        b"via-relay"
    );
    drop(host);
    drop(guest);

    // Withdraw share: relay listener stops and new dials observe offline.
    supervisor
        .withdraw_share(&issued.share_id)
        .await
        .expect("withdraw share");
    assert_eq!(supervisor.active_relay_listener_count(), 0);
    assert!(supervisor.list_shares().expect("list").is_empty());

    let mut saw_offline = false;
    for _ in 0..20 {
        match RelayDialer::new().connect(&relay.ws_url(), &share_rp).await {
            Err(err) if err.is_relay_offline() => {
                saw_offline = true;
                break;
            }
            _ => sleep(Duration::from_millis(25)).await,
        }
    }
    assert!(saw_offline, "withdrawn share relay mailbox must be offline");

    supervisor.shutdown().await;
    router.close();
    relay.shutdown().await.expect("shutdown relay");

    // Unauthorized per-share relay registration omits /v1/relay and rp with dropped reason.
    let restricted_relay = EmbeddedRelay::start(RelayConfig {
        host: "relay.restricted.test".to_owned(),
        allowed_mailboxes: vec![*host_id.signing_key().public_key().ed25519_bytes()],
        auth_scope: RelayAuthScope::RegisterOnly,
        ..RelayConfig::default()
    })
    .await
    .expect("start restricted relay");

    let router2 = Arc::new(InboundRouter::new());
    let sup2 = ShareHostSupervisor::new(
        host_id,
        None,
        Arc::new(Mutex::new(Roster::new())),
        Arc::clone(&router2),
        ShareGuestQuota::new(),
    )
    .with_relay(
        ShareRelayConfig::new(restricted_relay.ws_url())
            .with_expected_host(Some("relay.restricted.test".to_owned())),
    );
    let issued_unauth = sup2
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()]).with_advertise_local(true),
            vec!["direct:127.0.0.1:4433".to_owned()],
        )
        .await
        .expect("issue without unauthorized relay");
    assert!(issued_unauth.parsed.relay_pub.is_none());
    assert_eq!(
        issued_unauth.parsed.endpoints,
        vec!["direct:127.0.0.1:4433".to_owned()]
    );
    assert!(
        issued_unauth
            .dropped
            .iter()
            .any(|d| d.reason == "relay_share_unauthorized"),
        "expected relay_share_unauthorized drop, got {:?}",
        issued_unauth.dropped
    );
    sup2.shutdown().await;
    router2.close();
    restricted_relay
        .shutdown()
        .await
        .expect("shutdown restricted relay");
}

#[tokio::test]
async fn share_live_withdrawal_cuts_messages_queued_data_and_stream_without_revoking_paired_peer() {
    let host_id = EndpointIdentity::generate().expect("host identity");
    let paired_id = EndpointIdentity::generate().expect("paired identity");
    let visitor_id = EndpointIdentity::generate().expect("visitor identity");

    let mut initial_roster = Roster::new();
    initial_roster
        .insert_pinned_host(
            paired_id.device_id(),
            "paired-laptop".to_owned(),
            *paired_id.static_key().public_bytes(),
            Some(paired_id.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .expect("insert paired peer");
    let host_roster = Arc::new(Mutex::new(initial_roster));

    let router = Arc::new(InboundRouter::new());
    let direct = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct");
    let direct_addr = direct.local_addr();
    router.spawn_listener(&Handle::current(), Box::new(direct));

    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());
    v2_state.set_accept_streams(true);

    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        None,
        Arc::clone(&host_roster),
        Arc::clone(&router),
        quota,
    );
    let issued = supervisor
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()]).with_advertise_local(true),
            vec![format!("direct:{direct_addr}")],
        )
        .await
        .expect("issue share");

    // Open message session.
    let accept_msg = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("router wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let mut guest_msg = connect_share(&visitor_id, &issued.uri, ConnectShareOptions::default())
        .await
        .expect("guest msg connect");
    let mut host_msg = accept_msg.await.expect("join").expect("host msg accept");

    guest_msg.send_data(b"before").await.expect("send before");
    assert_eq!(
        recv_app_data_locked(&mut host_msg, &host_roster)
            .await
            .expect("recv before"),
        b"before"
    );

    // Open stream/v1 session on the same share.
    let accept_stream = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("router wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let guest_stream_drv = connect_share(
        &visitor_id,
        &issued.uri,
        ConnectShareOptions {
            stream: true,
            ..ConnectShareOptions::default()
        },
    )
    .await
    .expect("guest stream connect");
    let host_stream_drv = accept_stream
        .await
        .expect("join")
        .expect("host stream accept");

    let host_conc = Arc::new(host_stream_drv.into_concurrent());
    let guest_conc = Arc::new(guest_stream_drv.into_concurrent());
    let (host_bs, guest_bs) = tokio::join!(
        host_conc.open_stream(
            supervisor.roster_access().clone(),
            SessionStreamConfig::new(),
        ),
        guest_conc.open_stream(
            RosterAccess::memory(Roster::new()),
            SessionStreamConfig::new()
        ),
    );
    let mut host_bs = host_bs.expect("host open_stream");
    let mut guest_bs = guest_bs.expect("guest open_stream");
    guest_bs.write_all(b"ping").await.expect("stream write");
    let mut four = [0u8; 4];
    timeout(WAIT, host_bs.read_exact(&mut four))
        .await
        .expect("read timeout")
        .expect("read exact");
    assert_eq!(&four, b"ping");

    // Queue unread AppData before withdrawing.
    guest_msg
        .send_data(b"must-be-dropped")
        .await
        .expect("send queued");
    sleep(Duration::from_millis(50)).await;

    // Withdraw the share.
    supervisor
        .withdraw_share(&issued.share_id)
        .await
        .expect("withdraw");

    // Host message session must drop queued data and fail with ShareNotFound, sending CLOSE 1008.
    let host_err = timeout(WAIT, host_msg.next_event_locked_now(&host_roster))
        .await
        .expect("host poll timeout")
        .expect_err("host must refuse after withdrawal");
    assert!(
        matches!(host_err, RuntimeError::Core(CoreError::ShareNotFound(_))),
        "unexpected host error: {host_err:?}"
    );
    let mut empty = Roster::new();
    assert_eq!(recv_close_code(&mut guest_msg, &mut empty).await, 1008);

    // Open ByteStream must fail promptly on both ends.
    let mut sink = [0u8; 16];
    let host_stream_res = timeout(WAIT, host_bs.read(&mut sink))
        .await
        .expect("host stream cut timeout");
    assert!(
        host_stream_res.is_err(),
        "host byte stream must error on withdrawal: {host_stream_res:?}"
    );
    let guest_stream_res = timeout(WAIT, guest_bs.read(&mut sink))
        .await
        .expect("guest stream cut timeout");
    assert!(
        guest_stream_res.is_err(),
        "guest byte stream must error on withdrawal: {guest_stream_res:?}"
    );

    // Paired peer static key must NOT have been revoked.
    let paired_state = host_roster
        .lock()
        .expect("roster lock")
        .get(&paired_id.device_id())
        .expect("paired entry still present")
        .state;
    assert_eq!(paired_state, PeerState::Active);

    supervisor.shutdown().await;
    router.close();
}

#[tokio::test]
async fn share_natural_ttl_expiry_cuts_open_session_via_peer_check() {
    let host_id = EndpointIdentity::generate().expect("host identity");
    let visitor_id = EndpointIdentity::generate().expect("visitor identity");
    let host_roster = Arc::new(Mutex::new(Roster::new()));
    let router = Arc::new(InboundRouter::new());
    let direct = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct");
    let direct_addr = direct.local_addr();
    router.spawn_listener(&Handle::current(), Box::new(direct));

    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());
    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        None,
        Arc::clone(&host_roster),
        Arc::clone(&router),
        quota,
    );

    let issued = supervisor
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()])
                .with_ttl_secs(Some(60))
                .with_advertise_local(true),
            vec![format!("direct:{direct_addr}")],
        )
        .await
        .expect("issue ttl share");
    let expires_at = issued.expires_at.expect("ttl share has expires_at");

    let accept_task = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("router wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };

    let mut guest = connect_share(&visitor_id, &issued.uri, ConnectShareOptions::default())
        .await
        .expect("guest connect");
    let mut host = accept_task.await.expect("join").expect("host accept");
    assert_eq!(host.share_expires_at(), Some(expires_at));
    assert_eq!(guest.share_expires_at(), Some(expires_at));

    // Exchange one message before expiry to populate PeerCheck's admitted_by cache.
    guest.send_data(b"before-exp").await.expect("send");
    assert_eq!(
        recv_app_data_locked(&mut host, &host_roster)
            .await
            .expect("recv"),
        b"before-exp"
    );

    // Send another message, then advance the host's poll clock past expires_at WITHOUT mutating
    // the roster (so roster.revision() stays unchanged and PeerCheck.expires_at must bypass it).
    guest.send_data(b"after-exp").await.expect("send after exp");
    sleep(Duration::from_millis(50)).await;

    let rev_before = host_roster.lock().expect("lock").revision();
    let err = timeout(WAIT, host.next_event_locked(expires_at + 1, &host_roster))
        .await
        .expect("host poll timeout")
        .expect_err("expired share must fail");
    assert_eq!(host_roster.lock().expect("lock").revision(), rev_before);
    assert!(
        matches!(err, RuntimeError::Core(CoreError::ShareExpired)),
        "expected ShareExpired, got {err:?}"
    );

    let mut empty = Roster::new();
    assert_eq!(recv_close_code(&mut guest, &mut empty).await, 1008);

    let swept = supervisor
        .sweep_expired_once(expires_at + 1)
        .await
        .expect("sweep");
    assert!(swept >= 1);
    assert_eq!(
        supervisor
            .sweep_expired_once(expires_at + 2)
            .await
            .expect("second sweep"),
        0,
        "subsequent sweep after pruning must be a no-op"
    );

    supervisor.shutdown().await;
    router.close();
}

#[tokio::test]
async fn share_claim_persists_across_restart_and_kick_blocks_reclaim() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = StateStore::open_or_create(dir.path()).expect("open store");
    let store_lock = Arc::new(AsyncMutex::new(()));

    let host_id = EndpointIdentity::generate().expect("host identity");
    let paired_id = EndpointIdentity::generate().expect("paired identity");
    let visitor1 = EndpointIdentity::generate().expect("visitor1");
    let visitor2 = EndpointIdentity::generate().expect("visitor2");

    store
        .update_roster(|r| {
            r.insert_pinned_host(
                paired_id.device_id(),
                "paired".to_owned(),
                *paired_id.static_key().public_bytes(),
                Some(paired_id.signing_key().public_key().clone()),
                0,
                Vec::new(),
            )?;
            Ok(())
        })
        .expect("seed paired peer");

    let direct = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct");
    let direct_addr = direct.local_addr();
    let router1 = Arc::new(InboundRouter::new());
    router1.spawn_listener(&Handle::current(), Box::new(direct));

    let roster1 = Arc::new(Mutex::new(store.load_roster().expect("load roster")));
    let quota1 = ShareGuestQuota::new();
    let v2_state1 = V2ResponderState::new().with_share_guest_quota(quota1.clone());
    let sup1 = ShareHostSupervisor::new(
        host_id.clone(),
        Some(store.clone()),
        Arc::clone(&roster1),
        Arc::clone(&router1),
        quota1,
    );

    let issued = sup1
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()])
                .with_audience(ShareAudience::Claim { max_devices: 1 })
                .with_advertise_local(true),
            vec![format!("direct:{direct_addr}")],
        )
        .await
        .expect("issue claim share");

    // Visitor 1 claims the single slot via accept_with_store.
    let accept1 = {
        let router = Arc::clone(&router1);
        let host_id = host_id.clone();
        let store = store.clone();
        let store_lock = Arc::clone(&store_lock);
        let v2_state = v2_state1.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_with_store(
                stream,
                &host_id,
                &store,
                &store_lock,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };

    let guest1 = connect_share(
        &visitor1,
        &issued.uri,
        ConnectShareOptions {
            name: Some("alice-laptop".to_owned()),
            ..ConnectShareOptions::default()
        },
    )
    .await
    .expect("visitor1 connect");
    let host1 = accept1.await.expect("join").expect("host accept1");
    assert_eq!(host1.peer_device_id(), visitor1.device_id());
    drop(host1);
    drop(guest1);

    let summaries = sup1.list_shares().expect("list shares");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].claimed_devices.len(), 1);
    assert_eq!(
        summaries[0].claimed_devices[0].device_id,
        visitor1.device_id()
    );
    assert_eq!(
        summaries[0].claimed_devices[0].name.as_deref(),
        Some("alice-laptop")
    );
    assert!(!summaries[0].claimed_devices[0].kicked);

    // Simulate host restart by dropping sup1/router1 and rehydrating from StateStore.
    sup1.shutdown().await;
    router1.close();

    let direct2 = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct2");
    let direct2_addr = direct2.local_addr();
    let router2 = Arc::new(InboundRouter::new());
    router2.spawn_listener(&Handle::current(), Box::new(direct2));
    let roster2 = Arc::new(Mutex::new(store.load_roster().expect("reload roster")));
    let quota2 = ShareGuestQuota::new();
    let v2_state2 = V2ResponderState::new().with_share_guest_quota(quota2.clone());
    let sup2 = ShareHostSupervisor::new(
        host_id.clone(),
        Some(store.clone()),
        Arc::clone(&roster2),
        Arc::clone(&router2),
        quota2,
    );
    sup2.rehydrate_from_roster().await.expect("rehydrate");

    // Visitor 2 is rejected because the single claimed slot survived restart.
    let accept_v2 = {
        let router = Arc::clone(&router2);
        let host_id = host_id.clone();
        let store = store.clone();
        let store_lock = Arc::clone(&store_lock);
        let v2_state = v2_state2.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_with_store(
                stream,
                &host_id,
                &store,
                &store_lock,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let v2_connect_task = {
        let visitor2 = visitor2.clone();
        let uri = issued.uri.clone();
        tokio::spawn(async move {
            connect_share(
                &visitor2,
                &uri,
                ConnectShareOptions {
                    endpoint: Some(format!("direct:{direct2_addr}")),
                    ..ConnectShareOptions::default()
                },
            )
            .await
        })
    };
    let host_v2_err = accept_v2
        .await
        .expect("join")
        .err()
        .expect("visitor2 must be rejected");
    assert!(
        matches!(
            host_v2_err,
            RuntimeError::Core(CoreError::ShareClaimLimitReached)
        ),
        "expected ShareClaimLimitReached, got {host_v2_err:?}"
    );
    let _ = v2_connect_task.await;

    // Visitor 1 reconnects cleanly after restart.
    let accept_v1_again = {
        let router = Arc::clone(&router2);
        let host_id = host_id.clone();
        let store = store.clone();
        let store_lock = Arc::clone(&store_lock);
        let v2_state = v2_state2.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_with_store(
                stream,
                &host_id,
                &store,
                &store_lock,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let guest1_again = connect_share(
        &visitor1,
        &issued.uri,
        ConnectShareOptions {
            endpoint: Some(format!("direct:{direct2_addr}")),
            ..ConnectShareOptions::default()
        },
    )
    .await
    .expect("visitor1 reconnect");
    let host1_again = accept_v1_again
        .await
        .expect("join")
        .expect("host accept visitor1 reconnect");
    drop(host1_again);
    drop(guest1_again);

    // Kick Visitor 1: blocks Visitor 1 reclaim and keeps slot counted against Visitor 2.
    sup2.kick_share_device(&issued.share_id, &visitor1.device_id())
        .await
        .expect("kick device");

    let accept_kicked = {
        let router = Arc::clone(&router2);
        let host_id = host_id.clone();
        let store = store.clone();
        let store_lock = Arc::clone(&store_lock);
        let v2_state = v2_state2.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_with_store(
                stream,
                &host_id,
                &store,
                &store_lock,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let kicked_dial = {
        let visitor1 = visitor1.clone();
        let uri = issued.uri.clone();
        tokio::spawn(async move {
            connect_share(
                &visitor1,
                &uri,
                ConnectShareOptions {
                    endpoint: Some(format!("direct:{direct2_addr}")),
                    ..ConnectShareOptions::default()
                },
            )
            .await
        })
    };
    let host_kicked_err = accept_kicked
        .await
        .expect("join")
        .err()
        .expect("kicked visitor must fail");
    assert!(
        matches!(
            host_kicked_err,
            RuntimeError::Core(CoreError::ShareDeviceKicked)
        ),
        "expected ShareDeviceKicked, got {host_kicked_err:?}"
    );
    let _ = kicked_dial.await;

    // Paired peer in host roster stays untouched and Active.
    let reloaded = store.load_roster().expect("reload");
    assert_eq!(
        reloaded
            .get(&paired_id.device_id())
            .expect("paired present")
            .state,
        PeerState::Active
    );

    sup2.shutdown().await;
    router2.close();
}

#[tokio::test]
async fn share_device_audience_admits_bound_key_and_rejects_other() {
    let host_id = EndpointIdentity::generate().expect("host identity");
    let allowed = EndpointIdentity::generate().expect("allowed device");
    let intruder = EndpointIdentity::generate().expect("intruder device");
    let host_roster = Arc::new(Mutex::new(Roster::new()));
    let router = Arc::new(InboundRouter::new());
    let direct = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct");
    let direct_addr = direct.local_addr();
    router.spawn_listener(&Handle::current(), Box::new(direct));

    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());
    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        None,
        Arc::clone(&host_roster),
        Arc::clone(&router),
        quota,
    );

    let issued = supervisor
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()])
                .with_audience(ShareAudience::Device {
                    static_pub: *allowed.static_key().public_bytes(),
                })
                .with_advertise_local(true),
            vec![format!("direct:{direct_addr}")],
        )
        .await
        .expect("issue device share");

    // Bound device admitted.
    let accept_ok = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let mut guest_ok = connect_share(&allowed, &issued.uri, ConnectShareOptions::default())
        .await
        .expect("bound device connect");
    let mut host_ok = accept_ok.await.expect("join").expect("host accept bound");
    assert_eq!(host_ok.peer_device_id(), allowed.device_id());
    guest_ok.send_data(b"bound-ok").await.expect("send");
    assert_eq!(
        recv_app_data_locked(&mut host_ok, &host_roster)
            .await
            .expect("recv"),
        b"bound-ok"
    );
    drop(host_ok);
    drop(guest_ok);

    // Wrong device rejected.
    let accept_bad = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let intruder_task = {
        let uri = issued.uri.clone();
        tokio::spawn(
            async move { connect_share(&intruder, &uri, ConnectShareOptions::default()).await },
        )
    };
    let err = accept_bad
        .await
        .expect("join")
        .err()
        .expect("wrong device must fail");
    assert!(
        matches!(err, RuntimeError::Core(CoreError::HostKeyUnverified)),
        "expected HostKeyUnverified, got {err:?}"
    );
    let _ = intruder_task.await;

    supervisor.shutdown().await;
    router.close();
}

#[tokio::test]
async fn share_anchor_audience_admits_valid_grant_and_ignores_foreign_crl() {
    let host_id = EndpointIdentity::generate().expect("host identity");
    let anchor_id = EndpointIdentity::generate().expect("anchor identity");
    let foreign_id = EndpointIdentity::generate().expect("foreign identity");
    let visitor_id = EndpointIdentity::generate().expect("visitor identity");

    let now = now_unix();
    let mut initial_roster = Roster::new();
    // Insert a foreign CRL with the SAME issuer name revoking visitor_id, signed by foreign_id.
    let foreign_crl = sign_crl(
        RevocationListUnsigned {
            v: 1,
            issuer: "corp-anchor".to_owned(),
            seq: 1,
            revoked_devices: vec![visitor_id.device_id()],
            revoked_nonces: Vec::new(),
            ts: format_rfc3339_utc(now),
        },
        foreign_id.signing_key(),
    )
    .expect("sign foreign crl");
    initial_roster
        .ingest_received_crl(
            foreign_crl,
            "corp-anchor",
            foreign_id.signing_key().public_key(),
        )
        .expect("ingest foreign crl");

    let host_roster = Arc::new(Mutex::new(initial_roster));
    let router = Arc::new(InboundRouter::new());
    let direct = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct");
    let direct_addr = direct.local_addr();
    router.spawn_listener(&Handle::current(), Box::new(direct));

    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());
    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        None,
        Arc::clone(&host_roster),
        Arc::clone(&router),
        quota,
    );

    let issued = supervisor
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()])
                .with_audience(ShareAudience::Anchor {
                    signing_pub_hash: anchor_id.signing_key().signing_pub_hash(),
                })
                .with_advertise_local(true),
            vec![format!("direct:{direct_addr}")],
        )
        .await
        .expect("issue anchor share");

    let grant = sign_grant(
        GrantUnsigned {
            v: 1,
            issuer: "corp-anchor".to_owned(),
            subject: visitor_id.device_id(),
            caps: vec![format!("share.redeem:{}", issued.share_id)],
            not_before: format_rfc3339_utc(now.saturating_sub(10)),
            not_after: format_rfc3339_utc(now + 3600),
            nonce: "anchor-nonce-1".to_owned(),
            delegated_from: Vec::new(),
            uses: None,
            machine: None,
        },
        anchor_id.signing_key(),
    )
    .expect("sign anchor grant");

    let accept_task = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };

    let mut guest = connect_share(
        &visitor_id,
        &issued.uri,
        ConnectShareOptions {
            anchor_signing_pub: Some(anchor_id.signing_key().public_key().clone()),
            anchor_grant: Some(grant),
            ..ConnectShareOptions::default()
        },
    )
    .await
    .expect("anchor guest connect");
    let mut host = accept_task.await.expect("join").expect("host accept");

    guest.send_data(b"anchor-ok").await.expect("send");
    assert_eq!(
        recv_app_data_locked(&mut host, &host_roster)
            .await
            .expect("recv"),
        b"anchor-ok"
    );

    supervisor.shutdown().await;
    router.close();
}

#[tokio::test]
async fn share_guest_quota_rejects_second_concurrent_session_and_releases_on_drop() {
    let host_id = EndpointIdentity::generate().expect("host identity");
    let visitor = EndpointIdentity::generate().expect("visitor identity");
    let host_roster = Arc::new(Mutex::new(Roster::new()));
    let router = Arc::new(InboundRouter::new());
    let direct = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct");
    let direct_addr = direct.local_addr();
    router.spawn_listener(&Handle::current(), Box::new(direct));

    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());
    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        None,
        Arc::clone(&host_roster),
        Arc::clone(&router),
        quota.clone(),
    );

    let issued = supervisor
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()])
                .with_max_concurrent(1)
                .with_advertise_local(true),
            vec![format!("direct:{direct_addr}")],
        )
        .await
        .expect("issue share");

    // 1st concurrent session succeeds.
    let accept1 = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let guest1 = connect_share(&visitor, &issued.uri, ConnectShareOptions::default())
        .await
        .expect("guest1 connect");
    let host1 = accept1.await.expect("join").expect("host1 accept");
    assert_eq!(quota.active_total(), 1);
    assert_eq!(quota.active_for_share(&issued.share_id), 1);

    // 2nd concurrent session exceeds max_concurrent = 1 and is rejected.
    let accept2 = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let dial2 = {
        let visitor = visitor.clone();
        let uri = issued.uri.clone();
        tokio::spawn(
            async move { connect_share(&visitor, &uri, ConnectShareOptions::default()).await },
        )
    };
    let err2 = accept2
        .await
        .expect("join")
        .err()
        .expect("2nd concurrent share must fail");
    assert!(
        matches!(
            err2,
            RuntimeError::Core(CoreError::ProtocolViolation(
                "share concurrent session limit reached"
            ))
        ),
        "expected quota error, got {err2:?}"
    );
    let _ = dial2.await;

    // Dropping host1 releases its permit and allows a subsequent connection.
    drop(host1);
    drop(guest1);
    assert_eq!(quota.active_total(), 0);
    assert_eq!(quota.active_for_share(&issued.share_id), 0);

    let accept3 = {
        let router = Arc::clone(&router);
        let host_id = host_id.clone();
        let host_roster = Arc::clone(&host_roster);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            V2SessionDriver::accept_locked(
                stream,
                &host_id,
                &host_roster,
                now_unix(),
                &v2_state,
                Some(router.v2_session_rate_limiter()),
                Some(guard),
                DEFAULT_PRE_AUTH_TIMEOUT,
            )
            .await
        })
    };
    let _guest3 = connect_share(&visitor, &issued.uri, ConnectShareOptions::default())
        .await
        .expect("guest3 connect");
    let _host3 = accept3.await.expect("join").expect("host3 accept");
    assert_eq!(quota.active_total(), 1);

    supervisor.shutdown().await;
    router.close();
}

#[tokio::test]
async fn share_coexists_with_open_group_hub() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = StateStore::open_or_create(dir.path()).expect("open store");
    let host_id = EndpointIdentity::generate().expect("host identity");
    let visitor = EndpointIdentity::generate().expect("visitor identity");

    let _manifest = group_create(&store, &host_id, "team", 2, Vec::new()).expect("group_create");
    let hub = Arc::new(GroupHub::new(
        store.clone(),
        Arc::new(host_id.clone()),
        GroupPoolConfig::new(Vec::new()),
        None,
    ));
    let pools = hub.sync().expect("hub sync");
    assert_eq!(pools.len(), 1);

    let direct = DirectListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .expect("bind direct");
    let direct_addr = direct.local_addr();
    let router = Arc::new(InboundRouter::new());
    router.spawn_listener(&Handle::current(), Box::new(direct));

    let roster = Arc::new(Mutex::new(store.load_roster().expect("load roster")));
    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());
    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        Some(store.clone()),
        Arc::clone(&roster),
        Arc::clone(&router),
        quota,
    );

    let issued = supervisor
        .issue_share_uri(
            IssueShareOptions::new(vec!["chat.send".to_owned()])
                .with_audience(ShareAudience::Claim { max_devices: 2 })
                .with_advertise_local(true),
            vec![format!("direct:{direct_addr}")],
        )
        .await
        .expect("issue claim share");

    let accept_task = {
        let router = Arc::clone(&router);
        let hub = Arc::clone(&hub);
        let v2_state = v2_state.clone();
        tokio::spawn(async move {
            let (stream, guard) = router
                .recv_v2_session(WAIT)
                .await
                .expect("wait")
                .expect("stream");
            hub.accept(stream, &v2_state, None, Some(guard)).await
        })
    };

    let mut guest = connect_share(
        &visitor,
        &issued.uri,
        ConnectShareOptions {
            name: Some("hub-guest".to_owned()),
            ..ConnectShareOptions::default()
        },
    )
    .await
    .expect("guest connect");
    let inbound = accept_task.await.expect("join").expect("hub accept share");

    let mut host_session = match inbound {
        InboundSession::OrdinaryV2 { session } => session,
        _ => panic!("expected OrdinaryV2 for share session through GroupHub"),
    };
    assert!(host_session.is_share_session());
    assert_eq!(
        host_session.matched_share_sid(),
        Some(issued.share_id.as_str())
    );

    let mut host_roster_copy = store.load_roster().expect("reload store");
    assert_eq!(
        host_roster_copy
            .shares()
            .get(&issued.share_id)
            .expect("share persisted")
            .claimed_devices
            .len(),
        1,
        "GroupHub::admit_ordinary must persist claimed share device atomically"
    );

    guest.send_data(b"via-hub").await.expect("send via hub");
    assert_eq!(
        recv_app_data(&mut host_session, &mut host_roster_copy)
            .await
            .expect("recv via hub"),
        b"via-hub"
    );

    drop(host_session);
    drop(guest);
    hub.close();
    supervisor.shutdown().await;
    router.close();
}

#[cfg(feature = "p2p-iroh")]
#[tokio::test]
async fn share_p2p_dedicated_and_guest_shared_overflow() {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tendril_core::share::ShareP2pMode;
    use tendril_runtime::providers::hints::HintDialerConfig;
    use tendril_runtime::{P2pBindAddrs, P2pOptions, P2pRelayMode, ShareP2pConfig};

    let loopback = || P2pBindAddrs::Only {
        v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        v6: None,
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let store = StateStore::open_or_create(dir.path()).expect("open store");
    let host_id = EndpointIdentity::generate().expect("host identity");
    let visitor = EndpointIdentity::generate().expect("visitor identity");
    let host_roster = Arc::new(Mutex::new(store.load_roster().expect("load roster")));
    let router = Arc::new(InboundRouter::new());
    let quota = ShareGuestQuota::new();
    let v2_state = V2ResponderState::new().with_share_guest_quota(quota.clone());

    let p2p_cfg = ShareP2pConfig::from_options(
        P2pOptions::for_v2_listener(P2pRelayMode::Disabled).with_bind_addrs(loopback()),
    );
    let supervisor = ShareHostSupervisor::new(
        host_id.clone(),
        Some(store.clone()),
        Arc::clone(&host_roster),
        Arc::clone(&router),
        quota,
    )
    .with_p2p(p2p_cfg);

    let mut issued_all = Vec::new();
    for idx in 0..9 {
        let issued = supervisor
            .issue_share_uri(
                IssueShareOptions::new(vec!["chat.send".to_owned()])
                    .with_label(format!("p2p-{idx}"))
                    .with_advertise_local(true),
                Vec::new(),
            )
            .await
            .expect("issue p2p share");
        assert!(
            issued
                .parsed
                .endpoints
                .iter()
                .any(|ep| ep.starts_with("iroh://")),
            "share {idx} must advertise an iroh:// hint"
        );
        issued_all.push(issued);
    }

    assert_eq!(supervisor.active_dedicated_p2p_count(), 8);
    assert!(supervisor.has_guest_shared_p2p());
    let persisted = store.load_roster().expect("load persisted roster");
    assert!(
        persisted.shares().guest_p2p_seed().is_some(),
        "9th share must persist guest_p2p_seed"
    );
    for (idx, issued) in issued_all.iter().enumerate() {
        let entry = persisted
            .shares()
            .get(&issued.share_id)
            .expect("share stored");
        let expected_mode = if idx < 8 {
            ShareP2pMode::Dedicated
        } else {
            ShareP2pMode::GuestShared
        };
        assert_eq!(entry.p2p_mode, expected_mode, "share {idx} p2p_mode");
    }

    let dial_opts = || ConnectShareOptions {
        dialer_config: HintDialerConfig {
            p2p_relay_mode: P2pRelayMode::Disabled,
            p2p_allow_private_addrs: true,
            p2p_bind_addrs: loopback(),
            ..HintDialerConfig::default()
        },
        ..ConnectShareOptions::default()
    };

    // Connect over local P2P to both a Dedicated share (0) and the GuestShared overflow share (8).
    for idx in [0usize, 8usize] {
        let target_uri = issued_all[idx].uri.clone();
        let target_sid = issued_all[idx].share_id.clone();
        let accept_task = {
            let router = Arc::clone(&router);
            let host_id = host_id.clone();
            let host_roster = Arc::clone(&host_roster);
            let v2_state = v2_state.clone();
            tokio::spawn(async move {
                let (stream, guard) = router
                    .recv_v2_session(WAIT)
                    .await
                    .expect("wait")
                    .expect("p2p stream");
                V2SessionDriver::accept_locked(
                    stream,
                    &host_id,
                    &host_roster,
                    now_unix(),
                    &v2_state,
                    Some(router.v2_session_rate_limiter()),
                    Some(guard),
                    DEFAULT_PRE_AUTH_TIMEOUT,
                )
                .await
            })
        };
        let mut guest = connect_share(&visitor, &target_uri, dial_opts())
            .await
            .expect("p2p guest connect");
        let mut host = accept_task.await.expect("join").expect("host p2p accept");
        assert_eq!(host.matched_share_sid(), Some(target_sid.as_str()));
        guest.send_data(b"p2p-hello").await.expect("send p2p");
        assert_eq!(
            recv_app_data_locked(&mut host, &host_roster)
                .await
                .expect("recv p2p"),
            b"p2p-hello"
        );
        drop(host);
        drop(guest);
    }

    // Withdrawing the sole GuestShared share closes GuestShared listener and clears guest_p2p_seed.
    supervisor
        .withdraw_share(&issued_all[8].share_id)
        .await
        .expect("withdraw guest_shared share");
    assert!(!supervisor.has_guest_shared_p2p());
    assert!(
        store
            .load_roster()
            .expect("reload after withdraw")
            .shares()
            .guest_p2p_seed()
            .is_none(),
        "guest_p2p_seed must be cleared when zero GuestShared shares remain"
    );

    supervisor.shutdown().await;
    router.close();
}
