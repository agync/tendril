//! Dropped polls on unsplit sessions must preserve WebRTC offer events and
//! answers (both wires) as well as v2 revocation-list close errors.

mod common;

use std::sync::Mutex;
use std::time::Duration;

use common::links::{identities, now, rosters};
use futures_util::FutureExt;
use tendril_core::error::CoreError;
use tendril_core::grants::{RevocationListUnsigned, sign_crl};
use tendril_core::roster::V2PeerSecrets;
use tendril_runtime::{
    DirectDialer, DirectListener, PathDialer, PathListener, RuntimeError, SessionEvent, StateStore,
    V2ResponderState, V2SessionDriver,
};
use tokio::time::timeout;

#[cfg(feature = "webrtc")]
mod offers {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use futures_util::FutureExt;
    use tendril_core::roster::V2PeerSecrets;
    use tendril_core::{UPGRADE_CAP_WEBRTC_V1, wire::PathUpgradeMsg};
    use tendril_runtime::{
        DEFAULT_PRE_AUTH_TIMEOUT, DirectDialer, DirectListener, PathDialer, PathListener,
        SessionDriver, SessionEvent, V2ResponderConfig, V2ResponderState, V2SessionDriver,
        WebRtcUpgradeEndpoint,
    };
    use tokio::time::timeout;

    use super::common::links::{identities, now, rosters};

    /// Runs one unsplit host accepting a WebRTC offer and returns `(host_events, client_replies)`.
    async fn run(v2: bool, drop_polls: bool) -> (Vec<String>, usize) {
        let (handle, _keep) = WebRtcUpgradeEndpoint::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (host_id, cli_id) = identities();
        let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
        let (mut host_roster, mut cli_roster) = rosters(&host_id, &cli_id, v2.then_some(&secrets));
        let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let stream = DirectDialer::new()
            .dial(&listener.local_endpoint())
            .await
            .unwrap();
        let caps = vec![UPGRADE_CAP_WEBRTC_V1.to_owned()];
        let (name, client_caps) = (host_id.host_id().to_owned(), caps.clone());
        let client = tokio::spawn(async move {
            let msg = PathUpgradeMsg::Offer {
                upgrade_id: 1,
                protocol: UPGRADE_CAP_WEBRTC_V1.to_owned(),
                sdp: "not an sdp".to_owned(),
            };
            let roster = Mutex::new(cli_roster.clone());
            macro_rules! offer {
                ($session:expr) => {{
                    let session = $session;
                    session.send_path_upgrade(&msg).await.unwrap();
                    let mut replies = 0usize;
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                    while tokio::time::Instant::now() < deadline {
                        let wait = if replies == 0 {
                            Duration::from_secs(3)
                        } else {
                            Duration::from_millis(150)
                        };
                        match timeout(wait, session.next_event_locked_now(&roster)).await {
                            Ok(Ok(Some(SessionEvent::PathUpgrade(PathUpgradeMsg::Reject {
                                ..
                            })))) => replies += 1,
                            Ok(Ok(Some(_))) => {}
                            _ => break,
                        }
                    }
                    replies
                }};
            }
            if v2 {
                let driver = V2SessionDriver::connect_with_upgrade_caps(
                    stream,
                    &cli_id,
                    &name,
                    None,
                    &mut cli_roster,
                    now(),
                    client_caps,
                );
                offer!(driver.await.unwrap().into_concurrent())
            } else {
                let driver = SessionDriver::connect_with_upgrade_caps(
                    stream,
                    &cli_id,
                    &name,
                    None,
                    &mut cli_roster,
                    now(),
                    client_caps,
                );
                offer!(driver.await.unwrap().into_concurrent())
            }
        });
        let accepted = listener.accept().await.unwrap();
        let mut got = Vec::new();
        macro_rules! poll {
            ($driver:ident, $roster:ident) => {{
                let end = tokio::time::Instant::now() + Duration::from_secs(2);
                while tokio::time::Instant::now() < end {
                    let next = $driver.next_event_locked_now(&$roster);
                    let polled = if drop_polls {
                        match next.now_or_never() {
                            Some(polled) => polled,
                            None => {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                                continue;
                            }
                        }
                    } else {
                        match timeout(Duration::from_secs(2), next).await {
                            Ok(polled) => polled,
                            Err(_) => break,
                        }
                    };
                    match polled {
                        Ok(Some(SessionEvent::PathUpgrade(_))) => {
                            got.push("offer".to_owned());
                            if !drop_polls {
                                break;
                            }
                        }
                        Ok(Some(other)) => got.push(format!("{other:?}")),
                        Ok(None) => break,
                        Err(err) => {
                            got.push(err.to_string());
                            break;
                        }
                    }
                }
            }};
        }
        if v2 {
            let state = V2ResponderState::with_config(V2ResponderConfig {
                webrtc_upgrade_handle: Some(handle.clone()),
                ..Default::default()
            });
            let mut driver =
                V2SessionDriver::accept(accepted, &host_id, &mut host_roster, now(), &state, None)
                    .await
                    .unwrap();
            let roster = Arc::new(Mutex::new(host_roster));
            poll!(driver, roster);
            (got, client.await.unwrap())
        } else {
            let mut driver = SessionDriver::accept_with_upgrade_caps(
                accepted,
                &host_id,
                &mut host_roster,
                now(),
                None,
                None,
                DEFAULT_PRE_AUTH_TIMEOUT,
                caps,
            )
            .await
            .unwrap();
            driver.set_webrtc_upgrade_handle(Some(handle.clone()));
            let roster = Arc::new(Mutex::new(host_roster));
            poll!(driver, roster);
            (got, client.await.unwrap())
        }
    }

    #[tokio::test]
    async fn unsplit_webrtc_offer_is_reported_and_answered_once_across_dropped_polls() {
        for v2 in [false, true] {
            let (whole_events, whole_replies) = run(v2, false).await;
            assert_eq!(whole_events, vec!["offer"], "v2={v2} whole");
            assert_eq!(whole_replies, 1, "v2={v2} whole");

            let (dropped_events, dropped_replies) = run(v2, true).await;
            assert_eq!(dropped_events, vec!["offer"], "v2={v2} dropped");
            assert_eq!(dropped_replies, 1, "v2={v2} dropped");
        }
    }
}

#[tokio::test]
async fn v2_revocation_close_error_survives_dropped_polls_during_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open_or_create(dir.path()).unwrap();
    let (host_id, cli_id) = identities();
    let secrets = V2PeerSecrets::new([0x83; 32], [0x84; 32]);
    let (mut host_roster, mut cli_roster) = rosters(&host_id, &cli_id, Some(&secrets));
    store.save_roster(&cli_roster).unwrap();

    let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let stream = DirectDialer::new()
        .dial(&listener.local_endpoint())
        .await
        .unwrap();
    let host_name = host_id.host_id().to_owned();
    let host_id_task = host_id.clone();
    let cli_device_id = cli_id.device_id();
    let host_task = tokio::spawn(async move {
        let accepted = listener.accept().await.unwrap();
        let state = V2ResponderState::new();
        let mut host = V2SessionDriver::accept(
            accepted,
            &host_id_task,
            &mut host_roster,
            now(),
            &state,
            None,
        )
        .await
        .unwrap();
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: host_id_task.host_id().to_owned(),
                seq: 1,
                revoked_devices: vec![cli_device_id],
                revoked_nonces: Vec::new(),
                ts: "2026-12-30T00:00:00Z".to_owned(),
            },
            host_id_task.signing_key(),
        )
        .unwrap();
        host.send_revocation(&crl).await.unwrap();
        host
    });

    let mut client =
        V2SessionDriver::connect(stream, &cli_id, &host_name, None, &mut cli_roster, now())
            .await
            .unwrap();
    client.attach_store(store.clone());
    let _host = host_task.await.unwrap();

    let roster = Mutex::new(cli_roster);
    let end = tokio::time::Instant::now() + Duration::from_secs(3);
    let outcome = loop {
        assert!(tokio::time::Instant::now() < end, "poll timed out");
        let next = client.next_event_locked_now(&roster);
        match next.now_or_never() {
            Some(polled) => break polled,
            None => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    };

    assert!(
        matches!(outcome, Err(RuntimeError::Core(CoreError::PeerRevoked(_)))),
        "expected PeerRevoked close error, got {outcome:?}"
    );
    assert!(
        store
            .load_roster()
            .unwrap()
            .crl(host_id.host_id())
            .is_some_and(|crl| crl.seq == 1),
        "revocation list must be persisted before close error is returned"
    );
    let after = timeout(
        Duration::from_secs(1),
        client.next_event_locked_now(&roster),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(after.is_none(), "expected clean EOF after close error");
}

#[tokio::test]
async fn v2_non_closing_crl_persists_before_event_across_dropped_polls() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open_or_create(dir.path()).unwrap();
    let (host_id, cli_id) = identities();
    let secrets = V2PeerSecrets::new([0x85; 32], [0x86; 32]);
    let (mut host_roster, mut cli_roster) = rosters(&host_id, &cli_id, Some(&secrets));
    store.save_roster(&cli_roster).unwrap();

    let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let stream = DirectDialer::new()
        .dial(&listener.local_endpoint())
        .await
        .unwrap();
    let host_name = host_id.host_id().to_owned();
    let host_id_task = host_id.clone();
    let host_task = tokio::spawn(async move {
        let accepted = listener.accept().await.unwrap();
        let state = V2ResponderState::new();
        let mut host = V2SessionDriver::accept(
            accepted,
            &host_id_task,
            &mut host_roster,
            now(),
            &state,
            None,
        )
        .await
        .unwrap();
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: host_id_task.host_id().to_owned(),
                seq: 1,
                revoked_devices: Vec::new(),
                revoked_nonces: vec!["nonce-unused".to_owned()],
                ts: "2026-12-30T00:00:00Z".to_owned(),
            },
            host_id_task.signing_key(),
        )
        .unwrap();
        host.send_revocation(&crl).await.unwrap();
        host
    });

    let mut client =
        V2SessionDriver::connect(stream, &cli_id, &host_name, None, &mut cli_roster, now())
            .await
            .unwrap();
    client.attach_store(store.clone());
    let _host = host_task.await.unwrap();

    let roster = Mutex::new(cli_roster);
    let end = tokio::time::Instant::now() + Duration::from_secs(3);
    let outcome = loop {
        assert!(tokio::time::Instant::now() < end, "poll timed out");
        let next = client.next_event_locked_now(&roster);
        match next.now_or_never() {
            Some(polled) => break polled,
            None => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    };

    assert!(
        matches!(
            outcome,
            Ok(Some(SessionEvent::RevocationUpdated { seq: 1, .. }))
        ),
        "expected RevocationUpdated, got {outcome:?}"
    );
    assert!(
        store
            .load_roster()
            .unwrap()
            .crl(host_id.host_id())
            .is_some_and(|crl| crl.seq == 1),
        "non-closing CRL must be persisted before RevocationUpdated is returned"
    );
}

#[tokio::test]
async fn v2_non_closing_crl_storage_error_closes_session_without_event() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open_or_create(dir.path()).unwrap();
    let (host_id, cli_id) = identities();
    let secrets = V2PeerSecrets::new([0x87; 32], [0x88; 32]);
    let (mut host_roster, mut cli_roster) = rosters(&host_id, &cli_id, Some(&secrets));
    store.save_roster(&cli_roster).unwrap();
    // Break roster persistence by replacing roster.json with a directory.
    let roster_path = dir.path().join("roster.json");
    std::fs::remove_file(&roster_path).unwrap();
    std::fs::create_dir(&roster_path).unwrap();

    let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let stream = DirectDialer::new()
        .dial(&listener.local_endpoint())
        .await
        .unwrap();
    let host_name = host_id.host_id().to_owned();
    let host_id_task = host_id.clone();
    let host_task = tokio::spawn(async move {
        let accepted = listener.accept().await.unwrap();
        let state = V2ResponderState::new();
        let mut host = V2SessionDriver::accept(
            accepted,
            &host_id_task,
            &mut host_roster,
            now(),
            &state,
            None,
        )
        .await
        .unwrap();
        let crl = sign_crl(
            RevocationListUnsigned {
                v: 1,
                issuer: host_id_task.host_id().to_owned(),
                seq: 1,
                revoked_devices: Vec::new(),
                revoked_nonces: vec!["nonce-fail".to_owned()],
                ts: "2026-12-30T00:00:00Z".to_owned(),
            },
            host_id_task.signing_key(),
        )
        .unwrap();
        host.send_revocation(&crl).await.unwrap();
        host
    });

    let mut client =
        V2SessionDriver::connect(stream, &cli_id, &host_name, None, &mut cli_roster, now())
            .await
            .unwrap();
    client.attach_store(store);
    let _host = host_task.await.unwrap();

    let roster = Mutex::new(cli_roster);
    let end = tokio::time::Instant::now() + Duration::from_secs(3);
    let outcome = loop {
        assert!(tokio::time::Instant::now() < end, "poll timed out");
        let next = client.next_event_locked_now(&roster);
        match next.now_or_never() {
            Some(polled) => break polled,
            None => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    };

    assert!(
        matches!(outcome, Err(RuntimeError::Storage(_) | RuntimeError::Io(_))),
        "expected Storage or Io error instead of RevocationUpdated, got {outcome:?}"
    );
    let after = timeout(
        Duration::from_secs(1),
        client.next_event_locked_now(&roster),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(after.is_none(), "expected clean EOF after storage error");
}
