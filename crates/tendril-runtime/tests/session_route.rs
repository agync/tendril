//! Runtime tests for `SessionRoute` and `SessionEvent::RouteChanged`.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::PairingPathKind;
use tendril_core::policy::{ProviderId, SessionRoute};
use tendril_core::roster::Roster;
use tendril_runtime::RuntimeError;
use tendril_runtime::driver::{SessionDriver, SessionEvent};
use tendril_runtime::provider::{PathReader, PathStream, PathWriter, split_path_stream_fallback};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::timeout;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct StubStream {
    io: DuplexStream,
    provider: ProviderId,
    peer_ip: Option<IpAddr>,
    upgraded: bool,
}

#[async_trait]
impl PathStream for StubStream {
    fn provider_id(&self) -> ProviderId {
        self.provider
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.peer_ip
    }

    fn is_upgraded(&self) -> bool {
        self.upgraded
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.io.write_all(bytes).await?;
        self.io.flush().await?;
        Ok(())
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        Ok(self.io.read(buf).await?)
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        let _ = self.io.shutdown().await;
        Ok(())
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        split_path_stream_fallback(self)
    }
}

async fn establish_pair(
    provider: ProviderId,
    peer_ip: Option<IpAddr>,
    upgraded: bool,
) -> (
    tendril_runtime::ConcurrentSession,
    tendril_runtime::ConcurrentSession,
    Arc<Mutex<Roster>>,
) {
    let host = EndpointIdentity::generate().unwrap().with_host_id("rt-h");
    let client = EndpointIdentity::generate().unwrap();
    let mut host_roster = Roster::new();
    host_roster
        .record_pending_pair(
            *client.static_key().public_bytes(),
            Some(client.signing_key().public_key().clone()),
            "Client".into(),
            "cli".into(),
            "1234".into(),
        )
        .unwrap();
    host_roster
        .confirm_peer(&client.device_id(), Some("1234"))
        .unwrap();
    let mut client_roster = Roster::new();
    client_roster
        .insert_pinned_host(
            "rt-h".into(),
            "Host".into(),
            *host.static_key().public_bytes(),
            Some(host.signing_key().public_key().clone()),
            0,
            Vec::new(),
        )
        .unwrap();

    let (a, b) = tokio::io::duplex(64 * 1024);
    let now = now_unix();
    let (c_res, s_res) = tokio::join!(
        SessionDriver::connect(
            Box::new(StubStream {
                io: a,
                provider,
                peer_ip,
                upgraded,
            }),
            &client,
            "rt-h",
            None,
            &mut client_roster,
            now,
        ),
        SessionDriver::accept(
            Box::new(StubStream {
                io: b,
                provider,
                peer_ip,
                upgraded,
            }),
            &host,
            &mut host_roster,
            now,
            None,
        ),
    );
    (
        c_res.unwrap().into_concurrent(),
        s_res.unwrap().into_concurrent(),
        Arc::new(Mutex::new(client_roster)),
    )
}

#[tokio::test]
async fn session_route_reports_lan_remote_and_upgraded_and_wakes_poll_on_cutover() {
    let cases = [
        (ProviderId::Local, None, false, PairingPathKind::Lan),
        (
            ProviderId::Direct,
            Some("127.0.0.1".parse().unwrap()),
            false,
            PairingPathKind::Lan,
        ),
        (
            ProviderId::Direct,
            Some("198.51.100.9".parse().unwrap()),
            false,
            PairingPathKind::Remote,
        ),
        (ProviderId::Direct, None, false, PairingPathKind::Remote),
        (
            ProviderId::Relay,
            Some("127.0.0.1".parse().unwrap()),
            false,
            PairingPathKind::Remote,
        ),
        (
            ProviderId::P2p,
            Some("127.0.0.1".parse().unwrap()),
            true,
            PairingPathKind::Remote,
        ),
    ];

    for (provider, peer_ip, upgraded, expected_class) in cases {
        let (client, server, _) = establish_pair(provider, peer_ip, upgraded).await;
        let expected = SessionRoute {
            provider,
            path_class: expected_class,
            upgraded,
        };
        assert_eq!(client.route(), expected);
        assert_eq!(server.route(), expected);
        assert_eq!(client.provider_id(), provider);
        client.shutdown();
        server.shutdown();
    }

    // apply_route_cutover updates route() atomically and wakes a parked poll with RouteChanged.
    let (client, server, client_roster) = establish_pair(ProviderId::Relay, None, false).await;
    let client = Arc::new(client);
    let poll_client = Arc::clone(&client);
    let poll_roster = Arc::clone(&client_roster);
    let waiter = tokio::spawn(async move {
        timeout(
            Duration::from_secs(2),
            poll_client.next_event_locked_now(&poll_roster),
        )
        .await
    });
    tokio::task::yield_now().await;

    let upgraded_route = SessionRoute {
        provider: ProviderId::P2p,
        path_class: PairingPathKind::Remote,
        upgraded: true,
    };
    client.apply_route_cutover(upgraded_route);
    assert_eq!(client.route(), upgraded_route);
    assert_eq!(client.provider_id(), ProviderId::P2p);

    let got = waiter.await.unwrap().unwrap().unwrap();
    assert_eq!(got, Some(SessionEvent::RouteChanged(upgraded_route)));

    // Calling again with the same route emits nothing.
    client.apply_route_cutover(upgraded_route);
    let none_extra = timeout(
        Duration::from_millis(120),
        client.next_event_locked_now(&client_roster),
    )
    .await;
    assert!(none_extra.is_err(), "duplicate route must not emit again");

    client.shutdown();
    server.shutdown();
}

#[tokio::test]
async fn apply_route_cutover_after_close_does_not_enqueue_after_eof() {
    let initial = SessionRoute {
        provider: ProviderId::Relay,
        path_class: PairingPathKind::Remote,
        upgraded: false,
    };
    let upgraded = SessionRoute {
        provider: ProviderId::P2p,
        path_class: PairingPathKind::Remote,
        upgraded: true,
    };

    // After peer CLOSE is received, cutover must not update route or queue RouteChanged after EOF.
    let (client, server, client_roster) = establish_pair(ProviderId::Relay, None, false).await;
    server.send_close(1000, "done").await.unwrap();
    let closed = timeout(
        Duration::from_secs(2),
        client.next_event_locked_now(&client_roster),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(closed, Some(SessionEvent::Closed { code: 1000, .. })),
        "expected Closed, got {closed:?}"
    );
    client.apply_route_cutover(upgraded);
    assert_eq!(client.route(), initial);
    let eof = timeout(
        Duration::from_secs(2),
        client.next_event_locked_now(&client_roster),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(eof, None);
    client.shutdown();
    server.shutdown();

    // After local shutdown, cutover must also be ignored.
    let (client, server, client_roster) = establish_pair(ProviderId::Relay, None, false).await;
    client.shutdown();
    client.apply_route_cutover(upgraded);
    assert_eq!(client.route(), initial);
    let eof = timeout(
        Duration::from_secs(2),
        client.next_event_locked_now(&client_roster),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(eof, None);
    server.shutdown();
}
