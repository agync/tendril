//! Who gets a `stream/v1` session, over direct links, a P2P link and the group hub.

use std::sync::Arc;
use std::time::Duration;

use tendril_runtime::{
    GroupHub, GroupPoolConfig, InboundSession, RuntimeError, SessionDriver, StateStore,
    V2ResponderConfig, V2SessionDriver,
};

mod common;
use common::links::{self, Driver, StateHost, Wire, now};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
const STREAM: &[&str] = &["stream/v1"];
/// Longer than any answer takes on a busy machine.
const HANGS: Duration = Duration::from_secs(20);

fn kind(end: &Result<Driver, RuntimeError>) -> &str {
    match end {
        Ok(end) if end.is_stream() => "stream",
        Ok(_) => "messages",
        Err(err) => err.code(),
    }
}

const NO_STREAM: (&str, &str) = ("none", "stream_unsupported");

/// What both ends got. The host that offered no stream has a message session which the client
/// closes at once; its accept fails when that CLOSE arrives together with the handshake.
fn kinds<'a>(
    accepted: &'a Result<Driver, RuntimeError>,
    dialed: &'a Result<Driver, RuntimeError>,
) -> (&'a str, &'a str) {
    match (kind(accepted), kind(dialed)) {
        ("messages" | "closed", "stream_unsupported") => NO_STREAM,
        kinds => kinds,
    }
}

/// `stream/v1` in the list of capabilities neither opens the switch nor gets past it, and a host
/// can offer `webrtc/v1` beside it.
#[tokio::test]
async fn both_sides_must_want_a_stream() {
    for wire in WIRES {
        for offered in [&[][..], &["webrtc/v1"], &["webrtc/v1", "stream/v1"]] {
            let (host, client) = StateHost::with_config(
                wire,
                V2ResponderConfig {
                    upgrade_caps: offered.iter().map(ToString::to_string).collect(),
                    ..V2ResponderConfig::default()
                },
            );
            for (accepts, ask, want) in [
                (true, STREAM, ("stream", "stream")),
                (true, &["webrtc/v1", "stream/v1"][..], ("stream", "stream")),
                (true, &[], ("messages", "messages")),
                (false, &[], ("messages", "messages")),
                (false, STREAM, NO_STREAM),
            ] {
                host.state.set_accept_streams(accepts);
                let case = format!("{wire:?} offers {offered:?} accepts={accepts} asks {ask:?}");
                let ends = tokio::time::timeout(HANGS, host.meet(wire, &client, ask)).await;
                let (accepted, dialed) = ends.unwrap_or_else(|_| panic!("{case}: hangs"));
                assert_eq!(kinds(&accepted, &dialed), want, "{case}");
                if dialed.is_err()
                    && let Ok(mut accepted) = accepted
                {
                    let mut roster = host.access.load().unwrap();
                    let event = accepted.next(&mut roster).await;
                    let event = format!("{event:?}");
                    assert!(event.contains("Closed { code: 1000"), "{case}: {event}");
                }
            }
        }
    }
}

/// Group pools and group listeners accept without a refusal state.
#[tokio::test]
async fn a_listener_that_refuses_nobody_offers_no_stream() {
    for wire in WIRES {
        let (host, client) = StateHost::new(wire);
        let (host_id, _) = links::identities();
        let (mut listener, stream) = links::direct_pair().await;
        let limit = tendril_runtime::DEFAULT_PRE_AUTH_TIMEOUT;
        let (roster, state) = (host.access.roster(), &host.state);
        let accept = async {
            let stream = links::accept_tendril(&mut listener).await;
            match wire {
                Wire::V1 => SessionDriver::accept_locked_with_state(
                    stream,
                    &host_id,
                    roster,
                    now(),
                    state,
                    None,
                    None,
                    limit,
                    vec![],
                    None,
                )
                .await
                .map(|d| Driver::V1(Box::new(d))),
                Wire::V2 => V2SessionDriver::accept_locked_with_refusal(
                    stream,
                    &host_id,
                    roster,
                    now(),
                    state,
                    None,
                    None,
                    limit,
                    None,
                )
                .await
                .map(|d| Driver::V2(Box::new(d))),
            }
        };
        let (accepted, dialed) =
            tokio::join!(accept, links::dial_asking(wire, stream, &client, STREAM));
        assert_eq!(kinds(&accepted, &dialed), NO_STREAM, "{wire:?}");
    }
}

#[cfg(feature = "p2p-iroh")]
#[tokio::test]
async fn a_p2p_link_carries_a_stream() {
    use tendril_runtime::{
        P2pBindAddrs, P2pDialer, P2pListener, P2pOptions, P2pRelayMode, PathDialer, PathListener,
    };

    let loopback = |options: P2pOptions| {
        options
            .with_port_mapping(false)
            .with_bind_addrs(P2pBindAddrs::Only {
                v4: Some(std::net::SocketAddrV4::new(
                    std::net::Ipv4Addr::LOCALHOST,
                    0,
                )),
                v6: None,
            })
    };
    let options = loopback(P2pOptions::for_listener(P2pRelayMode::Disabled));
    let mut listener =
        P2pListener::bind_with_options(options.with_advertise_direct_addrs(true), None)
            .await
            .unwrap();
    let options = loopback(P2pOptions::for_dialer(P2pRelayMode::Disabled));
    let dialer = P2pDialer::bind_with_options(options).await.unwrap();
    for wire in WIRES {
        for (accepts, want) in [(true, ("stream", "stream")), (false, NO_STREAM)] {
            let (host, client) = StateHost::with_config(
                wire,
                V2ResponderConfig {
                    upgrade_caps: vec!["webrtc/v1".to_owned()],
                    ..V2ResponderConfig::default()
                },
            );
            host.state.set_accept_streams(accepts);
            let endpoint = listener.local_endpoint();
            let accept = async { host.accept(wire, listener.accept().await.unwrap()).await };
            let dial = async {
                let stream = dialer.dial(&endpoint).await.unwrap();
                links::dial_asking(wire, stream, &client, STREAM).await
            };
            let ends = tokio::time::timeout(HANGS, async { tokio::join!(accept, dial) });
            let (accepted, dialed) = ends.await.expect("a P2P session in time");
            assert_eq!(kinds(&accepted, &dialed), want, "{wire:?} {accepts}");
        }
    }
    dialer.close().await;
}

#[tokio::test]
async fn the_hub_accepts_a_stream_of_a_paired_peer_within_the_limits() {
    for wire in WIRES {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open_or_create(dir.path()).unwrap();
        let (host, client) = StateHost::new(wire);
        let roster = host.access.load().unwrap();
        store
            .update_roster(|r| {
                *r = roster.clone();
                Ok(())
            })
            .unwrap();
        let identity = Arc::new(links::identities().0);
        let hub = GroupHub::new(store, identity, GroupPoolConfig::new(vec![]), None);
        host.state.set_stream_limits(1, 1);
        let mut held = Vec::new();
        for (accepts, want) in [
            (true, ("stream", "stream")),
            (true, ("capacity_exceeded", "stream")),
            (false, NO_STREAM),
        ] {
            host.state.set_accept_streams(accepts);
            let (mut listener, stream) = links::direct_pair().await;
            let accept = async {
                let stream = links::accept_tendril(&mut listener).await;
                match hub.accept(stream, &host.state, None, None).await? {
                    InboundSession::OrdinaryV1 { session, .. } => Ok(Driver::V1(Box::new(session))),
                    InboundSession::OrdinaryV2 { session } => Ok(Driver::V2(Box::new(session))),
                    InboundSession::Group { .. } => panic!("not a group session"),
                }
            };
            let dial = links::dial_asking(wire, stream, &client, STREAM);
            let ends = tokio::join!(accept, dial);
            assert_eq!(kinds(&ends.0, &ends.1), want, "{wire:?}");
            held.push(ends);
        }
    }
}
