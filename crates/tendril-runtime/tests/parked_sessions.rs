//! What a host with many idle sessions pays for the connections it accepts: nothing for each
//! idle session, unless the roster changes whom it admits.

mod common;

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use common::links::{Session, StateHost, Wire, identities};
use tendril_runtime::RosterAccess;
use tokio::task::JoinHandle;

/// Polls the session until it ends and counts how often the task wakes.
fn park(session: Session, access: RosterAccess, wakes: &Arc<AtomicUsize>) -> JoinHandle<()> {
    let wakes = Arc::clone(wakes);
    tokio::spawn(async move {
        let mut poll = pin!(session.next(access.roster()));
        let ended = std::future::poll_fn(|cx| {
            wakes.fetch_add(1, Ordering::Relaxed);
            match poll.as_mut().poll(cx) {
                Poll::Ready(event) => Poll::Ready(event),
                Poll::Pending => Poll::Pending,
            }
        });
        let _ = ended.await;
    })
}

/// CPU time of this thread, which runs every task of the test. Linux only.
fn cpu() -> Option<Duration> {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = stat.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(nanos))
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
}

/// Accepts `count` connections as an endpoint does: each one also stores when the peer was last
/// seen and a new route to it.
async fn accept(
    hosts: &[(Wire, StateHost, RosterAccess)],
    count: usize,
) -> Vec<(Session, Session)> {
    let client = identities().1.device_id();
    let mut sessions = Vec::with_capacity(count);
    for n in 0..count {
        let (wire, host, client_access) = &hosts[n % hosts.len()];
        let (accepted, dialed) = host.meet(*wire, client_access, &[]).await;
        let hint = format!("direct:127.0.0.1:{}", 1024 + n);
        host.access
            .update(|r| {
                r.update_relay_hints(&client, vec![hint])?;
                Ok(())
            })
            .unwrap();
        sessions.push((
            accepted.unwrap().into_session(),
            dialed.unwrap().into_session(),
        ));
    }
    sessions
}

/// Set `PARKED` to measure with another number of idle sessions.
#[tokio::test]
async fn an_accept_does_not_wake_the_idle_sessions() {
    const ACCEPTS: usize = 100;
    let parked = std::env::var("PARKED").map_or(200, |n| n.parse().unwrap());
    let hosts = [Wire::V1, Wire::V2].map(|wire| {
        let (host, client) = StateHost::new(wire);
        (wire, host, client)
    });
    let wakes = Arc::new(AtomicUsize::new(0));
    let mut polls = Vec::new();
    // Both ends of each connection are idle sessions of this process.
    for (n, (accepted, dialed)) in accept(&hosts, parked / 2).await.into_iter().enumerate() {
        let (_, host, client_access) = &hosts[n % 2];
        polls.push(park(accepted, host.access.clone(), &wakes));
        polls.push(park(dialed, client_access.clone(), &wakes));
    }
    settle().await;

    if std::env::var_os("PARKED").is_some() {
        let idle = wakes.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(2)).await;
        println!("RESULT idle wakes={}", wakes.load(Ordering::Relaxed) - idle);
    }
    let (woken, start) = (wakes.load(Ordering::Relaxed), cpu());
    let accepted = accept(&hosts, ACCEPTS).await;
    settle().await;
    let woken = wakes.load(Ordering::Relaxed) - woken;
    if let (Some(start), Some(end)) = (start, cpu()) {
        println!(
            "RESULT parked={parked} accepts={ACCEPTS} wakes={woken} cpu={:?}",
            end - start
        );
    }
    assert_eq!(woken, 0);
    drop(accepted);

    // A revoke on one host reaches each of its sessions, and through its CLOSE the other end.
    let (_, host, _) = &hosts[0];
    let start = cpu();
    host.access
        .update(|r| Ok(r.revoke_peer(&identities().1.device_id())?))
        .unwrap();
    let ended = || polls.iter().filter(|poll| poll.is_finished()).count();
    let all = async {
        while ended() < parked / 2 {
            settle().await;
        }
    };
    let all = tokio::time::timeout(Duration::from_secs(10), all).await;
    if let (Some(start), Some(end)) = (start, cpu()) {
        println!("RESULT parked={parked} revoke cpu={:?}", end - start);
    }
    assert!(all.is_ok(), "{} of {} ended", ended(), parked / 2);
    settle().await;
    assert_eq!(ended(), parked / 2, "the other host has revoked nobody");
}
