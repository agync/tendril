//! Long manual runs of the session contract on both wires. Run them one at a time:
//! `cargo test --release -p tendril-runtime --test session_acceptance -- --ignored --nocapture
//! --test-threads=1`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::links::{Gate, Peer, Wire, Writes, connect, connect_sequential, establish, identities};
use tendril_runtime::{
    EmbeddedRelay, PathDialer, RelayDialer, RelayListener, RuntimeError, SessionEvent,
};
use tokio::time::{Instant, sleep, timeout};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
const TICK: Duration = Duration::from_millis(1);

/// What one run showed, or why it failed.
type Outcome = Result<String, String>;

/// Prints one line per run and fails when any run failed.
fn report(name: &str, runs: Vec<(String, Outcome)>) {
    let failed = runs.iter().any(|(_, outcome)| outcome.is_err());
    for (run, outcome) in runs {
        match outcome {
            Ok(seen) => println!("{name} | {run} | ok | {seen}"),
            Err(why) => println!("{name} | {run} | FAILED | {why}"),
        }
    }
    assert!(!failed, "{name}");
}

fn text(err: &RuntimeError) -> String {
    err.to_string()
}

/// Sends numbered data until `end`, padded to `size`, and returns how many went out.
async fn send_numbers(peer: Arc<Peer>, size: usize, end: Instant) -> Result<u64, String> {
    let mut sent = 0;
    while Instant::now() < end {
        let mut payload = u64::to_be_bytes(sent).to_vec();
        payload.resize(size.max(8), 0x5A);
        let send = peer.session.send(&payload).await;
        send.map_err(|err| format!("send {sent}: {}", text(&err)))?;
        sent += 1;
    }
    Ok(sent)
}

/// Reads numbered data until the peer closes with code 1000, dropping each poll after `limit`.
/// Returns how much data and how many PONGs came, or the first gap or early end.
async fn read_numbers(peer: Arc<Peer>, limit: Duration) -> Result<(u64, u64), String> {
    let (mut next, mut pongs) = (0, 0);
    loop {
        let Ok(polled) = timeout(limit, peer.session.next(&peer.roster)).await else {
            continue;
        };
        match polled {
            Ok(Some(SessionEvent::AppData(data))) => {
                let number = u64::from_be_bytes(data[..8].try_into().unwrap());
                if number != next {
                    return Err(format!("data {number} came instead of {next}"));
                }
                next += 1;
            }
            Ok(Some(SessionEvent::PongReceived(_))) => pongs += 1,
            Ok(Some(SessionEvent::Closed { code: 1000, .. })) => return Ok((next, pongs)),
            Ok(Some(SessionEvent::Rekeyed { .. })) => {}
            Ok(Some(event)) => return Err(format!("{event:?} after {next} data")),
            Ok(None) => return Err(format!("the end after {next} data")),
            Err(err) => return Err(format!("{} after {next} data", text(&err))),
        }
    }
}

async fn ping_each_ms(peer: Arc<Peer>, end: Instant) -> Result<u64, String> {
    let mut sent = 0;
    while Instant::now() < end {
        let ping = peer.session.ping(sent).await;
        ping.map_err(|err| format!("ping {sent}: {}", text(&err)))?;
        sent += 1;
        sleep(TICK).await;
    }
    Ok(sent)
}

async fn joined<T>(task: tokio::task::JoinHandle<Result<T, String>>) -> Result<T, String> {
    match timeout(Duration::from_secs(40), task).await {
        Ok(Ok(done)) => done,
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err("it hangs".to_owned()),
    }
}

fn all(sent: u64, got: u64) -> Result<(), String> {
    if sent == got {
        Ok(())
    } else {
        Err(format!("{got} of {sent} data arrived"))
    }
}

/// The client sends data while the host asks it for a PONG each ms.
async fn pings_beside_data(wire: Wire, run: Duration) -> Outcome {
    let (host, client) = connect(wire, None, |listen| listen).await;
    let (host, client) = (Arc::new(host), Arc::new(client));
    let end = Instant::now() + run;
    let data = tokio::spawn(send_numbers(Arc::clone(&client), 1024, end));
    let pings = tokio::spawn(ping_each_ms(Arc::clone(&host), end));
    let reads = tokio::spawn(read_numbers(Arc::clone(&host), run * 2));
    let answers = tokio::spawn(read_numbers(Arc::clone(&client), run * 2));
    let done: Result<(u64, u64), String> = async {
        let sent = data.await.map_err(|err| err.to_string())??;
        let pings = pings.await.map_err(|err| err.to_string())??;
        client
            .session
            .send_close(1000, "done")
            .await
            .map_err(|err| text(&err))?;
        Ok((sent, pings))
    }
    .await;
    let (got, pongs) = joined(reads).await?;
    answers.abort();
    let (sent, pings) = done?;
    all(sent, got)?;
    Ok(format!("{got} data, {pongs} PONGs for {pings} PINGs"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "manual: 2 minutes"]
async fn a_ping_each_ms_beside_data() {
    let mut runs = Vec::new();
    for wire in WIRES {
        let run = pings_beside_data(wire, Duration::from_secs(60)).await;
        runs.push((format!("{wire:?}"), run));
    }
    report("PING each ms beside DATA, 60 s", runs);
}

/// The client only polls, with a 1 ms limit.
async fn short_polls(wire: Wire, with_pings: bool) -> Outcome {
    let gate = Gate::default();
    let (host, client) = connect(wire, Some(&gate), |listen| listen).await;
    let (host, client) = (Arc::new(host), Arc::new(client));
    let end = Instant::now() + Duration::from_secs(5);
    let pings = with_pings.then(|| {
        gate.set(Writes::Slow);
        tokio::spawn(ping_each_ms(Arc::clone(&host), end))
    });
    let reads = tokio::spawn(read_numbers(Arc::clone(&client), TICK));
    let pongs = tokio::spawn({
        let host = Arc::clone(&host);
        async move {
            let mut pongs = 0;
            while let Ok(Some(event)) = host.session.next(&host.roster).await {
                pongs += u64::from(matches!(event, SessionEvent::PongReceived(_)));
            }
            Ok(pongs)
        }
    });
    let mut sent = 0_u64;
    let mut failed = None;
    while Instant::now() < end {
        if let Err(err) = host.session.send(&sent.to_be_bytes()).await {
            failed = Some(format!("send {sent}: {}", text(&err)));
            break;
        }
        sent += 1;
        tokio::task::yield_now().await;
    }
    if let Some(pings) = pings {
        let _ = joined(pings).await;
    }
    let _ = host.session.send_close(1000, "done").await;
    let (got, _) = joined(reads).await?;
    if let Some(failed) = failed {
        return Err(failed);
    }
    all(sent, got)?;
    drop(client);
    let pongs = joined(pongs).await?;
    if with_pings && pongs == 0 {
        return Err("no PONG".to_owned());
    }
    Ok(format!("{got} data, {pongs} PONGs"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "manual: 20 s"]
async fn one_ms_polls_beside_data() {
    let mut runs = Vec::new();
    for wire in WIRES {
        for pings in [false, true] {
            let run = short_polls(wire, pings).await;
            let path = if pings { "PINGs, 5 ms writes" } else { "plain" };
            runs.push((format!("{wire:?} {path}"), run));
        }
    }
    report("1 ms polls beside DATA, 5 s", runs);
}

/// Both sides send large frames as fast as the link takes them, and read.
async fn both_ways(wire: Wire) -> Outcome {
    let (host, client) = connect(wire, None, |listen| listen).await;
    let (host, client) = (Arc::new(host), Arc::new(client));
    let end = Instant::now() + Duration::from_secs(8);
    let mut sides = Vec::new();
    for (from, to) in [(&host, &client), (&client, &host)] {
        let sends = tokio::spawn(send_numbers(Arc::clone(from), 60_000, end));
        let reads = tokio::spawn(read_numbers(Arc::clone(to), Duration::from_secs(60)));
        sides.push((Arc::clone(from), sends, reads));
    }
    let mut sent = Vec::new();
    let mut reads = Vec::new();
    for (_, sends, read) in sides {
        sent.push(joined(sends).await?);
        reads.push(read);
    }
    // The first close ends both directions, so it waits until the other side has read it all.
    sleep(Duration::from_millis(500)).await;
    let mut got = Vec::new();
    host.session
        .send_close(1000, "done")
        .await
        .map_err(|err| text(&err))?;
    let to_host = reads.pop().unwrap();
    got.push(joined(reads.pop().unwrap()).await?.0);
    to_host.abort();
    all(sent[0], got[0])?;
    Ok(format!("{} and {} frames", sent[0], sent[1]))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "manual: 3 minutes"]
async fn large_frames_both_ways() {
    let mut runs = Vec::new();
    for wire in WIRES {
        for round in 1..=10 {
            runs.push((format!("{wire:?} run {round}"), both_ways(wire).await));
        }
    }
    report("60 000 B both ways, 8 s", runs);
}

/// The host does not read for 5 s while the client sends more than the buffers hold.
async fn resting_reader(host: Peer, client: Peer) -> Outcome {
    let sends = tokio::spawn(async move {
        for number in 0..400_u64 {
            let mut payload = number.to_be_bytes().to_vec();
            payload.resize(60_000, 0x5A);
            let send = client.session.send(&payload).await;
            send.map_err(|err| format!("send {number}: {}", text(&err)))?;
        }
        let close = client.session.send_close(1000, "done").await;
        close.map_err(|err| text(&err))
    });
    sleep(Duration::from_secs(5)).await;
    let reads = tokio::spawn(read_numbers(Arc::new(host), Duration::from_secs(60)));
    let sent = joined(sends).await;
    let (got, _) = joined(reads).await?;
    sent?;
    all(400, got)?;
    Ok(format!("{got} frames of 60 000 B"))
}

async fn over_relay(wire: Wire) -> (Peer, Peer, EmbeddedRelay) {
    let relay = EmbeddedRelay::bind_local("relay.example").await.unwrap();
    let listener = RelayListener::bind(
        relay.ws_url(),
        Some("relay.example".to_owned()),
        identities().0.signing_key().ed25519_signing_key(),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let endpoint = tendril_runtime::PathListener::local_endpoint(&listener);
    let stream = RelayDialer::new()
        .with_expected_host("relay.example")
        .dial(&endpoint)
        .await
        .unwrap();
    let (host, client) = establish(wire, listener, stream).await;
    (host, client, relay)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "manual: 25 s"]
async fn a_reader_that_rests_for_five_seconds() {
    const LIMIT: Duration = Duration::from_secs(15);
    let mut runs = Vec::new();
    for wire in WIRES {
        let gate = Gate::default();
        let (host, mut client, roster) = connect_sequential(wire, &gate).await;
        client.set_write_timeout(LIMIT);
        let client = Peer::new(client.into_session(), roster);
        runs.push((
            format!("{wire:?} direct"),
            resting_reader(host, client).await,
        ));
        let (host, client, relay) = over_relay(wire).await;
        client.session.set_write_timeout(LIMIT);
        runs.push((
            format!("{wire:?} relay"),
            resting_reader(host, client).await,
        ));
        let _ = relay.shutdown().await;
    }
    report("reader rests 5 s, limit 15 s", runs);
}
