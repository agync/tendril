//! How long an open session stands still while other peers pair with its host.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::links::{StateHost, Wire, identities, now};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    EnrollmentPolicy, PairOutcome, PairingCodeKind, PairingConfig, PairingManager, PairingPathKind,
};
use tendril_runtime::driver::{
    PairDriveResult, drive_pair_initiator_with_floor, drive_pair_responder_with_policy,
    drive_pair_responder_with_store,
};
use tendril_runtime::{
    BurnExit, DirectDialer, DirectListener, InboundRouter, PairPump, PathDialer, RosterAccess,
    StateStore, accept_pair_until,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;

const FRAME_EVERY: Duration = Duration::from_millis(20);
const LONG: Duration = Duration::from_secs(20);

fn wrong(code: &str) -> String {
    let last = if code.ends_with('A') { "B" } else { "A" };
    format!("{}{last}", &code[..code.len() - 1])
}

/// Claims with each of `codes` at once, from a runtime of its own. Returns how many paired.
fn claim_from_elsewhere(addr: String, codes: Vec<String>) -> std::thread::JoinHandle<usize> {
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let mut claims = JoinSet::new();
            for code in codes {
                let addr = addr.clone();
                claims.spawn(async move {
                    let client = EndpointIdentity::generate().expect("identity");
                    let mut stream = DirectDialer::new().dial(&addr).await.expect("dial");
                    let done = drive_pair_initiator_with_floor(
                        stream.as_mut(),
                        &client,
                        "client".to_owned(),
                        "desktop".to_owned(),
                        code,
                        None,
                        tendril_core::WIRE_VERSION,
                        LONG,
                    )
                    .await
                    .expect("answered");
                    !matches!(done.outcome, PairOutcome::Rejected { .. })
                });
            }
            claims.join_all().await.into_iter().filter(|p| *p).count()
        })
    })
}

/// The longest time between two frames that the host receives on a session while `claims` peers claim at once.
async fn longest_gap(on_disk: bool, live_codes: usize, claims: usize) -> Duration {
    let (host_id, _) = identities();
    let host_id = Arc::new(host_id);
    let (mut host, client_access) = StateHost::new(Wire::V1);
    let dir = tempfile::tempdir().expect("dir");
    let store = Arc::new(StateStore::open_or_create(dir.path()).expect("store"));
    if on_disk {
        let roster = host.access.roster().lock().expect("roster").clone();
        store.save_roster(&roster).expect("save");
        host.access = RosterAccess::from_store(Arc::clone(&store)).expect("access");
    }
    let (accepted, dialed) = host.meet(Wire::V1, &client_access, &[]).await;
    let session = accepted.expect("accept").into_session();
    let client = dialed.expect("dial").into_session();
    let sender = tokio::spawn(async move {
        loop {
            tokio::time::sleep(FRAME_EVERY).await;
            client.send(b"frame").await.expect("send");
        }
    });

    let manager = Arc::new(Mutex::new(PairingManager::new(PairingConfig::default())));
    let mut issued: Vec<_> = (0..live_codes)
        .map(|_| {
            let mut codes = manager.lock().expect("manager");
            codes
                .issue_code(PairingCodeKind::Remote3Group, now())
                .expect("code")
        })
        .collect();
    let code = issued.pop().expect("a code");
    let codes = if claims == 1 {
        vec![code]
    } else {
        vec![wrong(&code); claims]
    };

    let listener = DirectListener::bind("127.0.0.1:0".parse().expect("addr"), None)
        .await
        .expect("bind");
    let addr = listener.local_addr().to_string();
    let router = InboundRouter::new();
    router.spawn_listener(&tokio::runtime::Handle::current(), Box::new(listener));
    let pump: Arc<PairPump<PairDriveResult>> =
        Arc::new(PairPump::pairings(router.split_queues().0));
    let accept = tokio::spawn({
        let (manager, roster) = (Arc::clone(&manager), Arc::clone(host.access.roster()));
        let store_lock = Arc::new(AsyncMutex::new(()));
        async move {
            let call = pump.call();
            let _ = accept_pair_until(LONG, &manager, BurnExit::Never, |left| {
                call.next_attempt(left, |mut stream, guard| {
                    let (host_id, manager) = (Arc::clone(&host_id), Arc::clone(&manager));
                    let (roster, store) = (Arc::clone(&roster), Arc::clone(&store));
                    let store_lock = Arc::clone(&store_lock);
                    async move {
                        let (path, m2m) = (PairingPathKind::Lan, EnrollmentPolicy::default());
                        let guard = Some(guard);
                        let driven = if on_disk {
                            drive_pair_responder_with_store(
                                &mut stream,
                                &host_id,
                                &manager,
                                &store,
                                &store_lock,
                                path,
                                now(),
                                m2m,
                                None,
                                guard,
                                LONG,
                            )
                            .await
                        } else {
                            drive_pair_responder_with_policy(
                                &mut stream,
                                &host_id,
                                &manager,
                                &roster,
                                path,
                                now(),
                                m2m,
                                None,
                                guard,
                                LONG,
                            )
                            .await
                        };
                        stream.classify(driven)
                    }
                })
            })
            .await;
        }
    });

    let clients = claim_from_elsewhere(addr, codes);
    let mut longest = Duration::ZERO;
    let mut last = Instant::now();
    let mut rest = 5;
    while rest > 0 {
        session.receive(host.access.roster(), 5).await;
        longest = longest.max(last.elapsed());
        last = Instant::now();
        rest -= u32::from(clients.is_finished());
    }
    assert_eq!(clients.join().expect("clients"), usize::from(claims == 1));
    accept.abort();
    sender.abort();
    router.close();
    longest
}

/// For a machine with nothing else to do: `cargo test --release --test pairing_pause -- --ignored`.
#[test]
#[ignore = "measures time"]
fn a_session_goes_on_while_other_peers_pair() {
    let mut worst = Duration::ZERO;
    for workers in [1, 2, 4] {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .expect("runtime");
        for on_disk in [false, true] {
            for live_codes in [1, 4] {
                for claims in [1, 8] {
                    let run = async move { longest_gap(on_disk, live_codes, claims).await };
                    let gap = runtime.block_on(runtime.spawn(run)).expect("run");
                    println!(
                        "{workers} workers, state directory {on_disk}, {live_codes} live codes, \
                         {claims} claims: longest gap {gap:?}"
                    );
                    worst = worst.max(gap);
                }
            }
        }
    }
    assert!(worst < Duration::from_millis(50) + FRAME_EVERY, "{worst:?}");
}
