//! What waits while pairing codes are hashed: open sessions of the host and other pairings.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::links::{StateHost, Wire, identities, now};
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    EnrollmentPolicy, PairOutcome, PairingCodeKind, PairingConfig, PairingManager, PairingPathKind,
};
use tendril_core::policy::ProviderId;
use tendril_core::roster::Roster;
use tendril_runtime::driver::{
    PairDriveResult, drive_pair_initiator_with_floor, drive_pair_responder,
    drive_pair_responder_with_policy, drive_pair_responder_with_store,
};
use tendril_runtime::providers::hints::{HintDialerConfig, HintDialers};
use tendril_runtime::{
    BurnExit, DirectDialer, DirectListener, InboundRouter, PairPolicyOptions, PairPump, PathDialer,
    PathReader, PathStream, PathWriter, RosterAccess, RuntimeError, StateStore, accept_pair_until,
    drive_v2_pair_initiator_with_policy, initiator_argon2_available, split_path_stream_fallback,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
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

/// Reaches nobody: each dial waits until its time is up.
struct DeadDialer;

#[async_trait::async_trait]
impl PathDialer for DeadDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Direct
    }

    async fn dial(&self, _: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        std::future::pending().await
    }
}

struct InMemory(DuplexStream);

#[async_trait::async_trait]
impl PathStream for InMemory {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Direct
    }

    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        None
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        Ok(self.0.write_all(bytes).await?)
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        Ok(self.0.read(buf).await?)
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        Ok(self.0.shutdown().await?)
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        split_path_stream_fallback(self)
    }
}

/// Time stands still while a code is hashed and moves on once every task waits.
#[tokio::test(start_paused = true)]
async fn a_wire_v1_claim_does_not_wait_for_wire_v2_dials() {
    let base = HintDialers::new(HintDialerConfig::default());
    let dialers = Arc::new(
        base.with_provider_dialer(Arc::new(DeadDialer))
            .expect("dialer"),
    );
    let dials: Vec<_> = (0..tendril_runtime::DEFAULT_INITIATOR_ARGON2_PERMITS)
        .map(|_| {
            let code = "TND-ABCD-EFGH-JKLM";
            let mut opts = PairPolicyOptions::new("Phone", "phone", code, Arc::clone(&dialers));
            opts.operator_endpoint = Some("direct:127.0.0.1:9".to_owned());
            tokio::spawn(async move {
                let me = Arc::new(EndpointIdentity::generate().expect("identity"));
                let store = RosterAccess::memory(Roster::new());
                drive_v2_pair_initiator_with_policy(me, &store, opts)
                    .await
                    .map(|_| ())
            })
        })
        .collect();
    while initiator_argon2_available() > 0 {
        tokio::task::yield_now().await;
    }

    let (host, client) = identities();
    let manager = Mutex::new(PairingManager::new(PairingConfig::default()));
    let kind = PairingCodeKind::Remote3Group;
    let code = manager.lock().expect("manager").issue_code(kind, now());
    let roster = Mutex::new(Roster::new());
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (mut near, mut far) = (InMemory(near), InMemory(far));
    let started = tokio::time::Instant::now();
    let (_, claimed) = tokio::join!(
        drive_pair_responder(
            &mut near,
            &host,
            &manager,
            &roster,
            PairingPathKind::Remote,
            now(),
            None,
        ),
        drive_pair_initiator_with_floor(
            &mut far,
            &client,
            "client".to_owned(),
            "desktop".to_owned(),
            code.expect("code"),
            None,
            tendril_core::WIRE_VERSION,
            Duration::from_secs(1),
        ),
    );
    let outcome = claimed.expect("the claim is in time").outcome;
    assert!(
        !matches!(outcome, PairOutcome::Rejected { .. }),
        "{outcome:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(initiator_argon2_available(), 0, "the dials still run");
    for dial in dials {
        assert!(dial.await.expect("task").is_err(), "no host answers");
    }
}
