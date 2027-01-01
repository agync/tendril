//! Pairing accept calls over a router and an [`AcceptPump`], with real clients on loopback.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    PairOutcome, PairingCodeKind, PairingConfig, PairingManager, PairingPathKind,
};
use tendril_core::policy::ProviderId;
use tendril_core::roster::Roster;
use tendril_runtime::driver::{
    PairDriveResult, drive_pair_initiator_with_floor, drive_pair_responder_with_options,
};
use tendril_runtime::{
    BurnExit, DirectDialer, DirectListener, InboundRouter, PairAccepted, PairAttempt, PairPump,
    PairStream, PathDialer, PathReader, PathStream, PathWriter, RuntimeError, accept_pair_until,
};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet, LocalSet};

const LONG: Duration = Duration::from_secs(20);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// Lets the host write its first message and never its reply to the claim.
struct NoReply {
    inner: PairStream,
    writes: usize,
}

#[async_trait]
impl PathStream for NoReply {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.writes += 1;
        if self.writes > 1 {
            std::future::pending::<()>().await;
        }
        self.inner.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.inner.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    async fn shutdown_write(&mut self) -> Result<(), RuntimeError> {
        self.inner.shutdown_write().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        Box::new(self.inner).into_split()
    }
}

struct Host {
    identity: Arc<EndpointIdentity>,
    manager: Arc<Mutex<PairingManager>>,
    roster: Arc<Mutex<Roster>>,
    router: InboundRouter,
    pump: Arc<PairPump<PairDriveResult>>,
    /// One permit lets one handshake begin.
    gate: Arc<Semaphore>,
    started: Arc<AtomicUsize>,
    no_reply: Arc<AtomicBool>,
    addr: String,
}

type Accepted = Result<PairAccepted<PairDriveResult>, RuntimeError>;

impl Host {
    async fn start() -> Self {
        let listener = DirectListener::bind("127.0.0.1:0".parse().expect("addr"), None)
            .await
            .expect("bind");
        let addr = listener.local_addr().to_string();
        let router = InboundRouter::new();
        router.spawn_listener(&tokio::runtime::Handle::current(), Box::new(listener));
        Self {
            identity: Arc::new(
                EndpointIdentity::generate()
                    .expect("identity")
                    .with_host_id("pump-host"),
            ),
            manager: Arc::new(Mutex::new(PairingManager::new(PairingConfig::default()))),
            roster: Arc::new(Mutex::new(Roster::new())),
            pump: Arc::new(PairPump::pairings(router.split_queues().0)),
            router,
            gate: Arc::new(Semaphore::new(100)),
            started: Arc::default(),
            no_reply: Arc::default(),
            addr,
        }
    }

    fn code(&self) -> String {
        self.manager
            .lock()
            .expect("manager")
            .issue_code(PairingCodeKind::Remote3Group, now())
            .expect("code")
    }

    fn accept(&self, wait: Duration) -> JoinHandle<Accepted> {
        tokio::spawn(self.accepted(wait))
    }

    fn accepted(&self, wait: Duration) -> impl Future<Output = Accepted> + Send + 'static {
        let (identity, manager) = (Arc::clone(&self.identity), Arc::clone(&self.manager));
        let (roster, pump) = (Arc::clone(&self.roster), Arc::clone(&self.pump));
        let (gate, no_reply) = (Arc::clone(&self.gate), Arc::clone(&self.no_reply));
        let started = Arc::clone(&self.started);
        async move {
            let burn_exit = BurnExit::UnlessEnrolling(&|| false);
            let call = pump.call();
            accept_pair_until(wait, &manager, burn_exit, |left| {
                call.next_attempt(left, |stream, guard| {
                    started.fetch_add(1, Ordering::SeqCst);
                    let (identity, manager) = (Arc::clone(&identity), Arc::clone(&manager));
                    let (roster, gate) = (Arc::clone(&roster), Arc::clone(&gate));
                    let no_reply = no_reply.load(Ordering::SeqCst);
                    async move {
                        gate.acquire().await.expect("gate").forget();
                        let mut stream = if no_reply {
                            PairStream::new(Box::new(NoReply {
                                inner: stream,
                                writes: 0,
                            }))
                        } else {
                            stream
                        };
                        let driven = drive_pair_responder_with_options(
                            &mut stream,
                            &identity,
                            &manager,
                            &roster,
                            PairingPathKind::Lan,
                            now(),
                            None,
                            Some(guard),
                            Duration::from_secs(10),
                        )
                        .await;
                        stream.classify(driven)
                    }
                })
            })
            .await
        }
    }

    fn peers(&self) -> serde_json::Value {
        self.roster.lock().expect("roster").peers_json()
    }

    fn close_gate(&self) {
        let open = self.gate.available_permits();
        self.gate.forget_permits(open);
    }

    /// Starts `n` clients that claim with `code`. Each ends with whether it paired.
    fn claims(&self, n: usize, code: &str) -> JoinSet<bool> {
        let mut claims = JoinSet::new();
        for _ in 0..n {
            let (addr, code) = (self.addr.clone(), code.to_owned());
            claims.spawn(async move {
                let client = EndpointIdentity::generate().expect("identity");
                let mut stream = DirectDialer::new().dial(&addr).await.expect("dial");
                let paired = drive_pair_initiator_with_floor(
                    stream.as_mut(),
                    &client,
                    "client".to_owned(),
                    "desktop".to_owned(),
                    code,
                    None,
                    tendril_core::WIRE_VERSION,
                    LONG,
                )
                .await;
                matches!(
                    paired,
                    Ok(done) if !matches!(done.outcome, PairOutcome::Rejected { .. })
                )
            });
        }
        claims
    }
}

fn wrong(good: &str) -> String {
    let last = if good.ends_with('A') { "B" } else { "A" };
    format!("{}{last}", &good[..good.len() - 1])
}

fn burned(accepted: &Accepted) -> bool {
    matches!(accepted, Err(err) if err.code() == "pairing_code_burned")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn five_wrong_codes_side_by_side_end_the_call() {
    let host = Host::start().await;
    let guesses = host.claims(5, &wrong(&host.code()));
    let accepted = host.accept(LONG).await.expect("call");
    assert!(burned(&accepted), "{accepted:?}");
    assert_eq!(guesses.join_all().await, [false; 5]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_code_claimed_twice_at_once_pairs_one_client() {
    let host = Host::start().await;
    let claims = host.claims(2, &host.code());
    let accepted = host.accept(LONG).await.expect("call");
    assert!(matches!(accepted, Ok(PairAccepted::Done(_))));
    let mut paired = claims.join_all().await;
    paired.sort_unstable();
    assert_eq!(paired, [false, true]);
    assert_eq!(host.peers().as_array().expect("peers").len(), 1);
    let next = host.accept(Duration::from_millis(100)).await.expect("call");
    assert!(matches!(next, Ok(PairAccepted::TimedOut)), "{next:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codes_burned_while_no_call_waits_are_reported_once_by_the_next() {
    for new_code in [false, true] {
        let host = Host::start().await;
        let code = host.code();
        host.close_gate();
        let call = host.accept(LONG);
        let guesses = host.claims(5, &wrong(&code));
        while host.started.load(Ordering::SeqCst) < 5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        call.abort();
        assert!(call.await.is_err());
        host.gate.add_permits(100);
        assert_eq!(guesses.join_all().await, [false; 5]);

        let started = Instant::now();
        if new_code {
            let claim = host.claims(1, &host.code());
            let next = host.accept(LONG).await.expect("call");
            assert!(matches!(next, Ok(PairAccepted::Done(_))), "{next:?}");
            assert_eq!(claim.join_all().await, [true]);
        } else {
            let next = host.accept(LONG).await.expect("call");
            assert!(burned(&next), "{next:?}");
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        let last = host.accept(Duration::from_millis(100)).await.expect("call");
        assert!(matches!(last, Ok(PairAccepted::TimedOut)), "{last:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pairing_stored_as_the_router_closes_is_an_ordinary_pending_peer() {
    let mut rows = Vec::new();
    for close in [false, true] {
        let host = Host::start().await;
        host.no_reply.store(close, Ordering::SeqCst);
        let call = host.accept(LONG);
        let claims = host.claims(1, &host.code());
        while host.peers().as_array().expect("peers").is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if close {
            host.router.close();
            let accepted = call.await.expect("call");
            assert!(matches!(accepted, Ok(PairAccepted::ListenerClosed)));
        } else {
            let accepted = call.await.expect("call");
            assert!(matches!(accepted, Ok(PairAccepted::Done(_))));
        }
        assert_eq!(claims.join_all().await, [!close]);
        assert_eq!(host.manager.lock().expect("m").live_code_count(now()), 0);

        let roster = host.roster.lock().expect("roster");
        let (_, entry) = roster.entries().next().expect("entry");
        assert!(entry.last_pairing_sas.is_some());
        assert!(entry.paired_at.is_some());
        let mut entry = serde_json::to_value(entry).expect("entry");
        let mut row = roster.peers_json()[0].clone();
        assert_eq!(row["state"], "pending");
        for value in [&mut entry, &mut row] {
            let fields = value.as_object_mut().expect("object");
            for own in [
                "device_id",
                "peer_id",
                "fingerprint",
                "static_pub",
                "signing_pub",
            ] {
                fields.remove(own);
            }
            fields.remove("last_pairing_sas");
            fields.remove("paired_at");
        }
        rows.push((entry, row));
    }
    assert_eq!(rows[0], rows[1]);
}

#[tokio::test]
async fn a_store_that_fails_ends_the_call() {
    let host = Host::start().await;
    let mut stream = DirectDialer::new().dial(&host.addr).await.expect("dial");
    stream.send_chunk(b"TND\x01\x02\x00").await.expect("send");
    let call = host.pump.call();
    let accepted = accept_pair_until(LONG, &host.manager, BurnExit::Never, |left| {
        call.next_attempt(left, |_, _| async {
            PairAttempt::Local(RuntimeError::Storage("disk full".to_owned()))
        })
    });
    let err = accepted.await.expect_err("the store failed");
    assert_eq!(err.code(), "storage");
}

/// An application may bring a current-thread runtime, or call from a `LocalSet`.
#[tokio::test]
async fn a_pump_pairs_on_a_current_thread_runtime() {
    let host = Host::start().await;
    let claims = host.claims(1, &host.code());
    let accepted = host.accept(LONG).await.expect("call");
    assert!(matches!(accepted, Ok(PairAccepted::Done(_))));
    assert_eq!(claims.join_all().await, [true]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_works_from_a_local_set() {
    let host = Host::start().await;
    LocalSet::new()
        .run_until(async {
            let claims = host.claims(1, &host.code());
            let call = tokio::task::spawn_local(host.accepted(LONG));
            assert!(matches!(call.await, Ok(Ok(PairAccepted::Done(_)))));
            assert_eq!(claims.join_all().await, [true]);

            // A responder without a pump runs in the `LocalSet` itself.
            let claims = host.claims(1, &host.code());
            let inbound = host.router.recv_pair(LONG).await;
            let (mut stream, guard) = inbound.expect("in time").expect("open");
            let (identity, manager) = (Arc::clone(&host.identity), Arc::clone(&host.manager));
            let roster = Arc::clone(&host.roster);
            let driven = tokio::task::spawn_local(async move {
                drive_pair_responder_with_options(
                    stream.as_mut(),
                    &identity,
                    &manager,
                    &roster,
                    PairingPathKind::Lan,
                    now(),
                    None,
                    Some(guard),
                    LONG,
                )
                .await
            });
            driven.await.expect("no panic").expect("paired");
            assert_eq!(claims.join_all().await, [true]);
        })
        .await;
}
