//! The pairing accept loop over real loopback connections: what ends it, what does not, and
//! that the attempt limits still hold inside it.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod common;

use async_trait::async_trait;
use common::NeverCloses;
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    EnrollmentPolicy, PairOutcome, PairingCodeKind, PairingConfig, PairingManager, PairingPathKind,
    PinnedHost, mint_enrollment_token,
};
use tendril_core::policy::ProviderId;
use tendril_core::roster::Roster;
use tendril_core::v2::V2PairOutcome;
use tendril_runtime::driver::{
    PairDriveResult, drive_m2m_enroll_initiator_with_floor, drive_pair_initiator_with_floor,
    drive_pair_responder_with_policy, drive_pair_responder_with_policy_and_store,
};
use tendril_runtime::v2_driver::{
    V2ResponderState, drive_v2_pake_pair_initiator_with_timeout,
    drive_v2_pake_pair_responder_with_options,
};
use tendril_runtime::{
    BurnExit, DirectDialer, DirectListener, PairAccepted, PairAttempt, PairStream, PathDialer,
    PathListener, PathReader, PathStream, PathWriter, PreAuthConfig, PreAuthRateLimiter,
    RuntimeError, StateStore, accept_pair_until,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

/// Leaves room for the claims of the tests beside this one: a process checks one at a time.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// For a first attempt that the test lets time out.
const SHORT_HANDSHAKE: Duration = Duration::from_secs(2);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

struct Host {
    identity: Arc<EndpointIdentity>,
    manager: Arc<Mutex<PairingManager>>,
    roster: Arc<Mutex<Roster>>,
    listener: Arc<AsyncMutex<DirectListener>>,
    addr: String,
}

/// How a [`Host`] answers the connections of one accept call.
#[derive(Clone, Copy)]
struct Serve {
    wire: u8,
    path: PairingPathKind,
    enrollment: bool,
    wait: Duration,
    reply: Reply,
    /// The timeout of the first attempt. Later ones have [`HANDSHAKE`].
    first_handshake: Duration,
    close_stalls: bool,
}

/// What becomes of the host's reply to the claim: its second write of an attempt.
#[derive(Clone, Copy, PartialEq)]
enum Reply {
    Sent,
    /// The client reset the connection right after its claim.
    Reset,
    /// The client stopped reading.
    Stalled,
}

struct FaultyReply {
    inner: Box<dyn PathStream>,
    reply: Reply,
    writes: usize,
}

#[async_trait]
impl PathStream for FaultyReply {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.writes += 1;
        match self.reply {
            Reply::Reset if self.writes > 1 => {
                Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into())
            }
            Reply::Stalled if self.writes > 1 => std::future::pending().await,
            _ => self.inner.send_chunk(bytes).await,
        }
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
        self.inner.into_split()
    }
}

/// The peer and SAS of the outcome an accept call returned.
#[derive(Debug)]
struct Paired {
    peer: String,
    sas: Option<String>,
}

impl Serve {
    fn wire(wire: u8) -> Self {
        Self {
            wire,
            path: PairingPathKind::Lan,
            enrollment: false,
            wait: Duration::from_secs(20),
            reply: Reply::Sent,
            first_handshake: HANDSHAKE,
            close_stalls: false,
        }
    }
}

type Accepted = Result<PairAccepted<Paired>, RuntimeError>;

impl Host {
    async fn start() -> Self {
        let listener = DirectListener::bind("127.0.0.1:0".parse().expect("addr"), None)
            .await
            .expect("bind");
        let addr = listener.local_addr().to_string();
        Self {
            identity: Arc::new(
                EndpointIdentity::generate()
                    .expect("identity")
                    .with_host_id("accept-host"),
            ),
            manager: Arc::new(Mutex::new(PairingManager::new(PairingConfig::default()))),
            roster: Arc::new(Mutex::new(Roster::new())),
            listener: Arc::new(AsyncMutex::new(listener)),
            addr,
        }
    }

    fn code(&self, kind: PairingCodeKind, issued_at: u64) -> String {
        self.manager
            .lock()
            .expect("manager")
            .issue_code(kind, issued_at)
            .expect("code")
    }

    fn accept(&self, serve: Serve, limiter: Option<PreAuthRateLimiter>) -> JoinHandle<Accepted> {
        let identity = Arc::clone(&self.identity);
        let manager = Arc::clone(&self.manager);
        let roster = Arc::clone(&self.roster);
        let listener = Arc::clone(&self.listener);
        tokio::spawn(async move {
            let state = V2ResponderState::new();
            let policy = if serve.enrollment {
                EnrollmentPolicy::enabled_default()
            } else {
                EnrollmentPolicy::default()
            };
            let enrolling = move || serve.enrollment;
            let burn_exit = if serve.wire == 2 {
                BurnExit::Never
            } else {
                BurnExit::UnlessEnrolling(&enrolling)
            };
            let mut handshake = serve.first_handshake;
            accept_pair_until(serve.wait, &manager, burn_exit, |left| {
                let handshake = std::mem::replace(&mut handshake, HANDSHAKE);
                let (identity, manager, roster) = (&identity, &manager, &roster);
                let (listener, state, limiter) = (Arc::clone(&listener), &state, &limiter);
                async move {
                    let next = async { listener.lock().await.accept().await };
                    let inner = match tokio::time::timeout(left, next).await {
                        Err(_) => return PairAttempt::Idle,
                        Ok(Err(_)) => return PairAttempt::ListenerClosed,
                        Ok(Ok(stream)) => stream,
                    };
                    let inner: Box<dyn PathStream> = if serve.close_stalls {
                        Box::new(NeverCloses(inner))
                    } else {
                        inner
                    };
                    let mut stream = PairStream::new(Box::new(FaultyReply {
                        inner,
                        reply: serve.reply,
                        writes: 0,
                    }));
                    if serve.wire == 2 {
                        let res = drive_v2_pake_pair_responder_with_options(
                            &mut stream,
                            identity,
                            manager,
                            roster,
                            serve.path,
                            now(),
                            state,
                            limiter.as_ref(),
                            None,
                            handshake,
                        )
                        .await;
                        match stream.classify(res) {
                            PairAttempt::Done(drive) => PairAttempt::Done(match drive.outcome {
                                V2PairOutcome::ResponderPending { device_id, .. } => Paired {
                                    peer: device_id,
                                    sas: drive.sas,
                                },
                                other => panic!("unexpected outcome: {other:?}"),
                            }),
                            PairAttempt::Idle => PairAttempt::Idle,
                            PairAttempt::ListenerClosed => PairAttempt::ListenerClosed,
                            PairAttempt::PeerFailed(code) => PairAttempt::PeerFailed(code),
                            PairAttempt::Local(err) => PairAttempt::Local(err),
                        }
                    } else {
                        let res: Result<PairDriveResult, _> = drive_pair_responder_with_policy(
                            &mut stream,
                            identity,
                            manager,
                            roster,
                            serve.path,
                            now(),
                            policy,
                            limiter.as_ref(),
                            None,
                            handshake,
                        )
                        .await;
                        match stream.classify(res) {
                            PairAttempt::Done(drive) => PairAttempt::Done(match drive.outcome {
                                PairOutcome::ResponderPending {
                                    device_id,
                                    pairing_sas,
                                    ..
                                } => Paired {
                                    peer: device_id,
                                    sas: Some(pairing_sas),
                                },
                                PairOutcome::ResponderEnrolled { device_id, .. } => Paired {
                                    peer: device_id,
                                    sas: None,
                                },
                                other => panic!("unexpected outcome: {other:?}"),
                            }),
                            PairAttempt::Idle => PairAttempt::Idle,
                            PairAttempt::ListenerClosed => PairAttempt::ListenerClosed,
                            PairAttempt::PeerFailed(code) => PairAttempt::PeerFailed(code),
                            PairAttempt::Local(err) => PairAttempt::Local(err),
                        }
                    }
                }
            })
            .await
        })
    }

    /// Enrols a fresh machine with a token the host signed, and returns its device id.
    async fn enroll(&self) -> Option<String> {
        let mut stream = DirectDialer::new().dial(&self.addr).await.expect("dial");
        let (id, res) = self.enroll_over(stream.as_mut()).await;
        assert!(res.is_err(), "no reply reaches the client");
        Some(id)
    }

    async fn enroll_over(
        &self,
        stream: &mut dyn PathStream,
    ) -> (String, Result<PairDriveResult, RuntimeError>) {
        let client = EndpointIdentity::generate().expect("identity");
        let id = client.device_id();
        let token = mint_enrollment_token(
            &self.identity,
            self.identity.host_id(),
            Some(&id),
            now(),
            900,
            [7; 16],
        )
        .expect("token");
        let pin = PinnedHost::with_hash(
            Some(self.identity.host_id().to_owned()),
            *self.identity.static_key().public_bytes(),
            self.identity.signing_key().signing_pub_hash(),
            self.identity.rotation_seq(),
        );
        let res = drive_m2m_enroll_initiator_with_floor(
            stream,
            &client,
            "worker".to_owned(),
            "machine".to_owned(),
            token,
            pin,
            tendril_core::WIRE_VERSION,
            Duration::from_secs(10),
        )
        .await;
        (id, res)
    }

    /// The reply a client got: `Ok` when paired, else the wire reason (v1) or the client's
    /// stable code.
    async fn pair(&self, code: &str, wire: u8) -> Result<(), String> {
        let identity = EndpointIdentity::generate().expect("identity");
        let mut stream = DirectDialer::new().dial(&self.addr).await.expect("dial");
        let (name, kind) = ("client".to_owned(), "desktop".to_owned());
        let res = if wire == 2 {
            drive_v2_pake_pair_initiator_with_timeout(
                stream.as_mut(),
                &identity,
                name,
                kind,
                code.to_owned(),
                None,
                HANDSHAKE,
            )
            .await
            .map(|_| ())
            .map_err(|e| e.code().to_owned())
        } else {
            match drive_pair_initiator_with_floor(
                stream.as_mut(),
                &identity,
                name,
                kind,
                code.to_owned(),
                None,
                tendril_core::WIRE_VERSION,
                HANDSHAKE,
            )
            .await
            {
                Ok(done) => match done.outcome {
                    PairOutcome::Rejected { error } => Err(error),
                    _ => Ok(()),
                },
                Err(e) => Err(e.code().to_owned()),
            }
        };
        let _ = stream.close().await;
        res
    }
}

fn wrong(good: &str) -> String {
    if good == "TND-AAAA-AAAA-AAAA" {
        "TND-BBBB-BBBB-BBBB".to_owned()
    } else {
        "TND-AAAA-AAAA-AAAA".to_owned()
    }
}

async fn finished(accept: JoinHandle<Accepted>) -> Accepted {
    accept.await.expect("accept task")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_used_wrong_and_burned_codes_get_one_reply() {
    for wire in [1, 2] {
        let reply = if wire == 1 {
            "unauthorized"
        } else {
            "pairing_auth_failed"
        };
        let host = Host::start().await;

        // Expired: issued long enough ago to be past its lifetime.
        let expired = host.code(PairingCodeKind::Remote3Group, now() - 10_000);
        let mut serve = Serve::wire(wire);
        serve.wait = Duration::from_secs(2);
        let accept = host.accept(serve, None);
        assert_eq!(host.pair(&expired, wire).await, Err(reply.to_owned()));
        // Natural expiry is not a burn: the call keeps waiting until its time is used up.
        assert!(matches!(finished(accept).await, Ok(PairAccepted::TimedOut)));

        // Wrong, then used.
        let code = host.code(PairingCodeKind::Remote3Group, now());
        let accept = host.accept(Serve::wire(wire), None);
        assert_eq!(host.pair(&wrong(&code), wire).await, Err(reply.to_owned()));
        assert_eq!(host.pair(&code, wire).await, Ok(()));
        assert!(matches!(finished(accept).await, Ok(PairAccepted::Done(_))));
        let accept = host.accept(serve, None);
        assert_eq!(host.pair(&code, wire).await, Err(reply.to_owned()));
        assert!(matches!(finished(accept).await, Ok(PairAccepted::TimedOut)));
    }

    // Burned by guesses (only Wire v1 guesses charge a code).
    let host = Host::start().await;
    let code = host.code(PairingCodeKind::Remote3Group, now());
    let accept = host.accept(Serve::wire(1), None);
    for _ in 0..5 {
        assert_eq!(
            host.pair(&wrong(&code), 1).await,
            Err("unauthorized".to_owned())
        );
    }
    let err = finished(accept).await.expect_err("burned");
    assert_eq!(err.code(), "pairing_code_burned");
    let mut serve = Serve::wire(1);
    serve.wait = Duration::from_secs(2);
    let accept = host.accept(serve, None);
    assert_eq!(host.pair(&code, 1).await, Err("unauthorized".to_owned()));
    // The codes were burned before this call, so it waits instead of failing at once.
    assert!(matches!(finished(accept).await, Ok(PairAccepted::TimedOut)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn burned_codes_do_not_end_a_call_that_takes_enrollments() {
    let host = Host::start().await;
    let code = host.code(PairingCodeKind::Remote3Group, now());
    let mut serve = Serve::wire(1);
    serve.enrollment = true;
    serve.wait = Duration::from_secs(3);
    let accept = host.accept(serve, None);
    for _ in 0..5 {
        assert!(host.pair(&wrong(&code), 1).await.is_err());
    }
    assert!(matches!(finished(accept).await, Ok(PairAccepted::TimedOut)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_refused_for_its_path_is_not_reported_as_burned() {
    let host = Host::start().await;
    let code = host.code(PairingCodeKind::Lan2Group, now());
    let mut serve = Serve::wire(1);
    serve.path = PairingPathKind::Remote;
    serve.wait = Duration::from_secs(2);
    let accept = host.accept(serve, None);
    assert_eq!(host.pair(&code, 1).await, Err("path_disallowed".to_owned()));
    assert!(matches!(finished(accept).await, Ok(PairAccepted::TimedOut)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_attempt_keeps_the_handshake_timeout() {
    let host = Host::start().await;
    let code = host.code(PairingCodeKind::Remote3Group, now());
    let mut serve = Serve::wire(1);
    serve.first_handshake = SHORT_HANDSHAKE;
    let accept = host.accept(serve, None);
    // Says nothing: the attempt ends at its handshake timeout, not at the end of the call.
    let silent = DirectDialer::new().dial(&host.addr).await.expect("dial");
    let started = Instant::now();
    assert_eq!(host.pair(&code, 1).await, Ok(()));
    assert!(started.elapsed() >= SHORT_HANDSHAKE / 2);
    assert!(matches!(finished(accept).await, Ok(PairAccepted::Done(_))));
    drop(silent);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_attempt_whose_close_stalls_does_not_hold_the_call() {
    for wire in [1, 2] {
        let host = Host::start().await;
        let code = host.code(PairingCodeKind::Remote3Group, now());
        let mut serve = Serve::wire(wire);
        serve.close_stalls = true;
        serve.first_handshake = SHORT_HANDSHAKE;
        let accept = host.accept(serve, None);
        let silent = DirectDialer::new().dial(&host.addr).await.expect("dial");
        let next = tokio::time::timeout(Duration::from_secs(20), host.pair(&code, wire)).await;
        assert_eq!(next, Ok(Ok(())), "wire {wire}");
        assert!(matches!(finished(accept).await, Ok(PairAccepted::Done(_))));
        drop(silent);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rate_limit_holds_across_attempts() {
    let host = Host::start().await;
    let code = host.code(PairingCodeKind::Remote3Group, now());
    let limiter = PreAuthRateLimiter::new(PreAuthConfig {
        ip_burst: 1,
        ip_refill_per_sec: 0,
        ..PreAuthConfig::default()
    });
    let mut serve = Serve::wire(1);
    serve.wait = Duration::from_secs(3);
    let accept = host.accept(serve, Some(limiter));
    assert_eq!(
        host.pair(&wrong(&code), 1).await,
        Err("unauthorized".to_owned())
    );
    // The bucket is empty: the right code is refused before any claim is read.
    assert!(host.pair(&code, 1).await.is_err());
    assert!(matches!(finished(accept).await, Ok(PairAccepted::TimedOut)));
}

/// A client that resets or stalls right after its claim: the code or token is spent and the
/// roster records the peer, so the call still returns the pairing.
async fn pairs_without_a_reply(serve: Serve, token: bool) {
    let host = Host::start().await;
    let code = host.code(PairingCodeKind::Remote3Group, now());
    let mut serve = serve;
    serve.wait = Duration::from_secs(6);
    let accept = host.accept(serve, None);
    let peer = if token {
        host.enroll().await
    } else {
        assert!(host.pair(&code, serve.wire).await.is_err());
        None
    };
    let done = tokio::time::timeout(Duration::from_secs(20), finished(accept))
        .await
        .expect("the accept call ends");
    let paired = match done {
        Ok(PairAccepted::Done(paired)) => paired,
        other => panic!("wire {}: {other:?}", serve.wire),
    };
    if let Some(peer) = peer {
        assert_eq!(paired.peer, peer);
    }
    let roster = host.roster.lock().expect("roster");
    let entry = roster.get(&paired.peer).expect("recorded");
    assert_eq!(paired.sas, entry.last_pairing_sas);
    assert_eq!(paired.sas.is_none(), token);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_stops_reading_after_its_claim_delays_no_other_pairing() {
    let host = Host::start().await;
    let codes = [0; 2].map(|_| host.code(PairingCodeKind::Remote3Group, now()));
    let mut serve = Serve::wire(1);
    serve.reply = Reply::Stalled;
    let stalled = host.accept(serve, None);
    let waiting = async {
        // The claim is stored; its reply is being written and nobody reads it.
        while host.roster.lock().expect("roster").entries().count() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let accept = host.accept(Serve::wire(1), None);
        let started = Instant::now();
        assert_eq!(host.pair(&codes[1], 1).await, Ok(()));
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(matches!(finished(accept).await, Ok(PairAccepted::Done(_))));
        assert!(!stalled.is_finished());
    };
    tokio::select! {
        _ = host.pair(&codes[0], 1) => panic!("the stalled pairing ended first"),
        () = waiting => {}
    }
    stalled.abort();
}

/// A transport whose close never returns costs neither side a finished pairing.
async fn pairs_over_streams_that_never_close(wire: u8, token: bool) {
    let host = Host::start().await;
    let code = host.code(PairingCodeKind::Remote3Group, now());
    let mut serve = Serve::wire(wire);
    serve.close_stalls = true;
    serve.enrollment = token;
    let accept = host.accept(serve, None);
    let dialed = DirectDialer::new().dial(&host.addr).await.expect("dial");
    let mut stream = NeverCloses(dialed);
    let initiator = async {
        let identity = EndpointIdentity::generate().expect("identity");
        let (name, kind) = ("client".to_owned(), "desktop".to_owned());
        let limit = Duration::from_secs(5);
        if token {
            host.enroll_over(&mut stream).await.1.map(|_| ())
        } else if wire == 2 {
            drive_v2_pake_pair_initiator_with_timeout(
                &mut stream,
                &identity,
                name,
                kind,
                code.clone(),
                None,
                limit,
            )
            .await
            .map(|_| ())
        } else {
            drive_pair_initiator_with_floor(
                &mut stream,
                &identity,
                name,
                kind,
                code.clone(),
                None,
                tendril_core::WIRE_VERSION,
                limit,
            )
            .await
            .map(|_| ())
        }
    };
    let paired = tokio::time::timeout(Duration::from_secs(20), initiator)
        .await
        .expect("the initiator returns");
    assert!(paired.is_ok(), "{paired:?}");
    let done = tokio::time::timeout(Duration::from_secs(20), finished(accept))
        .await
        .expect("the accept call ends");
    assert!(matches!(done, Ok(PairAccepted::Done(_))), "{done:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_close_does_not_lose_a_v1_pairing() {
    pairs_over_streams_that_never_close(1, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_close_does_not_lose_an_enrollment() {
    pairs_over_streams_that_never_close(1, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_close_does_not_lose_a_v2_pairing() {
    pairs_over_streams_that_never_close(2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_save_leaves_the_peer_out_of_memory() {
    let host = Host::start().await;
    let code = host.code(PairingCodeKind::Remote3Group, now());
    let dir = tempfile::tempdir().expect("dir");
    let store = StateStore::open_or_create(dir.path()).expect("store");
    // A directory where the roster file goes: the write fails, the lock does not.
    std::fs::create_dir(store.roster_path()).expect("block the roster file");
    let responder = async {
        let mut stream = host.listener.lock().await.accept().await.expect("accept");
        drive_pair_responder_with_policy_and_store(
            stream.as_mut(),
            &host.identity,
            &host.manager,
            &host.roster,
            Some(&store),
            PairingPathKind::Remote,
            now(),
            EnrollmentPolicy::default(),
            None,
            None,
            HANDSHAKE,
        )
        .await
    };
    let (saved, client) = tokio::join!(responder, host.pair(&code, 1));
    assert!(saved.is_err(), "{saved:?}");
    assert!(client.is_err(), "{client:?}");
    assert_eq!(host.roster.lock().expect("roster").entries().count(), 0);
    // The claim was accepted, so the code is spent all the same.
    let live = host.manager.lock().expect("manager").live_code_count(now());
    assert_eq!(live, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_after_the_claim_does_not_lose_the_pairing() {
    for wire in [1, 2] {
        let mut serve = Serve::wire(wire);
        serve.reply = Reply::Reset;
        pairs_without_a_reply(serve, false).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_after_the_claim_does_not_lose_an_enrollment() {
    let mut serve = Serve::wire(1);
    serve.reply = Reply::Reset;
    serve.enrollment = true;
    pairs_without_a_reply(serve, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_reply_does_not_lose_the_pairing() {
    for wire in [2, 1] {
        let mut serve = Serve::wire(wire);
        serve.reply = Reply::Stalled;
        serve.first_handshake = Duration::from_secs(5);
        pairs_without_a_reply(serve, false).await;
    }
}
