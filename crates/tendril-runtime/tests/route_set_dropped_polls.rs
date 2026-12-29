//! A client that polls with a 1 ms limit while a route set from its host is being stored.

mod common;

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use common::links::{Wire, identities, now, rosters};
use tendril_core::pairing::RoutePolicy;
use tendril_core::roster::{Roster, V2PeerSecrets};
use tendril_core::routes::RouteSet;
use tendril_runtime::providers::hints::{HintDialerConfig, HintDialers};
use tendril_runtime::{
    ConcurrentSession, ConcurrentV2Session, ConnectOpts, DirectListener, PathListener,
    RosterAccess, RouteSetSink, RuntimeError, SessionDriver, SessionEvent, StateStore,
    V2ResponderState, V2SessionDriver,
};
use tokio::time::timeout;

const TICK: Duration = Duration::from_millis(1);
/// Above what a loaded host needs, a slow disk sync included.
const WAIT: Duration = Duration::from_secs(60);

enum Session {
    V1(Arc<ConcurrentSession>),
    V2(Arc<ConcurrentV2Session>),
}

impl Session {
    async fn send(&self, payload: &[u8]) {
        match self {
            Self::V1(s) => s.send_data(payload).await,
            Self::V2(s) => s.send_data(payload).await,
        }
        .unwrap();
    }

    async fn send_route_set(&self, set: &RouteSet) {
        match self {
            Self::V1(s) => s.send_route_set(&set.encode()).await,
            Self::V2(s) => s.send_route_set(&set.encode()).await,
        }
        .unwrap();
    }

    async fn next(&self, roster: &Mutex<Roster>) -> Result<Option<SessionEvent>, RuntimeError> {
        match self {
            Self::V1(s) => s.next_event_locked_now(roster).await,
            Self::V2(s) => s.next_event_locked_now(roster).await,
        }
    }
}

struct Peer {
    session: Session,
    roster: Mutex<Roster>,
}

fn route_set(seq: u64) -> RouteSet {
    let routes = vec![format!("direct:192.168.1.{seq}:9100")];
    RouteSet::sign(&identities().0, seq, now(), routes).unwrap()
}

/// A host and a client that keeps the host's route sets in `store`: the client holds route set 1
/// and connects with a policy that takes newer ones.
async fn connect(wire: Wire, store: &Arc<StateStore>) -> (Peer, Peer) {
    let (host_id, cli_id) = identities();
    let secrets = V2PeerSecrets::new([0x81; 32], [0x82; 32]);
    let (mut host_roster, mut cli_roster) =
        rosters(&host_id, &cli_id, (wire == Wire::V2).then_some(&secrets));
    cli_roster
        .apply_route_announcement(host_id.host_id(), &route_set(1), now())
        .unwrap();
    store
        .update_roster(|roster| {
            *roster = cli_roster.clone();
            Ok(())
        })
        .unwrap();
    let access = RosterAccess::from_store(Arc::clone(store)).unwrap();

    let mut listener = DirectListener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let mut opts = ConnectOpts::new(Arc::new(HintDialers::new(HintDialerConfig::default())));
    opts.policy = RoutePolicy::AllSigned;
    opts.operator_endpoint = Some(format!("direct:{}", listener.local_endpoint()));
    let host = tokio::spawn(async move {
        let state = V2ResponderState::new();
        // A foreign loopback connection fails the handshake; wait for the client's.
        loop {
            let stream = listener.accept().await.unwrap();
            let session = match wire {
                Wire::V1 => SessionDriver::accept(stream, &host_id, &mut host_roster, now(), None)
                    .await
                    .map(|d| Session::V1(Arc::new(d.into_concurrent()))),
                Wire::V2 => {
                    V2SessionDriver::accept(stream, &host_id, &mut host_roster, now(), &state, None)
                        .await
                        .map(|d| Session::V2(Arc::new(d.into_concurrent())))
                }
            };
            if let Ok(session) = session {
                return Peer {
                    session,
                    roster: Mutex::new(host_roster),
                };
            }
        }
    });
    let target = identities().0.host_id().to_owned();
    let cli_id = Arc::new(cli_id);
    let session = match wire {
        Wire::V1 => Session::V1(Arc::new(
            SessionDriver::connect_with_policy_and_store(cli_id, &target, &access, opts)
                .await
                .expect("connect")
                .session
                .into_concurrent(),
        )),
        Wire::V2 => Session::V2(Arc::new(
            V2SessionDriver::connect_with_policy_and_store(cli_id, &target, &access, opts)
                .await
                .expect("connect")
                .session
                .into_concurrent(),
        )),
    };
    let client = Peer {
        session,
        roster: Mutex::new(cli_roster),
    };
    (host.await.unwrap(), client)
}

/// Holds the roster file lock of `store` until the returned sender is dropped.
fn lock_store(store: &Arc<StateStore>) -> (mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let (locked, is_locked) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let store = Arc::clone(store);
    let thread = std::thread::spawn(move || {
        store
            .update_roster(|_| {
                locked.send(()).unwrap();
                let _ = released.recv();
                Ok(())
            })
            .unwrap();
    });
    is_locked.recv().unwrap();
    (release, thread)
}

fn stored_seq(store: &StateStore) -> Option<u64> {
    let host = identities().0;
    let roster = store.load_roster().unwrap();
    let meta = roster.get(host.host_id()).unwrap().route_meta;
    meta.map(|meta| meta.seq)
}

#[tokio::test]
async fn dropped_polls_keep_a_route_set_and_what_follows_it() {
    for wire in [Wire::V1, Wire::V2] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(StateStore::open_or_create(dir.path()).unwrap());
        let (host, client) = connect(wire, &store).await;
        assert_eq!(stored_seq(&store), Some(1), "{wire:?}");

        let (release, locked) = lock_store(&store);
        host.session.send_route_set(&route_set(7)).await;
        host.session.send(b"after").await;
        for _ in 0..50 {
            if let Ok(polled) = timeout(TICK, client.session.next(&client.roster)).await {
                panic!("{wire:?}: the poll returned {polled:?} before the set was stored");
            }
        }

        drop(release);
        locked.join().unwrap();
        let read = async {
            loop {
                if let Ok(polled) = timeout(TICK, client.session.next(&client.roster)).await {
                    break polled.unwrap();
                }
            }
        };
        let got = timeout(WAIT, read).await.expect("the data arrives");
        assert_eq!(
            got,
            Some(SessionEvent::AppData(b"after".to_vec())),
            "{wire:?}"
        );
        assert_eq!(stored_seq(&store), Some(7), "{wire:?}");

        host.session.send(b"next").await;
        let next = timeout(WAIT, client.session.next(&client.roster)).await;
        assert_eq!(
            next.expect("the data arrives").unwrap(),
            Some(SessionEvent::AppData(b"next".to_vec())),
            "{wire:?}"
        );
    }
}
