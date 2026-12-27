//! The grant a client keeps from its host (`spec/grants-v1.md` Section 6.2): which one a connect
//! presents and how a delivered one is stored.
//!
//! A session stores through one short task of its own. The first delivery is written at once and
//! its event waits for the write. After that there is at most one write in
//! [`WRITE_INTERVAL`]; only the latest grant waits, and the end of the session writes it. An
//! event and the end of a session wait at most [`STORE_WAIT`]; the task goes on without them. A
//! write that fails is logged. The session goes on with the new grant, and the next connect
//! presents what was stored before, if anything. Only the next delivery replaces a stored grant:
//! no lost link and no failed check removes it.

use std::time::Duration;

use tendril_core::error::CoreError;
use tendril_core::grants::Grant;
use tendril_core::identity::EndpointIdentity;
use tendril_core::roster::Roster;
use tokio::sync::watch;
use tokio::time::{Instant, timeout, timeout_at};

use crate::announce::RosterAccess;
use crate::driver::{ConnectOpts, SessionEvent, current_unix_secs};
use crate::error::RuntimeError;
use crate::redact::redact_error;

/// The shortest time between two writes of one session.
const WRITE_INTERVAL: Duration = Duration::from_secs(1);

/// The longest an event or the end of a session waits for the store: another process can hold
/// the roster lock, and a disk can stall.
const STORE_WAIT: Duration = Duration::from_secs(2);

/// The grant a client connect offers its host.
#[derive(Clone)]
pub(crate) enum Offer {
    /// The application's own choice, sent as it is.
    Given(Grant),
    /// The one held from this host.
    Held(Grant),
    Nothing,
}

impl Offer {
    pub(crate) fn choose(
        opts: &ConnectOpts,
        roster: &Roster,
        host_id: &str,
        identity: &EndpointIdentity,
    ) -> Self {
        if let Some(grant) = &opts.grant {
            return Self::Given(grant.clone());
        }
        if opts.skip_held_grant {
            return Self::Nothing;
        }
        roster
            .held_grant(host_id, &identity.device_id(), current_unix_secs())
            .map_or(Self::Nothing, Self::Held)
    }

    /// `(given, held)`.
    pub(crate) fn split(self) -> (Option<Grant>, Option<Grant>) {
        match self {
            Self::Given(grant) => (Some(grant), None),
            Self::Held(grant) => (None, Some(grant)),
            Self::Nothing => (None, None),
        }
    }
}

/// Logs a delivered grant that did not verify. Without its text, which can quote the host.
pub(crate) fn warn_ignored(host_id: &str, err: &CoreError) {
    tracing::warn!(
        peer = host_id,
        code = err.code(),
        "ignored a delivered grant that does not verify"
    );
}

/// Where a dialed session keeps the grants its host delivers to this device.
#[derive(Clone)]
struct Keeper {
    access: RosterAccess,
    host_id: String,
    local_device_id: String,
}

impl Keeper {
    fn write(&self, grant: Grant) -> Result<(), RuntimeError> {
        self.access.update_if_changed(|roster| {
            let now = current_unix_secs();
            let changed =
                roster.store_held_grant(&self.host_id, &self.local_device_id, grant, now)?;
            Ok(((), changed))
        })
    }
}

#[derive(Default)]
struct State {
    /// This device, on a dialed session.
    local_device_id: Option<String>,
    keeper: Option<Keeper>,
    pending: Option<Grant>,
    /// The grant received last, unless storing it failed.
    latest: Option<Grant>,
    /// Whether the one writer task runs.
    writing: bool,
    /// Whether it writes right now, so that `latest` can still fail.
    in_write: bool,
    writes: u64,
    /// The write that a queued event waits for, and until when.
    event: Option<(u64, Instant)>,
    /// The session is over: the writer no longer waits between two writes.
    ended: bool,
    /// Until when the end of the session waits. The first wait sets it.
    end_wait: Option<Instant>,
}

/// The held grant of one session. It does nothing until [`Self::keep_in`] names a store, so
/// group links never store a grant. Dropping it ends the session.
///
/// Its lock is a leaf: nothing else is locked, awaited or written while it is held.
pub(crate) struct HeldGrants(watch::Sender<State>);

impl Default for HeldGrants {
    fn default() -> Self {
        Self(watch::Sender::new(State::default()))
    }
}

impl HeldGrants {
    /// For a session `identity` dials.
    pub(crate) fn dialed(identity: &EndpointIdentity) -> Self {
        Self(watch::Sender::new(State {
            local_device_id: Some(identity.device_id()),
            ..State::default()
        }))
    }

    /// Keeps the grants of the host `host_id` in `access` from now on. An accepted session
    /// keeps none.
    pub(crate) fn keep_in(&self, access: RosterAccess, host_id: String) {
        self.0.send_modify(|state| {
            state.keeper = state.local_device_id.clone().map(|local_device_id| Keeper {
                access,
                host_id,
                local_device_id,
            });
        });
    }

    /// Stores the latest grant that `events` report. [`Self::settle`] then waits for it, unless
    /// the write has to wait for the interval.
    pub(crate) fn received(&self, events: &[SessionEvent]) {
        let grant = events.iter().rev().find_map(|event| match event {
            SessionEvent::GrantUpdated(grant) => Some(grant),
            _ => None,
        });
        if let Some(grant) = grant {
            self.store(grant);
        }
    }

    fn store(&self, grant: &Grant) {
        let mut starts = false;
        self.0.send_if_modified(|state| {
            let known = if state.in_write {
                &state.pending
            } else {
                &state.latest
            };
            if state.keeper.is_none() || known.as_ref() == Some(grant) {
                return false;
            }
            state.latest = Some(grant.clone());
            state.pending = Some(grant.clone());
            starts = !std::mem::replace(&mut state.writing, true);
            if starts {
                state.event = Some((state.writes + 1, Instant::now() + STORE_WAIT));
            }
            true
        });
        if starts {
            tokio::spawn(write_all(self.0.clone()));
        }
    }

    /// Call it before each queued event is delivered, with `over` once the session has ended.
    /// Waits for the write of a first delivery or, at the end, for every write. Dropping the wait
    /// loses nothing: the next call goes on with it.
    pub(crate) async fn settle(&self, over: bool) {
        if over {
            return self.flush().await;
        }
        let Some((writes, until)) = self.0.borrow().event else {
            return;
        };
        let mut state = self.0.subscribe();
        let _ = timeout_at(until, state.wait_for(|state| state.writes >= writes)).await;
        self.0.send_if_modified(|state| {
            state.event = None;
            false
        });
    }

    /// The session is over. What waits is written now, in the task.
    pub(crate) fn end(&self) {
        self.0
            .send_if_modified(|state| !std::mem::replace(&mut state.ended, true));
    }

    /// [`Self::end`], and waits for the writes, at most [`STORE_WAIT`] in all calls together.
    /// Dropping the wait loses nothing.
    pub(crate) async fn flush(&self) {
        self.end();
        let mut until = Instant::now() + STORE_WAIT;
        self.0.send_if_modified(|state| {
            until = *state.end_wait.get_or_insert(until);
            false
        });
        let mut state = self.0.subscribe();
        let _ = timeout_at(until, state.wait_for(|state| !state.writing)).await;
    }
}

impl Drop for HeldGrants {
    fn drop(&mut self) {
        self.end();
    }
}

/// The only writer of one session. It ends when nothing waits after an interval.
async fn write_all(state: watch::Sender<State>) {
    loop {
        let mut next = None;
        state.send_modify(|state| {
            next = state.pending.take().zip(state.keeper.clone());
            state.writing = next.is_some();
            state.in_write = state.writing;
        });
        let Some((grant, keeper)) = next else {
            return;
        };
        let host_id = keeper.host_id.clone();
        let written = tokio::task::spawn_blocking(move || keeper.write(grant))
            .await
            .unwrap_or_else(|err| Err(RuntimeError::Storage(err.to_string())));
        if let Err(err) = &written {
            tracing::warn!(peer = %host_id, error = %redact_error(err), "held grant not stored");
        }
        state.send_modify(|state| {
            state.writes += 1;
            state.in_write = false;
            // The same grant delivered again is then tried again.
            if written.is_err() && state.pending.is_none() {
                state.latest = None;
            }
        });
        let mut ended = state.subscribe();
        let _ = timeout(WRITE_INTERVAL, ended.wait_for(|state| state.ended)).await;
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use tendril_core::crypto::{SigningKeypair, StaticKeypair};

    use super::*;
    use crate::store::StateStore;

    /// Only ends a test that hangs.
    const LONG: Duration = Duration::from_secs(60);

    struct Client {
        dir: TempDir,
        host: EndpointIdentity,
        me: EndpointIdentity,
        /// The host's roster, to mint with.
        minter: Roster,
    }

    fn identity(tag: u8) -> EndpointIdentity {
        EndpointIdentity::from_keys(
            StaticKeypair::from_scalar([tag; 32]),
            SigningKeypair::from_seed([tag.wrapping_add(1); 32]),
        )
    }

    impl Client {
        fn new() -> Self {
            let (host, me) = (identity(0x11), identity(0x21));
            let mut minter = Roster::new();
            minter
                .record_pending_pair(
                    *me.static_key().public_bytes(),
                    None,
                    "Me".into(),
                    "cli".into(),
                    "1234".into(),
                )
                .unwrap();
            minter.confirm_peer(&me.device_id(), Some("1234")).unwrap();
            let client = Self {
                dir: tempfile::tempdir().unwrap(),
                host,
                me,
                minter,
            };
            client
                .store()
                .update_roster(|r| {
                    r.insert_pinned_host(
                        client.host.host_id().to_owned(),
                        "Host".into(),
                        *client.host.static_key().public_bytes(),
                        Some(client.host.signing_key().public_key().clone()),
                        0,
                        vec![],
                    )?;
                    Ok(())
                })
                .unwrap();
            client
        }

        fn store(&self) -> StateStore {
            StateStore::open_or_create(self.dir.path()).unwrap()
        }

        fn grant(&mut self, n: u8) -> Grant {
            let now = current_unix_secs();
            let caps = vec!["notes.sync".to_owned()];
            let me = self.me.device_id();
            self.minter
                .mint_grant(&self.host, &me, caps, now, now + 3600, [n; 16])
                .unwrap()
        }

        fn session(&self) -> HeldGrants {
            let held = HeldGrants::dialed(&self.me);
            let access = RosterAccess::from_store(self.store().into()).unwrap();
            held.keep_in(access, self.host.host_id().to_owned());
            held
        }

        fn stored(&self) -> Option<Grant> {
            let roster = self.store().load_roster().unwrap();
            roster.held_grant(
                self.host.host_id(),
                &self.me.device_id(),
                current_unix_secs(),
            )
        }
    }

    /// Hands a delivery to the session and waits as the poll that reports it does.
    async fn receive(held: &HeldGrants, grant: &Grant) {
        held.received(&[SessionEvent::GrantUpdated(grant.clone())]);
        held.settle(false).await;
    }

    fn writes(held: &HeldGrants) -> u64 {
        held.0.borrow().writes
    }

    #[tokio::test]
    async fn many_grants_make_few_writes_and_the_last_one_stays() {
        let mut client = Client::new();
        let held = client.session();
        let grants: Vec<_> = (0..50).map(|n| client.grant(n)).collect();
        receive(&held, &grants[0]).await;
        assert_eq!(client.stored().as_ref(), Some(&grants[0]));
        // The task has no turn before the first real wait below.
        for grant in &grants[1..] {
            held.store(grant);
            assert!(held.0.borrow().event.is_none(), "it waits for the interval");
        }
        held.flush().await;
        assert_eq!(client.stored().as_ref(), Some(&grants[49]));
        assert_eq!(writes(&held), 2);
    }

    #[tokio::test]
    async fn a_waiting_grant_is_written_after_the_interval() {
        let mut client = Client::new();
        let held = client.session();
        let (first, second) = (client.grant(1), client.grant(2));
        receive(&held, &first).await;
        held.store(&second);
        let mut state = held.0.subscribe();
        timeout(LONG, state.wait_for(|state| state.writes == 2))
            .await
            .expect("written while the session is open")
            .unwrap();
        assert_eq!(client.stored(), Some(second.clone()));
        // The same grant again is no work.
        receive(&held, &second).await;
        held.flush().await;
        assert_eq!(writes(&held), 2);
    }

    #[tokio::test]
    async fn dropping_the_session_writes_what_waits() {
        let mut client = Client::new();
        let held = client.session();
        let (first, second) = (client.grant(1), client.grant(2));
        receive(&held, &first).await;
        held.store(&second);
        let mut state = held.0.subscribe();
        drop(held);
        state.wait_for(|state| !state.writing).await.unwrap();
        assert_eq!(client.stored(), Some(second));
    }

    #[tokio::test]
    async fn a_grant_that_was_not_stored_is_tried_again() {
        let mut client = Client::new();
        let grant = client.grant(1);
        let held = client.session();
        let entry = client.store().load_roster().unwrap();
        client
            .store()
            .update_roster(|r| Ok(r.revoke_peer(client.host.host_id())?))
            .unwrap();
        receive(&held, &grant).await;
        assert_eq!(client.stored(), None);
        client.store().save_roster(&entry).unwrap();
        receive(&held, &grant).await;
        held.flush().await;
        assert_eq!(client.stored(), Some(grant));
    }

    /// The first write has begun and fails after the second delivery.
    #[tokio::test]
    async fn a_grant_delivered_again_during_a_failing_write_is_tried_again() {
        let mut client = Client::new();
        let grant = client.grant(1);
        let held = client.session();
        let entry = client.store().load_roster().unwrap();
        client
            .store()
            .update_roster(|r| Ok(r.revoke_peer(client.host.host_id())?))
            .unwrap();
        held.store(&grant);
        while held.0.borrow().pending.is_some() {
            tokio::task::yield_now().await;
        }
        // The writer reports the end of its write only when this task waits.
        assert_eq!(writes(&held), 0);
        held.store(&grant);
        let mut state = held.0.subscribe();
        state.wait_for(|state| state.writes == 1).await.unwrap();
        assert_eq!(client.stored(), None);
        client.store().save_roster(&entry).unwrap();
        held.end();
        timeout(LONG, state.wait_for(|state| !state.writing))
            .await
            .expect("the writer ends")
            .unwrap();
        assert_eq!(client.stored(), Some(grant));
    }

    #[tokio::test]
    async fn an_accepted_session_stores_nothing() {
        let mut client = Client::new();
        let held = HeldGrants::default();
        let access = RosterAccess::from_store(client.store().into()).unwrap();
        held.keep_in(access, client.host.host_id().to_owned());
        receive(&held, &client.grant(1)).await;
        held.flush().await;
        assert_eq!(writes(&held), 0);
        assert_eq!(client.stored(), None);
    }
}
