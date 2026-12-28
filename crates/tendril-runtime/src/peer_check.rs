//! When an open session looks its peer up again.
//!
//! A lookup reads every entry of the roster, so a session keeps the [`Roster::revision`] that
//! admitted its peer and looks again only when it meets another one. What it reads is compared at
//! each frame. A send has no roster at hand: it compares one counter of the process, and only for
//! a session that was told which roster to follow.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tendril_core::error::CoreError;
use tendril_core::roster::Roster;

use crate::announce::admission_count;
use crate::driver::{SessionEvent, current_unix_secs};
use crate::session_jobs::{SessionCore, drop_queued_data};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a session remembers of its last peer check.
pub(crate) struct PeerCheck {
    /// The revision that admitted the peer. `0` is an empty roster, which admits nobody.
    admitted_by: AtomicU64,
    /// [`admission_count`] at the last check of a send.
    counted: AtomicU64,
    /// The roster a send looks at. Locked only when `counted` is out of date, after the core and
    /// before the roster.
    followed: Mutex<Option<Arc<Mutex<Roster>>>>,
    /// Why the peer of a message session is not admitted, until a poll has returned it.
    refused: Mutex<Option<CoreError>>,
    /// The peer of a message session was refused, by whichever call found it. Never cleared.
    cut: AtomicBool,
    /// A group secret admitted the peer of this session, not the roster.
    by_group: bool,
}

impl Default for PeerCheck {
    fn default() -> Self {
        Self {
            admitted_by: AtomicU64::new(0),
            counted: AtomicU64::new(u64::MAX),
            followed: Mutex::default(),
            refused: Mutex::default(),
            cut: AtomicBool::new(false),
            by_group: false,
        }
    }
}

impl PeerCheck {
    /// For a session that a group secret may have admitted. The roster need not know such a
    /// peer, so only an entry that is revoked there ends a message session.
    pub(crate) fn admitted_by_group(by_group: bool) -> Self {
        Self {
            by_group,
            ..Self::default()
        }
    }

    /// Checks the peer of `core`, never its grant. When `roster` no longer admits it, the core has
    /// recorded its CLOSE. Call it before a feed and before the core checks its authority: a core
    /// that finds out there ends without a CLOSE.
    pub(crate) fn check<C: SessionCore>(
        &self,
        core: &mut C,
        now_unix: impl FnOnce() -> u64,
        roster: &Roster,
    ) -> Result<(), CoreError> {
        let revision = roster.revision();
        if revision != 0 && self.admitted_by.load(Ordering::Relaxed) == revision {
            return Ok(());
        }
        if core.is_closed() || core.close_is_pending() {
            // The session ends anyway, and nobody was looked up.
            return Ok(());
        }
        let revoked = |core: &C| {
            let active = core.peer().and_then(|peer| peer.check_active(roster));
            matches!(active, Err(CoreError::PeerRevoked(_)))
        };
        if self.by_group && !core.is_stream() && !revoked(core) {
            self.admitted_by.store(revision, Ordering::Relaxed);
            return Ok(());
        }
        if let Err(err) = core.check_admitted(now_unix(), roster) {
            if !core.is_stream() {
                *lock(&self.refused) = Some(err.clone());
                self.cut.store(true, Ordering::Release);
            }
            return Err(err);
        }
        self.admitted_by.store(revision, Ordering::Relaxed);
        Ok(())
    }

    /// [`Self::check`] of a message session right before it seals a frame. It locks the roster
    /// only after a change in this process, and never without [`Self::follow`].
    pub(crate) fn check_send<C: SessionCore>(&self, core: &mut C) -> Result<(), CoreError> {
        // Read before the roster, so a change after it is met by the next send.
        let count = admission_count();
        if self.counted.load(Ordering::Relaxed) == count || core.is_stream() {
            return Ok(());
        }
        // Held until the count is stored, so a `follow` in between is not lost.
        let followed = lock(&self.followed);
        if let Some(roster) = followed.as_ref() {
            self.check(core, current_unix_secs, &lock(roster))?;
        }
        self.counted.store(count, Ordering::Relaxed);
        Ok(())
    }

    /// Drops the data that still waits for a poll once the peer was refused. Every poll calls it
    /// before it takes an event, as a send or a tick can have found the refusal.
    pub(crate) fn withhold(&self, events: &mut VecDeque<SessionEvent>) {
        if self.cut.load(Ordering::Acquire) {
            drop_queued_data(events);
        }
    }

    /// Names the roster for sends. The last call wins, and the next send looks at it.
    pub(crate) fn follow(&self, roster: &Arc<Mutex<Roster>>) {
        let mut followed = lock(&self.followed);
        *followed = Some(Arc::clone(roster));
        self.counted.store(u64::MAX, Ordering::Relaxed);
    }

    /// Why the session ended, once, when it was a failed peer check.
    pub(crate) fn take_refused(&self) -> Option<CoreError> {
        lock(&self.refused).take()
    }
}
