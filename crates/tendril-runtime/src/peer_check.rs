//! When an open session looks its peer up again.
//!
//! A lookup reads every entry of the roster, so a session keeps the [`Roster::revision`] that
//! admitted its peer and looks again only when it meets another one. What it reads is compared at
//! each frame. A send has no roster at hand: it compares one counter of the process, and only for
//! a session that was told which roster to follow.
//!
//! Data that waits is checked when it is handed out ([`PeerCheck::look_at_waiting`]), also in a
//! session that is closed: a peer can send, close and be revoked before the application polls.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tendril_core::error::CoreError;
use tendril_core::roster::Roster;
use tendril_core::session::{SessionCloseCode, StreamClose};
use tendril_core::stream::StreamError;

use crate::announce::admission_count;
use crate::driver::{SessionEvent, current_unix_secs};
use crate::session_jobs::SessionCore;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn is_data(event: &SessionEvent) -> bool {
    matches!(event, SessionEvent::AppData(_))
}

/// What [`PeerCheck::look_at_waiting`] says about data that waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waiting {
    Allowed,
    /// The next [`PeerCheck::withhold`] drops it.
    Refused,
    /// As `Refused`, and this look recorded the CLOSE of an open session.
    Ends,
}

/// Whether the next event is data, which [`PeerCheck::look_at_waiting`] has to allow.
pub(crate) fn data_is_next(events: &VecDeque<SessionEvent>) -> bool {
    events.front().is_some_and(is_data)
}

const NO_EXPIRY: u64 = u64::MAX;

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
    /// The peer closed the session together with its handshake, and what it sent waits for a
    /// poll. Such a session is checked although it is closed.
    left: bool,
    /// Every event from a session that closed with its handshake has been handed out.
    drained: AtomicBool,
    /// Effective Unix-second expiry for bounded share sessions (`NO_EXPIRY` when unbounded).
    expires_at: AtomicU64,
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
            left: false,
            drained: AtomicBool::new(false),
            expires_at: AtomicU64::new(NO_EXPIRY),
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

    /// For a share-link session with an optional effective Unix-second expiry (`ADR-0008`).
    pub(crate) fn for_share(expires_at: Option<u64>) -> Self {
        Self {
            expires_at: AtomicU64::new(expires_at.unwrap_or(NO_EXPIRY)),
            ..Self::default()
        }
    }

    /// Updates the optional Unix-second expiry tracked by this check.
    #[allow(dead_code)]
    pub(crate) fn set_expires_at(&self, expires_at: Option<u64>) {
        self.expires_at
            .store(expires_at.unwrap_or(NO_EXPIRY), Ordering::Release);
    }

    pub(crate) fn is_expired_at(&self, now_unix: u64) -> bool {
        let exp = self.expires_at.load(Ordering::Acquire);
        exp != NO_EXPIRY && now_unix >= exp
    }

    /// Notes that the peer sent messages and its CLOSE together with its handshake.
    pub(crate) const fn left_with_handshake(&mut self) {
        self.left = true;
    }

    pub(crate) const fn has_left_with_handshake(&self) -> bool {
        self.left
    }

    /// Marks that every event from a closed-with-handshake session has been handed out.
    pub(crate) fn mark_drained(&self) {
        self.drained.store(true, Ordering::Release);
    }

    /// Checks the peer of `core`, never its grant. When `roster` no longer admits it, an open
    /// core has recorded its CLOSE. Call it before a feed and before the core checks its
    /// authority: a core that finds out there ends without a CLOSE.
    pub(crate) fn check<C: SessionCore>(
        &self,
        core: &mut C,
        now_unix: impl FnOnce() -> u64,
        roster: &Roster,
    ) -> Result<(), CoreError> {
        let revision = roster.revision();
        let exp = self.expires_at.load(Ordering::Acquire);
        if exp == NO_EXPIRY && revision != 0 && self.admitted_by.load(Ordering::Relaxed) == revision
        {
            return Ok(());
        }
        if core.close_is_pending()
            || (core.is_closed()
                && (!self.left
                    || self.cut.load(Ordering::Acquire)
                    || self.drained.load(Ordering::Acquire)))
        {
            // The session ends anyway, and nobody was looked up.
            return Ok(());
        }
        let now = now_unix();
        let expired = exp != NO_EXPIRY && now >= exp;
        if !expired && revision != 0 && self.admitted_by.load(Ordering::Relaxed) == revision {
            return Ok(());
        }
        if self.by_group && !core.is_stream() && self.refusal(core, roster, now).is_none() {
            self.admitted_by.store(revision, Ordering::Relaxed);
            return Ok(());
        }
        let admitted = if core.is_closed() {
            self.refusal(core, roster, now).map_or(Ok(()), Err)
        } else {
            core.check_admitted(now, roster)
        };
        if let Err(err) = admitted {
            if !core.is_stream() {
                *lock(&self.refused) = Some(err.clone());
                self.cut.store(true, Ordering::Release);
            }
            return Err(err);
        }
        self.admitted_by.store(revision, Ordering::Relaxed);
        Ok(())
    }

    /// Why `roster` no longer admits the peer of a message session. It changes nothing.
    fn refusal<C: SessionCore>(
        &self,
        core: &C,
        roster: &Roster,
        now_unix: u64,
    ) -> Option<CoreError> {
        let active = core
            .peer()
            .and_then(|peer| peer.check_active_at(roster, now_unix));
        active
            .err()
            .filter(|err| !self.by_group || matches!(err, CoreError::PeerRevoked(_)))
    }

    /// Looks the peer up before data of it that waits in a message session is handed out. An open
    /// session is checked as by [`Self::check`]. One that is closed or closing keeps its end, and
    /// the refusal is the reason that a poll returns after it.
    pub(crate) fn look_at_waiting<C: SessionCore>(
        &self,
        core: &mut C,
        now_unix: impl FnOnce() -> u64,
        roster: &Roster,
    ) -> Waiting {
        if self.cut.load(Ordering::Acquire) {
            return Waiting::Refused;
        }
        let revision = roster.revision();
        let exp = self.expires_at.load(Ordering::Acquire);
        if exp == NO_EXPIRY && revision != 0 && self.admitted_by.load(Ordering::Relaxed) == revision
        {
            return Waiting::Allowed;
        }
        let now = now_unix();
        let expired = exp != NO_EXPIRY && now >= exp;
        if !expired && revision != 0 && self.admitted_by.load(Ordering::Relaxed) == revision {
            return Waiting::Allowed;
        }
        if !core.is_closed() && !core.close_is_pending() {
            return match self.check(core, || now, roster) {
                Ok(()) => Waiting::Allowed,
                Err(_) => Waiting::Ends,
            };
        }
        if let Some(err) = self.refusal(core, roster, now) {
            *lock(&self.refused) = Some(err);
            self.cut.store(true, Ordering::Release);
            return Waiting::Refused;
        }
        self.admitted_by.store(revision, Ordering::Relaxed);
        Waiting::Allowed
    }

    /// [`Self::check`] of a message session right before it seals a frame. It locks the roster
    /// only after a change in this process, and never without [`Self::follow`].
    pub(crate) fn check_send<C: SessionCore>(&self, core: &mut C) -> Result<(), CoreError> {
        // Read before the roster, so a change after it is met by the next send.
        let count = admission_count();
        let now = current_unix_secs();
        let expired = self.is_expired_at(now);
        if (!expired && self.counted.load(Ordering::Relaxed) == count) || core.is_stream() {
            return Ok(());
        }
        // Held until the count is stored, so a `follow` in between is not lost.
        let followed = lock(&self.followed);
        if let Some(roster) = followed.as_ref() {
            self.check(core, || now, &lock(roster))?;
        } else if expired {
            if !core.is_closed() && !core.close_is_pending() {
                let empty = Roster::new();
                let close = core.peer().map_or(
                    StreamClose {
                        code: SessionCloseCode::POLICY_VIOLATION,
                        reason: "",
                    },
                    |peer| StreamClose {
                        code: peer.inactive_close_code(&empty, now, core.refusal_mode()),
                        reason: "",
                    },
                );
                core.fail_stream(StreamError::PeerRevoked);
                core.request_close(close);
            }
            let err = CoreError::ShareExpired;
            if !core.is_stream() {
                *lock(&self.refused) = Some(err.clone());
                self.cut.store(true, Ordering::Release);
            }
            return Err(err);
        }
        self.counted.store(count, Ordering::Relaxed);
        Ok(())
    }

    /// Drops the data that still waits for a poll once the peer was refused. Every poll calls it
    /// before it takes an event, as a send or a tick can have found the refusal.
    pub(crate) fn withhold(&self, events: &mut VecDeque<SessionEvent>) {
        if !self.cut.load(Ordering::Acquire) {
            return;
        }
        let waiting = events.len();
        events.retain(|event| !is_data(event));
        let dropped = waiting - events.len();
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "waiting messages dropped: the peer is not admitted"
            );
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
