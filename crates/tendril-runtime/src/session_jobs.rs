//! What a split session shares with the short tasks that work for it.
//!
//! Locks are taken in the order `reader` -> `writer` -> `core` -> `roster` -> `pending_events`,
//! and only `reader` and `writer` are held across an `.await`. A frame is sealed only by code
//! that holds `writer`, and is written before that lock is released.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use tendril_core::error::CoreError;
use tendril_core::roster::Roster;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::time::{Instant as TokioInstant, timeout};

use crate::driver::{SessionEvent, limit_ms, write_failed_event, write_protocol_chunks};
use crate::error::RuntimeError;
use crate::provider::{DEFAULT_WRITE_TIMEOUT, PathWriter};

type Writer = Box<dyn PathWriter>;

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sealed records in nonce order and the events they cause. Either every record reaches the
/// writer in this order, or the transport is given up.
#[derive(Default)]
pub(crate) struct Batch {
    pub(crate) records: Vec<Vec<u8>>,
    pub(crate) events: Vec<SessionEvent>,
}

/// The protocol state of one established session: the Wire v1 machine or the Wire v2 core.
/// It is the only gate before sealing; once closed, every seal fails.
pub(crate) trait SessionCore: Send + 'static {
    fn is_closed(&self) -> bool;
    /// Closes without sealing a CLOSE.
    fn mark_closed(&mut self);
    fn owes_pong(&self) -> bool;
    fn seal_pong(&mut self, now_ms: u64) -> Result<Batch, CoreError>;
    fn seal_close(&mut self, code: u16, reason: &str, now_ms: u64) -> Result<Batch, CoreError>;
    /// Checks the peer and the grant without sealing anything; a failure closes the core.
    fn check_authority(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<(), CoreError>;
    /// Seals a REKEY when one is due.
    fn seal_due_rekey(
        &mut self,
        now_unix: u64,
        now_ms: u64,
        roster: &Roster,
    ) -> Result<Batch, CoreError>;
    /// Wraps a core error the way this session's role reports it.
    fn runtime_error(&self, err: CoreError) -> RuntimeError;
}

/// Everything of a split session except its read half.
pub(crate) struct Shared<C> {
    pub(crate) core: Mutex<C>,
    writer: Arc<AsyncMutex<Writer>>,
    pub(crate) pending_events: Mutex<VecDeque<SessionEvent>>,
    pub(crate) event_notify: Notify,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    write_limit_ms: AtomicU64,
    /// Set by the write that broke the frame stream or the nonce sequence: until when the peer's
    /// last frames are still read.
    pub(crate) drain_until: OnceLock<TokioInstant>,
    /// Whether the one PONG task runs.
    pong_busy: Mutex<bool>,
    /// The failed peer or grant check of a tick.
    unauthorized: OnceLock<CoreError>,
    started_at: Instant,
    #[cfg(test)]
    clock_ahead_ms: AtomicU64,
}

/// What [`Shared::new`] takes over from a session that is split.
pub(crate) struct SplitFrom<C> {
    pub(crate) core: C,
    pub(crate) writer: Writer,
    pub(crate) pending_events: VecDeque<SessionEvent>,
    pub(crate) write_limit: Duration,
    /// Set when a write was lost before the split.
    pub(crate) drain_until: Option<TokioInstant>,
    pub(crate) started_at: Instant,
}

impl<C: SessionCore> Shared<C> {
    pub(crate) fn new(from: SplitFrom<C>) -> Self {
        let shut_down = from.core.is_closed();
        Self {
            core: Mutex::new(from.core),
            writer: Arc::new(AsyncMutex::new(from.writer)),
            pending_events: Mutex::new(from.pending_events),
            event_notify: Notify::new(),
            shutdown_tx: watch::Sender::new(shut_down),
            write_limit_ms: AtomicU64::new(limit_ms(from.write_limit)),
            drain_until: from.drain_until.map_or_else(OnceLock::new, OnceLock::from),
            pong_busy: Mutex::new(false),
            unauthorized: OnceLock::new(),
            started_at: from.started_at,
            #[cfg(test)]
            clock_ahead_ms: AtomicU64::new(0),
        }
    }

    pub(crate) fn write_limit(&self) -> Duration {
        Duration::from_millis(self.write_limit_ms.load(Ordering::Acquire))
    }

    pub(crate) fn set_write_limit(&self, limit: Duration) {
        self.write_limit_ms
            .store(limit_ms(limit), Ordering::Release);
    }

    pub(crate) fn elapsed_ms(&self) -> u64 {
        let now_ms = limit_ms(self.started_at.elapsed());
        #[cfg(test)]
        let now_ms = now_ms + self.clock_ahead_ms.load(Ordering::Acquire);
        now_ms
    }

    pub(crate) fn shutdown(&self) {
        self.shutdown_tx.send_replace(true);
        self.event_notify.notify_waiters();
    }

    /// Whether a write failed or was dropped part way.
    pub(crate) fn is_lost(&self) -> bool {
        self.drain_until.get().is_some()
    }

    pub(crate) fn push_events(&self, events: Vec<SessionEvent>) {
        if events.is_empty() {
            return;
        }
        lock(&self.pending_events).extend(events);
        self.event_notify.notify_waiters();
    }

    pub(crate) fn wrap(&self, core: &C, err: CoreError) -> RuntimeError {
        if self.is_lost() {
            RuntimeError::Closed
        } else {
            core.runtime_error(err)
        }
    }

    /// Nothing may be sealed after a lost write or a stop. Call it under the writer lock.
    fn check_writable(&self) -> Result<(), RuntimeError> {
        if self.is_lost() || *self.shutdown_tx.borrow() {
            return Err(RuntimeError::Closed);
        }
        Ok(())
    }

    /// Seals and writes one batch under the writer lock. `authority` runs in between; its error
    /// leaves the session untouched.
    pub(crate) async fn write(
        self: &Arc<Self>,
        authority: impl FnOnce() -> Result<(), RuntimeError>,
        seal: impl FnOnce(&mut C, u64) -> Result<Batch, CoreError>,
    ) -> Result<(), RuntimeError> {
        let mut writer = self.writer.lock().await;
        self.check_writable()?;
        authority()?;
        let batch = {
            let mut core = lock(&self.core);
            seal(&mut core, self.elapsed_ms()).map_err(|err| self.wrap(&core, err))?
        };
        let lost = LostWrite::armed(self);
        self.write_batch(&mut writer, batch, lost, false).await
    }

    /// A CLOSE keeps the short limit and is what `shutdown` follows, so nothing aborts it.
    async fn write_batch(
        &self,
        writer: &mut Writer,
        batch: Batch,
        mut lost: LostWrite<C>,
        closing: bool,
    ) -> Result<(), RuntimeError> {
        for record in &batch.records {
            let res = if closing {
                write_record(writer, record, DEFAULT_WRITE_TIMEOUT, None).await
            } else {
                let mut stop = self.shutdown_tx.subscribe();
                write_record(writer, record, self.write_limit(), Some(&mut stop)).await
            };
            if res.is_err() {
                drop(lost);
                close_writer(writer.as_mut()).await;
                return res;
            }
        }
        lost.armed = false;
        self.push_events(batch.events);
        Ok(())
    }

    /// Starts the PONG task unless it runs. Call it after the core has queued the cookie and is
    /// unlocked: the task looks at the queue under `pong_busy` before it ends, so no cookie is
    /// left behind.
    pub(crate) fn start_pongs(self: &Arc<Self>) {
        {
            let mut busy = lock(&self.pong_busy);
            if *busy {
                return;
            }
            *busy = true;
        }
        let task = PongTask {
            shared: Arc::clone(self),
            busy: true,
        };
        tokio::spawn(task.run());
    }

    /// Sends a CLOSE and ends the transport. After `shutdown` only a `farewell` is still sent.
    pub(crate) async fn send_close(
        self: &Arc<Self>,
        code: u16,
        reason: &str,
        farewell: bool,
    ) -> Result<(), RuntimeError> {
        let mut writer = self.lock_writer_to_close().await;
        let shut = !farewell && *self.shutdown_tx.borrow();
        if shut || self.is_lost() {
            close_writer(writer.as_mut()).await;
            self.event_notify.notify_waiters();
            return Err(RuntimeError::Closed);
        }
        let (sealed, closed) = {
            let mut core = lock(&self.core);
            let sealed = core
                .seal_close(code, reason, self.elapsed_ms())
                .map_err(|err| self.wrap(&core, err));
            (sealed, core.is_closed())
        };
        let res = match sealed {
            Ok(batch) => {
                let lost = LostWrite::armed(self);
                self.write_batch(&mut writer, batch, lost, true).await
            }
            Err(err) => Err(err),
        };
        if closed {
            close_writer(writer.as_mut()).await;
            self.event_notify.notify_waiters();
        }
        res
    }

    /// Takes the writer lock to end the session. A write that holds it past one short limit is
    /// aborted.
    async fn lock_writer_to_close(&self) -> tokio::sync::MutexGuard<'_, Writer> {
        if let Ok(writer) = timeout(DEFAULT_WRITE_TIMEOUT, self.writer.lock()).await {
            return writer;
        }
        self.shutdown();
        self.writer.lock().await
    }

    /// Closes the transport without a CLOSE.
    pub(crate) async fn close_transport(&self) {
        let mut writer = self.lock_writer_to_close().await;
        close_writer(writer.as_mut()).await;
        drop(writer);
        self.event_notify.notify_waiters();
    }

    /// Ends the read side after a lost write: reports the `write failed` close unless a CLOSE of
    /// either side has already ended the session.
    pub(crate) fn finish_lost_write(&self) {
        {
            let mut core = lock(&self.core);
            if !core.is_closed() {
                core.mark_closed();
                lock(&self.pending_events).push_back(write_failed_event());
            }
        }
        self.event_notify.notify_waiters();
    }

    /// Checks the peer and the grant, and writes a due REKEY in a task of its own. Never waits
    /// for a write: a busy writer skips the REKEY, and the next frame sealed under that lock
    /// carries it.
    pub(crate) async fn tick(
        self: &Arc<Self>,
        now_unix: u64,
        roster: RosterView<'_>,
    ) -> Result<(), RuntimeError> {
        let writer = Arc::clone(&self.writer)
            .try_lock_owned()
            .ok()
            .filter(|_| self.check_writable().is_ok());
        let busy = writer.is_none();
        let checked = {
            let mut core = lock(&self.core);
            let now_ms = self.elapsed_ms();
            roster.with(|roster| {
                core.check_authority(now_unix, now_ms, roster)?;
                writer
                    .map(|writer| {
                        core.seal_due_rekey(now_unix, now_ms, roster)
                            .map(|batch| (writer, batch))
                    })
                    .transpose()
            })
        };
        match checked {
            Ok(Some((mut writer, batch))) if !batch.records.is_empty() => {
                let shared = Arc::clone(self);
                let lost = LostWrite::armed(self);
                tokio::spawn(async move {
                    if let Err(err) = shared.write_batch(&mut writer, batch, lost, false).await {
                        tracing::debug!(error = %err, "rekey not written");
                    }
                });
                Ok(())
            }
            Ok(_) if busy => self.abort_if_closed(),
            Ok(_) => Ok(()),
            Err(err) => {
                let _ = self.unauthorized.set(err.clone());
                self.end_transport().await;
                Err(err.into())
            }
        }
    }

    /// Ends the transport of a session that failed a check. A write that keeps the writer past
    /// one short limit is aborted, also when the caller drops this future.
    pub(crate) async fn end_transport(self: &Arc<Self>) {
        let mut abort = ShutdownOnDrop {
            shared: self,
            armed: true,
        };
        self.event_notify.notify_waiters();
        self.close_transport().await;
        abort.armed = false;
    }

    /// Aborts the write that keeps a closed session's writer busy.
    fn abort_if_closed(&self) -> Result<(), RuntimeError> {
        if !lock(&self.core).is_closed() {
            return Ok(());
        }
        self.shutdown();
        Err(self
            .unauthorized
            .get()
            .map_or(RuntimeError::Closed, |err| err.clone().into()))
    }
}

/// A roster for [`Shared::tick`], locked only for the check.
pub(crate) enum RosterView<'a> {
    Direct(&'a Roster),
    Locked(&'a Mutex<Roster>),
}

impl RosterView<'_> {
    fn with<R>(self, check: impl FnOnce(&Roster) -> R) -> R {
        match self {
            Self::Direct(roster) => check(roster),
            Self::Locked(roster) => check(&lock(roster)),
        }
    }
}

/// The only sender of PONGs. It answers one cookie per writer lock, so it alternates with
/// waiting senders.
struct PongTask<C: SessionCore> {
    shared: Arc<Shared<C>>,
    busy: bool,
}

impl<C: SessionCore> PongTask<C> {
    async fn run(mut self) {
        while !self.is_done() {
            let sent = self
                .shared
                .write(|| Ok(()), |core, now_ms| core.seal_pong(now_ms))
                .await;
            if let Err(err) = sent {
                tracing::debug!(error = %err, "PONG not sent");
                return;
            }
        }
    }

    fn is_done(&mut self) -> bool {
        let mut busy = lock(&self.shared.pong_busy);
        if lock(&self.shared.core).owes_pong() {
            return false;
        }
        *busy = false;
        self.busy = false;
        true
    }
}

impl<C: SessionCore> Drop for PongTask<C> {
    fn drop(&mut self) {
        if self.busy {
            *lock(&self.shared.pong_busy) = false;
        }
    }
}

/// Held while sealed records are written. Dropped while armed (the write failed, its future was
/// dropped or it panicked) it ends the write side: the frame stream or the nonce sequence is
/// broken, so nothing more may be written. The peer's last frames are read for one short limit.
struct LostWrite<C: SessionCore> {
    shared: Arc<Shared<C>>,
    armed: bool,
}

impl<C: SessionCore> LostWrite<C> {
    fn armed(shared: &Arc<Shared<C>>) -> Self {
        Self {
            shared: Arc::clone(shared),
            armed: true,
        }
    }
}

impl<C: SessionCore> Drop for LostWrite<C> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let _ = self
            .shared
            .drain_until
            .set(TokioInstant::now() + DEFAULT_WRITE_TIMEOUT);
        self.shared.event_notify.notify_waiters();
    }
}

/// Shuts a session down when dropped while armed, so that a caller who drops its future cannot
/// leave a blocked write to an unauthorized peer running.
struct ShutdownOnDrop<'a, C: SessionCore> {
    shared: &'a Shared<C>,
    armed: bool,
}

impl<C: SessionCore> Drop for ShutdownOnDrop<'_, C> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.shutdown();
        }
    }
}

/// Writes one sealed record within `limit`. `stop` ends a blocked write at once.
async fn write_record(
    writer: &mut Writer,
    bytes: &[u8],
    limit: Duration,
    stop: Option<&mut watch::Receiver<bool>>,
) -> Result<(), RuntimeError> {
    if stop.as_ref().is_some_and(|stop| *stop.borrow()) {
        return Err(RuntimeError::Closed);
    }
    let aborted = async {
        match stop {
            Some(stop) => {
                let _ = stop.wait_for(|stop| *stop).await;
            }
            None => std::future::pending().await,
        }
    };
    writer.set_write_timeout(limit);
    tokio::select! {
        biased;
        res = timeout(limit, write_protocol_chunks(writer.as_mut(), bytes)) => {
            res.unwrap_or(Err(RuntimeError::Timeout("session write timed out")))
        }
        () = aborted => Err(RuntimeError::Closed),
    }
}

/// Closes a session writer without waiting out its write limit.
async fn close_writer(writer: &mut dyn PathWriter) {
    let _ = timeout(DEFAULT_WRITE_TIMEOUT, writer.close()).await;
}

#[cfg(test)]
mod tests;
