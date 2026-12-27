//! State that a split session shares with the tasks it starts.

use std::collections::VecDeque;
use std::sync::atomic::AtomicU64;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tendril_core::error::CoreError;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};

use crate::driver::{SessionEvent, limit_ms};
use crate::provider::PathWriter;

/// Everything of a split session except its read half. `C` is the Wire v1 machine or the
/// Wire v2 transport core.
pub(crate) struct Shared<C> {
    pub(crate) core: Mutex<C>,
    pub(crate) writer: AsyncMutex<Box<dyn PathWriter>>,
    pub(crate) pending_events: Mutex<VecDeque<SessionEvent>>,
    pub(crate) event_notify: Notify,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) write_limit_ms: AtomicU64,
    /// The failed peer or grant check of a tick.
    pub(crate) unauthorized: OnceLock<CoreError>,
    pub(crate) started_at: Instant,
}

impl<C> Shared<C> {
    pub(crate) fn new(
        core: C,
        writer: Box<dyn PathWriter>,
        pending_events: VecDeque<SessionEvent>,
        shut_down: bool,
        write_limit: Duration,
        started_at: Instant,
    ) -> Self {
        Self {
            core: Mutex::new(core),
            writer: AsyncMutex::new(writer),
            pending_events: Mutex::new(pending_events),
            event_notify: Notify::new(),
            shutdown_tx: watch::Sender::new(shut_down),
            write_limit_ms: AtomicU64::new(limit_ms(write_limit)),
            unauthorized: OnceLock::new(),
            started_at,
        }
    }
}
