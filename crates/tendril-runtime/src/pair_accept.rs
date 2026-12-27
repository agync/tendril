//! One accept call for pairing that outlives bad attempts (`spec/pairing-v1.md` Section 5).
//!
//! Each attempt takes one inbound pairing stream and drives the responder over it. An attempt
//! the peer spoiled is logged and the call keeps waiting within its time budget; a local
//! failure ends it. The guess budget, the rate limiter and the handshake timeout belong to the
//! responder drivers and the router, and apply to each attempt unchanged.

use std::future::Future;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tendril_core::error::CoreError;
use tendril_core::pairing::{PairOutcome, PairingManager, pair_reject_code};
use tendril_core::policy::ProviderId;
use tendril_core::v2::V2PairOutcome;
use tokio::time::Instant;

use crate::driver::PairDriveResult;
use crate::error::RuntimeError;
use crate::provider::{PathReader, PathStream, PathWriter};
use crate::rate_limit::HalfOpenGuard;
use crate::router::RoutedInbound;
use crate::v2_driver::V2PairDriveResult;

/// How one pairing accept attempt ended.
#[derive(Debug)]
pub enum PairAttempt<T> {
    Done(T),
    /// No stream arrived in time.
    Idle,
    ListenerClosed,
    /// The peer spoiled the attempt; the value is its stable code.
    PeerFailed(&'static str),
    /// This side failed: its state could not be stored, or it has no randomness or memory.
    Local(RuntimeError),
}

/// A responder result [`PairStream::classify`] can read.
pub trait PairDrive {
    /// The wire reason this responder refused the claim with, if it did.
    fn rejected(&self) -> Option<&str>;
}

impl PairDrive for PairDriveResult {
    fn rejected(&self) -> Option<&str> {
        match &self.outcome {
            PairOutcome::Rejected { error } => Some(error),
            _ => None,
        }
    }
}

impl PairDrive for V2PairDriveResult {
    fn rejected(&self) -> Option<&str> {
        match &self.outcome {
            V2PairOutcome::Rejected { error } => Some(error),
            _ => None,
        }
    }
}

/// An inbound pairing stream that remembers whether the transport itself failed, which is what
/// tells a peer hanging up from a local I/O error.
pub struct PairStream {
    inner: Box<dyn PathStream>,
    transport_failed: bool,
}

impl PairStream {
    #[must_use]
    pub fn new(inner: Box<dyn PathStream>) -> Self {
        Self {
            inner,
            transport_failed: false,
        }
    }

    /// Sorts the result of the responder driven over this stream.
    #[must_use]
    pub fn classify<T: PairDrive>(&self, result: Result<T, RuntimeError>) -> PairAttempt<T> {
        match result {
            Ok(drive) => match drive.rejected() {
                Some(error) => PairAttempt::PeerFailed(pair_reject_code(error)),
                None => PairAttempt::Done(drive),
            },
            Err(err @ RuntimeError::Storage(_)) => PairAttempt::Local(err),
            // The stream did not fail, so the I/O error is the state store's.
            Err(RuntimeError::Io(err)) if !self.transport_failed => {
                PairAttempt::Local(RuntimeError::Storage(err.to_string()))
            }
            Err(RuntimeError::Core(err @ (CoreError::Rng(_) | CoreError::Argon2(_)))) => {
                PairAttempt::Local(err.into())
            }
            Err(err) => PairAttempt::PeerFailed(err.code()),
        }
    }

    fn note<T>(&mut self, result: Result<T, RuntimeError>) -> Result<T, RuntimeError> {
        self.transport_failed |= result.is_err();
        result
    }
}

#[async_trait]
impl PathStream for PairStream {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.inner.peer_ip()
    }

    fn peer_transport_id(&self) -> Option<String> {
        self.inner.peer_transport_id()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        let sent = self.inner.send_chunk(bytes).await;
        self.note(sent)
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        let got = self.inner.recv_chunk(buf).await;
        self.note(got)
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    async fn shutdown_write(&mut self) -> Result<(), RuntimeError> {
        self.inner.shutdown_write().await
    }

    fn peer_authenticated(&mut self) {
        self.inner.peer_authenticated();
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        self.inner.into_split()
    }
}

/// Turns the result of `InboundRouter::recv_pair` or `recv_v2_pair` into a stream to drive, or
/// the attempt's outcome when none arrived.
pub fn pair_inbound<T>(
    received: Result<Option<RoutedInbound>, ()>,
) -> Result<(PairStream, HalfOpenGuard), PairAttempt<T>> {
    match received {
        Ok(Some((stream, guard))) => Ok((PairStream::new(stream), guard)),
        Ok(None) => Err(PairAttempt::ListenerClosed),
        Err(()) => Err(PairAttempt::Idle),
    }
}

/// How an accept call ended without a failure.
#[derive(Debug)]
pub enum PairAccepted<T> {
    Done(T),
    TimedOut,
    ListenerClosed,
}

/// Whether [`accept_pair_until`] ends a call early once failed guesses burned the last live
/// code.
#[derive(Clone, Copy)]
pub enum BurnExit<'a> {
    /// Never. For Wire v2: its wrong guesses burn no code, and what Wire v1 attempts burn on
    /// the same manager must not end its call.
    Never,
    /// Unless the closure says at that moment that an enrollment token, which needs no code,
    /// is still taken.
    UnlessEnrolling(&'a (dyn Fn() -> bool + Sync)),
}

/// Runs `attempt` with the time left until one succeeds, the listener closes, or `wait` is
/// used up. An attempt begun just before the deadline still has its own handshake timeout to
/// finish.
///
/// Fails with the error of a [`PairAttempt::Local`], or, where `burn_exit` allows it, with
/// [`CoreError::PairingCodeBurned`] once failed guesses burned codes during this call and none
/// is left.
pub async fn accept_pair_until<T, F, Fut>(
    wait: Duration,
    manager: &Mutex<PairingManager>,
    burn_exit: BurnExit<'_>,
    mut attempt: F,
) -> Result<PairAccepted<T>, RuntimeError>
where
    F: FnMut(Duration) -> Fut,
    Fut: Future<Output = PairAttempt<T>>,
{
    let deadline = Instant::now().checked_add(wait);
    let burned_before = lock(manager).codes_burned_by_failures();
    let mut left = wait;
    loop {
        match attempt(left).await {
            PairAttempt::PeerFailed(code) => {
                tracing::warn!(code, "pairing attempt failed");
                if let BurnExit::UnlessEnrolling(enrolling) = burn_exit
                    && !enrolling()
                {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let manager = lock(manager);
                    if manager.codes_burned_by_failures() > burned_before
                        && manager.live_code_count(now) == 0
                    {
                        return Err(CoreError::PairingCodeBurned.into());
                    }
                }
            }
            PairAttempt::Local(err) => return Err(err),
            PairAttempt::Done(done) => return Ok(PairAccepted::Done(done)),
            PairAttempt::Idle => return Ok(PairAccepted::TimedOut),
            PairAttempt::ListenerClosed => return Ok(PairAccepted::ListenerClosed),
        }
        left = deadline.map_or(wait, |d| d.saturating_duration_since(Instant::now()));
        if left.is_zero() {
            return Ok(PairAccepted::TimedOut);
        }
    }
}

fn lock(manager: &Mutex<PairingManager>) -> std::sync::MutexGuard<'_, PairingManager> {
    manager
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::provider::tests::Recording;

    #[test]
    fn a_pair_stream_forwards_peer_authenticated() {
        let told = Arc::new(AtomicBool::new(false));
        PairStream::new(Box::new(Recording(Arc::clone(&told)))).peer_authenticated();
        assert!(told.load(Ordering::SeqCst));
    }
}
