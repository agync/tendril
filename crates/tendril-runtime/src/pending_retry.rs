//! Retry loop awaiting host confirmation (`pair.confirm`) after `refused_pending`.
//!
//! Wire v2 delivers `4004 peer_pending` synchronously inside `msg2` before `msg3` is sent.
//! Callers run [`await_host_confirmation`] or [`await_host_confirmation_until`] to poll with
//! jittered `[0.75 * base, base]` backoff (`2, 5, 10, 30 s` cap) until the host confirms,
//! refuses permanently, hits a non-retryable error, cancels, or exceeds the deadline.

use std::future::Future;
use std::time::Duration;

use tendril_core::crypto::random_bytes;
use tendril_core::error::CoreError;
use tendril_core::host_confirm_delay_ms;
use tendril_core::{REFUSAL_LIMIT_WINDOW_SECS, RefusalReason};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout_at};

use crate::driver::AttemptError;
use crate::error::RuntimeError;

/// Bounded window during which an uncommitted `HostKeyUnverified` error may represent a
/// rate-limited decoy `msg2` emitted inside the host's refusal limiter window (`10 s + 1 s`).
pub const HOST_CONFIRM_DECOY_WINDOW: Duration = Duration::from_secs(REFUSAL_LIMIT_WINDOW_SECS + 1);

const DEADLINE_ERR: &str = "host confirmation deadline exceeded";

fn has_non_pending_refusal(err: &AttemptError) -> bool {
    let is_non_pending =
        |e: &RuntimeError| matches!(e.refusal(), Some(r) if r != RefusalReason::Pending);
    is_non_pending(&err.error) || err.failures.iter().any(|f| is_non_pending(&f.error))
}

/// Returns `true` when `err` is an uncommitted `HostKeyUnverified` with no non-pending refusal,
/// matching the decoy `msg2` emitted by a rate-limited responder awaiting `pair.confirm`.
#[must_use]
pub fn is_rate_limited_pending_decoy(err: &AttemptError) -> bool {
    !err.committed
        && !has_non_pending_refusal(err)
        && matches!(err.error, RuntimeError::Core(CoreError::HostKeyUnverified))
}

/// Returns `true` when `await_host_confirmation` may retry after `err`.
///
/// Retries only uncommitted attempts without any non-pending refusal (on either the ending error
/// or any candidate failure) whose ending error is `refused_pending` or a wakeable transport miss.
#[must_use]
pub fn should_retry_host_confirmation(err: &AttemptError) -> bool {
    !err.committed
        && !has_non_pending_refusal(err)
        && (err.error.refusal() == Some(RefusalReason::Pending) || err.is_wakeable_miss())
}

/// Runs `connect` repeatedly until it succeeds, fails fatally, or reaches `deadline`.
pub async fn await_host_confirmation<T, F, Fut>(
    deadline: Instant,
    connect: F,
) -> Result<T, AttemptError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, AttemptError>>,
{
    let (_tx, rx) = watch::channel(false);
    await_host_confirmation_until(deadline, rx, connect).await
}

/// Like [`await_host_confirmation`], exiting promptly with [`RuntimeError::Closed`] when
/// `cancel_rx` turns `true` or its sender drops.
pub async fn await_host_confirmation_until<T, F, Fut>(
    deadline: Instant,
    cancel_rx: watch::Receiver<bool>,
    connect: F,
) -> Result<T, AttemptError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, AttemptError>>,
{
    let delay_fn = |attempt: usize| {
        let rand_u32 = u32::from_le_bytes(random_bytes::<4>().unwrap_or([0; 4]));
        Duration::from_millis(host_confirm_delay_ms(attempt, rand_u32))
    };
    await_host_confirmation_with(deadline, cancel_rx, Instant::now, delay_fn, sleep, connect).await
}

pub(crate) async fn await_host_confirmation_with<T, F, Fut, S, SFut>(
    deadline: Instant,
    mut cancel_rx: watch::Receiver<bool>,
    now: impl Fn() -> Instant,
    mut delay_fn: impl FnMut(usize) -> Duration,
    mut sleep_fn: S,
    mut connect: F,
) -> Result<T, AttemptError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, AttemptError>>,
    S: FnMut(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    if *cancel_rx.borrow() {
        return Err(AttemptError::from(RuntimeError::Closed));
    }
    if now() >= deadline {
        return Err(AttemptError::from(RuntimeError::Timeout(DEADLINE_ERR)));
    }

    let loop_start = now();
    let mut last_pending_at: Option<Instant> = None;
    let mut last_err: Option<AttemptError> = None;
    let mut attempt: usize = 0;
    loop {
        if *cancel_rx.borrow() {
            return Err(AttemptError::from(RuntimeError::Closed));
        }
        let outcome = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|v| *v) => {
                return Err(AttemptError::from(RuntimeError::Closed));
            }
            res = timeout_at(deadline, connect()) => res,
        };
        match outcome {
            Ok(Ok(val)) => return Ok(val),
            Ok(Err(err)) => {
                let now_inst = now();
                if !err.committed
                    && !has_non_pending_refusal(&err)
                    && err.error.refusal() == Some(RefusalReason::Pending)
                {
                    last_pending_at = Some(now_inst);
                }
                let decoy_window_open = now_inst
                    .saturating_duration_since(last_pending_at.unwrap_or(loop_start))
                    <= HOST_CONFIRM_DECOY_WINDOW;
                let retryable = should_retry_host_confirmation(&err)
                    || (decoy_window_open && is_rate_limited_pending_decoy(&err));
                if !retryable {
                    return Err(err);
                }
                let delay = delay_fn(attempt);
                let remaining = deadline.saturating_duration_since(now_inst);
                if delay >= remaining {
                    return Err(err);
                }
                last_err = Some(err);
                tokio::select! {
                    biased;
                    _ = cancel_rx.wait_for(|v| *v) => {
                        return Err(AttemptError::from(RuntimeError::Closed));
                    }
                    () = sleep_fn(delay) => {}
                }
                attempt = attempt.saturating_add(1);
            }
            Err(_) => {
                return Err(last_err
                    .unwrap_or_else(|| AttemptError::from(RuntimeError::Timeout(DEADLINE_ERR))));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tendril_core::AdmissionRefusalCode;
    use tendril_core::error::CoreError;
    use tendril_core::policy::ProviderId;

    use super::*;
    use crate::driver::CandidateFailure;
    use crate::error::RelayOffline;

    fn refusal_err(reason: RefusalReason) -> AttemptError {
        AttemptError::from(RuntimeError::Core(CoreError::PeerRefused { reason }))
    }

    #[tokio::test(start_paused = true)]
    async fn retries_pending_three_times_with_expected_backoff_bands_then_succeeds() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_c = Arc::clone(&recorded);
        let calls = Arc::new(Mutex::new(0usize));
        let calls_c = Arc::clone(&calls);
        let (_tx, rx) = watch::channel(false);
        let deadline = Instant::now() + Duration::from_secs(60);

        let res = await_host_confirmation_with(
            deadline,
            rx,
            Instant::now,
            |attempt| Duration::from_millis(host_confirm_delay_ms(attempt, 0)),
            move |d| {
                rec_c.lock().unwrap().push(d);
                sleep(d)
            },
            move || {
                let mut n = calls_c.lock().unwrap();
                *n += 1;
                let cur = *n;
                async move {
                    if cur <= 3 {
                        Err(refusal_err(RefusalReason::Pending))
                    } else {
                        Ok("session-ok")
                    }
                }
            },
        )
        .await;

        assert_eq!(res.unwrap(), "session-ok");
        assert_eq!(*calls.lock().unwrap(), 4);
        assert_eq!(
            *recorded.lock().unwrap(),
            vec![
                Duration::from_millis(1_500),
                Duration::from_millis(3_750),
                Duration::from_millis(7_500),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_caps_at_30s_after_four_attempts() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_c = Arc::clone(&recorded);
        let calls = Arc::new(Mutex::new(0usize));
        let calls_c = Arc::clone(&calls);
        let (_tx, rx) = watch::channel(false);
        let deadline = Instant::now() + Duration::from_secs(200);

        let res = await_host_confirmation_with(
            deadline,
            rx,
            Instant::now,
            |attempt| Duration::from_millis(host_confirm_delay_ms(attempt, u32::MAX)),
            move |d| {
                rec_c.lock().unwrap().push(d);
                sleep(d)
            },
            move || {
                let mut n = calls_c.lock().unwrap();
                *n += 1;
                let cur = *n;
                async move {
                    if cur <= 5 {
                        Err(refusal_err(RefusalReason::Pending))
                    } else {
                        Ok(cur)
                    }
                }
            },
        )
        .await;

        assert_eq!(res.unwrap(), 6);
        let sleeps = recorded.lock().unwrap().clone();
        assert_eq!(sleeps.len(), 5);
        for d in &sleeps[..3] {
            assert!(*d <= Duration::from_secs(10));
        }
        for d in &sleeps[3..] {
            assert!(
                *d >= Duration::from_millis(22_500) && *d <= Duration::from_millis(30_000),
                "unexpected capped delay {d:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stops_after_one_attempt_on_fatal_refusal_security_local_or_committed_errors() {
        let mut candidate_revoked =
            AttemptError::from(RuntimeError::RelayOffline(RelayOffline::PinnedKey));
        candidate_revoked.failures.push(CandidateFailure {
            hint: "wss://r.example/v2/relay".to_owned(),
            provider: ProviderId::Relay,
            error: RuntimeError::Core(CoreError::PeerRefused {
                reason: RefusalReason::Revoked,
            }),
        });
        let mut committed_pending = refusal_err(RefusalReason::Pending);
        committed_pending.committed = true;

        let cases = vec![
            refusal_err(RefusalReason::Revoked),
            refusal_err(RefusalReason::Other(
                AdmissionRefusalCode::new(4450).unwrap(),
            )),
            candidate_revoked,
            committed_pending,
            AttemptError::from(RuntimeError::Core(CoreError::PeerNotFound("h".into()))),
            AttemptError::from(RuntimeError::Core(CoreError::PeerPending("h".into()))),
            AttemptError::from(RuntimeError::Core(CoreError::VersionDowngrade {
                peer_min: 2,
                negotiated: 1,
            })),
        ];
        for err in cases {
            let err_opt = Arc::new(Mutex::new(Some(err)));
            let calls = Arc::new(Mutex::new(0usize));
            let calls_c = Arc::clone(&calls);
            let (_tx, rx) = watch::channel(false);
            let res: Result<(), AttemptError> = await_host_confirmation_with(
                Instant::now() + Duration::from_secs(60),
                rx,
                Instant::now,
                |_| Duration::from_secs(1),
                sleep,
                move || {
                    *calls_c.lock().unwrap() += 1;
                    let e = err_opt.lock().unwrap().take().unwrap();
                    async move { Err(e) }
                },
            )
            .await;
            assert!(res.is_err());
            assert_eq!(*calls.lock().unwrap(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retries_uncommitted_relay_offline_then_succeeds() {
        let calls = Arc::new(Mutex::new(0usize));
        let calls_c = Arc::clone(&calls);
        let (_tx, rx) = watch::channel(false);
        let res = await_host_confirmation_with(
            Instant::now() + Duration::from_secs(60),
            rx,
            Instant::now,
            |_| Duration::from_secs(2),
            sleep,
            move || {
                let mut n = calls_c.lock().unwrap();
                *n += 1;
                let cur = *n;
                async move {
                    if cur == 1 {
                        Err(AttemptError::from(RuntimeError::RelayOffline(
                            RelayOffline::PinnedKey,
                        )))
                    } else {
                        Ok(true)
                    }
                }
            },
        )
        .await;
        assert!(res.unwrap());
        assert_eq!(*calls.lock().unwrap(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_clamp_returns_last_error_and_past_deadline_returns_timeout() {
        let (_tx, rx) = watch::channel(false);
        let past: Result<(), AttemptError> = await_host_confirmation_with(
            Instant::now(),
            rx.clone(),
            Instant::now,
            |_| Duration::from_secs(2),
            sleep,
            || async { Err(refusal_err(RefusalReason::Pending)) },
        )
        .await;
        assert_eq!(past.unwrap_err().error.code(), "timeout");

        let start = Instant::now();
        let err = await_host_confirmation_with(
            start + Duration::from_millis(1_000),
            rx,
            Instant::now,
            |_| Duration::from_secs(2),
            sleep,
            || async { Err::<(), _>(refusal_err(RefusalReason::Pending)) },
        )
        .await
        .unwrap_err();
        assert_eq!(err.error.code(), "refused_pending");
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_aborts_retry_sleep_immediately() {
        let (tx, rx) = watch::channel(false);
        let start = Instant::now();
        let task = tokio::spawn(await_host_confirmation_with(
            start + Duration::from_secs(60),
            rx,
            Instant::now,
            |_| Duration::from_secs(30),
            sleep,
            || async { Err::<(), _>(refusal_err(RefusalReason::Pending)) },
        ));
        tokio::task::yield_now().await;
        let _ = tx.send(true);
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.error.code(), "closed");
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn retries_pending_through_rate_limited_decoy_window_then_succeeds() {
        let calls = Arc::new(Mutex::new(0usize));
        let calls_c = Arc::clone(&calls);
        let (_tx, rx) = watch::channel(false);
        let res = await_host_confirmation_with(
            Instant::now() + Duration::from_secs(60),
            rx,
            Instant::now,
            |attempt| Duration::from_millis(host_confirm_delay_ms(attempt, 0)),
            sleep,
            move || {
                let mut n = calls_c.lock().unwrap();
                *n += 1;
                let cur = *n;
                async move {
                    match cur {
                        1 => Err(refusal_err(RefusalReason::Pending)),
                        2 | 3 => Err(AttemptError::from(RuntimeError::Core(
                            CoreError::HostKeyUnverified,
                        ))),
                        _ => Ok("confirmed"),
                    }
                }
            },
        )
        .await;
        assert_eq!(res.unwrap(), "confirmed");
        assert_eq!(*calls.lock().unwrap(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn persistent_host_key_unverified_fails_closed_after_decoy_window() {
        let calls = Arc::new(Mutex::new(0usize));
        let calls_c = Arc::clone(&calls);
        let (_tx, rx) = watch::channel(false);
        let start = Instant::now();
        let err = await_host_confirmation_with(
            start + Duration::from_secs(60),
            rx,
            Instant::now,
            |attempt| Duration::from_millis(host_confirm_delay_ms(attempt, 0)),
            sleep,
            move || {
                *calls_c.lock().unwrap() += 1;
                async {
                    Err::<(), _>(AttemptError::from(RuntimeError::Core(
                        CoreError::HostKeyUnverified,
                    )))
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.error.code(), "host_key_unverified");
        // Minimum jitter sleeps: 1.5s + 3.75s + 7.5s = 12.75s > 11s decoy window.
        assert_eq!(*calls.lock().unwrap(), 4);
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(1_500 + 3_750 + 7_500)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_pending_after_window_resets_decoy_window() {
        let calls = Arc::new(Mutex::new(0usize));
        let calls_c = Arc::clone(&calls);
        let (_tx, rx) = watch::channel(false);
        let start = Instant::now();
        let res = await_host_confirmation_with(
            start + Duration::from_secs(90),
            rx,
            Instant::now,
            |attempt| Duration::from_millis(host_confirm_delay_ms(attempt, 0)),
            sleep,
            move || {
                let mut n = calls_c.lock().unwrap();
                *n += 1;
                let cur = *n;
                async move {
                    match cur {
                        1 => Err(refusal_err(RefusalReason::Pending)),
                        2 | 3 => Err(AttemptError::from(RuntimeError::Core(
                            CoreError::HostKeyUnverified,
                        ))),
                        // Attempt 4 lands at 12.75s: fresh 4004 resets the 11s decoy window.
                        4 => Err(refusal_err(RefusalReason::Pending)),
                        // Attempt 5 lands at 12.75s + 22.5s = 35.25s: succeeds (or if decoy,
                        // would fail closed because 22.5s > 11s).
                        _ => Ok("confirmed-after-reset"),
                    }
                }
            },
        )
        .await;
        assert_eq!(res.unwrap(), "confirmed-after-reset");
        assert_eq!(*calls.lock().unwrap(), 5);
    }
}
