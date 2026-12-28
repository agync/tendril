//! Byte streams in the C ABI (`spec/wire-v1.md` Section 5.5). `tendril.h` has the contract.

use std::ffi::c_char;
use std::future::pending;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tendril_core::identity::EndpointIdentity;
use tendril_core::stream::StreamError;
use tendril_runtime::{RosterAccess, RuntimeError, SessionStream, SessionStreamConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::{Mutex, Notify, OnceCell};
use tokio::time::sleep;

use crate::{
    SessionBackend, TENDRIL_EOF, TENDRIL_ERR_CLOSED, TENDRIL_ERR_INTERNAL, TENDRIL_ERR_INVALID_ARG,
    TENDRIL_ERR_PROTOCOL, TENDRIL_ERR_REFUSED, TENDRIL_OK, TENDRIL_WOULD_BLOCK, TendrilSession,
    fail_session_err, ffi_i32, opt_cstr_to_str, parse_options, set_last_error,
};

/// Direction of [`tendril_stream_cancel`]: reads.
pub const TENDRIL_STREAM_CANCEL_READ: i32 = 1;
/// Direction of [`tendril_stream_cancel`]: writes.
pub const TENDRIL_STREAM_CANCEL_WRITE: i32 = 2;

const MAX_LINGER: Duration = Duration::from_secs(120);

fn linger(ms: u64) -> Duration {
    Duration::from_millis(ms).min(MAX_LINGER)
}

/// Opaque byte stream of a session. It outlives the session and endpoint handles.
pub struct TendrilStream {
    stream: SessionStream,
    read: Direction,
    write: Direction,
    /// The result of the first close.
    closed: OnceCell<Result<(), RuntimeError>>,
    /// Keeps an external signer, as an open session does.
    _identity: Arc<EndpointIdentity>,
    rt: Arc<Runtime>,
}

/// One direction of a stream.
#[derive(Default)]
struct Direction {
    /// Held by the call that moves bytes: the stream wakes one waiter in a direction.
    turn: Mutex<()>,
    /// One `notify_one` ends one call. Only the call that holds the turn waits for it, so without
    /// one, or when that call ends for another reason, it stays for the next.
    cancel: Notify,
}

impl Direction {
    /// Runs `io` when it is its turn. `None` when the time limit, or a cancel once it is its turn,
    /// ended the wait first, so `io` must do nothing that is lost when it is dropped at an await.
    async fn run<T>(&self, timeout_ms: u64, io: impl Future<Output = T>) -> Option<T> {
        let mut expired = pin!(async {
            match timeout_ms {
                0 => {}
                u64::MAX => pending().await,
                ms => sleep(Duration::from_millis(ms)).await,
            }
        });
        let _turn = tokio::select! {
            biased;
            turn = self.turn.lock() => turn,
            () = &mut expired => return None,
        };
        tokio::select! {
            biased;
            () = self.cancel.notified() => None,
            done = io => Some(done),
            () = expired => None,
        }
    }
}

impl SessionBackend {
    fn is_stream(&self) -> bool {
        match self {
            Self::V1(s) => s.is_stream(),
            Self::V2(s) => s.is_stream(),
        }
    }

    async fn open_stream(
        &self,
        access: RosterAccess,
        cfg: SessionStreamConfig,
    ) -> Result<SessionStream, RuntimeError> {
        match self {
            Self::V1(s) => s.open_stream(access, cfg).await,
            Self::V2(s) => s.open_stream(access, cfg).await,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamOptions {
    window: Option<u64>,
    max_send_window: Option<u64>,
    required_cap: Option<String>,
    keepalive_ms: Option<u64>,
}

impl StreamOptions {
    /// The runtime checks the bounds.
    fn into_config(self, open_timeout: Duration) -> SessionStreamConfig {
        // Above every bound, like the value it stands for.
        let bytes = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        let mut cfg = SessionStreamConfig::new().open_timeout(open_timeout);
        if let Some(window) = self.window {
            cfg = cfg.window(bytes(window));
        }
        if let Some(window) = self.max_send_window {
            cfg = cfg.max_send_window(bytes(window));
        }
        if let Some(cap) = self.required_cap {
            cfg = cfg.required_cap(cap);
        }
        match self.keepalive_ms {
            None => cfg,
            Some(0) => cfg.without_keepalive(),
            Some(ms) => cfg.keepalive(Duration::from_millis(ms)),
        }
    }
}

/// Result code of a stream error; [`crate::tendril_last_error_code`] tells more.
pub(crate) const fn stream_error_code(err: StreamError) -> i32 {
    match err {
        StreamError::NotNegotiated
        | StreamError::AlreadyOpen
        | StreamError::StreamSession
        | StreamError::InvalidConfig(_) => TENDRIL_ERR_INVALID_ARG,
        StreamError::Unsupported | StreamError::Protocol(_) => TENDRIL_ERR_PROTOCOL,
        StreamError::Denied | StreamError::Refused(_) => TENDRIL_ERR_REFUSED,
        StreamError::OpenTimeout
        | StreamError::Busy
        | StreamError::Reset
        | StreamError::Timeout
        | StreamError::Closed
        | StreamError::PeerRevoked => TENDRIL_ERR_CLOSED,
    }
}

fn fail_io(err: &io::Error) -> i32 {
    let cause = err.get_ref().and_then(|err| err.downcast_ref());
    match cause {
        Some(&cause) => fail_session_err(&RuntimeError::Stream(cause)),
        None => {
            set_last_error(err.to_string());
            TENDRIL_ERR_INTERNAL
        }
    }
}

unsafe fn stream_ref<'a>(s: *const TendrilStream) -> Result<&'a TendrilStream, i32> {
    unsafe { s.as_ref() }.ok_or_else(|| {
        set_last_error("null stream");
        TENDRIL_ERR_INVALID_ARG
    })
}

/// Checks the arguments of a read or write and sets `*out_n` to 0.
unsafe fn check_buffer(ptr: *const u8, len: usize, out_n: *mut usize) -> Result<(), i32> {
    if out_n.is_null() {
        set_last_error("null out_n");
        return Err(TENDRIL_ERR_INVALID_ARG);
    }
    unsafe { *out_n = 0 };
    if (ptr.is_null() && len > 0) || isize::try_from(len).is_err() {
        set_last_error("invalid buffer");
        return Err(TENDRIL_ERR_INVALID_ARG);
    }
    Ok(())
}

/// Returns 1 for a session that carries a byte stream, 0 for one that carries messages.
///
/// # Safety
/// `sess` must be null or a valid session pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_session_is_stream(sess: *const TendrilSession) -> i32 {
    ffi_i32(|| match unsafe { sess.as_ref() } {
        Some(sess) => i32::from(sess.session.is_stream()),
        None => {
            set_last_error("null session");
            TENDRIL_ERR_INVALID_ARG
        }
    })
}

/// Opens the byte stream of a stream session, once. Blocks until the peer has opened its side,
/// for `timeout_ms` (1000 to 60000) at most. Free `*out` with [`tendril_stream_free`]; it is
/// `NULL` after a failure.
///
/// # Safety
/// `sess` and `out` must be valid non-null pointers; `options_json` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_session_open_stream(
    sess: *mut TendrilSession,
    options_json: *const c_char,
    timeout_ms: u64,
    out: *mut *mut TendrilStream,
) -> i32 {
    ffi_i32(|| {
        if !out.is_null() {
            unsafe { *out = ptr::null_mut() };
        }
        if sess.is_null() || out.is_null() {
            set_last_error("null session or out");
            return TENDRIL_ERR_INVALID_ARG;
        }
        let Ok(raw) = (unsafe { opt_cstr_to_str(options_json, "options_json") }) else {
            return TENDRIL_ERR_INVALID_ARG;
        };
        let options: StreamOptions = match parse_options(raw, "options_json") {
            Ok(options) => options,
            Err(err) => {
                set_last_error(err);
                return TENDRIL_ERR_INVALID_ARG;
            }
        };
        let cfg = options.into_config(Duration::from_millis(timeout_ms));
        let sess = unsafe { &*sess };
        let access = sess.route_access.clone();
        match sess.rt.block_on(sess.session.open_stream(access, cfg)) {
            Ok(stream) => {
                let handle = TendrilStream {
                    stream,
                    read: Direction::default(),
                    write: Direction::default(),
                    closed: OnceCell::new(),
                    _identity: Arc::clone(&sess.identity),
                    rt: Arc::clone(&sess.rt),
                };
                unsafe { *out = Box::into_raw(Box::new(handle)) };
                TENDRIL_OK
            }
            Err(err) => fail_session_err(&err),
        }
    })
}

/// Reads at least one byte into `buf`. `TENDRIL_WOULD_BLOCK` after the time limit or a cancel,
/// `TENDRIL_EOF` when the peer has ended its side.
///
/// # Safety
/// `s` must be a valid stream pointer, `buf` must point to `cap` writable bytes (or be null with
/// `cap == 0`) and `out_n` must be non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_stream_read(
    s: *mut TendrilStream,
    buf: *mut u8,
    cap: usize,
    timeout_ms: u64,
    out_n: *mut usize,
) -> i32 {
    ffi_i32(|| {
        if let Err(rc) = unsafe { check_buffer(buf, cap, out_n) } {
            return rc;
        }
        let s = match unsafe { stream_ref(s) } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        if cap == 0 {
            return TENDRIL_OK;
        }
        let buf = unsafe { std::slice::from_raw_parts_mut(buf, cap) };
        let mut stream = &s.stream;
        match s.rt.block_on(s.read.run(timeout_ms, stream.read(buf))) {
            Some(Ok(0)) => TENDRIL_EOF,
            Some(Ok(n)) => {
                unsafe { *out_n = n };
                TENDRIL_OK
            }
            Some(Err(err)) => fail_io(&err),
            None => TENDRIL_WOULD_BLOCK,
        }
    })
}

/// Writes all of `data` into the local buffer, or as much as the time limit or a cancel allows
/// (`TENDRIL_WOULD_BLOCK`). `*out_n` tells how many bytes were accepted, whatever this returns.
///
/// # Safety
/// `s` must be a valid stream pointer, `data` must point to `len` readable bytes (or be null with
/// `len == 0`) and `out_n` must be non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_stream_write(
    s: *mut TendrilStream,
    data: *const u8,
    len: usize,
    timeout_ms: u64,
    out_n: *mut usize,
) -> i32 {
    ffi_i32(|| {
        if let Err(rc) = unsafe { check_buffer(data, len, out_n) } {
            return rc;
        }
        let s = match unsafe { stream_ref(s) } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        if len == 0 {
            return TENDRIL_OK;
        }
        let data = unsafe { std::slice::from_raw_parts(data, len) };
        let write_all = async {
            let mut stream = &s.stream;
            let mut accepted = 0;
            while accepted < data.len() {
                accepted += stream.write(&data[accepted..]).await?;
                unsafe { *out_n = accepted };
            }
            io::Result::Ok(())
        };
        match s.rt.block_on(s.write.run(timeout_ms, write_all)) {
            Some(Ok(())) => TENDRIL_OK,
            Some(Err(err)) => fail_io(&err),
            None => TENDRIL_WOULD_BLOCK,
        }
    })
}

/// Ends the write side: every accepted byte still leaves, then the end of the stream. Reading
/// goes on. Does not wait.
///
/// # Safety
/// `s` must be a valid stream pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_stream_shutdown_write(s: *mut TendrilStream) -> i32 {
    ffi_i32(|| {
        let s = match unsafe { stream_ref(s) } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let mut stream = &s.stream;
        match s.rt.block_on(stream.shutdown()) {
            Ok(()) => TENDRIL_OK,
            Err(err) => fail_io(&err),
        }
    })
}

/// Ends both sides and waits until the peer has read or discarded everything and has ended its
/// side too, for `linger_ms` (at most 120000), then aborts. A later call waits for the first and
/// returns the same result.
///
/// # Safety
/// `s` must be a valid stream pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_stream_close(s: *mut TendrilStream, linger_ms: u64) -> i32 {
    ffi_i32(|| {
        let s = match unsafe { stream_ref(s) } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let close = s.closed.get_or_init(|| s.stream.close(linger(linger_ms)));
        match s.rt.block_on(close) {
            Ok(()) => TENDRIL_OK,
            Err(err) => fail_session_err(err),
        }
    })
}

/// Ends the stream at once in both directions. Never blocks.
///
/// # Safety
/// `s` must be a valid stream pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_stream_abort(s: *mut TendrilStream) -> i32 {
    ffi_i32(|| match unsafe { stream_ref(s) } {
        Ok(s) => {
            s.stream.abort();
            TENDRIL_OK
        }
        Err(rc) => rc,
    })
}

/// Makes one read ([`TENDRIL_STREAM_CANCEL_READ`]) or write ([`TENDRIL_STREAM_CANCEL_WRITE`])
/// return `TENDRIL_WOULD_BLOCK`: one that is running, else the next one. Never blocks.
///
/// # Safety
/// `s` must be a valid stream pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_stream_cancel(s: *mut TendrilStream, which: i32) -> i32 {
    ffi_i32(|| {
        let s = match unsafe { stream_ref(s) } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let direction = match which {
            TENDRIL_STREAM_CANCEL_READ => &s.read,
            TENDRIL_STREAM_CANCEL_WRITE => &s.write,
            _ => {
                set_last_error("which must be TENDRIL_STREAM_CANCEL_READ or _WRITE");
                return TENDRIL_ERR_INVALID_ARG;
            }
        };
        direction.cancel.notify_one();
        TENDRIL_OK
    })
}

/// Frees a stream. Never blocks. Without a shutdown of the write side it is aborted. After one it
/// finishes in the background for 10 s at most, but only while another handle of its endpoint
/// stays unfreed; [`tendril_stream_close`] is the way to be sure of the last bytes.
///
/// # Safety
/// `s` must be null or an unfreed valid stream pointer with no concurrent active calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tendril_stream_free(s: *mut TendrilStream) {
    if s.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let TendrilStream { stream, rt, .. } = *unsafe { Box::from_raw(s) };
        drop(stream);
        if let Some(rt) = Arc::into_inner(rt) {
            rt.shutdown_background();
        }
    }));
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use tendril_core::RefusalReason;

    use super::*;

    fn poll<F: Future>(call: Pin<&mut F>) -> Poll<F::Output> {
        call.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn a_cancel_ends_the_running_call_and_not_a_queued_one() {
        let direction = Direction::default();
        let mut running = pin!(direction.run(u64::MAX, pending::<()>()));
        let mut queued = pin!(direction.run(u64::MAX, async { "queued" }));
        assert_eq!(poll(running.as_mut()), Poll::Pending);
        assert_eq!(poll(queued.as_mut()), Poll::Pending);
        let no_time = poll(pin!(direction.run(0, async { "no turn" })));
        assert_eq!(no_time, Poll::Ready(None));
        direction.cancel.notify_one();
        assert_eq!(poll(queued.as_mut()), Poll::Pending);
        assert_eq!(poll(running.as_mut()), Poll::Ready(None));
        assert_eq!(poll(queued.as_mut()), Poll::Ready(Some("queued")));

        // The queued call waits before the running one, which has only got its turn yet.
        let turn = direction.turn.try_lock().unwrap();
        let mut queued = pin!(direction.run(u64::MAX, async { "queued" }));
        assert_eq!(poll(queued.as_mut()), Poll::Pending);
        let mut running = pin!(direction.cancel.notified());
        assert_eq!(poll(running.as_mut()), Poll::Pending);
        direction.cancel.notify_one();
        assert_eq!(poll(queued.as_mut()), Poll::Pending, "it took the cancel");
        assert_eq!(poll(running.as_mut()), Poll::Ready(()));
        drop(turn);
        assert_eq!(poll(queued.as_mut()), Poll::Ready(Some("queued")));
    }

    #[tokio::test(start_paused = true)]
    async fn one_time_limit_covers_the_wait_for_the_turn_and_the_call() {
        let direction = Direction::default();
        let start = tokio::time::Instant::now();
        let ended = async |timeout_ms| {
            assert_eq!(direction.run(timeout_ms, pending::<()>()).await, None);
            start.elapsed().as_millis()
        };
        assert_eq!(tokio::join!(ended(60), ended(100)), (60, 100));
    }

    #[test]
    fn a_linger_is_two_minutes_at_most() {
        for (ms, want) in [
            (0, 0),
            (119_999, 119_999),
            (120_000, 120_000),
            (120_001, 120_000),
            (u64::MAX, 120_000),
        ] {
            assert_eq!(linger(ms), Duration::from_millis(want), "{ms}");
        }
    }

    #[test]
    fn stream_errors_have_the_documented_result_codes() {
        for (err, rc, code) in [
            (StreamError::Unsupported, -6, "stream_unsupported"),
            (StreamError::NotNegotiated, -1, "stream_not_negotiated"),
            (StreamError::AlreadyOpen, -1, "stream_already_open"),
            (StreamError::StreamSession, -1, "stream_session"),
            (StreamError::InvalidConfig("x"), -1, "stream_invalid_config"),
            (StreamError::OpenTimeout, -5, "stream_open_timeout"),
            (StreamError::Denied, -8, "stream_denied"),
            (StreamError::Busy, -5, "stream_busy"),
            (StreamError::Reset, -5, "stream_reset"),
            (StreamError::Timeout, -5, "stream_timeout"),
            (StreamError::Closed, -5, "stream_closed"),
            (StreamError::Protocol("x"), -6, "stream_protocol"),
            (StreamError::PeerRevoked, -5, "peer_revoked"),
            (
                StreamError::Refused(RefusalReason::Revoked),
                -8,
                "refused_revoked",
            ),
        ] {
            let io = io::Error::new(err.io_kind(), err);
            assert_eq!(fail_io(&io), rc, "{err:?}");
            let stored = crate::LAST_ERROR.with(|cell| cell.borrow().1);
            assert_eq!(stored, code, "{err:?}");
        }
    }

    #[test]
    fn a_panic_does_not_cross_the_abi_and_leaves_the_turn_free() {
        let rt = Runtime::new().unwrap();
        let direction = Direction::default();
        let rc = ffi_i32(|| {
            rt.block_on(direction.run(u64::MAX, async { panic!("in a call") }))
                .unwrap_or(TENDRIL_OK)
        });
        assert_eq!(rc, TENDRIL_ERR_INTERNAL);
        assert_eq!(rt.block_on(direction.run(0, async { 7 })), Some(7));
    }

    /// The cancel arrives when the call has taken its bytes and has not returned yet.
    #[test]
    fn a_cancel_that_ends_no_call_stays_for_the_next_one() {
        let rt = Runtime::new().unwrap();
        let direction = Direction::default();
        let mut polls = 0;
        let bytes = std::future::poll_fn(|cx| {
            polls += 1;
            if polls == 1 {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
            direction.cancel.notify_one();
            std::task::Poll::Ready("bytes")
        });
        assert_eq!(rt.block_on(direction.run(u64::MAX, bytes)), Some("bytes"));
        assert_eq!(rt.block_on(direction.run(u64::MAX, async { 1 })), None);
        assert_eq!(rt.block_on(direction.run(u64::MAX, async { 2 })), Some(2));
    }
}
