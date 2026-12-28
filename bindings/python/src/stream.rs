//! The native half of `tendril.Stream`: one `SessionStream` of the runtime, driven from Python
//! threads. The stream logic is the runtime's; this file converts options and errors and waits
//! with the GIL released.

use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use pyo3::exceptions::{PyRuntimeError, PyTimeoutError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PySlice};
use tendril_core::stream::StreamError;
use tendril_runtime::redact::{redact_error, redact_text};
use tendril_runtime::{RuntimeError, SessionStream, SessionStreamConfig};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;

use crate::meeting::{SIGNAL_POLL, block_interruptible};
use crate::refused_err;

/// Most bytes one native read takes.
const READ_CHUNK: usize = 64 * 1024;

/// A failed session or endpoint call with its stable `code`: a `RefusedError` for an
/// authenticated refusal, else a `RuntimeError` with `msg` as the text.
pub(crate) fn coded_err(err: &RuntimeError, msg: &str) -> PyErr {
    if let Some(reason) = err.refusal() {
        return refused_err(reason, msg);
    }
    let out = PyRuntimeError::new_err(redact_text(msg));
    set_code(&out, err.code());
    out
}

fn set_code(err: &PyErr, code: &str) {
    Python::attach(|py| {
        // A fresh exception instance has a dict, so the attribute cannot fail to set.
        let _ = err.value(py).setattr("code", code);
    });
}

/// The error of a stream call: the `OSError` subclass of its kind, with the stable `code`.
fn os_err(cause: StreamError) -> PyErr {
    let err = PyErr::from(io::Error::new(cause.io_kind(), cause.to_string()));
    set_code(&err, cause.code());
    err
}

fn io_err(err: io::Error) -> PyErr {
    match err
        .get_ref()
        .and_then(|source| source.downcast_ref::<StreamError>())
    {
        Some(cause) => os_err(*cause),
        None => PyErr::from(io::Error::new(err.kind(), redact_text(&err.to_string()))),
    }
}

/// The options of `Session.open_stream`. The runtime checks the bounds.
pub(crate) fn config(
    window: Option<&Bound<'_, PyAny>>,
    max_send_window: Option<&Bound<'_, PyAny>>,
    required_cap: Option<String>,
    keepalive: Option<&Bound<'_, PyAny>>,
    timeout_secs: f64,
) -> Result<SessionStreamConfig, RuntimeError> {
    // Negative, not whole and too large all fail to convert.
    let bytes = |value: &Bound<'_, PyAny>, name: &'static str| {
        value
            .extract::<u32>()
            .map_err(|_| StreamError::InvalidConfig(name))
    };
    let secs = |value: f64, name: &'static str| {
        Duration::try_from_secs_f64(value).map_err(|_| StreamError::InvalidConfig(name))
    };
    let mut cfg = SessionStreamConfig::new().open_timeout(secs(timeout_secs, "open_timeout")?);
    if let Some(value) = window {
        cfg = cfg.window(bytes(value, "window")?);
    }
    if let Some(value) = max_send_window {
        cfg = cfg.max_send_window(bytes(value, "max_send_window")?);
    }
    if let Some(cap) = required_cap {
        cfg = cfg.required_cap(cap);
    }
    let keepalive = keepalive
        .map(|value| value.extract::<f64>())
        .transpose()
        .map_err(|_| StreamError::InvalidConfig("keepalive"))?;
    Ok(match keepalive {
        None => cfg,
        Some(0.0) => cfg.without_keepalive(),
        Some(value) => cfg.keepalive(secs(value, "keepalive")?),
    })
}

/// A wait limit of a read or write; `None` waits for ever.
fn limit(secs: Option<f64>) -> PyResult<Option<Duration>> {
    secs.map(Duration::try_from_secs_f64)
        .transpose()
        .map_err(|_| PyValueError::new_err("timeout must be a number of seconds, 0 or more"))
}

/// Wakes the thread that waits in [`transfer`].
struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// One blocking read or write. `attempt` moves bytes only with the GIL held, right after a look
/// for signals, and its result goes back at once: a signal handler that raises cannot come
/// between the move and the count. The waits release the GIL and move nothing. `turn` is waited
/// for in the same way, and `attempt` runs only while it is held.
fn transfer<T>(
    py: Python<'_>,
    rt: &Runtime,
    turn: &AsyncMutex<()>,
    limit: Option<Duration>,
    mut attempt: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> PyResult<T> {
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    // A limit too large for the clock waits for ever.
    let deadline = limit.and_then(|limit| Instant::now().checked_add(limit));
    let mut queued = pin!(turn.lock());
    let mut held = None;
    loop {
        py.check_signals()?;
        if held.is_none()
            && let Poll::Ready(guard) = queued.as_mut().poll(&mut cx)
        {
            held = Some(guard);
        }
        if held.is_some() {
            let _entered = rt.enter();
            if let Poll::Ready(done) = attempt(&mut cx) {
                return done.map_err(io_err);
            }
        }
        let wait = deadline.map_or(SIGNAL_POLL, |at| {
            at.saturating_duration_since(Instant::now())
                .min(SIGNAL_POLL)
        });
        // After the attempt, so a limit of 0 still tries once.
        if wait.is_zero() {
            return Err(PyTimeoutError::new_err("timed out"));
        }
        py.detach(|| thread::park_timeout(wait));
    }
}

#[pyclass(frozen)]
pub(crate) struct NativeStream {
    /// `None` once the stream is closed or aborted.
    stream: StdMutex<Option<Arc<SessionStream>>>,
    /// One read and one write wait at a time: the runtime wakes only the latest of two.
    reading: AsyncMutex<()>,
    writing: AsyncMutex<()>,
    peer_id: String,
    /// Last: the stream is dropped while its runtime is alive.
    rt: Arc<Runtime>,
}

impl NativeStream {
    pub(crate) fn new(stream: SessionStream, rt: Arc<Runtime>) -> Self {
        Self {
            peer_id: stream.peer_id().to_owned(),
            stream: StdMutex::new(Some(Arc::new(stream))),
            reading: AsyncMutex::default(),
            writing: AsyncMutex::default(),
            rt,
        }
    }

    fn current(&self) -> Option<Arc<SessionStream>> {
        self.stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn open(&self) -> PyResult<Arc<SessionStream>> {
        self.current()
            .ok_or_else(|| PyValueError::new_err("I/O operation on closed file."))
    }

    fn release(&self) {
        let stream = self
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(stream);
    }
}

#[pymethods]
impl NativeStream {
    #[getter]
    fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Reads into the writable byte view `out`; 0 is the end of the input.
    fn readinto(
        &self,
        py: Python<'_>,
        out: &Bound<'_, PyAny>,
        timeout: Option<f64>,
    ) -> PyResult<usize> {
        // Checked first: bytes that were read must have a place to go.
        if out.getattr("readonly")?.is_truthy()? {
            return Err(PyTypeError::new_err("a writable buffer is required"));
        }
        let mut data = vec![0; out.len()?.min(READ_CHUNK)];
        let stream = self.open()?;
        let count = transfer(py, &self.rt, &self.reading, limit(timeout)?, |cx| {
            let mut buf = ReadBuf::new(&mut data);
            Pin::new(&mut &*stream)
                .poll_read(cx, &mut buf)
                .map_ok(|()| buf.filled().len())
        })?;
        if count > 0 {
            // The copy runs no Python code, so no signal handler runs before the return.
            let end = isize::try_from(count)?;
            out.set_item(
                PySlice::new(py, 0, end, 1),
                PyBytes::new(py, &data[..count]),
            )?;
        }
        Ok(count)
    }

    /// Takes as much of `data` as the local buffer holds, at least one byte.
    fn write(&self, py: Python<'_>, data: &[u8], timeout: Option<f64>) -> PyResult<usize> {
        let stream = self.open()?;
        transfer(py, &self.rt, &self.writing, limit(timeout)?, |cx| {
            Pin::new(&mut &*stream).poll_write(cx, data)
        })
    }

    /// Fails when the application must not get any more of what the peer sent.
    fn check(&self) -> PyResult<()> {
        let stream = self.open()?;
        // A read of no bytes moves nothing and answers as a read would.
        let mut none = [0; 0];
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut &*stream).poll_read(&mut cx, &mut ReadBuf::new(&mut none)) {
            Poll::Ready(read) => read.map_err(io_err),
            Poll::Pending => Ok(()),
        }
    }

    fn shutdown_write(&self, py: Python<'_>) -> PyResult<()> {
        let stream = self.open()?;
        let rt = Arc::clone(&self.rt);
        py.detach(move || rt.block_on(async { (&*stream).shutdown().await }))
            .map_err(io_err)
    }

    /// Ends the write side and waits for the peer, then releases the stream.
    fn close(&self, py: Python<'_>, linger: f64) -> PyResult<()> {
        let linger = Duration::try_from_secs_f64(linger)
            .map_err(|_| PyValueError::new_err("linger must be a number of seconds, 0 or more"))?;
        let Some(stream) = self.current() else {
            return Ok(());
        };
        let closed = block_interruptible(py, &self.rt, async move {
            stream.close(linger).await.map_err(|err| match err {
                RuntimeError::Stream(cause) => os_err(cause),
                other => coded_err(&other, &redact_error(&other)),
            })
        });
        self.release();
        closed
    }

    fn abort(&self) {
        if let Some(stream) = self.current() {
            stream.abort();
        }
        self.release();
    }
}
