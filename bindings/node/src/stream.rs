//! The native half of the `Duplex` of `index.js`: one `SessionStream` of the runtime. The stream
//! logic is the runtime's and the `Duplex` rules are JavaScript's; this file converts options and
//! errors.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use tendril_core::stream::StreamError;
use tendril_runtime::{RuntimeError, SessionStream, SessionStreamConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;

use super::{f64_to_u64, pairing_err, to_generic_err};

/// Most bytes one native read takes.
const READ_CHUNK: u32 = 64 * 1024;

/// A failed stream call, with the stable `code` or the refusal tag that `index.js` moves onto the
/// error.
pub(crate) fn stream_err(err: &RuntimeError) -> Error {
    // The same tags as a failed pairing.
    pairing_err(err)
}

fn io_err(err: io::Error) -> Error {
    match err
        .get_ref()
        .and_then(|source| source.downcast_ref::<StreamError>())
    {
        Some(cause) => stream_err(&RuntimeError::Stream(*cause)),
        None => to_generic_err(err),
    }
}

/// Options of `Session.openStream`. The runtime checks the bounds.
#[napi(object)]
pub struct StreamOptions {
    pub window: Option<f64>,
    pub max_send_window: Option<f64>,
    pub required_cap: Option<String>,
    pub keepalive_ms: Option<f64>,
    pub timeout_ms: Option<f64>,
}

pub(crate) fn config(options: Option<StreamOptions>) -> Result<SessionStreamConfig> {
    let mut cfg = SessionStreamConfig::new();
    let Some(options) = options else {
        return Ok(cfg);
    };
    let invalid = |name| stream_err(&StreamError::InvalidConfig(name).into());
    // Negative, NaN, not whole and too large.
    let whole = |value: f64, name: &'static str| f64_to_u64(value, name).map_err(|_| invalid(name));
    let bytes = |value: f64, name: &'static str| {
        u32::try_from(whole(value, name)?).map_err(|_| invalid(name))
    };
    if let Some(value) = options.window {
        cfg = cfg.window(bytes(value, "window")?);
    }
    if let Some(value) = options.max_send_window {
        cfg = cfg.max_send_window(bytes(value, "maxSendWindow")?);
    }
    if let Some(cap) = options.required_cap {
        cfg = cfg.required_cap(cap);
    }
    if let Some(value) = options.keepalive_ms {
        cfg = match whole(value, "keepaliveMs")? {
            0 => cfg.without_keepalive(),
            ms => cfg.keepalive(Duration::from_millis(ms)),
        };
    }
    if let Some(value) = options.timeout_ms {
        cfg = cfg.open_timeout(Duration::from_millis(whole(value, "timeoutMs")?));
    }
    Ok(cfg)
}

#[napi]
pub struct NativeStream {
    /// `None` once the `Duplex` is destroyed.
    stream: StdMutex<Option<Arc<SessionStream>>>,
    /// One read and one write wait at a time: the runtime wakes only the latest of two.
    reading: AsyncMutex<()>,
    writing: AsyncMutex<()>,
    peer_id: String,
}

impl NativeStream {
    pub(crate) fn new(stream: SessionStream) -> Self {
        Self {
            peer_id: stream.peer_id().to_owned(),
            stream: StdMutex::new(Some(Arc::new(stream))),
            reading: AsyncMutex::default(),
            writing: AsyncMutex::default(),
        }
    }

    fn current(&self) -> Option<Arc<SessionStream>> {
        self.stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn open(&self) -> Result<Arc<SessionStream>> {
        self.current()
            .ok_or_else(|| stream_err(&StreamError::Closed.into()))
    }
}

#[napi]
impl NativeStream {
    #[napi(getter)]
    pub fn peer_id(&self) -> String {
        self.peer_id.clone()
    }

    /// The next bytes of the peer; `null` once the peer ended its side.
    #[napi]
    pub async fn read(&self) -> Result<Option<Buffer>> {
        let _turn = self.reading.lock().await;
        let stream = self.open()?;
        let mut data = vec![0; READ_CHUNK as usize];
        let n = (&*stream).read(&mut data).await.map_err(io_err)?;
        data.truncate(n);
        Ok((n > 0).then(|| data.into()))
    }

    /// Resolves when the send buffer of the runtime has taken every byte.
    #[napi]
    pub async fn write(&self, data: Buffer) -> Result<()> {
        let _turn = self.writing.lock().await;
        let stream = self.open()?;
        (&*stream).write_all(&data).await.map_err(io_err)
    }

    /// Throws when the application must not get any more of what the peer sent.
    #[napi]
    pub fn check(&self) -> Result<()> {
        let Some(stream) = self.current() else {
            return Ok(());
        };
        // A read of no bytes moves nothing and answers as a read would.
        let mut none = [0; 0];
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut &*stream).poll_read(&mut cx, &mut ReadBuf::new(&mut none)) {
            Poll::Ready(read) => read.map_err(io_err),
            Poll::Pending => Ok(()),
        }
    }

    #[napi]
    pub fn shutdown_write(&self) -> Result<()> {
        let stream = self.open()?;
        let mut cx = Context::from_waker(Waker::noop());
        // A shutdown of a stream never waits.
        match Pin::new(&mut &*stream).poll_shutdown(&mut cx) {
            Poll::Ready(done) => done.map_err(io_err),
            Poll::Pending => Ok(()),
        }
    }

    /// Resolves when the stream is over and changes nothing.
    #[napi]
    pub async fn ended(&self) -> Result<()> {
        let stream = self.open()?;
        stream.ended().await.map_err(|e| stream_err(&e))
    }

    #[napi]
    pub async fn close(&self, linger_ms: f64) -> Result<()> {
        let linger = Duration::from_millis(f64_to_u64(linger_ms, "lingerMs")?);
        let stream = self.open()?;
        stream.close(linger).await.map_err(|e| stream_err(&e))
    }

    #[napi]
    pub fn abort(&self) {
        if let Some(stream) = self.current() {
            stream.abort();
        }
    }

    /// Drops the stream: a shut one finishes in the background, any other one is aborted.
    #[napi]
    pub fn release(&self) {
        let stream = self
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(stream);
    }
}
