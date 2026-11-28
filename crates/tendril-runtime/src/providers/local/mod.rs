//! Same-host IPC path provider (`local`).
//!
//! The transport is `super::ipc`: a `0o600` Unix domain socket on Unix, an owner-only named pipe
//! on Windows. This module exposes it as the rank-0 path provider.

use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use tendril_core::policy::ProviderId;

use super::ipc::{IpcDialer, IpcListener};
use crate::error::RuntimeError;
use crate::provider::{DEFAULT_WRITE_TIMEOUT, IoPathStream, PathDialer, PathListener, PathStream};

/// Listener accepting local IPC streams on a `0o600` socket or an owner-only pipe.
pub struct LocalListener {
    inner: IpcListener,
    write_timeout: Duration,
}

impl LocalListener {
    /// Binds `path`: a Unix socket path or a `\\.\pipe\<name>` pipe path.
    pub fn bind(path: impl AsRef<Path>) -> Result<Self, RuntimeError> {
        Ok(Self {
            inner: IpcListener::bind(path.as_ref(), false, true)?,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
        })
    }

    /// Overrides the write backpressure timeout applied to accepted streams.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Returns the socket or pipe path bound by this listener.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        self.inner.path()
    }
}

#[async_trait]
impl PathListener for LocalListener {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        Ok(Box::new(IoPathStream::new(
            ProviderId::Local,
            None,
            self.write_timeout,
            self.inner.accept().await?,
        )))
    }

    fn local_endpoint(&self) -> String {
        self.inner.path().to_string_lossy().into_owned()
    }
}

/// Dialer connecting to local socket or pipe listeners.
#[derive(Debug, Clone)]
pub struct LocalDialer {
    inner: IpcDialer,
    write_timeout: Duration,
}

impl Default for LocalDialer {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalDialer {
    /// Constructs a `LocalDialer` with [`DEFAULT_WRITE_TIMEOUT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: IpcDialer,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
        }
    }

    /// Overrides the per-write backpressure timeout.
    #[must_use]
    pub fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }

    /// Connects directly to `path`.
    pub async fn connect(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<Box<dyn PathStream>, RuntimeError> {
        Ok(Box::new(IoPathStream::new(
            ProviderId::Local,
            None,
            self.write_timeout,
            self.inner.connect(path).await?,
        )))
    }
}

#[async_trait]
impl PathDialer for LocalDialer {
    fn provider_id(&self) -> ProviderId {
        ProviderId::Local
    }

    async fn dial(&self, endpoint: &str) -> Result<Box<dyn PathStream>, RuntimeError> {
        let path = endpoint
            .strip_prefix("local:")
            .or_else(|| endpoint.strip_prefix("unix://"))
            .unwrap_or(endpoint);
        self.connect(path).await
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn pipe_path(tag: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!(
            r"\\.\pipe\tendril-local-test-{}-{}-{tag}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[tokio::test]
    async fn listener_round_trip_and_squatting() {
        let path = pipe_path("roundtrip");
        let mut listener = LocalListener::bind(&path).expect("bind");
        assert_eq!(listener.socket_path(), path.as_path());
        assert_eq!(listener.local_endpoint(), path.to_string_lossy());
        assert!(
            matches!(LocalListener::bind(&path), Err(RuntimeError::Storage(_))),
            "a second bind must refuse the existing pipe name"
        );

        let dialer = LocalDialer::new();
        let endpoint = listener.local_endpoint();
        let (accepted, dialed) = tokio::join!(listener.accept(), dialer.dial(&endpoint));
        let mut server = accepted.expect("accept");
        let mut client = dialed.expect("dial");
        client.send_chunk(b"hello").await.expect("send");
        let mut buf = [0u8; 16];
        let mut got = Vec::new();
        while got.len() < 5 {
            let n = server.recv_chunk(&mut buf).await.expect("recv");
            assert_ne!(n, 0, "stream closed");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"hello");
    }

    #[tokio::test]
    async fn dial_endpoint_routes_pipe_paths_to_the_local_provider() {
        let missing = pipe_path("missing");
        let endpoint = format!("local:{}", missing.to_string_lossy());
        let err = match crate::providers::dial_endpoint(&endpoint, None).await {
            Ok(_) => panic!("no listener at this pipe"),
            Err(err) => err,
        };
        assert!(matches!(err, RuntimeError::Io(_)), "{err:?}");
    }
}
