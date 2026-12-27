//! Shared helpers for runtime integration tests.

#![allow(dead_code)]

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use tendril_core::policy::ProviderId;
use tendril_runtime::{PathListener, PathReader, PathStream, PathWriter, RuntimeError};

/// Returns a local IPC endpoint path: a socket under `dir` on Unix, a unique named pipe on
/// Windows.
pub fn ipc_path(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    #[cfg(unix)]
    {
        dir.path().join(name)
    }
    #[cfg(windows)]
    {
        use std::sync::atomic::AtomicU32;
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let _ = dir;
        let stem = name.strip_suffix(".sock").unwrap_or(name);
        PathBuf::from(format!(
            r"\\.\pipe\tendril-test-{}-{}-{stem}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ))
    }
}

/// A stream whose `close` never returns, as over a transport that stopped taking bytes.
pub struct NeverCloses(pub Box<dyn PathStream>);

#[async_trait]
impl PathStream for NeverCloses {
    fn provider_id(&self) -> ProviderId {
        self.0.provider_id()
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.0.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.0.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.0.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        std::future::pending().await
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        self.0.into_split()
    }
}

/// Counts the streams of `inner` that a session driver reported as authenticated. A stream that
/// wraps another has to pass that call on for the count to move.
pub struct Authenticated<L> {
    pub inner: L,
    pub count: Arc<AtomicUsize>,
}

struct AuthenticatedStream {
    inner: Box<dyn PathStream>,
    count: Arc<AtomicUsize>,
}

#[async_trait]
impl<L: PathListener> PathListener for Authenticated<L> {
    async fn accept(&mut self) -> Result<Box<dyn PathStream>, RuntimeError> {
        Ok(Box::new(AuthenticatedStream {
            inner: self.inner.accept().await?,
            count: Arc::clone(&self.count),
        }))
    }

    fn local_endpoint(&self) -> String {
        self.inner.local_endpoint()
    }
}

#[async_trait]
impl PathStream for AuthenticatedStream {
    fn provider_id(&self) -> ProviderId {
        self.inner.provider_id()
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.inner.peer_ip()
    }

    async fn send_chunk(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        self.inner.send_chunk(bytes).await
    }

    async fn recv_chunk(&mut self, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        self.inner.recv_chunk(buf).await
    }

    async fn close(&mut self) -> Result<(), RuntimeError> {
        self.inner.close().await
    }

    fn peer_authenticated(&mut self) {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.inner.peer_authenticated();
    }

    fn into_split(self: Box<Self>) -> (Box<dyn PathReader>, Box<dyn PathWriter>) {
        self.inner.into_split()
    }
}

pub mod links;
pub mod slow_link;
