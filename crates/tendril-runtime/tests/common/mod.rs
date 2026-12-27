//! Shared helpers for runtime integration tests.

#![allow(dead_code)]

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use tendril_core::policy::ProviderId;
use tendril_runtime::{
    DirectListener, PathListener, PathReader, PathStream, PathWriter, PrefixedPathStream,
    RuntimeError, peek_exact,
};
use tokio::time::timeout;

/// Returns a local IPC endpoint path: a socket under `dir` on Unix, a unique named pipe on
/// Windows.
pub fn ipc_path(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    #[cfg(unix)]
    {
        dir.path().join(name)
    }
    #[cfg(windows)]
    {
        use std::sync::atomic::{AtomicU32, Ordering};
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

/// The next connection that speaks Tendril. A local daemon may probe a new loopback port.
pub async fn accept_tendril(listener: &mut DirectListener) -> Box<dyn PathStream> {
    loop {
        let mut stream = listener.accept().await.unwrap();
        let peeked = timeout(Duration::from_secs(2), peek_exact(stream.as_mut(), 3)).await;
        if let Ok(Ok(prefix)) = peeked
            && prefix.starts_with(b"TND")
        {
            return Box::new(PrefixedPathStream::new(stream, prefix));
        }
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

pub mod links;
pub mod slow_link;
