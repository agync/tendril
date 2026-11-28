//! Unix domain socket backend for local IPC.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::RuntimeError;

use super::super::create_private_dir_0700;

pub(crate) type IpcStream = tokio::net::UnixStream;

/// Listener accepting local IPC streams on a `0o600` Unix domain socket.
pub(crate) struct IpcListener {
    listener: tokio::net::UnixListener,
    path: PathBuf,
    unlink_on_drop: bool,
}

impl IpcListener {
    /// Binds `path`, replacing a verified stale socket and enforcing `private_parent` when asked.
    ///
    /// `unlink_on_drop` is false when the listener is moved into a task that may outlive the
    /// owning handle: the owner then unlinks synchronously in its own `Drop`.
    pub(crate) fn bind(
        path: &Path,
        private_parent: bool,
        unlink_on_drop: bool,
    ) -> Result<Self, RuntimeError> {
        let listener = bind_private_unix_listener(path, private_parent)?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            unlink_on_drop,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) async fn accept(&mut self) -> Result<IpcStream, RuntimeError> {
        let (stream, _addr) = self.listener.accept().await?;
        Ok(stream)
    }
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        if self.unlink_on_drop {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Dialer connecting to local Unix domain socket listeners.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct IpcDialer;

impl IpcDialer {
    pub(crate) async fn connect(&self, path: impl AsRef<Path>) -> Result<IpcStream, RuntimeError> {
        Ok(tokio::net::UnixStream::connect(path.as_ref()).await?)
    }
}

fn set_mode_0600(path: &Path) -> Result<(), RuntimeError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn bind_private_unix_listener(
    path: &Path,
    enforce_parent_0700: bool,
) -> Result<tokio::net::UnixListener, RuntimeError> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(RuntimeError::Storage(format!(
                    "refusing to unlink symlink or non-socket path '{}'",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(RuntimeError::Io(err)),
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if enforce_parent_0700 {
        create_private_dir_0700(parent)?;
    } else if fs::symlink_metadata(parent).is_err() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }

    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(RuntimeError::Storage(format!(
            "socket parent directory '{}' must be a real directory",
            parent.display()
        )));
    }

    if (parent_meta.permissions().mode() & 0o077) != 0 {
        let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stage_dir = parent.join(format!(".t-{}-{seq}", std::process::id()));
        let stage_sock = stage_dir.join("s");
        if stage_sock.as_os_str().as_encoded_bytes().len() < 104 {
            fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
            let res = (|| -> Result<tokio::net::UnixListener, RuntimeError> {
                fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700))?;
                let listener = tokio::net::UnixListener::bind(&stage_sock)?;
                set_mode_0600(&stage_sock)?;
                match fs::symlink_metadata(path) {
                    Ok(_) => {
                        return Err(RuntimeError::Storage(format!(
                            "concurrent path created at '{}'",
                            path.display()
                        )));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(RuntimeError::Io(err)),
                }
                fs::rename(&stage_sock, path)?;
                Ok(listener)
            })();
            let _ = fs::remove_file(&stage_sock);
            let _ = fs::remove_dir(&stage_dir);
            return res;
        }
    }

    let listener = tokio::net::UnixListener::bind(path)?;
    let sock_meta = fs::symlink_metadata(path)?;
    if sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket() {
        return Err(RuntimeError::Storage(format!(
            "bound path '{}' is not a unix socket",
            path.display()
        )));
    }
    set_mode_0600(path)?;
    Ok(listener)
}
