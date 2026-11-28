//! Local IPC transport shared by the `local` provider and the overlay helper.
//!
//! Unix domain sockets on Unix, named pipes on Windows. Both backends expose [`IpcListener`],
//! [`IpcDialer`], and [`IpcStream`] and restrict access to the current user: a `0o600` socket file
//! on Unix, an owner-only DACL on Windows.

#[cfg(not(any(unix, windows)))]
compile_error!("the local IPC transport supports Unix and Windows only");

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::{IpcDialer, IpcListener, IpcStream};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{IpcDialer, IpcListener, IpcStream};
