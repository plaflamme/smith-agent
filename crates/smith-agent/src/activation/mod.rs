use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};

use tokio::net::UnixListener;

use crate::protocol::Protocol;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::activated_listeners;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::activated_listeners;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn activated_listeners()
-> Result<Option<BTreeMap<Protocol, UnixListener>>, Box<dyn std::error::Error>> {
    Ok(None)
}

fn bind_unix_socket(path: &Path) -> std::io::Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub fn bind_sockets(
    sockets: BTreeMap<Protocol, PathBuf>,
) -> std::io::Result<BTreeMap<Protocol, UnixListener>> {
    sockets
        .into_iter()
        .map(|(protocol, path)| Ok((protocol, bind_unix_socket(&path)?)))
        .collect()
}

/// Converts an owned Unix-domain socket file descriptor into a nonblocking Tokio listener.
///
/// # Safety
///
/// `raw_fd` must be a valid, open, uniquely owned `PF_UNIX` socket file descriptor.
#[cfg(any(target_os = "linux", target_os = "macos"))]
unsafe fn unix_listener_from_raw_fd(
    raw_fd: std::os::unix::io::RawFd,
) -> std::io::Result<UnixListener> {
    // SAFETY: Caller guarantees `raw_fd` is a valid, uniquely owned `PF_UNIX` socket fd.
    let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(raw_fd) };
    std_listener.set_nonblocking(true)?;
    UnixListener::from_std(std_listener)
}
