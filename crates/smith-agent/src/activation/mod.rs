use std::os::unix::fs::PermissionsExt;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::{collections::BTreeMap, os::fd::AsFd};

use tokio::net::{UnixListener, UnixSocket};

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

/// Warns when `path`'s parent directory lets other users replace or race the socket path.
fn warn_if_parent_insecure(path: &Path) {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Ok(metadata) = std::fs::metadata(parent) else {
        return;
    };
    let mode = metadata.permissions().mode();
    let world_writable = mode & 0o002 != 0;
    let sticky = mode & 0o1000 != 0;
    if world_writable && !sticky {
        tracing::warn!(
            socket = %path.display(),
            directory = %parent.display(),
            mode = format_args!("{:o}", mode & 0o7777),
            "socket directory is world-writable without the sticky bit; other users can replace the socket. Use a private 0700 directory such as $XDG_RUNTIME_DIR/smithd"
        );
    } else if world_writable {
        tracing::warn!(
            socket = %path.display(),
            directory = %parent.display(),
            "socket directory is shared with other users; prefer a private 0700 directory such as $XDG_RUNTIME_DIR/smithd"
        );
    }
}

/// Binds a Unix-domain socket.
fn bind_unix_socket(path: &Path) -> std::io::Result<UnixListener> {
    warn_if_parent_insecure(path);
    let socket = UnixSocket::new_stream()?;
    // tokio::net::UnixSocket will have set_permissions directly
    // https://github.com/tokio-rs/tokio/pull/8381
    socket
        .as_fd()
        .to_view::<std::fs::File>()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    socket.bind(path)?;
    socket.listen(64)
}

/// Binds every configured socket with mode `0600`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bind_sockets_creates_owner_only_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("ssh.sock");
        let age = dir.path().join("age.sock");

        let listeners = bind_sockets(BTreeMap::from([
            (Protocol::Ssh, ssh.clone()),
            (Protocol::Age, age.clone()),
        ]))
        .unwrap();

        assert_eq!(listeners.len(), 2);
        for path in [&ssh, &age] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{} has mode {mode:o}", path.display());
        }
    }
}
