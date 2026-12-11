use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;

use tokio::net::UnixListener;

use super::unix_listener_from_raw_fd;
use crate::protocol::Protocol;

pub fn activated_listeners()
-> Result<Option<BTreeMap<Protocol, UnixListener>>, Box<dyn std::error::Error>> {
    let mut listeners = BTreeMap::new();

    for &proto in Protocol::ALL {
        let fds = match raunch::activate_socket(proto.name()) {
            Ok(fds) => fds,
            Err(raunch::Error::NotManaged | raunch::Error::NotInPlist) => continue,
            Err(err) => {
                return Err(format!(
                    "Failed to activate launchd socket '{}': {err}",
                    proto.name()
                )
                .into());
            }
        };

        let [raw_fd] = *fds.as_slice() else {
            return Err(format!(
                "Expected exactly 1 launchd socket fd for '{}', got {}",
                proto.name(),
                fds.len()
            )
            .into());
        };

        // SAFETY: `raunch::activate_socket` returned a valid, newly activated
        // file descriptor owned by this process for the named launchd socket.
        let listener = unsafe { unix_listener_from_raw_fd(raw_fd) }?;
        listeners.insert(proto, listener);
    }

    if listeners.is_empty() {
        return Ok(None);
    }

    Ok(Some(listeners))
}

/// Binds a Unix-domain socket and set its permission.
///
/// This suffers from TOCTOU, so setting the parent directory's permissions correctly is required.
pub(super) fn bind_unix_socket(path: &std::path::Path) -> std::io::Result<UnixListener> {
    super::warn_if_parent_insecure(path, false)?;
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
