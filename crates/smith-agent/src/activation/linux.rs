use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::io::IntoRawFd;
use std::{collections::BTreeMap, os::fd::AsFd as _};

use libsystemd::activation::{IsType as _, receive_descriptors_with_names};
use tokio::net::{UnixListener, UnixSocket};

use super::unix_listener_from_raw_fd;
use crate::protocol::Protocol;

fn resolve_systemd_protocol(name: &str) -> Result<Protocol, String> {
    if name.is_empty() {
        return Err(format!(
            "Unnamed systemd socket in LISTEN_FDNAMES; set FileDescriptorName to one of: {}",
            Protocol::supported_names()
        ));
    }
    Protocol::from_name(name).ok_or_else(|| {
        format!(
            "Unrecognized systemd socket name '{name}' in LISTEN_FDNAMES; set FileDescriptorName to one of: {}",
            Protocol::supported_names()
        )
    })
}

pub fn activated_listeners()
-> Result<Option<BTreeMap<Protocol, UnixListener>>, Box<dyn std::error::Error>> {
    let descriptors = receive_descriptors_with_names(true)?;
    if descriptors.is_empty() {
        return Ok(None);
    }

    let max_fds = Protocol::ALL.len();
    if descriptors.len() > max_fds {
        return Err(format!(
            "Expected at most {max_fds} systemd socket fds ({}), got {}",
            Protocol::supported_names(),
            descriptors.len()
        )
        .into());
    }

    let mut listeners = BTreeMap::new();
    for (fd, name) in descriptors {
        let proto = resolve_systemd_protocol(&name)?;
        if !fd.is_unix() {
            return Err(format!(
                "Expected Unix-domain socket for systemd fd '{name}' (protocol '{}')",
                proto.name()
            )
            .into());
        }
        let raw_fd = fd.into_raw_fd();
        // SAFETY: `receive_descriptors_with_names` validated and transferred
        // ownership of this `PF_UNIX` file descriptor.
        let listener = unsafe { unix_listener_from_raw_fd(raw_fd) }?;
        if listeners.insert(proto, listener).is_some() {
            return Err(format!(
                "Duplicate systemd socket protocol '{}' in LISTEN_FDNAMES",
                proto.name()
            )
            .into());
        }
    }

    Ok(Some(listeners))
}

/// Binds a Unix-domain socket.
pub(super) fn bind_unix_socket(path: &std::path::Path) -> std::io::Result<UnixListener> {
    super::warn_if_parent_insecure(path, true)?;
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

#[cfg(test)]
mod tests {

    use super::resolve_systemd_protocol;
    use crate::protocol::Protocol;

    #[test]
    fn resolve_systemd_protocol_validates_names() {
        assert_eq!(resolve_systemd_protocol("ssh"), Ok(Protocol::Ssh));
        assert_eq!(resolve_systemd_protocol("SSH"), Ok(Protocol::Ssh));
        assert_eq!(resolve_systemd_protocol("gpg"), Ok(Protocol::Gpg));
        assert_eq!(resolve_systemd_protocol("GPG"), Ok(Protocol::Gpg));
        assert_eq!(resolve_systemd_protocol("age"), Ok(Protocol::Age));
        assert_eq!(resolve_systemd_protocol("AGE"), Ok(Protocol::Age));

        let empty_err = resolve_systemd_protocol("").unwrap_err();
        assert!(empty_err.contains("FileDescriptorName"));
        assert!(empty_err.contains("ssh, gpg, age"));

        let unit_err = resolve_systemd_protocol("smithd.socket").unwrap_err();
        assert!(unit_err.contains("FileDescriptorName"));
        assert!(unit_err.contains("ssh, gpg, age"));

        let other_err = resolve_systemd_protocol("other").unwrap_err();
        assert!(other_err.contains("FileDescriptorName"));
    }
}
