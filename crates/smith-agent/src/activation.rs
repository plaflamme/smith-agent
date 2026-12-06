use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::io::FromRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::io::IntoRawFd;
use std::path::PathBuf;

use tokio::net::UnixListener;

use crate::protocol::Protocol;

pub enum SocketSource {
    Cli(BTreeMap<Protocol, PathBuf>),
    Activated(BTreeMap<Protocol, UnixListener>),
}

impl SocketSource {
    pub fn enabled_protocols(&self) -> BTreeSet<Protocol> {
        match self {
            Self::Cli(sockets) => sockets.keys().copied().collect(),
            Self::Activated(listeners) => listeners.keys().copied().collect(),
        }
    }
}

pub fn resolve_socket_source(
    sockets: BTreeMap<Protocol, PathBuf>,
) -> Result<SocketSource, Box<dyn std::error::Error>> {
    if !sockets.is_empty() {
        Ok(SocketSource::Cli(sockets))
    } else if let Some(listeners) = activated_listeners()? {
        Ok(SocketSource::Activated(listeners))
    } else {
        Err(
            "Either --ssh-socket, --gpg-socket, --age-socket, or systemd (LISTEN_FDS) / launchd socket activation is required."
                .into(),
        )
    }
}

#[cfg(any(target_os = "linux", test))]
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

#[cfg(target_os = "linux")]
fn systemd_listeners()
-> Result<Option<BTreeMap<Protocol, UnixListener>>, Box<dyn std::error::Error>> {
    use libsystemd::activation::{IsType as _, receive_descriptors_with_names};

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

#[cfg(target_os = "macos")]
fn launchd_listeners()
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

#[cfg(target_os = "linux")]
fn activated_listeners()
-> Result<Option<BTreeMap<Protocol, UnixListener>>, Box<dyn std::error::Error>> {
    systemd_listeners()
}

#[cfg(target_os = "macos")]
fn activated_listeners()
-> Result<Option<BTreeMap<Protocol, UnixListener>>, Box<dyn std::error::Error>> {
    launchd_listeners()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn activated_listeners()
-> Result<Option<BTreeMap<Protocol, UnixListener>>, Box<dyn std::error::Error>> {
    Ok(None)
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
