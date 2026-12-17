use std::borrow::Cow;
use std::env;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use smith_agent_age_ipc::{IpcError, client::Client, ipc::ErrorCode};

/// Resolve the `smithd` age Unix socket path from `--socket`, `SMITH_AGE_SOCK`,
/// or the platform runtime directory default.
pub(crate) fn resolve_socket_path(cli_socket: Option<&Path>) -> Result<PathBuf, String> {
    resolve_socket_path_with(cli_socket, |key| env::var_os(key))
}

pub(crate) fn resolve_socket_path_with<F>(
    cli_socket: Option<&Path>,
    env_lookup: F,
) -> Result<PathBuf, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(path) = cli_socket {
        if path.as_os_str().is_empty() {
            return Err("--socket path must not be empty".to_owned());
        }
        return Ok(path.to_path_buf());
    }

    if let Some(sock) = env_lookup("SMITH_AGE_SOCK")
        && !sock.is_empty()
    {
        return Ok(PathBuf::from(sock));
    }

    #[cfg(target_os = "macos")]
    {
        let home = env_lookup("HOME").filter(|v| !v.is_empty()).ok_or_else(|| {
            "HOME environment variable is unset or empty; cannot determine default socket path (set --socket or SMITH_AGE_SOCK)".to_owned()
        })?;
        Ok(PathBuf::from(home).join("smithd").join("age.socket"))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let runtime_dir = env_lookup("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "XDG_RUNTIME_DIR environment variable is unset or empty; cannot determine default socket path (set --socket or SMITH_AGE_SOCK)".to_owned()
            })?;
        Ok(PathBuf::from(runtime_dir).join("smithd").join("age.socket"))
    }
}

/// Connect to the `smithd` age Unix socket and perform the versioned CBOR handshake.
pub(crate) fn connect_unix_socket(cli_socket: Option<&Path>) -> Result<Client<UnixStream>, String> {
    let socket_path = resolve_socket_path(cli_socket)?;
    let stream = UnixStream::connect(&socket_path).map_err(|err| {
        format!(
            "failed to connect to smithd age socket at {}: {err}",
            socket_path.display()
        )
    })?;
    Client::connect(stream).map_err(|err| {
        format!(
            "smithd IPC handshake failed at {}: {}",
            socket_path.display(),
            format_ipc_error(&err)
        )
    })
}

/// Lazily connects a [`Client`] on first daemon operation and reuses it across
/// requests within a single plugin invocation.
pub(crate) struct LazyClient<S, F> {
    connect: F,
    client: Option<Client<S>>,
}

impl<S, F> LazyClient<S, F>
where
    S: Read + Write,
    F: FnMut() -> Result<Client<S>, String>,
{
    pub(crate) const fn new(connect: F) -> Self {
        Self {
            connect,
            client: None,
        }
    }

    pub(crate) fn get_or_connect(&mut self) -> Result<&mut Client<S>, String> {
        if self.client.is_none() {
            let client = (self.connect)()?;
            self.client = Some(client);
        }
        Ok(self.client.as_mut().expect("client just initialized"))
    }

    /// Drop any cached connection (used after non-remote transport/protocol errors).
    pub(crate) fn reset(&mut self) {
        self.client = None;
    }
}

/// Human-readable label for a remote [`ErrorCode`].
pub(crate) fn error_code_label(code: ErrorCode) -> Cow<'static, str> {
    match code {
        ErrorCode::UnsupportedVersion => Cow::Borrowed("unsupported IPC version"),
        ErrorCode::InvalidRequest => Cow::Borrowed("invalid request"),
        ErrorCode::InvalidStub => Cow::Borrowed("invalid identity stub"),
        ErrorCode::InvalidStanza => Cow::Borrowed("invalid stanza"),
        ErrorCode::InvalidCertificate => Cow::Borrowed("invalid certificate"),
        ErrorCode::InvalidPivData => Cow::Borrowed("invalid piv-data"),
        ErrorCode::IdentityMismatch => Cow::Borrowed("identity mismatch"),
        ErrorCode::TagMismatch => Cow::Borrowed("tag mismatch"),
        ErrorCode::NotFound => Cow::Borrowed("not found"),
        ErrorCode::UserCancelled => Cow::Borrowed("cancelled"),
        ErrorCode::Crypto => Cow::Borrowed("cryptographic error"),
        ErrorCode::Card => Cow::Borrowed("smart-card error"),
        ErrorCode::Internal => Cow::Borrowed("internal daemon error"),
        ErrorCode::Unknown(n) => Cow::Owned(format!("daemon error (code {n})")),
        _ => Cow::Borrowed("daemon error"),
    }
}

/// Format an [`IpcError`] into a concise diagnostic string suitable for stderr
/// or age plugin error stanzas.
pub(crate) fn format_ipc_error(err: &IpcError) -> String {
    match err {
        IpcError::Remote { code, message } => {
            let label = error_code_label(*code);
            if message.is_empty() {
                label.into_owned()
            } else {
                format!("{label}: {message}")
            }
        }
        IpcError::UnsupportedVersion {
            client_version,
            min_version,
            max_version,
            message,
        } => format!(
            "IPC protocol version mismatch (client v{client_version}, server v{min_version}..=v{max_version}): {message}"
        ),
        IpcError::UnexpectedEof => "smithd closed the IPC connection unexpectedly".to_owned(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_resolution_precedence_and_errors() {
        let resolved =
            resolve_socket_path_with(Some(Path::new("/tmp/cli.socket")), |key| match key {
                "SMITH_AGE_SOCK" => Some(OsString::from("/tmp/env.socket")),
                "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
                "HOME" => Some(OsString::from("/Users/alice")),
                _ => None,
            })
            .unwrap();
        assert_eq!(resolved, PathBuf::from("/tmp/cli.socket"));

        let resolved = resolve_socket_path_with(None, |key| match key {
            "SMITH_AGE_SOCK" => Some(OsString::from("/tmp/env.socket")),
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HOME" => Some(OsString::from("/Users/alice")),
            _ => None,
        })
        .unwrap();
        assert_eq!(resolved, PathBuf::from("/tmp/env.socket"));

        let resolved = resolve_socket_path_with(None, |key| match key {
            "SMITH_AGE_SOCK" => Some(OsString::from("")),
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HOME" => Some(OsString::from("/Users/alice")),
            _ => None,
        })
        .unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(resolved, PathBuf::from("/Users/alice/smithd/age.socket"));
        #[cfg(not(target_os = "macos"))]
        assert_eq!(resolved, PathBuf::from("/run/user/1000/smithd/age.socket"));

        let empty_cli_err = resolve_socket_path_with(Some(Path::new("")), |_| None)
            .expect_err("empty --socket should fail");
        assert!(empty_cli_err.contains("--socket"));

        let missing_env_err = resolve_socket_path_with(None, |_| None)
            .expect_err("missing default env var should fail");
        #[cfg(target_os = "macos")]
        assert!(missing_env_err.contains("HOME"));
        #[cfg(not(target_os = "macos"))]
        assert!(missing_env_err.contains("XDG_RUNTIME_DIR"));
    }

    #[test]
    fn format_ipc_error_covers_remote_and_transport_errors() {
        let remote = IpcError::Remote {
            code: ErrorCode::NotFound,
            message: "slot 0x82 has no certificate".to_owned(),
        };
        assert_eq!(
            format_ipc_error(&remote),
            "not found: slot 0x82 has no certificate"
        );

        let empty_msg = IpcError::Remote {
            code: ErrorCode::UserCancelled,
            message: String::new(),
        };
        assert_eq!(format_ipc_error(&empty_msg), "cancelled");

        let unknown = IpcError::Remote {
            code: ErrorCode::Unknown(42),
            message: "future failure".to_owned(),
        };
        assert_eq!(
            format_ipc_error(&unknown),
            "daemon error (code 42): future failure"
        );

        let version = IpcError::UnsupportedVersion {
            client_version: 1,
            min_version: 2,
            max_version: 3,
            message: "please upgrade".to_owned(),
        };
        assert!(format_ipc_error(&version).contains("client v1, server v2..=v3"));
        assert!(format_ipc_error(&version).contains("please upgrade"));

        assert!(format_ipc_error(&IpcError::UnexpectedEof).contains("unexpectedly"));
    }
}
