use std::{fmt, io};

use crate::ipc::ErrorCode;

/// Errors returned by pure C2SP `age` stub parsing and tagged-recipient
/// cryptography (`p256tagv2`, `mlkem768p256tagv2`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagError {
    /// Invalid or unsupported age plugin identity stub.
    InvalidStub(String),
    /// Invalid `age1tag1...` / `age1tagpq1...` recipient encoding or public key.
    InvalidRecipient(String),
    /// Malformed tagged recipient stanza (tag, args, base64, point, or body length).
    InvalidStanza(String),
    /// The stanza's 4-byte tag did not match the candidate identity.
    TagMismatch,
    /// HPKE / ECDH / AEAD cryptographic failure.
    Crypto(String),
}

impl fmt::Display for TagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidStub(msg) => write!(f, "invalid identity stub: {msg}"),
            Self::InvalidRecipient(msg) => write!(f, "invalid recipient: {msg}"),
            Self::InvalidStanza(msg) => write!(f, "invalid tagged stanza: {msg}"),
            Self::TagMismatch => write!(f, "tagged stanza tag mismatch"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
        }
    }
}

impl std::error::Error for TagError {}

/// Errors returned by the versioned CBOR IPC framing, handshake, and RPC layer.
#[non_exhaustive]
#[derive(Debug)]
pub enum IpcError {
    /// Underlying I/O error on the IPC transport.
    Io(io::Error),
    /// Frame length prefix was zero.
    EmptyFrame,
    /// Frame length prefix exceeded [`crate::ipc::MAX_FRAME_LEN`].
    FrameTooLarge {
        /// Encoded frame length in bytes.
        len: usize,
        /// Maximum allowed frame length in bytes.
        max: usize,
    },
    /// Stream ended mid-frame or before the expected handshake response.
    UnexpectedEof,
    /// CBOR encoding failure.
    Encode(String),
    /// CBOR decoding failure.
    Decode(String),
    /// Frame contained unexpected trailing bytes after the CBOR item.
    TrailingBytes(usize),
    /// Client and server could not negotiate a compatible IPC protocol version.
    UnsupportedVersion {
        /// Version proposed by the client.
        client_version: u16,
        /// Minimum version supported by the peer.
        min_version: u16,
        /// Maximum version supported by the peer.
        max_version: u16,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Structured error returned by the remote `smithd` server.
    Remote {
        /// Machine-readable error code.
        code: ErrorCode,
        /// Human-readable error message.
        message: String,
    },
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "IPC I/O error: {err}"),
            Self::EmptyFrame => write!(f, "IPC frame length must be non-zero"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "IPC frame length {len} exceeds maximum {max} bytes")
            }
            Self::UnexpectedEof => write!(f, "unexpected EOF while reading IPC frame"),
            Self::Encode(msg) => write!(f, "IPC CBOR encode error: {msg}"),
            Self::Decode(msg) => write!(f, "IPC CBOR decode error: {msg}"),
            Self::TrailingBytes(n) => {
                write!(f, "IPC frame has {n} trailing byte(s) after CBOR item")
            }
            Self::UnsupportedVersion {
                client_version,
                min_version,
                max_version,
                message,
            } => write!(
                f,
                "unsupported IPC version {client_version} (supported {min_version}..={max_version}): {message}"
            ),
            Self::Remote { code, message } => write!(f, "{code:?}: {message}"),
        }
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for IpcError {
    fn from(value: io::Error) -> Self {
        if value.kind() == io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(value)
        }
    }
}
