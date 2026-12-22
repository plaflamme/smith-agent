use std::fmt;

use smith_age_ipc::ipc::ErrorCode;

/// Errors returned by `smith-age` stub parsing, certificate inspection,
/// tagged-recipient cryptography, and PIV backend operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum AgeError {
    /// Underlying smart-card or PC/SC error from `smith-core`.
    Card(smith_core::Error),
    /// Malformed or invalid IPC request parameters.
    InvalidRequest(String),
    /// Invalid or unsupported age plugin identity stub.
    InvalidStub(String),
    /// Invalid `age1tag1...` / `age1tagpq1...` recipient encoding or public key.
    InvalidRecipient(String),
    /// Malformed tagged recipient stanza (tag, args, base64, point, or body length).
    InvalidStanza(String),
    /// Invalid or non-P-256 X.509 certificate in a PIV slot.
    InvalidCertificate(String),
    /// Malformed C2SP `piv-data` or Cardholder Iris Images (`0x5fc121`) object.
    InvalidPivData(String),
    /// Slot certificate public key does not match the identity stub binding.
    IdentityMismatch(String),
    /// The stanza's 4-byte tag did not match the candidate identity.
    TagMismatch,
    /// HPKE / ECDH / AEAD cryptographic failure.
    Crypto(String),
    /// User cancelled the PIN entry prompt.
    UserCancelled,
    /// Expected card serial or PIV slot was not found.
    NotFound,
}

impl AgeError {
    /// Map this [`AgeError`] to its wire [`ErrorCode`].
    #[must_use]
    pub(crate) const fn error_code(&self) -> ErrorCode {
        match self {
            Self::Card(_) => ErrorCode::Card,
            Self::InvalidRequest(_) => ErrorCode::InvalidRequest,
            Self::InvalidStub(_) => ErrorCode::InvalidStub,
            Self::InvalidRecipient(_) | Self::InvalidCertificate(_) => {
                ErrorCode::InvalidCertificate
            }
            Self::InvalidStanza(_) => ErrorCode::InvalidStanza,
            Self::InvalidPivData(_) => ErrorCode::InvalidPivData,
            Self::IdentityMismatch(_) => ErrorCode::IdentityMismatch,
            Self::TagMismatch => ErrorCode::TagMismatch,
            Self::Crypto(_) => ErrorCode::Crypto,
            Self::UserCancelled => ErrorCode::UserCancelled,
            Self::NotFound => ErrorCode::NotFound,
        }
    }
}

impl fmt::Display for AgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Card(err) => write!(f, "smart-card error: {err}"),
            Self::InvalidRequest(msg) => write!(f, "invalid request: {msg}"),
            Self::InvalidStub(msg) => write!(f, "invalid identity stub: {msg}"),
            Self::InvalidRecipient(msg) => write!(f, "invalid recipient: {msg}"),
            Self::InvalidStanza(msg) => write!(f, "invalid tagged stanza: {msg}"),
            Self::InvalidCertificate(msg) => write!(f, "invalid PIV certificate: {msg}"),
            Self::InvalidPivData(msg) => write!(f, "invalid PIV data object: {msg}"),
            Self::IdentityMismatch(msg) => write!(f, "identity mismatch: {msg}"),
            Self::TagMismatch => write!(f, "tagged stanza tag mismatch"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
            Self::UserCancelled => write!(f, "PIN entry cancelled by user"),
            Self::NotFound => write!(f, "smart card or PIV slot not found"),
        }
    }
}

impl std::error::Error for AgeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Card(err) => Some(err),
            _ => None,
        }
    }
}

impl From<smith_core::Error> for AgeError {
    fn from(value: smith_core::Error) -> Self {
        Self::Card(value)
    }
}

impl From<smith_piv_data::PivDataError> for AgeError {
    fn from(value: smith_piv_data::PivDataError) -> Self {
        match value {
            smith_piv_data::PivDataError::InvalidPivData(msg) => Self::InvalidPivData(msg),
            smith_piv_data::PivDataError::InvalidCertificate(msg) => Self::InvalidCertificate(msg),
            smith_piv_data::PivDataError::Crypto(msg) => Self::Crypto(msg),
            other => Self::Crypto(other.to_string()),
        }
    }
}

impl From<smith_age_ipc::TagError> for AgeError {
    fn from(value: smith_age_ipc::TagError) -> Self {
        match value {
            smith_age_ipc::TagError::InvalidStub(msg) => Self::InvalidStub(msg),
            smith_age_ipc::TagError::InvalidRecipient(msg) => Self::InvalidRecipient(msg),
            smith_age_ipc::TagError::InvalidStanza(msg) => Self::InvalidStanza(msg),
            smith_age_ipc::TagError::TagMismatch => Self::TagMismatch,
            smith_age_ipc::TagError::Crypto(msg) => Self::Crypto(msg),
            other => Self::Crypto(other.to_string()),
        }
    }
}
