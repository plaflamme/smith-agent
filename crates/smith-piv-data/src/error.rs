use std::fmt;

/// Errors returned by `smith-piv-data` BER-TLV, `c2sp.org/piv-data`, and
/// `c2sp.org/piv-hybrid` certificate parsing, sealing, and encoding operations.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PivDataError {
    /// Malformed or invalid C2SP `piv-data` or Cardholder Iris Images (`0x5fc121`) object.
    InvalidPivData(String),
    /// Invalid or non-P-256 X.509 certificate or ML-KEM-768 extension.
    InvalidCertificate(String),
    /// AEAD sealing/unsealing or key-material cryptographic failure.
    Crypto(String),
}

impl fmt::Display for PivDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPivData(msg) => write!(f, "invalid PIV data object: {msg}"),
            Self::InvalidCertificate(msg) => write!(f, "invalid PIV certificate: {msg}"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
        }
    }
}

impl std::error::Error for PivDataError {}
