//! Shared C2SP [`piv-data`](https://c2sp.org/piv-data) and
//! [`piv-hybrid`](https://c2sp.org/piv-hybrid) codec for `smith-agent` and
//! `smithctl`.
//!
//! Provides `0x5FC121` sealing key parsing/encoding, `0x5FA100 | slot`
//! `piv-data` parsing/sealing/encoding, RFC 9935 ML-KEM-768 seed DER
//! encoding/verification, and P-256 / `piv-hybrid` X.509 certificate parsing
//! (plus self-signed certificate generation with the `cert-gen` feature).

pub mod cert;
pub mod data;
pub mod error;
mod tlv;

pub use error::PivDataError;
