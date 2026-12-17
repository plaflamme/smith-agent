//! Shared C2SP `age` tagged-recipient cryptography (`p256tagv2`, `mlkem768p256tagv2`),
//! identity stub encoding, and the versioned CBOR IPC protocol used between
//! `age-plugin-smith-agent` and `smithd`.

pub mod client;
pub mod error;
pub mod ipc;
pub mod server;
pub mod stub;
pub mod tag;

pub use error::{IpcError, TagError};
