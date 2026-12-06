//! Core C2SP `age` tagged recipient (`p256tagv2`) cryptography, identity stub
//! encoding, PIV smart-card backend abstractions, and the [`AgeAgent`] Unix-socket
//! server for `smith-agent`.

pub mod backend;
pub mod error;
pub mod p256tag;
mod piv_pk;
pub mod plugin;
pub mod query;
mod server;
pub mod stub;

pub use server::AgeAgent;
