//! Core C2SP `age` tagged recipient cryptography, identity stub encoding,
//! PIV smart-card backend abstractions, and the [`AgeAgent`] Unix-socket
//! server for `smith-agent`.

pub mod error;
pub(crate) mod piv;
pub(crate) mod plugin;
pub(crate) mod query;
mod server;
pub(crate) mod stub;
pub(crate) use smith_agent_age_ipc::tag;

pub use error::AgeError;
pub use piv::AGE_PIV_SLOTS;
pub use server::AgeAgent;
