//! Async CBOR IPC age protocol server, PIV smart-card backend abstractions,
//! and C2SP tagged-recipient HPKE decapsulation adapters for `smith-agent`.

pub mod error;
pub(crate) mod piv;
pub(crate) mod query;
mod server;
pub(crate) mod stub;
pub(crate) use smith_agent_age_ipc::tag;

pub use error::AgeError;
pub use piv::AGE_PIV_SLOTS;
pub use server::AgeAgent;
