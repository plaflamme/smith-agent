//! Core smart-card session management, PIN caching, pinentry integration, Assuan helpers,
//! and protocol runtime primitives shared across `smith-agent` protocol frontends.

pub mod assuan;
pub mod cache;
pub mod card;
pub mod error;
pub mod idle;
pub mod io;
pub mod pin_cache;
pub mod pinentry;
pub mod protocol;
pub mod rsa;

pub use cache::Cache;
pub use error::Error;
pub use io::ZeroizingBufReader;
pub use pin_cache::PinCacheStrategy;
pub use protocol::{AgentContext, BoxFuture, ProtocolAgent};
pub use secrecy;

/// Strategy for managing PC/SC connections to a smart-card applet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectionMode {
    /// Hold an exclusive PC/SC transaction open to a single applet across requests so on-card PIN verification persists.
    Exclusive,
    /// Open and close a PC/SC transaction per operation so the card can be shared with other applets and tools.
    #[default]
    Shared,
}
