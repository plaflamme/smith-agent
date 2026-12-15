//! Protocol frontend traits and shared runtime context.

use std::{future::Future, pin::Pin, sync::Arc};

use crate::{
    card::{OpenPgpCard, PivCard, PivSlot},
    idle::ActivityListener,
    pinentry::PinProvider,
};

/// Heap-allocated boxed `Send` future used by object-safe protocol traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Shared runtime resources passed to protocol frontends when constructing an agent.
pub struct AgentContext {
    /// Optional PIV smart-card handle.
    pub piv: Option<PivCard>,
    /// Optional `OpenPGP` smart-card handle.
    pub openpgp: Option<OpenPgpCard>,
    /// Shared PIN provider (direct, memory-cached, or pinentry-cached).
    pub pin_provider: Arc<dyn PinProvider>,
    /// Configured GPG agent version string.
    pub gpg_version: String,
    /// Optional explicit PIV slot list for the GPG protocol frontend.
    pub gpg_piv_slots: Option<Vec<PivSlot>>,
}

/// Object-safe protocol frontend served by `smith-agent`.
pub trait ProtocolAgent: Send + Sync + 'static {
    /// Serve client connections accepted from `listener`.
    fn serve(&self, listener: ActivityListener) -> BoxFuture<'static, Result<(), std::io::Error>>;

    /// Tear down cached card sessions and state when the idle timeout elapses.
    fn reset_on_idle(&self) -> BoxFuture<'_, ()>;
}
