use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use smith_core::{
    AgentContext, ConnectionMode, PinCacheStrategy, ProtocolAgent,
    card::{self, OpenPgpCard, PivCard, PivSlot, Serial},
    idle::{AbortOnDrop, ActivityListener, IdleTracker, run_with_idle, run_with_idle_once},
    pin_cache, pinentry,
};
use tokio::net::UnixListener;
use tokio::task::JoinSet;

use crate::protocol::{DEFAULT_GPG_VERSION, Protocol};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PivOptions {
    pub reader_filter: Option<String>,
    pub serial: Option<Serial>,
    pub ssh_slots: Option<Vec<PivSlot>>,
    pub gpg_slots: Option<Vec<PivSlot>>,
}

impl PivOptions {
    pub fn card_filter(&self) -> card::CardFilter {
        card::CardFilter::new(self.reader_filter.clone(), self.serial)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenPgpOptions {
    pub reader_filter: Option<String>,
    pub serial: Option<Serial>,
}

impl OpenPgpOptions {
    pub fn card_filter(&self) -> card::CardFilter {
        card::CardFilter::new(self.reader_filter.clone(), self.serial)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentOptions {
    pub piv: Option<PivOptions>,
    pub openpgp: Option<OpenPgpOptions>,
    pub pinentry_binary: Option<String>,
    pub connection_mode: ConnectionMode,
    pub idle_timeout: Option<Duration>,
    pub return_on_idle: bool,
    pub pin_cache: PinCacheStrategy,
    pub gpg_version: Option<String>,
}

fn listener_socket_name(listener: &UnixListener) -> Option<String> {
    listener
        .local_addr()
        .ok()
        .and_then(|addr| addr.as_pathname().map(|p| p.to_string_lossy().into_owned()))
}

async fn disconnect_all(
    agents: &[Arc<dyn ProtocolAgent>],
    pin_provider: &dyn pinentry::PinProvider,
) {
    for agent in agents {
        agent.reset_on_idle().await;
    }
    pin_provider.clear_cache();
}

async fn serve_protocols(
    servers: Vec<(ActivityListener, Arc<dyn ProtocolAgent>)>,
) -> Result<(), std::io::Error> {
    if servers.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one protocol listener must be provided",
        ));
    }

    let mut join_set = JoinSet::new();
    for (listener, agent) in servers {
        join_set.spawn(agent.serve(listener));
    }

    let result = match join_set.join_next().await {
        Some(Ok(res)) => res,
        Some(Err(join_err)) => Err(std::io::Error::other(format!(
            "protocol server task failed: {join_err}"
        ))),
        None => Ok(()),
    };
    join_set.abort_all();
    result
}

async fn run_with_idle_management(
    servers: Vec<(ActivityListener, Arc<dyn ProtocolAgent>)>,
    pin_provider: Arc<dyn pinentry::PinProvider>,
    idle_tracker: IdleTracker,
    active_timeout: Option<Duration>,
    return_on_idle: bool,
) -> Result<(), std::io::Error> {
    let Some(timeout) = active_timeout else {
        return serve_protocols(servers).await;
    };

    let agents: Arc<[Arc<dyn ProtocolAgent>]> =
        servers.iter().map(|(_, agent)| Arc::clone(agent)).collect();
    if return_on_idle {
        let result = run_with_idle_once(serve_protocols(servers), &idle_tracker, timeout).await;
        disconnect_all(&agents, pin_provider.as_ref()).await;
        return result;
    }

    run_with_idle(
        serve_protocols(servers),
        &idle_tracker,
        timeout,
        move || {
            let agents = Arc::clone(&agents);
            let pin_provider = Arc::clone(&pin_provider);
            async move {
                disconnect_all(&agents, pin_provider.as_ref()).await;
            }
        },
    )
    .await
}

pub async fn run(
    listeners: BTreeMap<Protocol, UnixListener>,
    options: AgentOptions,
) -> Result<(), std::io::Error> {
    if listeners.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one protocol listener must be provided",
        ));
    }

    let AgentOptions {
        piv,
        openpgp,
        pinentry_binary,
        connection_mode,
        idle_timeout,
        return_on_idle,
        pin_cache,
        gpg_version,
    } = options;
    let pinentry = pinentry::SystemPinentry::new(pinentry_binary);
    let (pin_provider, _pin_cache_sweeper_guard): (
        Arc<dyn pinentry::PinProvider>,
        Option<AbortOnDrop>,
    ) = match pin_cache {
        PinCacheStrategy::None => (Arc::new(pinentry::DirectPinProvider::new(pinentry)), None),
        PinCacheStrategy::Memory { ttl, max_ttl } => {
            let (provider, sweeper) =
                pin_cache::MemoryCachedPinProvider::new(pinentry, ttl, max_ttl);
            (Arc::new(provider), Some(sweeper))
        }
        PinCacheStrategy::Pinentry => (
            Arc::new(pinentry::ExternalCachedPinProvider::new(pinentry)),
            None,
        ),
    };
    let idle_tracker = IdleTracker::new();

    let gpg_piv_slots = piv.as_ref().and_then(|opts| opts.gpg_slots.clone());
    let ctx = AgentContext {
        piv: piv.map(|opts| {
            let filter = opts.card_filter();
            PivCard::new(
                filter,
                opts.ssh_slots,
                Arc::clone(&pin_provider),
                connection_mode,
            )
        }),
        openpgp: openpgp.map(|opts| {
            let filter = opts.card_filter();
            OpenPgpCard::new(filter, Arc::clone(&pin_provider), connection_mode)
        }),
        pin_provider: Arc::clone(&pin_provider),
        gpg_version: gpg_version.unwrap_or_else(|| DEFAULT_GPG_VERSION.to_owned()),
        gpg_piv_slots,
    };

    let mut servers = Vec::with_capacity(listeners.len());
    for (protocol, listener) in listeners {
        let socket_name = listener_socket_name(&listener);
        let agent = protocol.build(&ctx, socket_name)?;
        servers.push((ActivityListener::new(listener, idle_tracker.clone()), agent));
    }

    run_with_idle_management(
        servers,
        pin_provider,
        idle_tracker,
        resolve_active_timeout(idle_timeout),
        return_on_idle,
    )
    .await
}

fn resolve_active_timeout(idle_timeout: Option<Duration>) -> Option<Duration> {
    idle_timeout.filter(|timeout| !timeout.is_zero())
}

#[cfg(test)]
mod tests {
    use super::{AgentOptions, resolve_active_timeout, run};
    use std::collections::BTreeMap;
    use std::time::Duration;

    #[tokio::test]
    async fn run_rejects_empty_listeners() {
        let err = run(BTreeMap::new(), AgentOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn resolve_active_timeout_ignores_zero_and_none() {
        assert_eq!(resolve_active_timeout(None), None);
        assert_eq!(resolve_active_timeout(Some(Duration::ZERO)), None);
        assert_eq!(
            resolve_active_timeout(Some(Duration::from_secs(30))),
            Some(Duration::from_secs(30))
        );
    }
}
