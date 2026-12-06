use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use smith_core::{
    AgentContext, ConnectionMode, PinCacheStrategy, ProtocolAgent,
    card::{self, OpenPgpCard, PivCard, PivSlot, Serial},
    idle::{AbortOnDrop, IdleTracker, run_idle_disconnect_loop, run_with_idle_exit},
    pin_cache, pinentry,
};
use tokio::net::UnixListener;
use tokio::task::JoinSet;
use tracing::debug;

use crate::protocol::{DEFAULT_GPG_VERSION, Protocol};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PivOptions {
    pub reader_filter: Option<String>,
    pub serial: Option<Serial>,
    pub slots: Option<Vec<PivSlot>>,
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
    pub exit_on_idle: bool,
    pub pin_cache: PinCacheStrategy,
    pub gpg_version: Option<String>,
}

fn bind_unix_socket(path: &Path) -> Result<UnixListener, std::io::Error> {
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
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
    servers: Vec<(UnixListener, Arc<dyn ProtocolAgent>)>,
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
    servers: Vec<(UnixListener, Arc<dyn ProtocolAgent>)>,
    pin_provider: Arc<dyn pinentry::PinProvider>,
    idle_tracker: IdleTracker,
    active_timeout: Option<Duration>,
    exit_on_idle: bool,
) -> Result<(), std::io::Error> {
    let agents: Arc<[Arc<dyn ProtocolAgent>]> =
        servers.iter().map(|(_, agent)| Arc::clone(agent)).collect();

    let Some(timeout) = active_timeout else {
        return serve_protocols(servers).await;
    };

    if exit_on_idle {
        let server = serve_protocols(servers);
        return run_with_idle_exit(server, &idle_tracker, timeout, move || async move {
            disconnect_all(&agents, pin_provider.as_ref()).await;
        })
        .await;
    }

    let idle_agents = Arc::clone(&agents);
    let idle_pin_provider = Arc::clone(&pin_provider);
    let _idle_guard = AbortOnDrop(tokio::spawn(run_idle_disconnect_loop(
        idle_tracker,
        timeout,
        move || {
            let idle_agents = Arc::clone(&idle_agents);
            let idle_pin_provider = Arc::clone(&idle_pin_provider);
            async move {
                debug!(
                    ?timeout,
                    "idle timeout elapsed; disconnecting persistent session"
                );
                disconnect_all(&idle_agents, idle_pin_provider.as_ref()).await;
            }
        },
    )));

    let result = serve_protocols(servers).await;
    disconnect_all(&agents, pin_provider.as_ref()).await;
    result
}

pub async fn run_protocols(
    sockets: BTreeMap<Protocol, PathBuf>,
    options: AgentOptions,
) -> Result<(), std::io::Error> {
    if sockets.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one protocol socket must be provided",
        ));
    }
    for protocol in sockets.keys() {
        protocol.validate_options(&options)?;
    }

    let mut listeners = BTreeMap::new();
    for (protocol, path) in sockets {
        let listener = bind_unix_socket(&path)?;
        listeners.insert(protocol, listener);
    }

    run_with_listeners(listeners, options).await
}

pub async fn run_with_listeners(
    listeners: BTreeMap<Protocol, UnixListener>,
    options: AgentOptions,
) -> Result<(), std::io::Error> {
    if listeners.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one protocol listener must be provided",
        ));
    }
    for protocol in listeners.keys() {
        protocol.validate_options(&options)?;
    }

    let AgentOptions {
        piv,
        openpgp,
        pinentry_binary,
        connection_mode,
        idle_timeout,
        exit_on_idle,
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

    let ctx = AgentContext {
        piv: piv.map(|opts| {
            let filter = opts.card_filter();
            PivCard::new(
                filter,
                opts.slots,
                Arc::clone(&pin_provider),
                connection_mode,
            )
        }),
        openpgp: openpgp.map(|opts| {
            let filter = opts.card_filter();
            OpenPgpCard::new(filter, Arc::clone(&pin_provider), connection_mode)
        }),
        pin_provider: Arc::clone(&pin_provider),
        idle_tracker: idle_tracker.clone(),
        gpg_version: gpg_version.unwrap_or_else(|| DEFAULT_GPG_VERSION.to_owned()),
    };

    let mut servers = Vec::with_capacity(listeners.len());
    for (protocol, listener) in listeners {
        let socket_name = listener_socket_name(&listener);
        let agent = protocol.build(&ctx, socket_name)?;
        servers.push((listener, agent));
    }

    let active_timeout = if connection_mode == ConnectionMode::Persistent {
        idle_timeout.filter(|timeout| !timeout.is_zero())
    } else {
        None
    };

    run_with_idle_management(
        servers,
        pin_provider,
        idle_tracker,
        active_timeout,
        exit_on_idle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{AgentOptions, OpenPgpOptions, PivOptions, run_protocols, run_with_listeners};
    use crate::protocol::Protocol;
    use smith_core::{ConnectionMode, PinCacheStrategy};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    struct RemoveFileOnDrop(PathBuf);

    impl Drop for RemoveFileOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn mock_piv() -> PivOptions {
        PivOptions {
            reader_filter: Some("mock-reader".to_owned()),
            ..Default::default()
        }
    }

    fn mock_openpgp() -> OpenPgpOptions {
        OpenPgpOptions {
            reader_filter: Some("mock-reader".to_owned()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn run_with_listener_exits_cleanly_on_idle_in_socket_activated_mode() {
        let socket_path =
            std::env::temp_dir().join(format!("smith-agent-idle-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket_path);
        let _cleanup = RemoveFileOnDrop(socket_path.clone());
        let listener = UnixListener::bind(&socket_path).unwrap();

        let client_path = socket_path.clone();
        let client_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let stream = UnixStream::connect(&client_path).await.unwrap();
            stream.writable().await.unwrap();
            let req = [0_u8, 0, 0, 1, 11];
            assert_eq!(stream.try_write(&req).unwrap(), req.len());

            stream.readable().await.unwrap();
            let mut buf = [0_u8; 32];
            assert!(stream.try_read(&mut buf).unwrap() >= 5);
        });

        let start = Instant::now();
        let result = run_with_listeners(
            BTreeMap::from([(Protocol::Ssh, listener)]),
            AgentOptions {
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(80)),
                exit_on_idle: true,
                ..Default::default()
            },
        )
        .await;

        client_task.await.unwrap();
        assert!(result.is_ok());
        assert!(
            start.elapsed() >= Duration::from_millis(100),
            "expected SSH agent request at 40ms to reset 80ms idle timer, elapsed: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn run_protocols_and_run_with_listeners_reject_empty_protocols() {
        let err = run_protocols(BTreeMap::new(), AgentOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let err = run_with_listeners(BTreeMap::new(), AgentOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn run_protocols_and_run_with_listeners_reject_gpg_without_openpgp() {
        let pid = std::process::id();
        let gpg_path = std::env::temp_dir().join(format!("smith-agent-gpg-noop-{pid}.sock"));
        let _ = std::fs::remove_file(&gpg_path);
        let _gpg_cleanup = RemoveFileOnDrop(gpg_path.clone());

        let err = run_protocols(
            BTreeMap::from([(Protocol::Gpg, gpg_path.clone())]),
            AgentOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            !gpg_path.exists(),
            "run_protocols should validate options before binding sockets"
        );

        let gpg_listener = UnixListener::bind(&gpg_path).unwrap();
        let err = run_with_listeners(
            BTreeMap::from([(Protocol::Gpg, gpg_listener)]),
            AgentOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn run_with_listeners_serves_ssh_and_gpg_concurrently_with_shared_idle_timer() {
        let pid = std::process::id();
        let ssh_path = std::env::temp_dir().join(format!("smith-agent-dual-ssh-{pid}.sock"));
        let gpg_path = std::env::temp_dir().join(format!("smith-agent-dual-gpg-{pid}.sock"));
        let _ = std::fs::remove_file(&ssh_path);
        let _ = std::fs::remove_file(&gpg_path);
        let _ssh_cleanup = RemoveFileOnDrop(ssh_path.clone());
        let _gpg_cleanup = RemoveFileOnDrop(gpg_path.clone());

        let ssh_listener = UnixListener::bind(&ssh_path).unwrap();
        let gpg_listener = UnixListener::bind(&gpg_path).unwrap();

        let ssh_client_path = ssh_path.clone();
        let gpg_client_path = gpg_path.clone();
        let client_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let gpg_stream = UnixStream::connect(&gpg_client_path).await.unwrap();
            let (read_half, mut write_half) = gpg_stream.into_split();
            let mut reader = BufReader::new(read_half);

            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"));

            write_half.write_all(b"NOP\n").await.unwrap();
            write_half.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"));

            write_half.write_all(b"GETINFO version\n").await.unwrap();
            write_half.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("D "));
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"));

            write_half.write_all(b"BYE\n").await.unwrap();
            write_half.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"));
            drop(write_half);
            drop(reader);

            tokio::time::sleep(Duration::from_millis(60)).await;
            let ssh_stream = UnixStream::connect(&ssh_client_path).await.unwrap();
            ssh_stream.writable().await.unwrap();
            let req = [0_u8, 0, 0, 1, 11];
            assert_eq!(ssh_stream.try_write(&req).unwrap(), req.len());

            ssh_stream.readable().await.unwrap();
            let mut buf = [0_u8; 32];
            assert!(ssh_stream.try_read(&mut buf).unwrap() >= 5);
        });

        let start = Instant::now();
        let result = run_with_listeners(
            BTreeMap::from([(Protocol::Ssh, ssh_listener), (Protocol::Gpg, gpg_listener)]),
            AgentOptions {
                openpgp: Some(mock_openpgp()),
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(120)),
                exit_on_idle: true,
                ..Default::default()
            },
        )
        .await;

        client_task.await.unwrap();
        assert!(result.is_ok());
        assert!(
            start.elapsed() >= Duration::from_millis(200),
            "expected SSH (50ms) and GPG (110ms) requests to both reset 120ms shared idle timer, elapsed: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn run_with_listeners_reports_configured_gpg_version() {
        let gpg_path = std::env::temp_dir().join(format!(
            "smith-agent-gpg-version-test-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&gpg_path);
        let _gpg_guard = RemoveFileOnDrop(gpg_path.clone());

        let gpg_listener = UnixListener::bind(&gpg_path).unwrap();
        let client_path = gpg_path.clone();

        let client_task = tokio::spawn(async move {
            let stream = UnixStream::connect(&client_path).await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);

            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"));

            for cmd in ["GETINFO version\n", "SCD GETINFO version\n"] {
                write_half.write_all(cmd.as_bytes()).await.unwrap();
                write_half.flush().await.unwrap();
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), "D 2.5.1");
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), "OK");
            }

            write_half.write_all(b"BYE\n").await.unwrap();
            write_half.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"));
        });

        let result = run_with_listeners(
            BTreeMap::from([(Protocol::Gpg, gpg_listener)]),
            AgentOptions {
                openpgp: Some(mock_openpgp()),
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(80)),
                exit_on_idle: true,
                gpg_version: Some("2.5.1".to_owned()),
                ..Default::default()
            },
        )
        .await;

        client_task.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn run_with_listeners_with_memory_pin_cache_runs_in_persistent_and_ephemeral_modes() {
        let persistent_path = std::env::temp_dir().join(format!(
            "smith-agent-memcache-persistent-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&persistent_path);
        let _persistent_cleanup = RemoveFileOnDrop(persistent_path.clone());
        let persistent_listener = UnixListener::bind(&persistent_path).unwrap();

        let client_path = persistent_path.clone();
        let client_task = tokio::spawn(async move {
            let stream = UnixStream::connect(&client_path).await.unwrap();
            stream.writable().await.unwrap();
            let req = [0_u8, 0, 0, 1, 11];
            assert_eq!(stream.try_write(&req).unwrap(), req.len());
            stream.readable().await.unwrap();
            let mut buf = [0_u8; 32];
            assert!(stream.try_read(&mut buf).unwrap() >= 5);
        });

        let result = run_with_listeners(
            BTreeMap::from([(Protocol::Ssh, persistent_listener)]),
            AgentOptions {
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(60)),
                exit_on_idle: true,
                pin_cache: PinCacheStrategy::Memory {
                    ttl: Duration::from_millis(30),
                    max_ttl: Some(Duration::from_millis(60)),
                },
                ..Default::default()
            },
        )
        .await;
        client_task.await.unwrap();
        assert!(result.is_ok());

        let ephemeral_path = std::env::temp_dir().join(format!(
            "smith-agent-memcache-ephemeral-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&ephemeral_path);
        let _ephemeral_cleanup = RemoveFileOnDrop(ephemeral_path.clone());
        let ephemeral_listener = UnixListener::bind(&ephemeral_path).unwrap();

        let server_task = tokio::spawn(run_with_listeners(
            BTreeMap::from([(Protocol::Ssh, ephemeral_listener)]),
            AgentOptions {
                connection_mode: ConnectionMode::Ephemeral,
                idle_timeout: None,
                exit_on_idle: false,
                pin_cache: PinCacheStrategy::Memory {
                    ttl: Duration::from_millis(30),
                    max_ttl: None,
                },
                ..Default::default()
            },
        ));

        let stream = UnixStream::connect(&ephemeral_path).await.unwrap();
        stream.writable().await.unwrap();
        let req = [0_u8, 0, 0, 1, 11];
        assert_eq!(stream.try_write(&req).unwrap(), req.len());
        stream.readable().await.unwrap();
        let mut buf = [0_u8; 32];
        assert!(stream.try_read(&mut buf).unwrap() >= 5);

        server_task.abort();
        let err = server_task.await.unwrap_err();
        assert!(err.is_cancelled());
    }

    #[tokio::test]
    async fn run_with_listeners_age_requires_piv_options() {
        let age_path = std::env::temp_dir().join(format!(
            "smith-agent-age-missing-piv-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&age_path);
        let _age_guard = RemoveFileOnDrop(age_path.clone());
        let age_listener = UnixListener::bind(&age_path).unwrap();

        let err = run_with_listeners(
            BTreeMap::from([(Protocol::Age, age_listener)]),
            AgentOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("age protocol requires PIV options")
        );
    }

    #[tokio::test]
    async fn run_with_listeners_age_serves_and_exits_on_idle() {
        let age_path =
            std::env::temp_dir().join(format!("smith-agent-age-idle-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&age_path);
        let _age_guard = RemoveFileOnDrop(age_path.clone());
        let age_listener = UnixListener::bind(&age_path).unwrap();

        let client_path = age_path.clone();
        let client_task = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&client_path).await.unwrap();
            stream.write_all(b"unknown\n").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let result = run_with_listeners(
            BTreeMap::from([(Protocol::Age, age_listener)]),
            AgentOptions {
                piv: Some(mock_piv()),
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(60)),
                exit_on_idle: true,
                ..Default::default()
            },
        )
        .await;

        client_task.await.unwrap();
        assert!(result.is_ok());
    }
}
