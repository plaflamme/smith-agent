use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use smith_core::PinCacheStrategy;
use smith_core::card::{PivSlot, Serial, parse_piv_slot};

use crate::parse::{parse_duration, parse_gpg_version};
use crate::protocol::Protocol;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum AppletSelection {
    #[default]
    Auto,
    Piv,
    #[value(name = "openpgp")]
    OpenPgp,
    Both,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum ConnectionSelection {
    #[default]
    Auto,
    Persistent,
    Ephemeral,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum PinCacheMode {
    #[default]
    None,
    Memory,
    Pinentry,
}

#[derive(Parser)]
pub struct Cli {
    #[command(flatten)]
    pub verbosity: clap_verbosity_flag::Verbosity,

    /// Bind the SSH agent to the specified Unix-domain socket.
    #[arg(
        short = 's',
        long = "ssh-socket",
        alias = "socket",
        value_name = "PATH"
    )]
    pub ssh_socket: Option<PathBuf>,

    /// Bind the GPG agent to the specified Unix-domain socket.
    #[arg(long = "gpg-socket", value_name = "PATH")]
    pub gpg_socket: Option<PathBuf>,

    /// Bind the age plugin agent to the specified Unix-domain socket.
    #[arg(long = "age-socket", value_name = "PATH")]
    pub age_socket: Option<PathBuf>,

    /// Version reported by the GPG agent for `GETINFO version` and `SCD GETINFO version` (e.g. 2.4.9)
    #[arg(
        long = "gpg-version",
        value_name = "VERSION",
        value_parser = parse_gpg_version
    )]
    pub gpg_version: Option<String>,

    /// Smart-card reader whose name contains this text (case-insensitive)
    #[arg(short = 'r', long)]
    pub reader: Option<String>,

    /// Pin to a specific smart-card serial number (decimal or 0x-prefixed hex; e.g. 12345678 or 0x37806840)
    #[arg(long, value_name = "SERIAL")]
    pub serial: Option<Serial>,

    /// Path or name of the pinentry binary to use for PIN prompts
    #[arg(short = 'p', long)]
    pub pinentry: Option<String>,

    /// Smart-card applet to expose
    #[arg(long, value_enum, default_value_t = AppletSelection::Auto)]
    pub applet: AppletSelection,

    /// PIV slot(s) to expose for SSH (repeatable or comma-separated; e.g. 9a,9c,9d,9e,82-95,auth,sig,key-management,card-auth,retired1-retired20)
    #[arg(
        long = "ssh-piv-slot",
        value_name = "SLOT",
        value_delimiter = ',',
        value_parser = parse_piv_slot
    )]
    pub ssh_piv_slots: Vec<PivSlot>,

    /// PIV slot(s) to expose for GPG (repeatable or comma-separated; e.g. 9a,9c,9d,9e,82-95,auth,sig,key-management,card-auth,retired1-retired20)
    #[arg(
        long = "gpg-piv-slot",
        value_name = "SLOT",
        value_delimiter = ',',
        value_parser = parse_piv_slot
    )]
    pub gpg_piv_slots: Vec<PivSlot>,

    /// Smart-card connection mode
    #[arg(long, value_enum, default_value_t = ConnectionSelection::Auto)]
    pub connection: ConnectionSelection,

    /// Idle timeout after which caches are cleared, smart-card sessions are released, and socket-activated daemons exit (0 disables; e.g. 30s, 30m, 1h)
    #[arg(
        long,
        value_name = "DURATION",
        default_value = "30m",
        value_parser = parse_duration
    )]
    pub idle_timeout: Duration,

    /// PIN caching strategy
    #[arg(long, value_enum, default_value_t = PinCacheMode::None)]
    pub pin_cache: PinCacheMode,

    /// Sliding TTL for cached PINs (e.g. 30s, 10m, 1h)
    #[arg(long, value_parser = parse_duration, default_value = "10m")]
    pub pin_cache_ttl: Duration,

    /// Optional absolute maximum lifetime for cached PINs (0 disables the cap)
    #[arg(long, value_parser = parse_duration, default_value = "0")]
    pub pin_cache_max_ttl: Duration,
}

impl Cli {
    pub fn protocol_sockets(&self) -> BTreeMap<Protocol, PathBuf> {
        let mut sockets = BTreeMap::new();
        if let Some(path) = &self.ssh_socket {
            sockets.insert(Protocol::Ssh, path.clone());
        }
        if let Some(path) = &self.gpg_socket {
            sockets.insert(Protocol::Gpg, path.clone());
        }
        if let Some(path) = &self.age_socket {
            sockets.insert(Protocol::Age, path.clone());
        }
        sockets
    }
}

pub fn resolve_pin_cache(
    mode: PinCacheMode,
    ttl: Duration,
    max_ttl: Duration,
) -> Result<PinCacheStrategy, String> {
    match mode {
        PinCacheMode::None => Ok(PinCacheStrategy::None),
        PinCacheMode::Memory => {
            if ttl.is_zero() {
                return Err(
                    "--pin-cache-ttl must be greater than 0 when --pin-cache=memory is enabled."
                        .to_owned(),
                );
            }
            let max_ttl = (!max_ttl.is_zero()).then_some(max_ttl);
            Ok(PinCacheStrategy::Memory { ttl, max_ttl })
        }
        PinCacheMode::Pinentry => Ok(PinCacheStrategy::Pinentry),
    }
}

pub fn resolve_piv_slots(
    flag_name: &str,
    applet: AppletSelection,
    slots: Vec<PivSlot>,
) -> Result<Option<Vec<PivSlot>>, String> {
    if slots.is_empty() {
        return Ok(None);
    }
    if applet == AppletSelection::OpenPgp {
        return Err(format!("{flag_name} cannot be used with --applet=openpgp."));
    }
    let mut deduped = Vec::with_capacity(slots.len());
    for slot in slots {
        if !deduped.contains(&slot) {
            deduped.push(slot);
        }
    }
    Ok(Some(deduped))
}

#[cfg(unix)]
pub fn harden_process_memory() {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, initialized `libc::rlimit` passed by const pointer
    // for the duration of the `setrlimit` call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) } != 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "failed to disable core dumps (RLIMIT_CORE=0)"
        );
    }

    #[cfg(target_os = "linux")]
    if let Err(errno) = prctl::set_dumpable(false) {
        tracing::warn!(
            error = %std::io::Error::from_raw_os_error(errno),
            "failed to disable process dumpability (PR_SET_DUMPABLE=0)"
        );
    }
}

#[cfg(not(unix))]
pub fn harden_process_memory() {}

#[cfg(test)]
mod tests {
    use super::{AppletSelection, Cli, PinCacheMode, resolve_pin_cache, resolve_piv_slots};
    use crate::protocol::Protocol;
    use clap::Parser;
    use smith_core::PinCacheStrategy;
    use smith_core::card::PivSlot;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn cli_protocol_sockets_and_piv_slots() {
        let cli = Cli::try_parse_from([
            "smithd",
            "--socket",
            "/tmp/ssh.sock",
            "--gpg-socket",
            "/tmp/gpg.sock",
            "--age-socket",
            "/tmp/age.sock",
            "--ssh-piv-slot",
            "9c,auth,9c",
            "--gpg-piv-slot",
            "key-management,9c,9d",
        ])
        .unwrap();
        assert_eq!(
            cli.protocol_sockets(),
            BTreeMap::from([
                (Protocol::Ssh, PathBuf::from("/tmp/ssh.sock")),
                (Protocol::Gpg, PathBuf::from("/tmp/gpg.sock")),
                (Protocol::Age, PathBuf::from("/tmp/age.sock")),
            ])
        );
        assert_eq!(
            resolve_piv_slots("--ssh-piv-slot", AppletSelection::Auto, cli.ssh_piv_slots),
            Ok(Some(vec![PivSlot::Signature, PivSlot::Authentication]))
        );
        assert_eq!(
            resolve_piv_slots("--gpg-piv-slot", AppletSelection::Auto, cli.gpg_piv_slots),
            Ok(Some(vec![PivSlot::KeyManagement, PivSlot::Signature]))
        );
        assert!(
            resolve_piv_slots(
                "--ssh-piv-slot",
                AppletSelection::OpenPgp,
                vec![PivSlot::Authentication]
            )
            .is_err()
        );
        assert!(
            resolve_piv_slots(
                "--gpg-piv-slot",
                AppletSelection::OpenPgp,
                vec![PivSlot::KeyManagement]
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_pin_cache_modes() {
        assert_eq!(
            resolve_pin_cache(PinCacheMode::None, Duration::ZERO, Duration::ZERO),
            Ok(PinCacheStrategy::None)
        );
        assert_eq!(
            resolve_pin_cache(PinCacheMode::Pinentry, Duration::ZERO, Duration::ZERO),
            Ok(PinCacheStrategy::Pinentry)
        );
        assert!(resolve_pin_cache(PinCacheMode::Memory, Duration::ZERO, Duration::ZERO).is_err());
        assert_eq!(
            resolve_pin_cache(PinCacheMode::Memory, Duration::from_mins(5), Duration::ZERO),
            Ok(PinCacheStrategy::Memory {
                ttl: Duration::from_mins(5),
                max_ttl: None,
            })
        );
        assert_eq!(
            resolve_pin_cache(
                PinCacheMode::Memory,
                Duration::from_mins(5),
                Duration::from_hours(1),
            ),
            Ok(PinCacheStrategy::Memory {
                ttl: Duration::from_mins(5),
                max_ttl: Some(Duration::from_hours(1)),
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn harden_process_memory_disables_core_dumps() {
        super::harden_process_memory();

        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `limit` points to writable stack storage for `libc::rlimit`.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_CORE, limit.as_mut_ptr()) },
            0
        );
        // SAFETY: `getrlimit` succeeded and initialized `limit`.
        let limit = unsafe { limit.assume_init() };
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));

        #[cfg(target_os = "linux")]
        assert_eq!(prctl::get_dumpable(), Ok(false));
    }
}
