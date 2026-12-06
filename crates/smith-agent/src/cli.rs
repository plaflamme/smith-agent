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

    /// PIV slot(s) to expose (repeatable or comma-separated; e.g. 9a,9c,9d,9e,82-95,auth,sig,key-management,card-auth,retired1-retired20)
    #[arg(
        long = "piv-slot",
        value_name = "SLOT",
        value_delimiter = ',',
        value_parser = parse_piv_slot
    )]
    pub piv_slots: Vec<PivSlot>,

    /// Smart-card connection mode
    #[arg(long, value_enum, default_value_t = ConnectionSelection::Auto)]
    pub connection: ConnectionSelection,

    /// Idle timeout after which persistent smart-card sessions are released (0 disables; e.g. 30s, 30m, 1h)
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
    applet: AppletSelection,
    slots: Vec<PivSlot>,
) -> Result<Option<Vec<PivSlot>>, String> {
    if slots.is_empty() {
        return Ok(None);
    }
    if applet == AppletSelection::OpenPgp {
        return Err("--piv-slot cannot be used with --applet=openpgp.".to_owned());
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
    use super::{
        AppletSelection, Cli, ConnectionSelection, PinCacheMode, resolve_pin_cache,
        resolve_piv_slots,
    };
    use crate::protocol::Protocol;
    use clap::Parser;
    use smith_core::PinCacheStrategy;
    use smith_core::card::{PivSlot, Serial};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn cli_parses_serial_and_rejects_invalid() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.serial, None);

        let dec = Cli::try_parse_from(["smithd", "--serial", "12345678"]).unwrap();
        assert_eq!(dec.serial, Serial::new(12_345_678));

        let hex = Cli::try_parse_from(["smithd", "--serial=0x37806840"]).unwrap();
        assert_eq!(hex.serial, Serial::new(0x3780_6840));

        let hex_upper =
            Cli::try_parse_from(["smithd", "--serial", "0X0102030405060708090A0B0C0D0E0F10"])
                .unwrap();
        assert_eq!(
            hex_upper.serial,
            Serial::new(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10)
        );

        for invalid in ["", "0", "0x0", "0x", "not-a-serial", "-42"] {
            assert!(
                Cli::try_parse_from(["smithd", "--serial", invalid]).is_err(),
                "expected --serial {invalid:?} to fail"
            );
        }
    }

    #[test]
    fn cli_parses_ssh_gpg_and_age_socket_flags() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.ssh_socket, None);
        assert_eq!(default_cli.gpg_socket, None);
        assert_eq!(default_cli.age_socket, None);
        assert!(default_cli.protocol_sockets().is_empty());

        let ssh_long = Cli::try_parse_from(["smithd", "--ssh-socket", "/tmp/ssh.sock"]).unwrap();
        assert_eq!(ssh_long.ssh_socket, Some(PathBuf::from("/tmp/ssh.sock")));
        assert_eq!(ssh_long.gpg_socket, None);
        assert_eq!(ssh_long.age_socket, None);

        let ssh_alias = Cli::try_parse_from(["smithd", "--socket", "/tmp/legacy.sock"]).unwrap();
        assert_eq!(
            ssh_alias.ssh_socket,
            Some(PathBuf::from("/tmp/legacy.sock"))
        );
        assert_eq!(ssh_alias.gpg_socket, None);
        assert_eq!(ssh_alias.age_socket, None);

        let ssh_short = Cli::try_parse_from(["smithd", "-s", "/tmp/short.sock"]).unwrap();
        assert_eq!(ssh_short.ssh_socket, Some(PathBuf::from("/tmp/short.sock")));
        assert_eq!(ssh_short.gpg_socket, None);
        assert_eq!(ssh_short.age_socket, None);

        let gpg_only = Cli::try_parse_from(["smithd", "--gpg-socket", "/tmp/gpg.sock"]).unwrap();
        assert_eq!(gpg_only.ssh_socket, None);
        assert_eq!(gpg_only.gpg_socket, Some(PathBuf::from("/tmp/gpg.sock")));
        assert_eq!(gpg_only.age_socket, None);

        let age_only = Cli::try_parse_from(["smithd", "--age-socket", "/tmp/age.sock"]).unwrap();
        assert_eq!(age_only.ssh_socket, None);
        assert_eq!(age_only.gpg_socket, None);
        assert_eq!(age_only.age_socket, Some(PathBuf::from("/tmp/age.sock")));
        assert_eq!(
            age_only.protocol_sockets(),
            BTreeMap::from([(Protocol::Age, PathBuf::from("/tmp/age.sock"))])
        );

        let all = Cli::try_parse_from([
            "smithd",
            "--ssh-socket",
            "/tmp/ssh.sock",
            "--gpg-socket",
            "/tmp/gpg.sock",
            "--age-socket",
            "/tmp/age.sock",
        ])
        .unwrap();
        assert_eq!(
            all.protocol_sockets(),
            BTreeMap::from([
                (Protocol::Ssh, PathBuf::from("/tmp/ssh.sock")),
                (Protocol::Gpg, PathBuf::from("/tmp/gpg.sock")),
                (Protocol::Age, PathBuf::from("/tmp/age.sock")),
            ])
        );
    }

    #[test]
    fn cli_parses_gpg_version_and_rejects_invalid() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.gpg_version, None);

        let custom = Cli::try_parse_from(["smithd", "--gpg-version", "2.4.9"]).unwrap();
        assert_eq!(custom.gpg_version.as_deref(), Some("2.4.9"));

        let beta = Cli::try_parse_from(["smithd", "--gpg-version=2.5.1-beta1"]).unwrap();
        assert_eq!(beta.gpg_version.as_deref(), Some("2.5.1-beta1"));

        assert!(Cli::try_parse_from(["smithd", "--gpg-version", "2.4"]).is_err());
        assert!(Cli::try_parse_from(["smithd", "--gpg-version", ""]).is_err());
    }

    #[test]
    fn cli_parses_piv_slots_and_rejects_invalid() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.piv_slots, Vec::<PivSlot>::new());

        let cli = Cli::try_parse_from([
            "smithd",
            "--piv-slot",
            "9c,9d",
            "--piv-slot",
            "auth",
            "--piv-slot",
            "retired1,9c",
        ])
        .unwrap();
        assert_eq!(
            cli.piv_slots,
            vec![
                PivSlot::Signature,
                PivSlot::KeyManagement,
                PivSlot::Authentication,
                PivSlot::Retired(1),
                PivSlot::Signature,
            ]
        );

        assert!(Cli::try_parse_from(["smithd", "--piv-slot", "bogus"]).is_err());
    }

    #[test]
    fn resolve_piv_slots_deduplicates_and_rejects_openpgp_applet() {
        assert_eq!(resolve_piv_slots(AppletSelection::Auto, vec![]), Ok(None));
        assert_eq!(
            resolve_piv_slots(AppletSelection::OpenPgp, vec![]),
            Ok(None)
        );
        assert_eq!(
            resolve_piv_slots(
                AppletSelection::Piv,
                vec![
                    PivSlot::Signature,
                    PivSlot::KeyManagement,
                    PivSlot::Signature,
                ]
            ),
            Ok(Some(vec![PivSlot::Signature, PivSlot::KeyManagement]))
        );
        assert_eq!(
            resolve_piv_slots(AppletSelection::Auto, vec![PivSlot::Authentication]),
            Ok(Some(vec![PivSlot::Authentication]))
        );
        assert_eq!(
            resolve_piv_slots(AppletSelection::Both, vec![PivSlot::Retired(2)]),
            Ok(Some(vec![PivSlot::Retired(2)]))
        );

        let err =
            resolve_piv_slots(AppletSelection::OpenPgp, vec![PivSlot::Authentication]).unwrap_err();
        assert!(err.contains("--piv-slot"));
        assert!(err.contains("--applet=openpgp"));
    }

    #[test]
    fn cli_defaults_applet_connection_and_pin_cache() {
        let cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(cli.applet, AppletSelection::Auto);
        assert_eq!(cli.connection, ConnectionSelection::Auto);
        assert_eq!(cli.idle_timeout, Duration::from_mins(30));
        assert_eq!(cli.pin_cache, PinCacheMode::None);
        assert_eq!(cli.pin_cache_ttl, Duration::from_mins(10));
        assert_eq!(cli.pin_cache_max_ttl, Duration::ZERO);
    }

    #[test]
    fn cli_parses_idle_timeout_options() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.idle_timeout, Duration::from_mins(30));

        let five_min = Cli::try_parse_from(["smithd", "--idle-timeout", "5m"]).unwrap();
        assert_eq!(five_min.idle_timeout, Duration::from_secs(300));

        let disabled = Cli::try_parse_from(["smithd", "--idle-timeout", "0"]).unwrap();
        assert!(disabled.idle_timeout.is_zero());

        let bare_secs = Cli::try_parse_from(["smithd", "--idle-timeout", "45"]).unwrap();
        assert_eq!(bare_secs.idle_timeout, Duration::from_secs(45));

        let one_hour = Cli::try_parse_from(["smithd", "--idle-timeout", "1h"]).unwrap();
        assert_eq!(one_hour.idle_timeout, Duration::from_secs(3600));

        assert!(Cli::try_parse_from(["smithd", "--idle-timeout", "bogus"]).is_err());
    }

    #[test]
    fn cli_parses_explicit_pin_cache_options() {
        let cli = Cli::try_parse_from([
            "smithd",
            "--pin-cache=memory",
            "--pin-cache-ttl=30s",
            "--pin-cache-max-ttl=1h",
        ])
        .unwrap();
        assert_eq!(cli.pin_cache, PinCacheMode::Memory);
        assert_eq!(cli.pin_cache_ttl, Duration::from_secs(30));
        assert_eq!(cli.pin_cache_max_ttl, Duration::from_hours(1));

        let pinentry_cli = Cli::try_parse_from(["smithd", "--pin-cache=pinentry"]).unwrap();
        assert_eq!(pinentry_cli.pin_cache, PinCacheMode::Pinentry);
    }

    #[test]
    fn resolve_pin_cache_validates_ttl_and_max_ttl() {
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
            resolve_pin_cache(
                PinCacheMode::Memory,
                Duration::from_mins(10),
                Duration::ZERO,
            ),
            Ok(PinCacheStrategy::Memory {
                ttl: Duration::from_mins(10),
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

    #[test]
    fn cli_parses_all_applet_and_connection_variants() {
        for (applet_arg, expected_applet) in [
            ("auto", AppletSelection::Auto),
            ("piv", AppletSelection::Piv),
            ("openpgp", AppletSelection::OpenPgp),
            ("both", AppletSelection::Both),
        ] {
            for (conn_arg, expected_conn) in [
                ("auto", ConnectionSelection::Auto),
                ("persistent", ConnectionSelection::Persistent),
                ("ephemeral", ConnectionSelection::Ephemeral),
            ] {
                let cli = Cli::try_parse_from([
                    "smithd",
                    "--applet",
                    applet_arg,
                    "--connection",
                    conn_arg,
                ])
                .unwrap();
                assert_eq!(cli.applet, expected_applet);
                assert_eq!(cli.connection, expected_conn);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn harden_process_memory_disables_core_dumps() {
        super::harden_process_memory();

        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `limit` points to writable stack storage for `libc::rlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, limit.as_mut_ptr()) };
        assert_eq!(rc, 0, "getrlimit(RLIMIT_CORE) failed");
        // SAFETY: `getrlimit` succeeded and initialized `limit`.
        let limit = unsafe { limit.assume_init() };
        assert_eq!(limit.rlim_cur, 0);
        assert_eq!(limit.rlim_max, 0);
    }
}
