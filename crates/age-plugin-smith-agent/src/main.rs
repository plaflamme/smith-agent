mod client;
mod identity;
mod query;
mod recipient;

use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;

use age_plugin::{PluginHandler, run_state_machine};
use clap::{Args, Parser, ValueEnum};
use smith_agent_age_ipc::client::Client;

use crate::{
    client::connect_unix_socket,
    identity::SmithIdentityPlugin,
    query::{parse_retired_slot, parse_serial, run_identity, run_list},
    recipient::SmithRecipientPlugin,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum StateMachine {
    #[value(name = "recipient-v1")]
    RecipientV1,
    #[value(name = "identity-v1")]
    IdentityV1,
}

impl StateMachine {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RecipientV1 => "recipient-v1",
            Self::IdentityV1 => "identity-v1",
        }
    }
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
struct ModeArgs {
    /// Run as an age plugin state machine (`recipient-v1` or `identity-v1`).
    #[arg(long, value_enum, value_name = "STATE_MACHINE")]
    age_plugin: Option<StateMachine>,

    /// List available smart-card age recipients.
    #[arg(long)]
    list: bool,

    /// List all smart-card age recipients including unconfigured/additional slots.
    #[arg(long)]
    list_all: bool,

    /// Print smart-card age identity string(s).
    #[arg(long)]
    identity: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "age-plugin-smith-agent",
    version,
    about = "age plugin CLI for smithd"
)]
struct Cli {
    #[command(flatten)]
    mode: ModeArgs,

    /// Optional card serial filter for `--identity`.
    #[arg(
        long,
        value_name = "SERIAL",
        conflicts_with_all = ["age_plugin", "list", "list_all"],
        value_parser = parse_serial
    )]
    serial: Option<std::num::NonZeroU32>,

    /// Optional PIV retired slot filter (`0x82..=0x95`) for `--identity`.
    #[arg(
        long,
        value_name = "SLOT",
        conflicts_with_all = ["age_plugin", "list", "list_all"],
        value_parser = parse_retired_slot
    )]
    slot: Option<u8>,

    /// Path to the smithd age Unix socket [env: `SMITH_AGE_SOCK`].
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
}

type UnixConnector = Box<dyn FnMut() -> Result<Client<UnixStream>, String>>;

struct SmithPluginHandler {
    socket: Option<PathBuf>,
}

impl SmithPluginHandler {
    fn connector(self) -> UnixConnector {
        let socket = self.socket;
        Box::new(move || connect_unix_socket(socket.as_deref()))
    }
}

impl PluginHandler for SmithPluginHandler {
    type RecipientV1 = SmithRecipientPlugin<UnixStream, UnixConnector>;
    type IdentityV1 = SmithIdentityPlugin<UnixStream, UnixConnector>;

    fn recipient_v1(self) -> io::Result<Self::RecipientV1> {
        Ok(SmithRecipientPlugin::new(self.connector()))
    }

    fn identity_v1(self) -> io::Result<Self::IdentityV1> {
        Ok(SmithIdentityPlugin::new(self.connector()))
    }
}

fn execute_cli(cli: &Cli) -> Result<(), String> {
    if let Some(state_machine) = cli.mode.age_plugin {
        let handler = SmithPluginHandler {
            socket: cli.socket.clone(),
        };
        return run_state_machine(state_machine.as_str(), handler)
            .map_err(|err| format!("plugin state machine error: {err}"));
    }

    let mut client = connect_unix_socket(cli.socket.as_deref())?;
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    if cli.mode.list {
        run_list(&mut client, false, &mut stdout, &mut stderr)
    } else if cli.mode.list_all {
        run_list(&mut client, true, &mut stdout, &mut stderr)
    } else if cli.mode.identity {
        run_identity(&mut client, cli.serial, cli.slot, &mut stdout, &mut stderr)
    } else {
        Err("no operation mode selected".to_owned())
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(err) = execute_cli(&cli) {
        eprintln!("age-plugin-smith-agent: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_age_plugin_modes() {
        let recipient =
            Cli::try_parse_from(["age-plugin-smith-agent", "--age-plugin", "recipient-v1"])
                .expect("recipient-v1 should parse");
        assert_eq!(recipient.mode.age_plugin, Some(StateMachine::RecipientV1));

        let identity =
            Cli::try_parse_from(["age-plugin-smith-agent", "--age-plugin", "identity-v1"])
                .expect("identity-v1 should parse");
        assert_eq!(identity.mode.age_plugin, Some(StateMachine::IdentityV1));
    }

    #[test]
    fn cli_rejects_invalid_age_plugin_state_machine() {
        let err = Cli::try_parse_from(["age-plugin-smith-agent", "--age-plugin", "invalid-v1"])
            .expect_err("invalid state machine should fail");
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn cli_parses_query_modes_and_identity_filters() {
        let list = Cli::try_parse_from(["age-plugin-smith-agent", "--list"]).unwrap();
        assert!(list.mode.list);

        let list_all = Cli::try_parse_from(["age-plugin-smith-agent", "--list-all"]).unwrap();
        assert!(list_all.mode.list_all);

        let identity = Cli::try_parse_from([
            "age-plugin-smith-agent",
            "--identity",
            "--serial",
            "12345678",
            "--slot",
            "0x82",
            "--socket",
            "/tmp/custom.socket",
        ])
        .unwrap();
        assert!(identity.mode.identity);
        assert_eq!(
            identity.serial.map(std::num::NonZeroU32::get),
            Some(12_345_678)
        );
        assert_eq!(identity.slot, Some(0x82));
        assert_eq!(identity.socket, Some(PathBuf::from("/tmp/custom.socket")));
    }

    #[test]
    fn cli_rejects_invalid_or_conflicting_flags() {
        assert!(
            Cli::try_parse_from(["age-plugin-smith-agent", "--list", "--identity"]).is_err(),
            "mutually exclusive modes must fail"
        );
        assert!(
            Cli::try_parse_from(["age-plugin-smith-agent", "--list", "--serial", "123"]).is_err(),
            "--serial must conflict with --list"
        );
        assert!(
            Cli::try_parse_from(["age-plugin-smith-agent", "--identity", "--serial", "0"]).is_err(),
            "zero serial must fail"
        );
        assert!(
            Cli::try_parse_from(["age-plugin-smith-agent", "--identity", "--slot", "9a"]).is_err(),
            "non-retired slot must fail"
        );
    }
}
