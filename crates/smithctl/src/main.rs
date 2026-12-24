mod inspect;
mod paper_key;
mod provision;
mod tty;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use keyroost_transport::PivSession;
use smith_core::card::{PivRetiredSlot, Serial, parse_piv_slot};

use inspect::{LiveInspectSession, all_retired_slots, collect_reports, inspect_card};
use provision::{
    MgmtAlgArg, PinPolicyArg, ProvisionOptions, Scheme, TouchPolicyArg, run_provision,
};

#[derive(Debug, Parser)]
#[command(
    name = "smithctl",
    version,
    about = "Direct PC/SC provisioning and inspection CLI for PIV age slots"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Age PIV slot inspection and provisioning commands.
    Age {
        #[command(subcommand)]
        command: AgeCommand,
    },
}

#[derive(Debug, Subcommand)]
enum AgeCommand {
    /// Inspect retired PIV age slots, certificates, policies, and piv-data metadata.
    Inspect {
        /// Restrict inspection to the card matching this serial number (decimal or 0x-prefixed hex).
        #[arg(long)]
        serial: Option<Serial>,

        /// Restrict inspection to a single retired PIV slot (82-95 or retired1-retired20).
        #[arg(long, value_parser = parse_retired_slot)]
        slot: Option<PivRetiredSlot>,

        /// Prompt for the PIV PIN on the TTY to inspect 0x5FC121 and verify sealed hybrid keys.
        #[arg(long)]
        verify_pin: bool,
    },

    /// Provision a retired PIV slot for C2SP piv-data/piv-hybrid age decryption.
    Provision {
        /// Target retired PIV slot (82-95 or retired1-retired20).
        #[arg(long, value_parser = parse_retired_slot)]
        slot: PivRetiredSlot,

        /// Recipient scheme to provision.
        #[arg(long, value_enum, default_value_t = Scheme::MlKem768P256TagV2)]
        scheme: Scheme,

        /// PIV PIN policy for the generated slot key.
        #[arg(long, value_enum, default_value_t = PinPolicyArg::Once)]
        pin_policy: PinPolicyArg,

        /// PIV touch policy for the generated slot key.
        #[arg(long, value_enum, default_value_t = TouchPolicyArg::Always)]
        touch_policy: TouchPolicyArg,

        /// Override the slot 9B management key algorithm (auto-detected from card metadata when available).
        #[arg(long, value_enum)]
        mgmt_alg: Option<MgmtAlgArg>,

        /// Select the card matching this serial number (decimal or 0x-prefixed hex).
        #[arg(long)]
        serial: Option<Serial>,

        /// Name for the generated certificate's CN field (defaults to `age identity <hex tag>`).
        #[arg(long)]
        name: Option<String>,

        /// Print the provisioning plan without modifying the card (prompts for PIN if needed to check 0x5FC121).
        #[arg(long)]
        dry_run: bool,

        /// Allow overwriting an existing key or certificate in the target slot.
        #[arg(long)]
        force: bool,
    },

    /// Generate a passphrase-encrypted PQ age paper backup (`<key-name>.pdf`, `.pub`, `.age`).
    PaperKey {
        /// Base output path/name without extension (writes `<key-name>.pdf`, `.pub`, and `.age`).
        key_name: String,

        /// Overwrite existing output files.
        #[arg(long)]
        force: bool,
    },
}

fn parse_retired_slot(s: &str) -> Result<PivRetiredSlot, String> {
    let slot = parse_piv_slot(s).map_err(|_| {
        format!(
            "invalid retired PIV slot '{s}': expected a retired slot hex ID (82-95) or name (retired1-retired20)"
        )
    })?;
    PivRetiredSlot::try_from(slot).map_err(|err| err.to_string())
}

fn run_inspect(
    serial_filter: Option<Serial>,
    slot_filter: Option<PivRetiredSlot>,
    verify_pin: bool,
) -> Result<(), String> {
    let pin = if verify_pin {
        Some(tty::prompt_secret("PIV PIN: ")?)
    } else {
        None
    };

    let readers = PivSession::list_piv_readers().map_err(|err| err.to_string())?;
    if readers.is_empty() {
        return Err("no PIV smart-card readers found".into());
    }

    let (slots, include_empty) = match slot_filter {
        Some(slot) => (vec![slot], true),
        None => (all_retired_slots(), false),
    };

    let pin_bytes = pin.as_ref().map(|p| p.as_bytes());
    let (reports, warnings) = collect_reports(&readers, serial_filter, |reader| {
        PivSession::with_transaction::<_, smith_core::Error>(reader, |session| {
            let status = session.status()?;
            let serial = status.serial.and_then(Serial::new);
            if let Some(expected) = serial_filter
                && serial != Some(expected)
            {
                return Ok(None);
            }
            let mut adapter = LiveInspectSession(session);
            inspect_card(
                reader,
                serial,
                &mut adapter,
                &slots,
                include_empty,
                pin_bytes,
            )
            .map(Some)
        })
    })?;

    for warning in warnings {
        eprintln!("warning: {warning}");
    }

    for (idx, report) in reports.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        print!("{report}");
    }
    Ok(())
}

fn main() -> ExitCode {
    smith_core::harden_process_memory();

    let cli = Cli::parse();
    let result = match cli.command {
        Command::Age {
            command:
                AgeCommand::Inspect {
                    serial,
                    slot,
                    verify_pin,
                },
        } => run_inspect(serial, slot, verify_pin),
        Command::Age {
            command:
                AgeCommand::Provision {
                    slot,
                    scheme,
                    pin_policy,
                    touch_policy,
                    mgmt_alg,
                    serial,
                    name,
                    dry_run,
                    force,
                },
        } => run_provision(&ProvisionOptions {
            slot,
            scheme,
            pin_policy: pin_policy.into_piv(),
            touch_policy: touch_policy.into_piv(),
            mgmt_alg_override: mgmt_alg.map(MgmtAlgArg::into_piv),
            serial_filter: serial,
            name,
            dry_run,
            force,
        }),
        Command::Age {
            command: AgeCommand::PaperKey { key_name, force },
        } => paper_key::run_paper_key(&key_name, force),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_age_inspect_variants_and_rejects_invalid_inputs() {
        let cli = Cli::try_parse_from([
            "smithctl",
            "age",
            "inspect",
            "--serial",
            "0x4d2",
            "--slot",
            "retired1",
            "--verify-pin",
        ])
        .unwrap();
        match cli.command {
            Command::Age {
                command:
                    AgeCommand::Inspect {
                        serial,
                        slot,
                        verify_pin,
                    },
            } => {
                assert_eq!(serial, Serial::new(0x4d2));
                assert_eq!(slot.map(PivRetiredSlot::key_ref), Some(0x82));
                assert!(verify_pin);
            }
            other @ Command::Age { .. } => panic!("unexpected command: {other:?}"),
        }

        let no_flags = Cli::try_parse_from(["smithctl", "age", "inspect"]).unwrap();
        match no_flags.command {
            Command::Age {
                command:
                    AgeCommand::Inspect {
                        serial,
                        slot,
                        verify_pin,
                    },
            } => {
                assert_eq!(serial, None);
                assert_eq!(slot, None);
                assert!(!verify_pin);
            }
            other @ Command::Age { .. } => panic!("unexpected command: {other:?}"),
        }

        let paper = Cli::try_parse_from(["smithctl", "age", "paper-key", "backup-2026", "--force"])
            .unwrap();
        match paper.command {
            Command::Age {
                command: AgeCommand::PaperKey { key_name, force },
            } => {
                assert_eq!(key_name, "backup-2026");
                assert!(force);
            }
            other @ Command::Age { .. } => panic!("unexpected command: {other:?}"),
        }

        assert!(Cli::try_parse_from(["smithctl", "age", "paper-key"]).is_err());

        assert!(Cli::try_parse_from(["smithctl", "age", "inspect", "--serial", "0"]).is_err());
        assert!(Cli::try_parse_from(["smithctl", "age", "inspect", "--slot", "9a"]).is_err());
        assert!(Cli::try_parse_from(["smithctl", "age", "inspect", "--slot", "bogus"]).is_err());
    }

    #[test]
    fn cli_parses_age_provision_defaults_and_flags() {
        let defaults =
            Cli::try_parse_from(["smithctl", "age", "provision", "--slot", "82"]).unwrap();
        match defaults.command {
            Command::Age {
                command:
                    AgeCommand::Provision {
                        slot,
                        scheme,
                        pin_policy,
                        touch_policy,
                        mgmt_alg,
                        serial,
                        name,
                        dry_run,
                        force,
                    },
            } => {
                assert_eq!(slot.key_ref(), 0x82);
                assert_eq!(scheme, Scheme::MlKem768P256TagV2);
                assert_eq!(pin_policy, PinPolicyArg::Once);
                assert_eq!(touch_policy, TouchPolicyArg::Always);
                assert_eq!(mgmt_alg, None);
                assert_eq!(serial, None);
                assert_eq!(name, None);
                assert!(!dry_run);
                assert!(!force);
            }
            other @ Command::Age { .. } => panic!("unexpected command: {other:?}"),
        }

        let explicit = Cli::try_parse_from([
            "smithctl",
            "age",
            "provision",
            "--slot",
            "retired2",
            "--scheme",
            "p256tagv2",
            "--pin-policy",
            "never",
            "--touch-policy",
            "cached",
            "--mgmt-alg",
            "aes192",
            "--serial",
            "0x10",
            "--name",
            "Work Key",
            "--dry-run",
            "--force",
        ])
        .unwrap();
        match explicit.command {
            Command::Age {
                command:
                    AgeCommand::Provision {
                        slot,
                        scheme,
                        pin_policy,
                        touch_policy,
                        mgmt_alg,
                        serial,
                        name,
                        dry_run,
                        force,
                    },
            } => {
                assert_eq!(slot.key_ref(), 0x83);
                assert_eq!(scheme, Scheme::P256TagV2);
                assert_eq!(pin_policy, PinPolicyArg::Never);
                assert_eq!(touch_policy, TouchPolicyArg::Cached);
                assert_eq!(mgmt_alg, Some(MgmtAlgArg::Aes192));
                assert_eq!(serial, Serial::new(0x10));
                assert_eq!(name.as_deref(), Some("Work Key"));
                assert!(dry_run);
                assert!(force);
            }
            other @ Command::Age { .. } => panic!("unexpected command: {other:?}"),
        }

        assert!(Cli::try_parse_from(["smithctl", "age", "provision", "--slot", "9a"]).is_err());
        assert!(
            Cli::try_parse_from([
                "smithctl",
                "age",
                "provision",
                "--slot",
                "82",
                "--scheme",
                "invalid",
            ])
            .is_err()
        );
    }
}
