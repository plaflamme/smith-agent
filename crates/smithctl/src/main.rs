mod inspect;
mod tty;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use keyroost_transport::PivSession;
use smith_core::card::{PivRetiredSlot, Serial, parse_piv_slot};

use inspect::{LiveInspectSession, all_retired_slots, collect_reports, inspect_card};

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
        Some(tty::prompt_pin("PIV PIN: ")?)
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
        }

        assert!(Cli::try_parse_from(["smithctl", "age", "inspect", "--serial", "0"]).is_err());
        assert!(Cli::try_parse_from(["smithctl", "age", "inspect", "--slot", "9a"]).is_err());
        assert!(Cli::try_parse_from(["smithctl", "age", "inspect", "--slot", "bogus"]).is_err());
    }
}
