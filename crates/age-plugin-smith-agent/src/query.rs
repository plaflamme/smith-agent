use std::fmt::Write as _;
use std::io::{Read, Write};
use std::num::NonZeroU32;

use smith_agent_age_ipc::{
    client::Client,
    ipc::{ResolvedRecipient, SlotEntry},
    stub::{RETIRED_SLOT_MAX, RETIRED_SLOT_MIN, Stub, StubBinding, is_retired_slot},
    tag::TaggedRecipient,
};

use crate::client::format_ipc_error;

/// Parse a CLI `--serial` argument into a non-zero `u32`.
pub(crate) fn parse_serial(raw: &str) -> Result<NonZeroU32, String> {
    let value: u32 = raw
        .parse()
        .map_err(|_| format!("invalid serial '{raw}': expected u32"))?;
    NonZeroU32::new(value).ok_or_else(|| "serial must be non-zero".to_owned())
}

/// Parse a CLI `--slot` argument (`82` or `0x82`, case-insensitive) into a PIV
/// retired slot byte (`0x82..=0x95`).
pub(crate) fn parse_retired_slot(raw: &str) -> Result<u8, String> {
    let hex = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    let byte = u8::from_str_radix(hex, 16)
        .map_err(|_| format!("invalid slot '{raw}': expected hex byte"))?;
    if !is_retired_slot(byte) {
        return Err(format!(
            "slot 0x{byte:02x} is not a PIV retired slot (0x{RETIRED_SLOT_MIN:02x}..=0x{RETIRED_SLOT_MAX:02x})"
        ));
    }
    Ok(byte)
}

fn write_slot_metadata(out: &mut String, entry: &SlotEntry) {
    match entry.slot {
        0x9a => {
            let _ = writeln!(out, "# Serial: {}, Slot: Authentication", entry.serial);
        }
        0x9c => {
            let _ = writeln!(out, "# Serial: {}, Slot: Signature", entry.serial);
        }
        0x9d => {
            let _ = writeln!(out, "# Serial: {}, Slot: KeyManagement", entry.serial);
        }
        0x9e => {
            let _ = writeln!(out, "# Serial: {}, Slot: CardAuthentication", entry.serial);
        }
        byte => {
            let _ = writeln!(out, "# Serial: {}, Slot: 0x{byte:02x}", entry.serial);
        }
    }

    if let Some(subject) = &entry.subject {
        let _ = writeln!(out, "# Subject: {subject}");
    } else if let Some(cn) = &entry.common_name {
        let _ = writeln!(out, "# Common Name: {cn}");
    }

    match (&entry.pin_policy, &entry.touch_policy) {
        (Some(pin), Some(touch)) => {
            let _ = writeln!(out, "# PIN policy: {pin}, Touch policy: {touch}");
        }
        (Some(pin), None) => {
            let _ = writeln!(out, "# PIN policy: {pin}");
        }
        (None, Some(touch)) => {
            let _ = writeln!(out, "# Touch policy: {touch}");
        }
        (None, None) => {}
    }

    if let Some(warning) = &entry.warning {
        let _ = writeln!(out, "# Warning: {warning}");
    }
}

/// Execute `--list` / `--list-all` over IPC and write formatted recipient output
/// to `stdout` (forwarding status messages to `stderr`).
pub(crate) fn run_list<S, W, E>(
    client: &mut Client<S>,
    include_all: bool,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<(), String>
where
    S: Read + Write,
    W: Write,
    E: Write,
{
    let slots = (!include_all).then(|| (RETIRED_SLOT_MIN..=RETIRED_SLOT_MAX).collect());
    let mut entries = Vec::new();
    client
        .list_slots(
            None,
            slots,
            |entry| entries.push(entry),
            |status| {
                let _ = writeln!(stderr, "{}", status.message);
            },
        )
        .map_err(|err| format_ipc_error(&err))?;

    let mut out = String::new();
    for entry in &entries {
        if let ResolvedRecipient::Unknown(tag) = entry.recipient {
            let _ = writeln!(
                stderr,
                "age-plugin-smith-agent: skipping slot 0x{:02x} with unsupported recipient variant {tag}",
                entry.slot
            );
            continue;
        }
        let recipient = TaggedRecipient::try_from(&entry.recipient)
            .map_err(|err| format!("invalid recipient for slot 0x{:02x}: {err}", entry.slot))?;
        write_slot_metadata(&mut out, entry);
        let _ = writeln!(out, "{recipient}");
    }

    stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|err| format!("failed to write output: {err}"))
}

/// Execute `--identity` over IPC and write formatted identity file output to
/// `stdout` (forwarding status messages to `stderr`).
pub(crate) fn run_identity<S, W, E>(
    client: &mut Client<S>,
    serial: Option<NonZeroU32>,
    slot: Option<u8>,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<(), String>
where
    S: Read + Write,
    W: Write,
    E: Write,
{
    let slots = Some(slot.map_or_else(
        || (RETIRED_SLOT_MIN..=RETIRED_SLOT_MAX).collect(),
        |s| vec![s],
    ));
    let mut entries = Vec::new();
    client
        .list_slots(
            serial.map(NonZeroU32::get),
            slots,
            |entry| entries.push(entry),
            |status| {
                let _ = writeln!(stderr, "{}", status.message);
            },
        )
        .map_err(|err| format_ipc_error(&err))?;

    let mut out = String::new();
    for entry in &entries {
        if !is_retired_slot(entry.slot) {
            continue;
        }
        if let ResolvedRecipient::Unknown(tag) = entry.recipient {
            let _ = writeln!(
                stderr,
                "age-plugin-smith-agent: skipping slot 0x{:02x} with unsupported recipient variant {tag}",
                entry.slot
            );
            continue;
        }
        let entry_serial = NonZeroU32::new(entry.serial)
            .ok_or_else(|| "daemon returned zero card serial".to_owned())?;
        let recipient = TaggedRecipient::try_from(&entry.recipient)
            .map_err(|err| format!("invalid recipient for slot 0x{:02x}: {err}", entry.slot))?;
        let stub = Stub::new(
            entry_serial,
            entry.slot,
            StubBinding::for_recipient(&recipient),
        )
        .map_err(|err| format!("failed to construct identity stub: {err}"))?;

        write_slot_metadata(&mut out, entry);
        let _ = writeln!(out, "# Recipient: {recipient}");
        let _ = writeln!(out, "{stub}");
    }

    stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|err| format!("failed to write output: {err}"))
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::thread;

    use hpke::{
        Serializable,
        kem::{Kem as KemTrait, MlKem768P256},
    };
    use p256::SecretKey;
    use smith_agent_age_ipc::{
        ipc::{ErrorCode, Reply, Request, StatusItem, StreamItem},
        server::ServerConn,
    };

    use super::*;

    #[test]
    fn parse_serial_and_slot_validation() {
        assert_eq!(parse_serial("12345678").unwrap().get(), 12_345_678);
        assert!(parse_serial("0").is_err());
        assert!(parse_serial("abc").is_err());

        assert_eq!(parse_retired_slot("82").unwrap(), 0x82);
        assert_eq!(parse_retired_slot("0x95").unwrap(), 0x95);
        assert_eq!(parse_retired_slot("0X8a").unwrap(), 0x8a);
        assert!(parse_retired_slot("9a").is_err());
        assert!(parse_retired_slot("0x81").is_err());
        assert!(parse_retired_slot("0x96").is_err());
        assert!(parse_retired_slot("zz").is_err());
    }

    #[test]
    fn list_and_list_all_format_metadata_warnings_and_recipients() {
        let p256_sk = SecretKey::from_bytes(&[0x19u8; 32].into()).unwrap();
        let p256_recip = TaggedRecipient::from_p256_public_key(p256_sk.public_key());
        let (_pq_sk, pq_pk) = MlKem768P256::derive_keypair(&[0x29u8; 32]);
        let pq_recip = TaggedRecipient::from_plugin_bytes("tagpq", &pq_pk.to_bytes()).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let p256_wire = ResolvedRecipient::from(&p256_recip);
        let pq_wire = ResolvedRecipient::from(&pq_recip);
        let server_handle = thread::spawn(move || {
            let mut conn = ServerConn::accept(server_stream).unwrap();

            // 1) --list (retired slots only)
            let req = conn.read_request().unwrap().unwrap();
            assert_eq!(
                req,
                Request::ListSlots {
                    serial: None,
                    slots: Some((0x82..=0x95).collect()),
                }
            );
            conn.send_stream(StreamItem::Status(StatusItem {
                message: "Scanning cards...".to_owned(),
            }))
            .unwrap();
            conn.send_stream(StreamItem::Slot(SlotEntry {
                serial: 87_654_321,
                slot: 0x82,
                recipient: pq_wire,
                subject: Some("CN=Alice Hybrid".to_owned()),
                common_name: None,
                pin_policy: Some("Once".to_owned()),
                touch_policy: Some("Always".to_owned()),
                warning: Some("piv-data object is missing; hybrid decryption will fail".to_owned()),
            }))
            .unwrap();
            conn.send_ok(Reply::Done {}).unwrap();

            // 2) --list-all (slots omitted)
            let req2 = conn.read_request().unwrap().unwrap();
            assert_eq!(
                req2,
                Request::ListSlots {
                    serial: None,
                    slots: None,
                }
            );
            conn.send_stream(StreamItem::Slot(SlotEntry {
                serial: 87_654_321,
                slot: 0x9a,
                recipient: p256_wire,
                subject: None,
                common_name: Some("Auth Cert".to_owned()),
                pin_policy: Some("Never".to_owned()),
                touch_policy: None,
                warning: None,
            }))
            .unwrap();
            conn.send_ok(Reply::Done {}).unwrap();
        });

        let mut client = Client::connect(client_stream).unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        run_list(&mut client, false, &mut stdout, &mut stderr).unwrap();
        let list_out = String::from_utf8(stdout).unwrap();
        let list_err = String::from_utf8(stderr).unwrap();
        assert_eq!(list_err, "Scanning cards...\n");
        assert_eq!(
            list_out,
            format!(
                "# Serial: 87654321, Slot: 0x82\n\
                 # Subject: CN=Alice Hybrid\n\
                 # PIN policy: Once, Touch policy: Always\n\
                 # Warning: piv-data object is missing; hybrid decryption will fail\n\
                 {pq_recip}\n"
            )
        );

        let mut stdout_all = Vec::new();
        let mut stderr_all = Vec::new();
        run_list(&mut client, true, &mut stdout_all, &mut stderr_all).unwrap();
        let list_all_out = String::from_utf8(stdout_all).unwrap();
        assert_eq!(
            list_all_out,
            format!(
                "# Serial: 87654321, Slot: Authentication\n\
                 # Common Name: Auth Cert\n\
                 # PIN policy: Never\n\
                 {p256_recip}\n"
            )
        );

        drop(client);
        server_handle.join().unwrap();
    }

    #[test]
    fn identity_command_formats_stub_and_handles_remote_error() {
        let p256_sk = SecretKey::from_bytes(&[0x39u8; 32].into()).unwrap();
        let p256_recip = TaggedRecipient::from_p256_public_key(p256_sk.public_key());
        let expected_stub = Stub::new(
            NonZeroU32::new(12_345_678).unwrap(),
            0x84,
            StubBinding::for_recipient(&p256_recip),
        )
        .unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let p256_wire = ResolvedRecipient::from(&p256_recip);
        let server_handle = thread::spawn(move || {
            let mut conn = ServerConn::accept(server_stream).unwrap();

            let req = conn.read_request().unwrap().unwrap();
            assert_eq!(
                req,
                Request::ListSlots {
                    serial: Some(12_345_678),
                    slots: Some(vec![0x84]),
                }
            );
            conn.send_stream(StreamItem::Slot(SlotEntry {
                serial: 12_345_678,
                slot: 0x84,
                recipient: p256_wire,
                subject: Some("CN=Bob".to_owned()),
                common_name: None,
                pin_policy: None,
                touch_policy: Some("Cached".to_owned()),
                warning: None,
            }))
            .unwrap();
            conn.send_ok(Reply::Done {}).unwrap();

            // Second request fails with Remote error
            let _req2 = conn.read_request().unwrap().unwrap();
            conn.send_error(ErrorCode::Card, "PC/SC daemon unavailable")
                .unwrap();
        });

        let mut client = Client::connect(client_stream).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        run_identity(
            &mut client,
            Some(NonZeroU32::new(12_345_678).unwrap()),
            Some(0x84),
            &mut stdout,
            &mut stderr,
        )
        .unwrap();
        let out = String::from_utf8(stdout).unwrap();
        assert_eq!(
            out,
            format!(
                "# Serial: 12345678, Slot: 0x84\n\
                 # Subject: CN=Bob\n\
                 # Touch policy: Cached\n\
                 # Recipient: {p256_recip}\n\
                 {expected_stub}\n"
            )
        );

        let err = run_identity(&mut client, None, None, &mut Vec::new(), &mut Vec::new())
            .expect_err("remote error should fail");
        assert!(err.contains("smart-card error"));
        assert!(err.contains("PC/SC daemon unavailable"));

        drop(client);
        server_handle.join().unwrap();
    }
}
