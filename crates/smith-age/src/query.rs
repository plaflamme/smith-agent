use std::fmt::Write as _;

use smith_core::{
    card::{CardOperationOutcome, PivCertificateInfo, PivSlot as Slot, Serial},
    secrecy::ExposeSecret,
};
use tracing::{debug, warn};

use crate::{
    error::AgeError,
    piv::{
        AgePivBackend, ParsedPivCertificate,
        data::{SlotDataStatus, classify_slot_data, p256_spki_binding, slot_data_object_tag},
        retired_slot_from_byte, retired_slot_to_byte,
    },
    stub::{StubBinding, stub_from_piv},
    tag::TaggedRecipient,
};

/// Parse optional `serial=<u32>` and `slot=<hex>` tokens from an `identity` query line.
///
/// Accepts both `82` and `0x82` (case-insensitive) for `slot`, validating that it
/// maps to a PIV retired slot (`0x82..=0x95`).
///
/// # Errors
///
/// Returns [`AgeError::InvalidStub`] if an argument is malformed, duplicated,
/// out of range, or refers to a non-retired slot.
pub fn parse_identity_query(args: &str) -> Result<(Option<Serial>, Option<Slot>), AgeError> {
    let mut serial: Option<Serial> = None;
    let mut slot: Option<Slot> = None;

    for token in args.split_whitespace() {
        if let Some(raw_serial) = token.strip_prefix("serial=") {
            if serial.is_some() {
                return Err(AgeError::InvalidStub("duplicate serial parameter".into()));
            }
            let value: u32 = raw_serial.parse().map_err(|_| {
                AgeError::InvalidStub(format!("invalid serial '{raw_serial}': expected u32"))
            })?;
            let parsed = Serial::new(u128::from(value))
                .ok_or_else(|| AgeError::InvalidStub("serial must be non-zero".into()))?;
            serial = Some(parsed);
        } else if let Some(raw_slot) = token.strip_prefix("slot=") {
            if slot.is_some() {
                return Err(AgeError::InvalidStub("duplicate slot parameter".into()));
            }
            let hex = raw_slot
                .strip_prefix("0x")
                .or_else(|| raw_slot.strip_prefix("0X"))
                .unwrap_or(raw_slot);
            let byte = u8::from_str_radix(hex, 16).map_err(|_| {
                AgeError::InvalidStub(format!("invalid slot '{raw_slot}': expected hex byte"))
            })?;
            let parsed = retired_slot_from_byte(byte).ok_or_else(|| {
                AgeError::InvalidStub(format!(
                    "slot 0x{byte:02x} is not a PIV retired slot (0x82..=0x95)"
                ))
            })?;
            slot = Some(parsed);
        } else {
            return Err(AgeError::InvalidStub(format!(
                "unknown identity query parameter '{token}'"
            )));
        }
    }

    Ok((serial, slot))
}

/// List `age1tag1...` and `age1tagpq1...` recipients for P-256 and hybrid
/// ML-KEM-768+P-256 certificates found in PIV retired slots.
///
/// Non-P-256 certificates and unparseable certificates are skipped. For hybrid
/// slots, inspects `0x5fa100 | slot` and emits a `# Warning:` comment if the
/// `c2sp.org/piv-hybrid` seed is missing or unusable.
///
/// # Errors
///
/// Returns [`AgeError::Card`] if scanning smart cards fails.
pub async fn list_recipients(
    backend: &dyn AgePivBackend,
    include_all: bool,
) -> Result<String, AgeError> {
    let certs = backend.list_certificates().await?;
    let mut out = String::new();

    for cert in certs {
        if !include_all && retired_slot_to_byte(cert.slot).is_none() {
            continue;
        }
        let parsed = match ParsedPivCertificate::try_from(&cert.cert) {
            Ok(parsed) => parsed,
            Err(err) => {
                debug!(
                    serial = %cert.serial,
                    slot = ?cert.slot,
                    error = %err,
                    "skipping PIV slot: certificate is not parsable as P-256"
                );
                continue;
            }
        };
        let recipient = recipient_for_cert(&parsed);
        write_cert_metadata(&mut out, &cert, &parsed);
        if parsed.mlkem768_ek.is_some()
            && let Some(warning) = hybrid_piv_data_warning(backend, &cert, &parsed).await
        {
            let _ = writeln!(out, "# Warning: {warning}");
        }
        let _ = writeln!(out, "{recipient}");
    }

    Ok(out)
}

/// Export `AGE-PLUGIN-SMITH-AGENT-1...` identity file text for matching P-256
/// and hybrid ML-KEM-768+P-256 certificates in PIV retired slots (`0x82..=0x95`).
///
/// # Errors
///
/// Returns [`AgeError::InvalidStub`] if `slot` is not a retired slot,
/// [`AgeError::Card`] if card communication fails, or [`AgeError::NotFound`] if
/// a targeted `(serial, slot)` query finds no matching certificate.
pub async fn export_identities(
    backend: &dyn AgePivBackend,
    serial: Option<Serial>,
    slot: Option<Slot>,
) -> Result<String, AgeError> {
    if let Some(target_slot) = slot
        && retired_slot_to_byte(target_slot).is_none()
    {
        return Err(AgeError::InvalidStub(format!(
            "slot {target_slot:?} is not a PIV retired slot (0x82..=0x95)"
        )));
    }

    let certs = match (serial, slot) {
        (Some(target_serial), Some(target_slot)) => {
            match backend.read_certificate(target_serial, target_slot).await? {
                CardOperationOutcome::Completed(cert) => vec![cert],
                CardOperationOutcome::NotFound => return Err(AgeError::NotFound),
                CardOperationOutcome::UserCancelled => return Err(AgeError::UserCancelled),
            }
        }
        _ => backend.list_certificates().await?,
    };

    let mut out = String::new();
    for cert in certs {
        if let Some(target_serial) = serial
            && cert.serial != target_serial
        {
            continue;
        }
        if let Some(target_slot) = slot
            && cert.slot != target_slot
        {
            continue;
        }
        if retired_slot_to_byte(cert.slot).is_none() {
            continue;
        }
        let parsed = match ParsedPivCertificate::try_from(&cert.cert) {
            Ok(parsed) => parsed,
            Err(err) => {
                debug!(
                    serial = %cert.serial,
                    slot = ?cert.slot,
                    error = %err,
                    "skipping PIV slot: certificate is not parsable as P-256"
                );
                continue;
            }
        };
        let recipient = recipient_for_cert(&parsed);
        let stub = stub_from_piv(
            cert.serial,
            cert.slot,
            StubBinding::for_recipient(&recipient),
        )?;
        write_cert_metadata(&mut out, &cert, &parsed);
        if parsed.mlkem768_ek.is_some()
            && let Some(warning) = hybrid_piv_data_warning(backend, &cert, &parsed).await
        {
            let _ = writeln!(out, "# Warning: {warning}");
        }
        let _ = writeln!(out, "# Recipient: {recipient}");
        let _ = writeln!(out, "{stub}");
    }

    Ok(out)
}

fn recipient_for_cert(parsed: &ParsedPivCertificate) -> TaggedRecipient {
    if let Some(ek_pq) = &parsed.mlkem768_ek {
        TaggedRecipient::from_hybrid_keys(ek_pq, &parsed.public_key)
    } else {
        TaggedRecipient::from_p256_public_key(parsed.public_key)
    }
}

async fn hybrid_piv_data_warning(
    backend: &dyn AgePivBackend,
    cert: &PivCertificateInfo,
    parsed: &ParsedPivCertificate,
) -> Option<String> {
    let warning = match backend
        .read_data_object(cert.serial, slot_data_object_tag(cert.slot))
        .await
    {
        Ok(CardOperationOutcome::Completed(raw)) => {
            let binding = p256_spki_binding(&parsed.public_key);
            match classify_slot_data(raw.as_ref().map(ExposeSecret::expose_secret), &binding) {
                SlotDataStatus::Bound {
                    has_hybrid_key: true,
                } => return None,
                SlotDataStatus::Missing => {
                    "piv-data object is missing; hybrid decryption will fail".to_owned()
                }
                SlotDataStatus::StaleOrUnknown => {
                    "piv-data object is stale or not bound to slot P-256 key; hybrid decryption will fail".to_owned()
                }
                SlotDataStatus::Unusable => {
                    "piv-data object is malformed or unusable; hybrid decryption will fail".to_owned()
                }
                SlotDataStatus::Bound {
                    has_hybrid_key: false,
                } => {
                    "piv-data object does not contain a c2sp.org/piv-hybrid seed; hybrid decryption will fail".to_owned()
                }
            }
        }
        Ok(CardOperationOutcome::NotFound) => {
            "card not found while reading piv-data object; hybrid decryption may fail".to_owned()
        }
        Ok(CardOperationOutcome::UserCancelled) => {
            "reading piv-data object was cancelled; hybrid decryption may fail".to_owned()
        }
        Err(err) => {
            format!("failed to read piv-data object ({err}); hybrid decryption may fail")
        }
    };

    warn!(
        serial = %cert.serial,
        slot = ?cert.slot,
        warning = %warning,
        "hybrid PIV slot has missing or unusable piv-data"
    );
    Some(warning)
}

fn write_cert_metadata(out: &mut String, cert: &PivCertificateInfo, parsed: &ParsedPivCertificate) {
    if let Some(slot_byte) = retired_slot_to_byte(cert.slot) {
        let _ = writeln!(out, "# Serial: {}, Slot: 0x{slot_byte:02x}", cert.serial);
    } else {
        let _ = writeln!(out, "# Serial: {}, Slot: {:?}", cert.serial, cert.slot);
    }
    if let Some(subject) = &parsed.subject {
        let _ = writeln!(out, "# Subject: {subject}");
    } else if let Some(cn) = &parsed.common_name {
        let _ = writeln!(out, "# Common Name: {cn}");
    }
    match (cert.pin_policy, cert.touch_policy) {
        (Some(pin), Some(touch)) => {
            let _ = writeln!(out, "# PIN policy: {pin:?}, Touch policy: {touch:?}");
        }
        (Some(pin), None) => {
            let _ = writeln!(out, "# PIN policy: {pin:?}");
        }
        (None, Some(touch)) => {
            let _ = writeln!(out, "# Touch policy: {touch:?}");
        }
        (None, None) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_identity_query_accepts_empty_and_filters() {
        assert_eq!(parse_identity_query("").unwrap(), (None, None));
        assert_eq!(parse_identity_query("   ").unwrap(), (None, None));

        let (serial, slot) = parse_identity_query("serial=12345678 slot=0x82").unwrap();
        assert_eq!(serial, Serial::new(12_345_678));
        assert_eq!(slot, Some(Slot::Retired(1)));

        let (serial, slot) = parse_identity_query("slot=95 serial=42").unwrap();
        assert_eq!(serial, Serial::new(42));
        assert_eq!(slot, Some(Slot::Retired(20)));

        let (_, slot) = parse_identity_query("slot=0X8A").unwrap();
        assert_eq!(slot, Some(Slot::Retired(9)));
    }

    #[test]
    fn parse_identity_query_rejects_invalid_inputs() {
        assert!(parse_identity_query("serial=0").is_err());
        assert!(parse_identity_query("slot=9a").is_err());
        assert!(parse_identity_query("slot=0x81").is_err());
        assert!(parse_identity_query("slot=0x96").is_err());
        assert!(parse_identity_query("unknown=1").is_err());
        assert!(parse_identity_query("serial=1 serial=2").is_err());
        assert!(parse_identity_query("slot=82 slot=83").is_err());
    }
}
