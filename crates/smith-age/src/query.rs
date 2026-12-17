use smith_agent_age_ipc::ipc::{ResolvedRecipient, SlotEntry};
use smith_core::{
    card::{CardOperationOutcome, PivCertificateInfo, PivSlot as Slot, Serial},
    secrecy::ExposeSecret,
};
use tracing::{debug, warn};

use crate::{
    error::AgeError,
    piv::{
        ALL_PIV_SLOTS, AgePivBackend, ParsedPivCertificate,
        data::{SlotDataStatus, classify_slot_data, p256_spki_binding, slot_data_object_tag},
        slot_from_byte, slot_to_byte,
    },
    tag::TaggedRecipient,
};

/// Validate `Request::ListSlots` filter parameters.
///
/// Rejects `serial == Some(0)`, an empty `slots` list, and any unknown PIV slot
/// byte outside `{0x82..=0x95, 0x9a, 0x9c, 0x9d, 0x9e}`.
///
/// # Errors
///
/// Returns [`AgeError::InvalidRequest`] if `serial` or `slots` is invalid.
pub(crate) fn validate_list_slots_request(
    serial: Option<u32>,
    slots: Option<&[u8]>,
) -> Result<(Option<Serial>, Option<Vec<Slot>>), AgeError> {
    let target_serial = match serial {
        None => None,
        Some(0) => {
            return Err(AgeError::InvalidRequest(
                "card serial filter must be non-zero".into(),
            ));
        }
        Some(value) => Serial::new(u128::from(value)),
    };

    let target_slots = match slots {
        None => None,
        Some([]) => {
            return Err(AgeError::InvalidRequest(
                "slots filter must not be empty".into(),
            ));
        }
        Some(bytes) => {
            let mut parsed = Vec::with_capacity(bytes.len());
            for &byte in bytes {
                let slot = slot_from_byte(byte).ok_or_else(|| {
                    AgeError::InvalidRequest(format!("unknown PIV slot byte 0x{byte:02x}"))
                })?;
                if !parsed.contains(&slot) {
                    parsed.push(slot);
                }
            }
            Some(parsed)
        }
    };

    Ok((target_serial, target_slots))
}

/// Inspect matching PIV slots across connected smart cards and return structured
/// [`SlotEntry`] items for [`smith_agent_age_ipc::ipc::Request::ListSlots`].
///
/// Non-P-256 and unparseable certificates are skipped. For hybrid slots, inspects
/// `0x5fa100 | slot` and populates [`SlotEntry::warning`] if the
/// `c2sp.org/piv-hybrid` seed is missing or unusable.
///
/// # Errors
///
/// Returns [`AgeError::InvalidRequest`] if `serial` or `slots` is invalid,
/// [`AgeError::UserCancelled`] if a card operation was cancelled, or
/// [`AgeError::Card`] if scanning smart cards fails.
pub(crate) async fn list_slots(
    backend: &dyn AgePivBackend,
    serial: Option<u32>,
    slots: Option<&[u8]>,
) -> Result<Vec<SlotEntry>, AgeError> {
    let (target_serial, target_slots) = validate_list_slots_request(serial, slots)?;

    let certs = if let (Some(s), Some([single_slot])) = (target_serial, target_slots.as_deref()) {
        match backend.read_certificate(s, *single_slot).await? {
            CardOperationOutcome::Completed(cert) => vec![cert],
            CardOperationOutcome::NotFound => Vec::new(),
            CardOperationOutcome::UserCancelled => return Err(AgeError::UserCancelled),
        }
    } else {
        let scan_slots = target_slots.as_deref().unwrap_or(ALL_PIV_SLOTS);
        backend.list_certificates(scan_slots).await?
    };

    let mut entries = Vec::new();
    for cert in certs {
        if let Some(expected_serial) = target_serial
            && cert.serial != expected_serial
        {
            continue;
        }
        if let Some(ref allowed_slots) = target_slots
            && !allowed_slots.contains(&cert.slot)
        {
            continue;
        }
        let Ok(serial_u32) = u32::try_from(cert.serial.get()) else {
            debug!(
                serial = %cert.serial,
                slot = ?cert.slot,
                "skipping PIV slot: serial exceeds 32-bit range"
            );
            continue;
        };
        if serial_u32 == 0 {
            continue;
        }
        let Some(slot_byte) = slot_to_byte(cert.slot) else {
            continue;
        };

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
        let warning = if parsed.mlkem768_ek.is_some() {
            hybrid_piv_data_warning(backend, &cert, &parsed).await
        } else {
            None
        };

        entries.push(SlotEntry {
            serial: serial_u32,
            slot: slot_byte,
            recipient: ResolvedRecipient::from(&recipient),
            subject: parsed.subject,
            common_name: parsed.common_name,
            pin_policy: cert.pin_policy.map(|p| format!("{p:?}")),
            touch_policy: cert.touch_policy.map(|t| format!("{t:?}")),
            warning,
        });
    }

    Ok(entries)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_list_slots_accepts_valid_filters() {
        assert_eq!(
            validate_list_slots_request(None, None).unwrap(),
            (None, None)
        );

        let (serial, slots) =
            validate_list_slots_request(Some(12_345_678), Some(&[0x82, 0x95, 0x9a, 0x82])).unwrap();
        assert_eq!(serial, Serial::new(12_345_678));
        assert_eq!(
            slots,
            Some(vec![
                Slot::Retired(1),
                Slot::Retired(20),
                Slot::Authentication
            ])
        );
    }

    #[test]
    fn validate_list_slots_rejects_invalid_inputs() {
        assert!(matches!(
            validate_list_slots_request(Some(0), None),
            Err(AgeError::InvalidRequest(_))
        ));
        assert!(matches!(
            validate_list_slots_request(None, Some(&[])),
            Err(AgeError::InvalidRequest(_))
        ));
        assert!(matches!(
            validate_list_slots_request(None, Some(&[0x81])),
            Err(AgeError::InvalidRequest(_))
        ));
        assert!(matches!(
            validate_list_slots_request(None, Some(&[0x96])),
            Err(AgeError::InvalidRequest(_))
        ));
    }
}
