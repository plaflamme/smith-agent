use std::fmt;

use keyroost_transport::{PivSession, TransportError};
use smith_age_ipc::tag::TaggedRecipient;
use smith_core::{
    Error as CoreError,
    card::{PivPinPolicy, PivRetiredSlot, PivSlot, PivTouchPolicy, Serial},
};
use smith_piv_data::{
    cert::ParsedPivCertificate,
    data::{
        PivData, SEALING_KEY_OBJECT_TAG, SealingKey, open_and_verify_hybrid_key, p256_spki_binding,
        slot_data_object_tag,
    },
};
use x509_cert::der::Decode;
use zeroize::Zeroizing;

/// Status of the card-wide sealing key object (`0x5FC121`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealingKeyStatus {
    /// Object is absent (`6A82`).
    Absent,
    /// Object enforces PIN verification before presence can be determined (`6982`).
    PinProtected,
    /// Object was read after PIN verification and parsed as a valid sealing key TLV.
    PresentValid,
    /// Object was read after PIN verification, but failed TLV validation.
    PresentInvalid(String),
    /// Object was readable without a PIN (unexpected for a provisioned card).
    PresentReadable,
    /// Status could not be determined due to an unexpected card error.
    Unknown(String),
}

impl fmt::Display for SealingKeyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("missing"),
            Self::PinProtected => f.write_str("PIN-protected (pass --verify-pin to inspect)"),
            Self::PresentValid => f.write_str("present (valid)"),
            Self::PresentInvalid(err) => write!(f, "present (invalid: {err})"),
            Self::PresentReadable => f.write_str("present (readable without PIN)"),
            Self::Unknown(err) => write!(f, "unknown ({err})"),
        }
    }
}

/// Classification of a slot's `0x5FA100 | slot` `piv-data` object without unsealing entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotDataState {
    /// No PIV data object exists at `0x5FA100 | slot` (`6A82`).
    Missing,
    /// Object does not carry `c2sp.org/piv-data` or its binding does not match the slot key.
    StaleOrUnknown,
    /// Object carries `c2sp.org/piv-data` with matching binding, but framing/table is malformed.
    Unusable,
    /// Valid `piv-data` object bound to the slot key with no usable `c2sp.org/piv-hybrid` entry.
    BoundNoHybridKey,
    /// Valid `piv-data` object bound to the slot key with an AES-256-GCM sealed hybrid key.
    BoundHybridSealed,
    /// Valid `piv-data` object bound to the slot key with a plaintext hybrid key.
    BoundHybridPlaintext,
}

impl fmt::Display for SlotDataState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing"),
            Self::StaleOrUnknown => f.write_str("stale or unknown"),
            Self::Unusable => f.write_str("unusable (malformed)"),
            Self::BoundNoHybridKey => f.write_str("bound (no hybrid key)"),
            Self::BoundHybridSealed => f.write_str("bound (hybrid key sealed)"),
            Self::BoundHybridPlaintext => f.write_str("bound (hybrid key plaintext)"),
        }
    }
}

/// Inspection status for a single retired PIV slot (`0x82..=0x95`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotStatus {
    /// No certificate is present in the slot.
    Empty,
    /// Reading the slot certificate returned a non-transport error.
    CertificateError { error: String },
    /// Certificate DER could not be decoded.
    InvalidCertificate { error: String },
    /// Certificate decoded, but is not a supported P-256 / `piv-hybrid` age certificate.
    UnsupportedCertificate { error: String },
    /// Valid PIV age certificate found.
    AgeKey {
        scheme: &'static str,
        recipient: String,
        subject: Option<String>,
        pin_policy: Option<PivPinPolicy>,
        touch_policy: Option<PivTouchPolicy>,
        data_status: Result<SlotDataState, String>,
        hybrid_verified: Option<Result<(), String>>,
        warnings: Vec<String>,
    },
}

/// Inspection report for one retired PIV slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotReport {
    pub slot: PivRetiredSlot,
    pub status: SlotStatus,
}

/// Inspection report for one PIV card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardReport {
    pub reader: String,
    pub serial: Option<Serial>,
    pub sealing_key: SealingKeyStatus,
    pub slots: Vec<SlotReport>,
}

impl fmt::Display for CardReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Reader: {}", self.reader)?;
        match self.serial {
            Some(serial) => writeln!(f, "Serial: {serial}")?,
            None => writeln!(f, "Serial: unknown")?,
        }
        writeln!(f, "Sealing key (0x5FC121): {}", self.sealing_key)?;

        if self.slots.is_empty() {
            writeln!(f, "No provisioned retired slots found.")?;
            return Ok(());
        }

        for entry in &self.slots {
            writeln!(f, "\nSlot {}:", entry.slot)?;
            match &entry.status {
                SlotStatus::Empty => writeln!(f, "  status: empty")?,
                SlotStatus::CertificateError { error } => {
                    writeln!(f, "  status: certificate read error ({error})")?;
                }
                SlotStatus::InvalidCertificate { error } => {
                    writeln!(f, "  status: invalid certificate ({error})")?;
                }
                SlotStatus::UnsupportedCertificate { error } => {
                    writeln!(f, "  status: unsupported certificate ({error})")?;
                }
                SlotStatus::AgeKey {
                    scheme,
                    recipient,
                    subject,
                    pin_policy,
                    touch_policy,
                    data_status,
                    hybrid_verified,
                    warnings,
                } => {
                    writeln!(f, "  scheme: {scheme}")?;
                    writeln!(f, "  recipient: {recipient}")?;
                    if let Some(subject) = subject {
                        writeln!(f, "  subject: {subject}")?;
                    }
                    writeln!(f, "  pin policy: {}", format_pin_policy(*pin_policy))?;
                    writeln!(f, "  touch policy: {}", format_touch_policy(*touch_policy))?;
                    match data_status {
                        Ok(state) => writeln!(f, "  piv-data: {state}")?,
                        Err(err) => writeln!(f, "  piv-data: error ({err})")?,
                    }
                    match hybrid_verified {
                        Some(Ok(())) => writeln!(f, "  hybrid key check: verified")?,
                        Some(Err(err)) => writeln!(f, "  hybrid key check: failed ({err})")?,
                        None => {}
                    }
                    for warning in warnings {
                        writeln!(f, "  warning: {warning}")?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Minimal read-only smart-card session interface for `smithctl age inspect`.
pub trait InspectSession {
    /// Verifies the user PIV PIN inside the current card session.
    ///
    /// # Errors
    ///
    /// Returns a [`CoreError`] if the PIN is rejected or transport fails.
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), CoreError>;

    /// Reads the raw X.509 DER certificate stored in `slot`.
    ///
    /// # Errors
    ///
    /// Returns a [`CoreError`] if reading the certificate fails.
    fn read_certificate(&mut self, slot: PivSlot) -> Result<Option<Vec<u8>>, CoreError>;

    /// Reads the card-wide sealing key object (`0x5FC121`) without exposing its bytes.
    ///
    /// When `pin_verified` is `true`, validates any returned object with
    /// [`SealingKey::from_tlv`] and returns the parsed key for verifying sealed
    /// hybrid entries.
    ///
    /// # Errors
    ///
    /// Returns a fatal transport [`CoreError`] if PC/SC communication fails.
    fn read_sealing_key(
        &mut self,
        pin_verified: bool,
    ) -> Result<(SealingKeyStatus, Option<SealingKey>), CoreError>;

    /// Reads a PIV data object into a zeroizing buffer.
    ///
    /// # Errors
    ///
    /// Returns a [`CoreError`] if reading the data object fails.
    fn read_data_object(&mut self, tag: [u8; 3]) -> Result<Option<Zeroizing<Vec<u8>>>, CoreError>;

    /// Returns the slot's reported `(PinPolicy, TouchPolicy)` if available.
    fn slot_policy(&mut self, slot: PivSlot) -> Option<(PivPinPolicy, PivTouchPolicy)>;
}

/// Adapter backed by a live `keyroost_transport::PivSession`.
pub struct LiveInspectSession<'a, 'b>(pub &'a mut PivSession<'b>);

impl InspectSession for LiveInspectSession<'_, '_> {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), CoreError> {
        Ok(self.0.verify_pin(pin)?)
    }

    fn read_certificate(&mut self, slot: PivSlot) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.0.read_certificate(slot)?)
    }

    fn read_sealing_key(
        &mut self,
        pin_verified: bool,
    ) -> Result<(SealingKeyStatus, Option<SealingKey>), CoreError> {
        match self.0.read_data_object(&SEALING_KEY_OBJECT_TAG) {
            Ok(Some(raw)) => {
                let bytes = Zeroizing::new(raw);
                if !pin_verified {
                    return Ok((SealingKeyStatus::PresentReadable, None));
                }
                match SealingKey::from_tlv(&bytes) {
                    Ok(key) => Ok((SealingKeyStatus::PresentValid, Some(key))),
                    Err(err) => Ok((SealingKeyStatus::PresentInvalid(err.to_string()), None)),
                }
            }
            Ok(None) => Ok((SealingKeyStatus::Absent, None)),
            Err(TransportError::PivSecurityNotSatisfied) => {
                Ok((SealingKeyStatus::PinProtected, None))
            }
            Err(err) => {
                let core = CoreError::from(err);
                if core.is_transport_error() {
                    Err(core)
                } else {
                    Ok((SealingKeyStatus::Unknown(core.to_string()), None))
                }
            }
        }
    }

    fn read_data_object(&mut self, tag: [u8; 3]) -> Result<Option<Zeroizing<Vec<u8>>>, CoreError> {
        Ok(self.0.read_data_object(&tag)?.map(Zeroizing::new))
    }

    fn slot_policy(&mut self, slot: PivSlot) -> Option<(PivPinPolicy, PivTouchPolicy)> {
        self.0.slot_policy(slot)
    }
}

/// Returns all 20 retired PIV slots (`0x82..=0x95`) in order.
#[must_use]
pub fn all_retired_slots() -> Vec<PivRetiredSlot> {
    PivSlot::retired_all()
        .into_iter()
        .filter_map(PivRetiredSlot::new)
        .collect()
}

/// Iterates over `readers`, running `open_and_inspect` on each and skipping
/// readers that fail to open or transact (recording warnings instead of
/// aborting the whole scan).
///
/// # Errors
///
/// Returns an error if no matching card report was produced.
pub fn collect_reports<F>(
    readers: &[String],
    serial_filter: Option<Serial>,
    mut open_and_inspect: F,
) -> Result<(Vec<CardReport>, Vec<String>), String>
where
    F: FnMut(&str) -> Result<Option<CardReport>, CoreError>,
{
    let mut reports = Vec::new();
    let mut reader_warnings = Vec::new();

    for reader in readers {
        match open_and_inspect(reader) {
            Ok(Some(report)) => reports.push(report),
            Ok(None) => {}
            Err(err) => {
                reader_warnings.push(format!("skipping reader '{reader}': {err}"));
            }
        }
    }

    if reports.is_empty() {
        if let Some(expected) = serial_filter {
            if reader_warnings.is_empty() {
                return Err(format!("no PIV card found with serial {expected}"));
            }
            return Err(format!(
                "no PIV card found with serial {expected} ({})",
                reader_warnings.join("; ")
            ));
        }
        if !reader_warnings.is_empty() {
            return Err(format!(
                "no PIV cards could be inspected ({})",
                reader_warnings.join("; ")
            ));
        }
        return Err("no PIV cards found".into());
    }

    Ok((reports, reader_warnings))
}

/// Inspects the specified retired slots on `session`.
///
/// When `include_empty` is `false`, empty slots are omitted from the returned
/// [`CardReport`].
///
/// # Errors
///
/// Returns a fatal transport [`CoreError`] if PC/SC communication fails.
pub fn inspect_card(
    reader: impl Into<String>,
    serial: Option<Serial>,
    session: &mut dyn InspectSession,
    slots: &[PivRetiredSlot],
    include_empty: bool,
    pin: Option<&[u8]>,
) -> Result<CardReport, CoreError> {
    let pin_verified = match pin {
        Some(pin_bytes) => {
            session.verify_pin(pin_bytes)?;
            true
        }
        None => false,
    };
    let (sealing_key, sealing_key_material) = session.read_sealing_key(pin_verified)?;
    let mut reports = Vec::new();

    for &retired in slots {
        let slot = retired.slot();
        let cert_der = match session.read_certificate(slot) {
            Ok(Some(der)) => der,
            Ok(None) => {
                if include_empty {
                    reports.push(SlotReport {
                        slot: retired,
                        status: SlotStatus::Empty,
                    });
                }
                continue;
            }
            Err(err) if err.is_transport_error() => return Err(err),
            Err(err) => {
                reports.push(SlotReport {
                    slot: retired,
                    status: SlotStatus::CertificateError {
                        error: err.to_string(),
                    },
                });
                continue;
            }
        };

        let status = inspect_slot_certificate(
            session,
            retired,
            &cert_der,
            &sealing_key,
            sealing_key_material.as_ref(),
        )?;
        reports.push(SlotReport {
            slot: retired,
            status,
        });
    }

    Ok(CardReport {
        reader: reader.into(),
        serial,
        sealing_key,
        slots: reports,
    })
}

fn inspect_slot_certificate(
    session: &mut dyn InspectSession,
    retired: PivRetiredSlot,
    cert_der: &[u8],
    sealing_key: &SealingKeyStatus,
    sealing_key_material: Option<&SealingKey>,
) -> Result<SlotStatus, CoreError> {
    let cert = match x509_cert::Certificate::from_der(cert_der) {
        Ok(cert) => cert,
        Err(err) => {
            return Ok(SlotStatus::InvalidCertificate {
                error: err.to_string(),
            });
        }
    };
    let parsed = match ParsedPivCertificate::try_from(&cert) {
        Ok(parsed) => parsed,
        Err(err) => {
            return Ok(SlotStatus::UnsupportedCertificate {
                error: err.to_string(),
            });
        }
    };

    let is_hybrid_cert = parsed.mlkem768_ek.is_some();
    let (scheme, recipient) = match &parsed.mlkem768_ek {
        Some(ek_pq) => (
            "mlkem768p256tagv2",
            TaggedRecipient::from_hybrid_keys(ek_pq, &parsed.public_key).to_string(),
        ),
        None => (
            "p256tagv2",
            TaggedRecipient::from_p256_public_key(parsed.public_key).to_string(),
        ),
    };

    let (pin_policy, touch_policy) = match session.slot_policy(retired.slot()) {
        Some((pin, touch)) => (Some(pin), Some(touch)),
        None => (None, None),
    };

    let tag = slot_data_object_tag(retired.slot());
    let binding = p256_spki_binding(&parsed.public_key);
    let raw_data = match session.read_data_object(tag) {
        Ok(raw) => Ok(raw),
        Err(err) if err.is_transport_error() => return Err(err),
        Err(err) => Err(err.to_string()),
    };

    let data_status = raw_data
        .as_ref()
        .map(|opt| classify_slot_data_state(opt.as_deref().map(Vec::as_slice), &binding))
        .map_err(Clone::clone);

    let hybrid_verified = match (&parsed.mlkem768_ek, &raw_data, &data_status) {
        (Some(ek_pq), Ok(Some(bytes)), Ok(state))
            if matches!(
                state,
                SlotDataState::BoundHybridPlaintext | SlotDataState::BoundHybridSealed
            ) && (matches!(state, SlotDataState::BoundHybridPlaintext)
                || sealing_key_material.is_some()) =>
        {
            match PivData::parse_bound(bytes, &binding) {
                Ok(Some(piv_data)) => piv_data.hybrid_entry().map(|entry| {
                    open_and_verify_hybrid_key(
                        entry,
                        retired.slot(),
                        &binding,
                        pin_policy,
                        sealing_key_material,
                        ek_pq,
                    )
                    .map(|_dk| ())
                    .map_err(|err| err.to_string())
                }),
                _ => None,
            }
        }
        _ => None,
    };

    let warnings = build_slot_warnings(is_hybrid_cert, pin_policy, sealing_key, &data_status);

    Ok(SlotStatus::AgeKey {
        scheme,
        recipient,
        subject: parsed.subject,
        pin_policy,
        touch_policy,
        data_status,
        hybrid_verified,
        warnings,
    })
}

fn classify_slot_data_state(raw: Option<&[u8]>, expected_binding: &[u8; 32]) -> SlotDataState {
    let Some(bytes) = raw else {
        return SlotDataState::Missing;
    };

    match PivData::parse_bound(bytes, expected_binding) {
        Ok(None) => SlotDataState::StaleOrUnknown,
        Err(_) => SlotDataState::Unusable,
        Ok(Some(data)) => match data.hybrid_entry() {
            None => SlotDataState::BoundNoHybridKey,
            Some(entry) if entry.is_sealed() => SlotDataState::BoundHybridSealed,
            Some(_) => SlotDataState::BoundHybridPlaintext,
        },
    }
}

fn build_slot_warnings(
    is_hybrid_cert: bool,
    pin_policy: Option<PivPinPolicy>,
    sealing_key: &SealingKeyStatus,
    data_status: &Result<SlotDataState, String>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let Ok(state) = data_status else {
        return warnings;
    };

    if is_hybrid_cert {
        match state {
            SlotDataState::Missing => {
                warnings.push("hybrid certificate is missing its 0x5FA1xx piv-data object".into());
            }
            SlotDataState::StaleOrUnknown => {
                warnings
                    .push("0x5FA1xx piv-data object is stale or not bound to this slot key".into());
            }
            SlotDataState::Unusable => {
                warnings.push("0x5FA1xx piv-data object is malformed".into());
            }
            SlotDataState::BoundNoHybridKey => {
                warnings.push("0x5FA1xx piv-data object is missing c2sp.org/piv-hybrid".into());
            }
            SlotDataState::BoundHybridSealed => {
                if pin_policy == Some(PivPinPolicy::Never) {
                    warnings.push(
                        "piv-hybrid key is sealed, but slot PIN policy is 'never' (expected plaintext)"
                            .into(),
                    );
                }
                match sealing_key {
                    SealingKeyStatus::Absent => {
                        warnings.push("piv-hybrid key is sealed, but 0x5FC121 is missing".into());
                    }
                    SealingKeyStatus::PresentReadable => {
                        warnings.push("0x5FC121 sealing key is readable without a PIN".into());
                    }
                    SealingKeyStatus::PresentInvalid(err) => {
                        warnings.push(format!(
                            "piv-hybrid key is sealed, but 0x5FC121 is invalid ({err})"
                        ));
                    }
                    SealingKeyStatus::PinProtected
                    | SealingKeyStatus::PresentValid
                    | SealingKeyStatus::Unknown(_) => {}
                }
            }
            SlotDataState::BoundHybridPlaintext => {
                if matches!(pin_policy, Some(PivPinPolicy::Once | PivPinPolicy::Always)) {
                    warnings.push(
                        "piv-hybrid key is plaintext, but slot PIN policy requires PIN (expected sealed)"
                            .into(),
                    );
                }
            }
        }
    } else if matches!(
        state,
        SlotDataState::BoundHybridSealed | SlotDataState::BoundHybridPlaintext
    ) {
        warnings.push("classical certificate has a c2sp.org/piv-hybrid entry in 0x5FA1xx".into());
    }

    warnings
}

const fn format_pin_policy(policy: Option<PivPinPolicy>) -> &'static str {
    match policy {
        Some(PivPinPolicy::Never) => "never",
        Some(PivPinPolicy::Once) => "once",
        Some(PivPinPolicy::Always) => "always",
        Some(PivPinPolicy::Default) => "default",
        None => "unknown",
    }
}

const fn format_touch_policy(policy: Option<PivTouchPolicy>) -> &'static str {
    match policy {
        Some(PivTouchPolicy::Never) => "never",
        Some(PivTouchPolicy::Always) => "always",
        Some(PivTouchPolicy::Cached) => "cached",
        Some(PivTouchPolicy::Default) => "default",
        None => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::str::FromStr;
    use std::time::Duration;

    use ml_kem::{DecapsulationKey768, EncapsulationKey768, Seed};
    use p256::ecdsa::{DerSignature, SigningKey, signature::hazmat::PrehashSigner};
    use smith_core::secrecy::SecretBox;
    use smith_piv_data::{
        cert::build_self_signed_piv_cert,
        data::{PIV_HYBRID_ENTRY_NAME, PivDataBuilder, SealingKey, encode_rfc9935_seed_der},
    };
    use x509_cert::{der::Encode, name::Name, serial_number::SerialNumber, time::Validity};

    use super::*;

    #[derive(Default)]
    struct MockInspectSession {
        sealing_key: Option<SealingKeyStatus>,
        sealing_key_material: Option<SealingKey>,
        pin_verified: bool,
        certs: HashMap<u8, Result<Option<Vec<u8>>, CoreError>>,
        data_objects: HashMap<[u8; 3], Result<Option<Vec<u8>>, CoreError>>,
        policies: HashMap<u8, (PivPinPolicy, PivTouchPolicy)>,
    }

    impl InspectSession for MockInspectSession {
        fn verify_pin(&mut self, _pin: &[u8]) -> Result<(), CoreError> {
            self.pin_verified = true;
            Ok(())
        }

        fn read_certificate(&mut self, slot: PivSlot) -> Result<Option<Vec<u8>>, CoreError> {
            match self.certs.remove(&slot.key_ref()) {
                Some(res) => res,
                None => Ok(None),
            }
        }

        fn read_sealing_key(
            &mut self,
            pin_verified: bool,
        ) -> Result<(SealingKeyStatus, Option<SealingKey>), CoreError> {
            let status = self
                .sealing_key
                .clone()
                .unwrap_or(SealingKeyStatus::PinProtected);
            let mat = if pin_verified {
                self.sealing_key_material
                    .as_ref()
                    .map(|k| SealingKey::from_tlv(&k.to_tlv()).expect("valid mock sealing key"))
            } else {
                None
            };
            Ok((status, mat))
        }

        fn read_data_object(
            &mut self,
            tag: [u8; 3],
        ) -> Result<Option<Zeroizing<Vec<u8>>>, CoreError> {
            match self.data_objects.remove(&tag) {
                Some(Ok(opt)) => Ok(opt.map(Zeroizing::new)),
                Some(Err(err)) => Err(err),
                None => Ok(None),
            }
        }

        fn slot_policy(&mut self, slot: PivSlot) -> Option<(PivPinPolicy, PivTouchPolicy)> {
            self.policies.get(&slot.key_ref()).copied()
        }
    }

    fn make_cert(
        key_seed: u8,
        ek_pq: Option<&EncapsulationKey768>,
        cn: &str,
    ) -> (Vec<u8>, p256::PublicKey) {
        let sk = SigningKey::from_bytes(&[key_seed; 32].into()).unwrap();
        let pk = p256::PublicKey::from(sk.verifying_key());
        let subject = Name::from_str(&format!("CN={cn}")).unwrap();
        let serial = SerialNumber::from(1u8);
        let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
        let cert = build_self_signed_piv_cert(
            &pk,
            ek_pq,
            subject,
            serial,
            validity,
            |digest: &[u8; 32]| {
                let sig: DerSignature = sk.sign_prehash(digest).unwrap();
                Ok(sig)
            },
        )
        .unwrap();
        (cert.to_der().unwrap(), pk)
    }

    #[test]
    fn all_retired_slots_covers_82_to_95() {
        let slots = all_retired_slots();
        assert_eq!(slots.len(), 20);
        assert_eq!(
            slots.first().copied().map(PivRetiredSlot::key_ref),
            Some(0x82)
        );
        assert_eq!(
            slots.last().copied().map(PivRetiredSlot::key_ref),
            Some(0x95)
        );
    }

    #[test]
    fn inspect_card_reports_classical_sealed_and_plaintext_hybrid_slots() {
        let mut session = MockInspectSession {
            sealing_key: Some(SealingKeyStatus::PinProtected),
            ..Default::default()
        };

        // Slot 82: classical p256tagv2 with Default policy.
        let slot82 = PivRetiredSlot::new(PivSlot::Retired(1)).unwrap();
        let (cert82, _) = make_cert(0x11, None, "age slot 82");
        session.certs.insert(slot82.key_ref(), Ok(Some(cert82)));
        session.policies.insert(
            slot82.key_ref(),
            (PivPinPolicy::Default, PivTouchPolicy::Default),
        );

        // Slot 83: valid sealed hybrid (PinPolicy::Always).
        let slot83 = PivRetiredSlot::new(PivSlot::Retired(2)).unwrap();
        let seed_bytes = [0x33u8; 64];
        let ek_pq = DecapsulationKey768::from_seed(Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();
        let seed_der = encode_rfc9935_seed_der(&SecretBox::new(Box::new(seed_bytes))).unwrap();
        let sealing_key = SealingKey::from_bytes(SecretBox::new(Box::new([0x77u8; 32])));
        let (cert83, pk83) = make_cert(0x22, Some(&ek_pq), "age hybrid 83");
        let sealed_data = PivDataBuilder::new(slot83.slot(), &pk83)
            .add_sealed(PIV_HYBRID_ENTRY_NAME, &seed_der)
            .encode(Some(&sealing_key))
            .unwrap();
        session.certs.insert(slot83.key_ref(), Ok(Some(cert83)));
        session.data_objects.insert(
            slot_data_object_tag(slot83.slot()),
            Ok(Some(sealed_data.to_vec())),
        );
        session.policies.insert(
            slot83.key_ref(),
            (PivPinPolicy::Always, PivTouchPolicy::Always),
        );

        // Slot 84: valid plaintext hybrid (PinPolicy::Never).
        let slot84 = PivRetiredSlot::new(PivSlot::Retired(3)).unwrap();
        let (cert84, pk84) = make_cert(0x44, Some(&ek_pq), "age hybrid 84");
        let plain_data = PivDataBuilder::new(slot84.slot(), &pk84)
            .add_plaintext(PIV_HYBRID_ENTRY_NAME, &seed_der)
            .encode(None)
            .unwrap();
        session.certs.insert(slot84.key_ref(), Ok(Some(cert84)));
        session.data_objects.insert(
            slot_data_object_tag(slot84.slot()),
            Ok(Some(plain_data.to_vec())),
        );
        session.policies.insert(
            slot84.key_ref(),
            (PivPinPolicy::Never, PivTouchPolicy::Never),
        );

        let report = inspect_card(
            "Mock Reader",
            Serial::new(12_345_678),
            &mut session,
            &[slot82, slot83, slot84],
            true,
            None,
        )
        .unwrap();

        let rendered = report.to_string();
        assert!(
            rendered
                .contains("Sealing key (0x5FC121): PIN-protected (pass --verify-pin to inspect)")
        );
        assert!(rendered.contains("scheme: p256tagv2"));
        assert!(rendered.contains("recipient: age1tag1"));
        assert!(rendered.contains("pin policy: default"));
        assert!(rendered.contains("touch policy: default"));
        assert!(rendered.contains("scheme: mlkem768p256tagv2"));
        assert!(rendered.contains("recipient: age1tagpq1"));
        assert!(rendered.contains("piv-data: bound (hybrid key sealed)"));
        assert!(rendered.contains("piv-data: bound (hybrid key plaintext)"));
        assert!(!rendered.contains("warning:"));
    }

    #[test]
    fn inspect_card_with_pin_validates_sealing_key_and_unseals_hybrid_entry() {
        let sealing_key = SealingKey::from_bytes(SecretBox::new(Box::new([0x77u8; 32])));
        let mut session = MockInspectSession {
            sealing_key: Some(SealingKeyStatus::PresentValid),
            sealing_key_material: Some(sealing_key),
            ..Default::default()
        };

        let slot83 = PivRetiredSlot::new(PivSlot::Retired(2)).unwrap();
        let seed_bytes = [0x33u8; 64];
        let ek_pq = DecapsulationKey768::from_seed(Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();
        let seed_der = encode_rfc9935_seed_der(&SecretBox::new(Box::new(seed_bytes))).unwrap();
        let sealing_key = SealingKey::from_bytes(SecretBox::new(Box::new([0x77u8; 32])));
        let (cert83, pk83) = make_cert(0x22, Some(&ek_pq), "age hybrid 83");
        let sealed_data = PivDataBuilder::new(slot83.slot(), &pk83)
            .add_sealed(PIV_HYBRID_ENTRY_NAME, &seed_der)
            .encode(Some(&sealing_key))
            .unwrap();
        session.certs.insert(slot83.key_ref(), Ok(Some(cert83)));
        session.data_objects.insert(
            slot_data_object_tag(slot83.slot()),
            Ok(Some(sealed_data.to_vec())),
        );
        session.policies.insert(
            slot83.key_ref(),
            (PivPinPolicy::Always, PivTouchPolicy::Always),
        );

        let report = inspect_card(
            "Mock Reader",
            Serial::new(12_345_678),
            &mut session,
            &[slot83],
            true,
            Some(b"123456"),
        )
        .unwrap();

        assert!(session.pin_verified);
        let rendered = report.to_string();
        assert!(rendered.contains("Sealing key (0x5FC121): present (valid)"));
        assert!(rendered.contains("hybrid key check: verified"));
        assert!(!rendered.contains("warning:"));
    }

    #[test]
    fn inspect_card_warns_on_policy_mismatches_and_handles_invalid_and_empty_slots() {
        let mut session = MockInspectSession {
            sealing_key: Some(SealingKeyStatus::Absent),
            ..Default::default()
        };

        // Slot 82: invalid DER cert.
        let slot82 = PivRetiredSlot::new(PivSlot::Retired(1)).unwrap();
        session
            .certs
            .insert(slot82.key_ref(), Ok(Some(vec![0xFF, 0x00])));

        // Slot 83: hybrid cert with PinPolicy::Always but plaintext piv-data (mismatch warning).
        let slot83 = PivRetiredSlot::new(PivSlot::Retired(2)).unwrap();
        let seed_bytes = [0x55u8; 64];
        let ek_pq = DecapsulationKey768::from_seed(Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();
        let seed_der = encode_rfc9935_seed_der(&SecretBox::new(Box::new(seed_bytes))).unwrap();
        let (cert83, pk83) = make_cert(0x66, Some(&ek_pq), "mismatch 83");
        let plain_data = PivDataBuilder::new(slot83.slot(), &pk83)
            .add_plaintext(PIV_HYBRID_ENTRY_NAME, &seed_der)
            .encode(None)
            .unwrap();
        session.certs.insert(slot83.key_ref(), Ok(Some(cert83)));
        session.data_objects.insert(
            slot_data_object_tag(slot83.slot()),
            Ok(Some(plain_data.to_vec())),
        );
        session.policies.insert(
            slot83.key_ref(),
            (PivPinPolicy::Always, PivTouchPolicy::Never),
        );

        // Slot 84: empty slot.
        let slot84 = PivRetiredSlot::new(PivSlot::Retired(3)).unwrap();

        let report = inspect_card(
            "Mock Reader",
            None,
            &mut session,
            &[slot82, slot83, slot84],
            true,
            None,
        )
        .unwrap();
        let rendered = report.to_string();
        assert!(rendered.contains("status: invalid certificate"));
        assert!(rendered.contains("status: empty"));
        assert!(rendered.contains("warning: piv-hybrid key is plaintext"));

        // With include_empty = false, empty card reports no provisioned slots.
        let mut empty_session = MockInspectSession::default();
        let empty_report =
            inspect_card("Empty", None, &mut empty_session, &[slot84], false, None).unwrap();
        assert!(
            empty_report
                .to_string()
                .contains("No provisioned retired slots found.")
        );
    }

    #[test]
    fn collect_reports_skips_failing_reader_and_filters_by_serial() {
        let readers = vec!["Locked Reader".to_owned(), "Good Reader".to_owned()];
        let target = Serial::new(42).unwrap();
        let (reports, warnings) = collect_reports(&readers, Some(target), |reader| {
            if reader == "Locked Reader" {
                Err(CoreError::Card("sharing violation".into()))
            } else {
                Ok(Some(CardReport {
                    reader: reader.to_owned(),
                    serial: Some(target),
                    sealing_key: SealingKeyStatus::PinProtected,
                    slots: Vec::new(),
                }))
            }
        })
        .unwrap();

        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].reader, "Good Reader");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("Locked Reader"));
    }
}
