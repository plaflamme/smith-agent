use std::ffi::CString;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use clap::ValueEnum;
use keyroost_piv::{
    SW_MORE_DATA, SW_NOT_FOUND, SW_OK, get_response, select, unwrap_data_object, verify_pin,
};
use keyroost_transport::{PivSession, TransportError};
use ml_kem::{DecapsulationKey768, Seed};
use p256::{ecdsa::DerSignature, elliptic_curve::sec1::ToSec1Point};
use sha2::{Digest, Sha256};
use smith_age_ipc::tag::TaggedRecipient;
use smith_core::{
    Error as CoreError,
    card::{
        PivAdminSession, PivApduTransport, PivMgmtAlg, PivPinPolicy, PivRetiredSlot,
        PivTouchPolicy, Serial,
    },
    secrecy::SecretBox,
};
use smith_piv_data::{
    cert::build_self_signed_piv_cert,
    data::{
        PIV_HYBRID_ENTRY_NAME, PivDataBuilder, SEALING_KEY_LEN, SEALING_KEY_OBJECT_TAG, SealingKey,
        encode_rfc9935_seed_der,
    },
};
use x509_cert::{der::Encode, name::Name, serial_number::SerialNumber, time::Validity};
use zeroize::Zeroizing;

/// Organization (`O`) RDN value embedded in provisioned certificate subjects.
const CERT_ORGANIZATION: &str = "smith-agent";

/// Length in bytes of the short hex tag used in default certificate subjects
/// (`age identity <8 lowercase hex chars>`), matching `age-plugin-yubikey`.
const CERT_TAG_BYTES: usize = 4;

/// Maximum number of `GET RESPONSE` (`0x61xx`) iterations before aborting.
const MAX_GET_RESPONSE_ROUNDS: usize = 64;

/// Supported C2SP age tagged-recipient schemes for `smithctl age provision`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Scheme {
    /// Post-quantum hybrid `mlkem768p256tagv2` (`age1tagpq1...`).
    #[value(name = "mlkem768p256tagv2")]
    MlKem768P256TagV2,
    /// Classical `p256tagv2` (`age1tag1...`).
    #[value(name = "p256tagv2")]
    P256TagV2,
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlKem768P256TagV2 => f.write_str("mlkem768p256tagv2"),
            Self::P256TagV2 => f.write_str("p256tagv2"),
        }
    }
}

/// CLI wrapper for PIV PIN policy on newly generated age slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum PinPolicyArg {
    Never,
    Once,
    Always,
}

impl PinPolicyArg {
    #[must_use]
    pub const fn into_piv(self) -> PivPinPolicy {
        match self {
            Self::Never => PivPinPolicy::Never,
            Self::Once => PivPinPolicy::Once,
            Self::Always => PivPinPolicy::Always,
        }
    }
}

/// CLI wrapper for PIV touch policy on newly generated age slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum TouchPolicyArg {
    Never,
    Always,
    Cached,
}

impl TouchPolicyArg {
    #[must_use]
    pub const fn into_piv(self) -> PivTouchPolicy {
        match self {
            Self::Never => PivTouchPolicy::Never,
            Self::Always => PivTouchPolicy::Always,
            Self::Cached => PivTouchPolicy::Cached,
        }
    }
}

/// Optional CLI override for the slot `9B` management key algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum MgmtAlgArg {
    /// 3DES (24-byte key, pre-5.7 `YubiKey` default).
    Tdes,
    /// AES-128 (16-byte key).
    Aes128,
    /// AES-192 (24-byte key, `YubiKey` 5.7+ default).
    Aes192,
    /// AES-256 (32-byte key).
    Aes256,
}

impl MgmtAlgArg {
    #[must_use]
    pub const fn into_piv(self) -> PivMgmtAlg {
        match self {
            Self::Tdes => PivMgmtAlg::TripleDes,
            Self::Aes128 => PivMgmtAlg::Aes128,
            Self::Aes192 => PivMgmtAlg::Aes192,
            Self::Aes256 => PivMgmtAlg::Aes256,
        }
    }
}

/// Whether `0x5FC121` was untouched, newly created, or reused during provisioning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealingKeyAction {
    NotUsed,
    Created,
    Reused,
}

/// Options for provisioning a single retired PIV slot.
#[derive(Clone, Debug)]
pub struct ProvisionOptions {
    pub slot: PivRetiredSlot,
    pub scheme: Scheme,
    pub pin_policy: PivPinPolicy,
    pub touch_policy: PivTouchPolicy,
    pub mgmt_alg_override: Option<PivMgmtAlg>,
    pub serial_filter: Option<Serial>,
    pub name: Option<String>,
    pub dry_run: bool,
    pub force: bool,
}

/// Summary returned after successfully provisioning a slot.
#[derive(Clone, Debug)]
pub struct ProvisionResult {
    pub slot: PivRetiredSlot,
    pub scheme: Scheme,
    pub recipient: String,
    pub sealing_key: SealingKeyAction,
}

/// Card metadata gathered read-only before prompting for secrets or writing.
struct TargetCard {
    reader: String,
    serial: Option<Serial>,
    mgmt_alg: Option<PivMgmtAlg>,
    slot_occupied: bool,
}

/// Live PC/SC APDU transport implementing [`PivApduTransport`] with `6Cxx` `Le`
/// reissue, `61xx` `GET RESPONSE` chaining, and `Disposition::ResetCard` on
/// drop so `9B` management auth and PIN verification never linger on a shared
/// card.
pub struct PcscPivTransport<'a> {
    tx: Option<pcsc::Transaction<'a>>,
}

impl<'a> PcscPivTransport<'a> {
    fn new(tx: pcsc::Transaction<'a>) -> Self {
        Self { tx: Some(tx) }
    }

    fn transmit_once(&mut self, apdu: &[u8]) -> Result<(Zeroizing<Vec<u8>>, u16), CoreError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| CoreError::Card("PC/SC transaction already closed".into()))?;
        let mut buf = Zeroizing::new(vec![0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED]);
        let resp = tx
            .transmit(apdu, &mut buf)
            .map_err(|err| CoreError::Card(format!("PC/SC transmit failed: {err}")))?;
        if resp.len() < 2 {
            return Err(CoreError::Card(format!(
                "short APDU response ({} bytes)",
                resp.len()
            )));
        }
        let split = resp.len() - 2;
        let sw = u16::from_be_bytes([resp[split], resp[split + 1]]);
        let data = Zeroizing::new(resp[..split].to_vec());
        Ok((data, sw))
    }

    /// Transmits an APDU and returns response bytes wrapped in [`Zeroizing`],
    /// handling both `6Cxx` (`Le` reissue) and `61xx` (`GET RESPONSE`).
    fn transmit_zeroizing(&mut self, apdu: &[u8]) -> Result<(Zeroizing<Vec<u8>>, u16), CoreError> {
        let (mut data, mut sw) = self.transmit_once(apdu)?;
        if (sw >> 8) == 0x6C {
            let new_le = u8::try_from(sw & 0xFF).expect("masked to 8 bits");
            if let Some(retry) = rewrite_le_for_6cxx(apdu, new_le) {
                (data, sw) = self.transmit_once(&retry)?;
            }
        }
        let get_resp = get_response();
        for _ in 0..MAX_GET_RESPONSE_ROUNDS {
            if (sw >> 8) != u16::from(SW_MORE_DATA) {
                return Ok((data, sw));
            }
            let (chunk, next_sw) = self.transmit_once(&get_resp)?;
            data.extend_from_slice(&chunk);
            sw = next_sw;
        }
        Err(CoreError::Card(
            "PIV card exceeded maximum GET RESPONSE chaining rounds".into(),
        ))
    }
}

impl Drop for PcscPivTransport<'_> {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.end(pcsc::Disposition::ResetCard);
        }
    }
}

impl PivApduTransport for PcscPivTransport<'_> {
    fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), CoreError> {
        let (data, sw) = self.transmit_zeroizing(apdu)?;
        Ok((data.to_vec(), sw))
    }
}

/// Rewrites or appends a short `Le` byte on `SW=6Cxx` without corrupting
/// header bytes, command data, or extended-length APDUs.
fn rewrite_le_for_6cxx(apdu: &[u8], new_le: u8) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(apdu.to_vec());
    match apdu.len() {
        // Case 1: CLA INS P1 P2 -> append Le
        4 => {
            out.push(new_le);
            Some(out)
        }
        // Case 2 (short): CLA INS P1 P2 Le -> replace Le
        5 => {
            out[4] = new_le;
            Some(out)
        }
        len if len > 5 && apdu[4] != 0x00 => {
            let lc = usize::from(apdu[4]);
            if len == 5 + lc {
                // Case 3 (short): CLA INS P1 P2 Lc Data -> append Le
                out.push(new_le);
                Some(out)
            } else if len == 6 + lc {
                // Case 4 (short): CLA INS P1 P2 Lc Data Le -> replace Le
                out[len - 1] = new_le;
                Some(out)
            } else {
                None
            }
        }
        // Extended-length or malformed APDU: do not mutate blindly.
        _ => None,
    }
}

/// Parses a hex-encoded PIV management key (16, 24, or 32 bytes) into a
/// zeroizing buffer.
///
/// # Errors
///
/// Returns an error if the input is empty, contains non-hex characters, has an
/// odd length, or does not decode to 16, 24, or 32 bytes.
pub fn parse_mgmt_key_hex(input: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() {
        return Err("management key cannot be empty".into());
    }
    if !stripped.len().is_multiple_of(2) {
        return Err("management key hex must have an even number of characters".into());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(stripped.len() / 2));
    let bytes = stripped.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    if !matches!(out.len(), 16 | 24 | 32) {
        return Err(format!(
            "management key must be 16, 24, or 32 bytes (32, 48, or 64 hex chars), got {} bytes",
            out.len()
        ));
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("management key contains non-hex character".into()),
    }
}

/// Resolves the slot `9B` management key algorithm, returning `(alg, inferred_from_len)`.
fn resolve_mgmt_alg(
    override_alg: Option<PivMgmtAlg>,
    reported: Option<PivMgmtAlg>,
    key_len: usize,
) -> Result<(PivMgmtAlg, bool), String> {
    if let Some(alg) = override_alg {
        if key_len != alg.key_len() {
            return Err(format!(
                "--mgmt-alg {} requires a {} byte key, got {key_len} bytes",
                format_mgmt_alg(alg),
                alg.key_len()
            ));
        }
        return Ok((alg, false));
    }
    if let Some(alg) = reported {
        if key_len != alg.key_len() {
            return Err(format!(
                "card expects {} management key ({} bytes), got {key_len} bytes",
                format_mgmt_alg(alg),
                alg.key_len()
            ));
        }
        return Ok((alg, false));
    }
    match key_len {
        16 => Ok((PivMgmtAlg::Aes128, true)),
        24 => Ok((PivMgmtAlg::TripleDes, true)),
        32 => Ok((PivMgmtAlg::Aes256, true)),
        _ => Err(format!(
            "unsupported management key length: {key_len} bytes"
        )),
    }
}

fn find_target_card(options: &ProvisionOptions) -> Result<TargetCard, String> {
    let readers = PivSession::list_piv_readers().map_err(|err| err.to_string())?;
    if readers.is_empty() {
        return Err("no PIV smart-card readers found".into());
    }

    let mut matches = Vec::new();
    let mut warnings = Vec::new();
    for reader in &readers {
        let res = PivSession::with_transaction::<_, CoreError>(reader, |session| {
            // Read status before any auth (Token2 cross-applet OTP read resets auth state).
            let status = session.status()?;
            let serial = status.serial.and_then(Serial::new);
            if let Some(expected) = options.serial_filter
                && serial != Some(expected)
            {
                return Ok(None);
            }
            let mgmt_alg = session.reported_management_key_algorithm();
            let slot_occupied = session.read_certificate(options.slot.slot())?.is_some()
                || session.slot_policy(options.slot.slot()).is_some();
            Ok(Some(TargetCard {
                reader: reader.clone(),
                serial,
                mgmt_alg,
                slot_occupied,
            }))
        });
        match res {
            Ok(Some(card)) => matches.push(card),
            Ok(None) => {}
            Err(err) => warnings.push(format!("skipping reader '{reader}': {err}")),
        }
    }

    for warning in &warnings {
        eprintln!("warning: {warning}");
    }

    match matches.len() {
        0 => {
            if let Some(expected) = options.serial_filter {
                if warnings.is_empty() {
                    Err(format!("no PIV card found with serial {expected}"))
                } else {
                    Err(format!(
                        "no PIV card found with serial {expected} ({})",
                        warnings.join("; ")
                    ))
                }
            } else if warnings.is_empty() {
                Err("no PIV cards found".into())
            } else {
                Err(format!(
                    "no PIV cards could be inspected ({})",
                    warnings.join("; ")
                ))
            }
        }
        1 => Ok(matches.remove(0)),
        n => {
            let list = matches
                .iter()
                .map(|c| {
                    let s = c
                        .serial
                        .map_or_else(|| "unknown".into(), |serial| serial.to_string());
                    format!("{} (serial {s})", c.reader)
                })
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "found {n} PIV cards [{list}]; specify --serial to select one"
            ))
        }
    }
}

/// Re-verifies the target reader's serial and slot occupancy right before
/// opening the write transaction to guard against card swaps during prompting.
fn recheck_target_card(
    target: &TargetCard,
    options: &ProvisionOptions,
    allow_occupied: bool,
) -> Result<(), String> {
    let (serial, occupied) =
        PivSession::with_transaction::<_, CoreError>(&target.reader, |session| {
            let status = session.status()?;
            let serial = status.serial.and_then(Serial::new);
            let occupied = session.read_certificate(options.slot.slot())?.is_some()
                || session.slot_policy(options.slot.slot()).is_some();
            Ok((serial, occupied))
        })
        .map_err(|err| format!("failed to re-check reader '{}': {err}", target.reader))?;

    if target.serial.is_some() && serial != target.serial {
        return Err(
            "card changed between discovery and provisioning; aborting without changes".into(),
        );
    }
    if !allow_occupied && occupied && !options.force {
        return Err(format!(
            "slot {} already contains a key or certificate; re-run with --force to overwrite",
            options.slot
        ));
    }
    Ok(())
}

/// Observed `0x5FC121` status used when formatting a `--dry-run` plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DryRunSealingKey {
    NotRequired,
    WillCreate,
    WillReuse,
    Invalid(String),
}

/// Formats the dry-run provisioning plan without exposing any secrets.
#[must_use]
pub fn format_dry_run_plan(
    reader: &str,
    serial: Option<Serial>,
    mgmt_alg: Option<PivMgmtAlg>,
    slot_occupied: bool,
    sealing_key: &DryRunSealingKey,
    options: &ProvisionOptions,
) -> String {
    let serial_str = serial.map_or_else(|| "unknown".into(), |s| s.to_string());
    let mgmt_str = options
        .mgmt_alg_override
        .or(mgmt_alg)
        .map_or("unknown", format_mgmt_alg);
    let sealing = match sealing_key {
        DryRunSealingKey::NotRequired => "not required".into(),
        DryRunSealingKey::WillCreate => "missing (will be provisioned)".into(),
        DryRunSealingKey::WillReuse => "present (will be reused)".into(),
        DryRunSealingKey::Invalid(err) => {
            format!("present (invalid: {err}; provisioning would abort)")
        }
    };
    let overwrite = if slot_occupied {
        if options.force {
            "occupied (will overwrite due to --force)"
        } else {
            "occupied (would fail without --force)"
        }
    } else {
        "empty"
    };

    let version = env!("CARGO_PKG_VERSION");
    let subject_preview = options.name.as_deref().map_or_else(
        || format!("CN=age identity <hex tag>,OU={version},O={CERT_ORGANIZATION}"),
        |name| format!("CN={name},OU={version},O={CERT_ORGANIZATION}"),
    );

    format!(
        "Dry run plan (no changes will be made):\n\
         \x20 Reader: {reader}\n\
         \x20 Serial: {serial_str}\n\
         \x20 Slot: {}\n\
         \x20 Slot state: {overwrite}\n\
         \x20 Scheme: {}\n\
         \x20 Certificate subject: {subject_preview}\n\
         \x20 PIN policy: {}\n\
         \x20 Touch policy: {}\n\
         \x20 Management key algorithm: {mgmt_str}\n\
         \x20 Sealing key (0x5FC121): {sealing}\n",
        options.slot,
        options.scheme,
        format_pin_policy(options.pin_policy),
        format_touch_policy(options.touch_policy),
    )
}

/// Executes `smithctl age provision` end-to-end against PC/SC hardware.
///
/// # Errors
///
/// Returns an error if card selection fails, the slot is occupied without
/// `--force`, TTY prompting fails, authentication fails, or any card write
/// fails.
pub fn run_provision(options: &ProvisionOptions) -> Result<(), String> {
    if let Some(name) = options.name.as_deref() {
        build_cert_subject_from_cn(name)?;
    }

    let target = find_target_card(options)?;
    let needs_pin = options.pin_policy != PivPinPolicy::Never;
    let needs_sealing_key = options.scheme == Scheme::MlKem768P256TagV2 && needs_pin;

    if options.dry_run {
        let dry_run_sealing_key = if needs_sealing_key {
            let pin =
                crate::tty::prompt_secret("PIV PIN (required to inspect 0x5FC121 sealing key): ")?;
            recheck_target_card(&target, options, true)?;
            with_pcsc_transport(&target.reader, |transport| {
                select_piv(transport)?;
                match read_existing_sealing_key(transport, pin.as_bytes()) {
                    Ok(None) => Ok(DryRunSealingKey::WillCreate),
                    Ok(Some(_)) => Ok(DryRunSealingKey::WillReuse),
                    Err(err) if err.starts_with("PIV PIN verification failed") => Err(err),
                    Err(err) => Ok(DryRunSealingKey::Invalid(err)),
                }
            })?
        } else {
            DryRunSealingKey::NotRequired
        };
        print!(
            "{}",
            format_dry_run_plan(
                &target.reader,
                target.serial,
                target.mgmt_alg,
                target.slot_occupied,
                &dry_run_sealing_key,
                options,
            )
        );
        return Ok(());
    }

    if target.slot_occupied && !options.force {
        return Err(format!(
            "slot {} already contains a key or certificate; re-run with --force to overwrite",
            options.slot
        ));
    }

    let mgmt_hex = crate::tty::prompt_secret("Management key (hex): ")?;
    let mgmt_key = parse_mgmt_key_hex(&mgmt_hex)?;
    drop(mgmt_hex);
    let (mgmt_alg, inferred_alg) =
        resolve_mgmt_alg(options.mgmt_alg_override, target.mgmt_alg, mgmt_key.len())?;

    let pin = if needs_pin {
        Some(crate::tty::prompt_secret("PIV PIN: ")?)
    } else {
        None
    };

    // Guard against card swaps while waiting for TTY input.
    recheck_target_card(&target, options, false)?;

    let result = with_pcsc_transport(&target.reader, |transport| {
        select_piv(transport)?;

        // 2. If hybrid + sealed, verify PIN and read existing 0x5FC121 before mgmt auth.
        let (existing_sealing_key, pin_already_verified) = if needs_sealing_key {
            let pin_bytes = pin.as_ref().expect("needs_pin is true").as_bytes();
            let key = read_existing_sealing_key(transport, pin_bytes)?;
            (key, true)
        } else {
            (None, false)
        };

        // 3. Provision slot in one authenticated management session.
        let pin_bytes = pin.as_ref().map(|p| p.as_bytes());
        provision_slot_in_session(
            transport,
            options,
            mgmt_alg,
            &mgmt_key,
            pin_bytes,
            pin_already_verified,
            existing_sealing_key,
        )
        .map_err(|err| {
            if inferred_alg && mgmt_key.len() == 24 && err.contains("management key authentication")
            {
                format!(
                    "{err} (if this card uses a 24-byte AES-192 key, retry with --mgmt-alg aes192)"
                )
            } else {
                err
            }
        })
    })?;

    println!("Provisioned slot {}", result.slot);
    if let Some(serial) = target.serial {
        println!("Serial: {serial}");
    }
    println!("Scheme: {}", result.scheme);
    println!("Recipient: {}", result.recipient);
    match result.sealing_key {
        SealingKeyAction::Created => println!("Sealing key (0x5FC121): created"),
        SealingKeyAction::Reused => println!("Sealing key (0x5FC121): reused"),
        SealingKeyAction::NotUsed => {}
    }
    Ok(())
}

fn with_pcsc_transport<R>(
    reader: &str,
    f: impl FnOnce(&mut PcscPivTransport<'_>) -> Result<R, String>,
) -> Result<R, String> {
    let ctx = pcsc::Context::establish(pcsc::Scope::User)
        .map_err(|err| format!("failed to establish PC/SC context: {err}"))?;
    let c_reader = CString::new(reader).map_err(|_| "reader name contains NUL byte")?;
    let mut card = ctx
        .connect(&c_reader, pcsc::ShareMode::Shared, pcsc::Protocols::ANY)
        .map_err(|err| format!("failed to connect to reader '{reader}': {err}"))?;
    let tx = card
        .transaction()
        .map_err(|err| format!("failed to start PC/SC transaction: {err}"))?;
    let mut transport = PcscPivTransport::new(tx);
    f(&mut transport)
}

fn select_piv(transport: &mut PcscPivTransport<'_>) -> Result<(), String> {
    let (_, sw) = transport
        .transmit_zeroizing(&select())
        .map_err(|err| err.to_string())?;
    if sw != SW_OK {
        return Err(format!("failed to select PIV applet (SW={sw:04X})"));
    }
    Ok(())
}

fn decode_verify_pin_sw(sw: u16) -> Result<(), CoreError> {
    match sw {
        SW_OK => Ok(()),
        0x63C0..=0x63CF => {
            let [_, lo] = sw.to_be_bytes();
            Err(TransportError::PivPinRejected {
                tries_remaining: Some(lo & 0x0F),
            }
            .into())
        }
        0x6983 => Err(TransportError::PivPinRejected {
            tries_remaining: Some(0),
        }
        .into()),
        _ => {
            let [sw1, sw2] = sw.to_be_bytes();
            Err(TransportError::Apdu {
                label: "PIV VERIFY PIN",
                sw1,
                sw2,
            }
            .into())
        }
    }
}

fn read_existing_sealing_key(
    transport: &mut PcscPivTransport<'_>,
    pin: &[u8],
) -> Result<Option<SealingKey>, String> {
    let verify_apdu = Zeroizing::new(verify_pin(pin).map_err(|_| "invalid PIV PIN length")?);
    let (_, sw) = transport
        .transmit_zeroizing(&verify_apdu)
        .map_err(|err| err.to_string())?;
    decode_verify_pin_sw(sw).map_err(|err| format!("PIV PIN verification failed: {err}"))?;

    let get_apdu = keyroost_piv::get_data(&SEALING_KEY_OBJECT_TAG);
    let (data, sw) = transport
        .transmit_zeroizing(&get_apdu)
        .map_err(|err| err.to_string())?;
    if sw == SW_NOT_FOUND {
        return Ok(None);
    }
    if sw != SW_OK {
        return Err(format!(
            "failed to read sealing key object 0x5FC121 (SW={sw:04X})"
        ));
    }

    let body = unwrap_data_object(&data)
        .map_err(|err| format!("malformed 0x5FC121 data object: {err}"))?;
    let key = SealingKey::from_tlv(body)
        .map_err(|err| format!("existing 0x5FC121 sealing key is invalid: {err}"))?;
    Ok(Some(key))
}

/// Performs the authenticated PIV write sequence against any [`PivApduTransport`].
///
/// Write ordering commits `0x5FC121` (if newly created) and `0x5FA1xx`
/// *before* `put_certificate`, so a failed data write never leaves a hybrid
/// certificate advertising an ML-KEM-768 key whose private seed was lost.
///
/// # Errors
///
/// Returns an error if management auth, PIN verification, key generation,
/// certificate signing, `piv-data` encoding, or any `PUT DATA` write fails.
pub fn provision_slot_in_session<T: PivApduTransport + ?Sized>(
    transport: &mut T,
    options: &ProvisionOptions,
    mgmt_alg: PivMgmtAlg,
    mgmt_key: &[u8],
    pin: Option<&[u8]>,
    pin_already_verified: bool,
    existing_sealing_key: Option<SealingKey>,
) -> Result<ProvisionResult, String> {
    if let Some(name) = options.name.as_deref() {
        build_cert_subject_from_cn(name)?;
    }

    // Generate local ML-KEM-768 material before mutating the card.
    let (mlkem_ek, seed_der) = if options.scheme == Scheme::MlKem768P256TagV2 {
        let mut raw_seed = Zeroizing::new([0u8; 64]);
        getrandom::fill(&mut raw_seed[..]).map_err(|err| format!("RNG failed: {err}"))?;
        let ek = DecapsulationKey768::from_seed(Seed::from(*raw_seed))
            .encapsulation_key()
            .clone();
        let seed_box = SecretBox::new(Box::new(*raw_seed));
        let der = encode_rfc9935_seed_der(&seed_box)
            .map_err(|err| format!("failed to encode ML-KEM-768 seed: {err}"))?;
        (Some(ek), Some(der))
    } else {
        (None, None)
    };

    let mut admin = PivAdminSession::authenticate_management(transport, mgmt_alg, mgmt_key)
        .map_err(|err| format!("management key authentication failed: {err}"))?;

    // Fail fast on wrong PIN before destructive keygen when not already verified.
    if let Some(pin_bytes) = pin
        && !pin_already_verified
    {
        admin
            .verify_pin(pin_bytes)
            .map_err(|err| format!("PIV PIN verification failed: {err}"))?;
    }

    let pubkey_bytes = admin
        .generate_p256_key(options.slot, options.pin_policy, options.touch_policy)
        .map_err(|err| format!("P-256 key generation failed: {err}"))?;

    let post_keygen_err = |err: String| {
        format!(
            "{err}; note: the P-256 key in slot {} was already replaced (run `smithctl age inspect --slot {:02X}` before retrying with --force)",
            options.slot,
            options.slot.key_ref()
        )
    };

    let public_key = p256::PublicKey::from_sec1_bytes(&pubkey_bytes)
        .map_err(|err| post_keygen_err(format!("card returned invalid P-256 public key: {err}")))?;

    // For PinPolicy::Always, VERIFY PIN must immediately precede the signing APDU.
    if options.pin_policy == PivPinPolicy::Always
        && let Some(pin_bytes) = pin
    {
        admin
            .verify_pin(pin_bytes)
            .map_err(|err| post_keygen_err(format!("PIV PIN verification failed: {err}")))?;
    }

    if options.touch_policy != PivTouchPolicy::Never {
        eprintln!("Touch your security key to sign the slot certificate...");
    }

    let cert_der = build_and_sign_cert(
        &mut admin,
        options.slot,
        &public_key,
        mlkem_ek.as_ref(),
        options.name.as_deref(),
    )
    .map_err(post_keygen_err)?;

    // Write hybrid objects before the certificate so a failed data write never
    // leaves a certificate advertising an unstored ML-KEM-768 key.
    let (sealing_key_action, recipient) = if let (Some(ek_pq), Some(der)) = (&mlkem_ek, &seed_der) {
        let action =
            write_hybrid_objects(&mut admin, options, &public_key, der, existing_sealing_key)
                .map_err(post_keygen_err)?;
        let recipient = TaggedRecipient::from_hybrid_keys(ek_pq, &public_key).to_string();
        (action, recipient)
    } else {
        let recipient = TaggedRecipient::from_p256_public_key(public_key).to_string();
        (SealingKeyAction::NotUsed, recipient)
    };

    admin
        .put_certificate(options.slot, &cert_der)
        .map_err(|err| post_keygen_err(format!("failed to write certificate: {err}")))?;

    Ok(ProvisionResult {
        slot: options.slot,
        scheme: options.scheme,
        recipient,
        sealing_key: sealing_key_action,
    })
}

fn build_cert_subject_from_cn(common_name: &str) -> Result<Name, String> {
    if common_name.trim().is_empty() {
        return Err("certificate name must not be empty".into());
    }
    let version = env!("CARGO_PKG_VERSION");
    let dn = format!("CN={common_name},OU={version},O={CERT_ORGANIZATION}");
    let name = Name::from_str(&dn).map_err(|err| {
        format!(
            "invalid certificate name '{common_name}': {err} (escape RFC 4514 special characters such as ',', '+', '\\', '\"', '<', '>', or ';' with '\\')"
        )
    })?;
    if name.iter_rdn().count() != 3 || name.iter().count() != 3 {
        return Err(format!(
            "invalid certificate name '{common_name}': escape RFC 4514 special characters such as ',' or '+' with '\\'"
        ));
    }
    Ok(name)
}

fn default_cert_common_name(public_key: &p256::PublicKey, is_hybrid: bool) -> String {
    // Match `age-plugin-yubikey`'s `Stub::short_tag()`:
    // - hybrid: SHA-256 of the 65-byte uncompressed P-256 point
    // - classical: SHA-256 of the 33-byte compressed P-256 point
    let point = public_key.to_sec1_point(!is_hybrid);
    let digest = Sha256::digest(point.as_bytes());
    let mut tag_hex = String::with_capacity(CERT_TAG_BYTES * 2);
    for byte in &digest[..CERT_TAG_BYTES] {
        use std::fmt::Write as _;
        let _ = write!(&mut tag_hex, "{byte:02x}");
    }
    format!("age identity {tag_hex}")
}

fn build_and_sign_cert<T: PivApduTransport + ?Sized>(
    admin: &mut PivAdminSession<'_, T>,
    slot: PivRetiredSlot,
    public_key: &p256::PublicKey,
    mlkem_ek: Option<&ml_kem::EncapsulationKey768>,
    name_override: Option<&str>,
) -> Result<Vec<u8>, String> {
    let subject = if let Some(name) = name_override {
        build_cert_subject_from_cn(name)?
    } else {
        let cn = default_cert_common_name(public_key, mlkem_ek.is_some());
        build_cert_subject_from_cn(&cn)?
    };
    let mut serial_bytes = [0u8; 16];
    getrandom::fill(&mut serial_bytes).map_err(|err| format!("RNG failed: {err}"))?;
    serial_bytes[0] = (serial_bytes[0] & 0x7F) | 0x01;
    let cert_serial = SerialNumber::new(&serial_bytes)
        .map_err(|err| format!("failed to build certificate serial: {err}"))?;
    let validity = Validity::from_now(Duration::from_hours(3650 * 24))
        .map_err(|err| format!("failed to build certificate validity: {err}"))?;

    let cert = build_self_signed_piv_cert(
        public_key,
        mlkem_ek,
        subject,
        cert_serial,
        validity,
        |digest| {
            let sig_bytes = admin.sign_p256_digest(slot, digest).map_err(|err| {
                smith_piv_data::PivDataError::InvalidCertificate(format!(
                    "certificate signing failed: {err}"
                ))
            })?;
            DerSignature::from_bytes(&sig_bytes).map_err(|err| {
                smith_piv_data::PivDataError::InvalidCertificate(format!(
                    "card returned invalid DER signature: {err}"
                ))
            })
        },
    )
    .map_err(|err| format!("failed to build self-signed certificate: {err}"))?;

    cert.to_der()
        .map_err(|err| format!("failed to encode certificate DER: {err}"))
}

fn write_hybrid_objects<T: PivApduTransport + ?Sized>(
    admin: &mut PivAdminSession<'_, T>,
    options: &ProvisionOptions,
    public_key: &p256::PublicKey,
    seed_der: &[u8],
    existing_sealing_key: Option<SealingKey>,
) -> Result<SealingKeyAction, String> {
    let (sealing_key, action) = if options.pin_policy == PivPinPolicy::Never {
        (None, SealingKeyAction::NotUsed)
    } else if let Some(existing) = existing_sealing_key {
        (Some(existing), SealingKeyAction::Reused)
    } else {
        let mut key_bytes = Zeroizing::new([0u8; SEALING_KEY_LEN]);
        getrandom::fill(&mut key_bytes[..]).map_err(|err| format!("RNG failed: {err}"))?;
        let sk = SealingKey::from_bytes(SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
            dst.copy_from_slice(&*key_bytes);
        }));
        admin
            .put_sealing_key(&sk.to_tlv())
            .map_err(|err| format!("failed to write sealing key (0x5FC121): {err}"))?;
        (Some(sk), SealingKeyAction::Created)
    };

    let builder = PivDataBuilder::new(options.slot.slot(), public_key);
    let builder = if sealing_key.is_some() {
        builder.add_sealed(PIV_HYBRID_ENTRY_NAME, seed_der)
    } else {
        builder.add_plaintext(PIV_HYBRID_ENTRY_NAME, seed_der)
    };
    let encoded_data = builder
        .encode(sealing_key.as_ref())
        .map_err(|err| format!("failed to encode piv-data: {err}"))?;
    admin
        .put_slot_data(options.slot, &encoded_data)
        .map_err(|err| format!("failed to write piv-data (0x5FA1xx): {err}"))?;

    Ok(action)
}

const fn format_mgmt_alg(alg: PivMgmtAlg) -> &'static str {
    match alg {
        PivMgmtAlg::TripleDes => "3DES",
        PivMgmtAlg::Aes128 => "AES-128",
        PivMgmtAlg::Aes192 => "AES-192",
        PivMgmtAlg::Aes256 => "AES-256",
    }
}

const fn format_pin_policy(policy: PivPinPolicy) -> &'static str {
    match policy {
        PivPinPolicy::Never => "never",
        PivPinPolicy::Once => "once",
        PivPinPolicy::Always => "always",
        PivPinPolicy::Default => "default",
    }
}

const fn format_touch_policy(policy: PivTouchPolicy) -> &'static str {
    match policy {
        PivTouchPolicy::Never => "never",
        PivTouchPolicy::Always => "always",
        PivTouchPolicy::Cached => "cached",
        PivTouchPolicy::Default => "default",
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
    use smith_core::card::PivSlot;
    use smith_piv_data::{
        cert::ParsedPivCertificate,
        data::{PivData, open_and_verify_hybrid_key, p256_spki_binding, slot_data_object_tag},
    };
    use x509_cert::der::Decode;

    use super::*;

    struct MockProvisionCard {
        slot_sk: SigningKey,
        writes: Vec<([u8; 3], Vec<u8>)>,
        ins_log: Vec<u8>,
        step: usize,
    }

    impl MockProvisionCard {
        fn new(seed: u8) -> Self {
            Self {
                slot_sk: SigningKey::from_bytes(&[seed; 32].into()).unwrap(),
                writes: Vec::new(),
                ins_log: Vec::new(),
                step: 0,
            }
        }
    }

    fn parse_put_data_tlv(apdu: &[u8]) -> ([u8; 3], Vec<u8>) {
        let body = if apdu[4] == 0x00 && apdu.len() >= 7 {
            &apdu[7..]
        } else {
            &apdu[5..]
        };
        assert_eq!(&body[..2], &[0x5C, 0x03]);
        let tag = [body[2], body[3], body[4]];
        assert_eq!(body[5], 0x53);
        let (len, start) = match body[6] {
            l @ 0..=0x7F => (usize::from(l), 7),
            0x81 => (usize::from(body[7]), 8),
            0x82 => (usize::from(u16::from_be_bytes([body[7], body[8]])), 9),
            other => panic!("unexpected BER length prefix 0x{other:02X}"),
        };
        (tag, body[start..start + len].to_vec())
    }

    fn unwrap_cert_der(cert_obj: &[u8]) -> &[u8] {
        assert_eq!(cert_obj[0], 0x70);
        let (der_len, der_start) = match cert_obj[1] {
            l @ 0..=0x7F => (usize::from(l), 2),
            0x81 => (usize::from(cert_obj[2]), 3),
            0x82 => (
                usize::from(u16::from_be_bytes([cert_obj[2], cert_obj[3]])),
                4,
            ),
            other => panic!("unexpected BER length prefix 0x{other:02X}"),
        };
        &cert_obj[der_start..der_start + der_len]
    }

    impl PivApduTransport for MockProvisionCard {
        fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), CoreError> {
            self.step += 1;
            self.ins_log.push(apdu[1]);
            match apdu[1] {
                0x87 if apdu[3] == 0x9B => {
                    if self.step == 1 {
                        let mut resp = vec![0x7C, 0x12, 0x80, 0x10];
                        resp.extend_from_slice(&[0x11u8; 16]);
                        Ok((resp, SW_OK))
                    } else {
                        Ok((Vec::new(), SW_OK))
                    }
                }
                0x20 => Ok((Vec::new(), SW_OK)), // VERIFY PIN
                0x47 => {
                    let pt = self.slot_sk.verifying_key().to_sec1_point(false);
                    let pt_bytes = pt.as_bytes();
                    let mut resp = vec![
                        0x7F,
                        0x49,
                        u8::try_from(pt_bytes.len() + 2).unwrap(),
                        0x86,
                        u8::try_from(pt_bytes.len()).unwrap(),
                    ];
                    resp.extend_from_slice(pt_bytes);
                    Ok((resp, SW_OK))
                }
                0x87 => {
                    // For PinPolicy::Always, VERIFY PIN must immediately precede sign.
                    let body = &apdu[5..5 + usize::from(apdu[4])];
                    let digest = keyroost_piv::parse_general_auth(body, 0x81).unwrap();
                    let sig: DerSignature = self.slot_sk.sign_prehash(digest).unwrap();
                    let sig_bytes = sig.as_bytes();
                    let inner = u8::try_from(sig_bytes.len()).unwrap();
                    let mut resp = vec![0x7C, inner + 2, 0x82, inner];
                    resp.extend_from_slice(sig_bytes);
                    Ok((resp, SW_OK))
                }
                0xDB => {
                    self.writes.push(parse_put_data_tlv(apdu));
                    Ok((Vec::new(), SW_OK))
                }
                other => panic!("unexpected INS 0x{other:02X}"),
            }
        }
    }

    #[test]
    fn rewrite_le_for_6cxx_handles_short_cases_and_rejects_extended() {
        assert_eq!(
            rewrite_le_for_6cxx(&[0x00, 0xC0, 0x00, 0x00], 0x10).as_deref(),
            Some(&vec![0x00, 0xC0, 0x00, 0x00, 0x10])
        );
        assert_eq!(
            rewrite_le_for_6cxx(&[0x00, 0xC0, 0x00, 0x00, 0x00], 0x20).as_deref(),
            Some(&vec![0x00, 0xC0, 0x00, 0x00, 0x20])
        );
        assert_eq!(
            rewrite_le_for_6cxx(&[0x00, 0xCB, 0x3F, 0xFF, 0x02, 0xAA, 0xBB], 0x30).as_deref(),
            Some(&vec![0x00, 0xCB, 0x3F, 0xFF, 0x02, 0xAA, 0xBB, 0x30])
        );
        assert_eq!(
            rewrite_le_for_6cxx(&[0x00, 0xCB, 0x3F, 0xFF, 0x02, 0xAA, 0xBB, 0x00], 0x40).as_deref(),
            Some(&vec![0x00, 0xCB, 0x3F, 0xFF, 0x02, 0xAA, 0xBB, 0x40])
        );
        assert!(
            rewrite_le_for_6cxx(&[0x00, 0xDB, 0x3F, 0xFF, 0x00, 0x01, 0x00, 0xAA], 0x10).is_none()
        );
    }

    #[test]
    fn parse_mgmt_key_hex_validates_format_and_lengths() {
        assert_eq!(
            parse_mgmt_key_hex("0x0102030405060708090a0b0c0d0e0f10")
                .unwrap()
                .len(),
            16
        );
        assert_eq!(parse_mgmt_key_hex(&"ab".repeat(24)).unwrap().len(), 24);
        assert_eq!(parse_mgmt_key_hex(&"CD".repeat(32)).unwrap().len(), 32);
        assert!(parse_mgmt_key_hex("").is_err());
        assert!(parse_mgmt_key_hex("abc").is_err());
        assert!(parse_mgmt_key_hex(&"zz".repeat(16)).is_err());
        assert!(parse_mgmt_key_hex(&"00".repeat(20)).is_err());
    }

    #[test]
    fn resolve_mgmt_alg_handles_override_reported_and_fallback() {
        assert_eq!(
            resolve_mgmt_alg(Some(PivMgmtAlg::Aes192), Some(PivMgmtAlg::TripleDes), 24),
            Ok((PivMgmtAlg::Aes192, false))
        );
        assert!(resolve_mgmt_alg(Some(PivMgmtAlg::Aes256), None, 24).is_err());
        assert_eq!(
            resolve_mgmt_alg(None, Some(PivMgmtAlg::Aes256), 32),
            Ok((PivMgmtAlg::Aes256, false))
        );
        assert!(resolve_mgmt_alg(None, Some(PivMgmtAlg::Aes256), 24).is_err());
        assert_eq!(
            resolve_mgmt_alg(None, None, 16),
            Ok((PivMgmtAlg::Aes128, true))
        );
        assert_eq!(
            resolve_mgmt_alg(None, None, 24),
            Ok((PivMgmtAlg::TripleDes, true))
        );
        assert_eq!(
            resolve_mgmt_alg(None, None, 32),
            Ok((PivMgmtAlg::Aes256, true))
        );
    }

    #[test]
    fn format_dry_run_plan_covers_occupied_and_scheme_states() {
        let slot = PivRetiredSlot::new(PivSlot::Retired(1)).unwrap();
        let opts = ProvisionOptions {
            slot,
            scheme: Scheme::MlKem768P256TagV2,
            pin_policy: PivPinPolicy::Once,
            touch_policy: PivTouchPolicy::Always,
            mgmt_alg_override: Some(PivMgmtAlg::Aes192),
            serial_filter: None,
            name: None,
            dry_run: true,
            force: false,
        };
        let plan_create = format_dry_run_plan(
            "Reader",
            Serial::new(99),
            None,
            true,
            &DryRunSealingKey::WillCreate,
            &opts,
        );
        let version = env!("CARGO_PKG_VERSION");
        assert!(plan_create.contains("occupied (would fail without --force)"));
        assert!(plan_create.contains(&format!(
            "Certificate subject: CN=age identity <hex tag>,OU={version},O=smith-agent"
        )));
        assert!(plan_create.contains("Management key algorithm: AES-192"));
        assert!(plan_create.contains("Sealing key (0x5FC121): missing (will be provisioned)"));

        let plan_reuse = format_dry_run_plan(
            "Reader",
            Serial::new(99),
            None,
            false,
            &DryRunSealingKey::WillReuse,
            &opts,
        );
        assert!(plan_reuse.contains("Sealing key (0x5FC121): present (will be reused)"));

        let opts_force = ProvisionOptions {
            scheme: Scheme::P256TagV2,
            name: Some("Work YubiKey".into()),
            force: true,
            ..opts
        };
        let plan_force = format_dry_run_plan(
            "Reader",
            None,
            None,
            true,
            &DryRunSealingKey::NotRequired,
            &opts_force,
        );
        assert!(plan_force.contains("occupied (will overwrite due to --force)"));
        assert!(plan_force.contains(&format!(
            "Certificate subject: CN=Work YubiKey,OU={version},O=smith-agent"
        )));
        assert!(plan_force.contains("Sealing key (0x5FC121): not required"));
    }

    #[test]
    fn provision_hybrid_sealed_writes_objects_before_cert_and_verifies_always_pin_order() {
        let mut card = MockProvisionCard::new(0x11);
        let slot = PivRetiredSlot::new(PivSlot::Retired(1)).unwrap();
        let opts = ProvisionOptions {
            slot,
            scheme: Scheme::MlKem768P256TagV2,
            pin_policy: PivPinPolicy::Always,
            touch_policy: PivTouchPolicy::Always,
            mgmt_alg_override: None,
            serial_filter: None,
            name: None,
            dry_run: false,
            force: false,
        };

        let result = provision_slot_in_session(
            &mut card,
            &opts,
            PivMgmtAlg::Aes256,
            &[0x42u8; 32],
            Some(b"123456"),
            false,
            None,
        )
        .unwrap();
        assert!(result.recipient.starts_with("age1tagpq1"));
        assert_eq!(result.sealing_key, SealingKeyAction::Created);
        assert_eq!(card.writes.len(), 3);

        // Verify VERIFY PIN (0x20) immediately preceded slot sign (3rd 0x87).
        let sign_idx = card.ins_log.iter().rposition(|&ins| ins == 0x87).unwrap();
        assert_eq!(card.ins_log[sign_idx - 1], 0x20);

        // Write order: 0x5FC121 -> 0x5FA182 -> 0x5FC10D (cert commits last).
        assert_eq!(card.writes[0].0, SEALING_KEY_OBJECT_TAG);
        assert_eq!(card.writes[1].0, slot_data_object_tag(slot.slot()));
        assert_eq!(card.writes[2].0, [0x5F, 0xC1, 0x0D]);

        let sealing_key = SealingKey::from_tlv(&card.writes[0].1).unwrap();
        let cert_der = unwrap_cert_der(&card.writes[2].1);
        let cert = x509_cert::Certificate::from_der(cert_der).unwrap();
        let parsed = ParsedPivCertificate::try_from(&cert).unwrap();
        let expected_cn = default_cert_common_name(&parsed.public_key, true);
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(parsed.common_name.as_deref(), Some(expected_cn.as_str()));
        assert_eq!(
            parsed.subject.as_deref(),
            Some(format!("CN={expected_cn},OU={version},O=smith-agent").as_str())
        );
        assert!(expected_cn.starts_with("age identity "));
        assert_eq!(expected_cn.len(), "age identity ".len() + 8);
        let ek_pq = parsed
            .mlkem768_ek
            .expect("hybrid cert must carry ML-KEM-768");

        let binding = p256_spki_binding(&parsed.public_key);
        let piv_data = PivData::parse_bound(&card.writes[1].1, &binding)
            .unwrap()
            .unwrap();
        let entry = piv_data.hybrid_entry().unwrap();
        assert!(entry.is_sealed());
        let _dk = open_and_verify_hybrid_key(
            entry,
            slot.slot(),
            &binding,
            Some(PivPinPolicy::Always),
            Some(&sealing_key),
            &ek_pq,
        )
        .unwrap();
    }

    #[test]
    fn provision_hybrid_reuses_existing_sealing_key_and_supports_never_policy() {
        // Reuse existing 0x5FC121 (PinPolicy::Once, already verified).
        let mut card = MockProvisionCard::new(0x33);
        let slot = PivRetiredSlot::new(PivSlot::Retired(2)).unwrap();
        let existing = SealingKey::from_bytes(SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
            dst.fill(0x77);
        }));
        let opts = ProvisionOptions {
            slot,
            scheme: Scheme::MlKem768P256TagV2,
            pin_policy: PivPinPolicy::Once,
            touch_policy: PivTouchPolicy::Never,
            mgmt_alg_override: None,
            serial_filter: None,
            name: None,
            dry_run: false,
            force: false,
        };
        let result = provision_slot_in_session(
            &mut card,
            &opts,
            PivMgmtAlg::Aes256,
            &[0x42u8; 32],
            Some(b"123456"),
            true,
            Some(existing),
        )
        .unwrap();
        assert_eq!(result.sealing_key, SealingKeyAction::Reused);
        // No redundant VERIFY PIN and no 0x5FC121 write.
        assert!(!card.ins_log.contains(&0x20));
        assert_eq!(card.writes.len(), 2);
        assert_eq!(card.writes[0].0, slot_data_object_tag(slot.slot()));
        assert_eq!(card.writes[1].0, [0x5F, 0xC1, 0x0E]);

        // Plaintext hybrid with PinPolicy::Never and no PIN.
        let mut card_never = MockProvisionCard::new(0x44);
        let opts_never = ProvisionOptions {
            pin_policy: PivPinPolicy::Never,
            ..opts
        };
        let res_never = provision_slot_in_session(
            &mut card_never,
            &opts_never,
            PivMgmtAlg::Aes256,
            &[0x42u8; 32],
            None,
            false,
            None,
        )
        .unwrap();
        assert_eq!(res_never.sealing_key, SealingKeyAction::NotUsed);
        assert!(!card_never.ins_log.contains(&0x20));
        assert_eq!(card_never.writes.len(), 2);
        let cert_der = unwrap_cert_der(&card_never.writes[1].1);
        let cert = x509_cert::Certificate::from_der(cert_der).unwrap();
        let parsed = ParsedPivCertificate::try_from(&cert).unwrap();
        let binding = p256_spki_binding(&parsed.public_key);
        let piv_data = PivData::parse_bound(&card_never.writes[0].1, &binding)
            .unwrap()
            .unwrap();
        let entry = piv_data.hybrid_entry().unwrap();
        assert!(!entry.is_sealed());
        let _dk = open_and_verify_hybrid_key(
            entry,
            slot.slot(),
            &binding,
            Some(PivPinPolicy::Never),
            None,
            parsed.mlkem768_ek.as_ref().unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn provision_classical_writes_only_certificate() {
        let mut card = MockProvisionCard::new(0x22);
        let slot = PivRetiredSlot::new(PivSlot::Retired(2)).unwrap();
        let opts = ProvisionOptions {
            slot,
            scheme: Scheme::P256TagV2,
            pin_policy: PivPinPolicy::Once,
            touch_policy: PivTouchPolicy::Never,
            mgmt_alg_override: None,
            serial_filter: None,
            name: None,
            dry_run: false,
            force: false,
        };

        let result = provision_slot_in_session(
            &mut card,
            &opts,
            PivMgmtAlg::Aes256,
            &[0x42u8; 32],
            Some(b"123456"),
            false,
            None,
        )
        .unwrap();
        assert!(result.recipient.starts_with("age1tag1"));
        assert_eq!(result.sealing_key, SealingKeyAction::NotUsed);
        assert_eq!(card.writes.len(), 1);
        assert_eq!(card.writes[0].0, [0x5F, 0xC1, 0x0E]);

        let cert_der = unwrap_cert_der(&card.writes[0].1);
        let cert = x509_cert::Certificate::from_der(cert_der).unwrap();
        let parsed = ParsedPivCertificate::try_from(&cert).unwrap();
        let expected_cn = default_cert_common_name(&parsed.public_key, false);
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(parsed.common_name.as_deref(), Some(expected_cn.as_str()));
        assert_eq!(
            parsed.subject.as_deref(),
            Some(format!("CN={expected_cn},OU={version},O=smith-agent").as_str())
        );
        assert_ne!(
            expected_cn,
            default_cert_common_name(&parsed.public_key, true)
        );

        // Custom --name overrides the default CN.
        let mut card_named = MockProvisionCard::new(0x55);
        let opts_named = ProvisionOptions {
            name: Some("Backup Key".into()),
            ..opts
        };
        provision_slot_in_session(
            &mut card_named,
            &opts_named,
            PivMgmtAlg::Aes256,
            &[0x42u8; 32],
            Some(b"123456"),
            false,
            None,
        )
        .unwrap();
        let named_cert_der = unwrap_cert_der(&card_named.writes[0].1);
        let named_cert = x509_cert::Certificate::from_der(named_cert_der).unwrap();
        let named_parsed = ParsedPivCertificate::try_from(&named_cert).unwrap();
        assert_eq!(named_parsed.common_name.as_deref(), Some("Backup Key"));
        assert_eq!(
            named_parsed.subject.as_deref(),
            Some(format!("CN=Backup Key,OU={version},O=smith-agent").as_str())
        );

        // Unescaped DN delimiters are rejected; escaped ones stay inside CN.
        assert!(build_cert_subject_from_cn("Alice, Ops").is_err());
        assert!(build_cert_subject_from_cn("Alice,O=Other").is_err());
        let special_subject = build_cert_subject_from_cn(r"Alice\, Ops").unwrap();
        assert_eq!(special_subject.iter_rdn().count(), 3);
        assert_eq!(
            special_subject.to_string(),
            format!(r"CN=Alice\, Ops,OU={version},O=smith-agent")
        );

        // Empty --name fails before touching the card.
        let mut card_empty = MockProvisionCard::new(0x66);
        let opts_empty = ProvisionOptions {
            name: Some("   ".into()),
            ..opts
        };
        assert!(
            provision_slot_in_session(
                &mut card_empty,
                &opts_empty,
                PivMgmtAlg::Aes256,
                &[0x42u8; 32],
                Some(b"123456"),
                false,
                None,
            )
            .is_err()
        );
        assert_eq!(card_empty.writes.len(), 0);
        assert_eq!(card_empty.ins_log.len(), 0);
    }

    #[test]
    fn decode_verify_pin_sw_maps_tries_and_blocked() {
        assert!(decode_verify_pin_sw(SW_OK).is_ok());
        assert!(matches!(
            decode_verify_pin_sw(0x63C2),
            Err(CoreError::Transport(TransportError::PivPinRejected {
                tries_remaining: Some(2)
            }))
        ));
        assert!(matches!(
            decode_verify_pin_sw(0x6983),
            Err(CoreError::Transport(TransportError::PivPinRejected {
                tries_remaining: Some(0)
            }))
        ));
    }
}
