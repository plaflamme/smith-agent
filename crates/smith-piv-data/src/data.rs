//! C2SP `piv-data` (`0x5fa100 | slot`) parser, encoder, and AES-256-GCM
//! sealer/unsealer.
//!
//! Implements the read and write paths of [`c2sp.org/piv-data`](https://c2sp.org/piv-data)
//! and the `c2sp.org/piv-hybrid` entry format from
//! [`c2sp.org/piv-hybrid`](https://c2sp.org/piv-hybrid).

use std::{collections::HashSet, fmt};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use ml_kem::{
    DecapsulationKey768, EncapsulationKey768, Seed,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};
use smith_core::{
    card::{PivPinPolicy, PivSlot as Slot},
    secrecy::{ExposeSecret, SecretBox, SecretSlice},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::PivDataError;

use crate::tlv::{encode_ber_tlv, iter_ber_tlv};

/// Magic header prefix for C2SP `piv-data` slot data objects.
const PIV_DATA_MAGIC: &[u8; 17] = b"c2sp.org/piv-data";

/// Entry name for C2SP `piv-hybrid` ML-KEM-768 private seeds stored in `piv-data`.
pub const PIV_HYBRID_ENTRY_NAME: &str = "c2sp.org/piv-hybrid";

/// PIV data object tag where `c2sp.org/piv-data` stores the PIN-protected
/// AES-256-GCM sealing key (NIST SP 800-73 Cardholder Iris Images, `0x5FC121`).
pub const SEALING_KEY_OBJECT_TAG: [u8; 3] = [0x5F, 0xC1, 0x21];

/// Byte length of the SHA-256 SPKI binding in a `piv-data` header.
const BINDING_LEN: usize = 32;

/// Entry type byte for plaintext `piv-data` values.
const ENTRY_TYPE_PLAINTEXT: u8 = 0x00;

/// Entry type byte for AES-256-GCM sealed `piv-data` values.
const ENTRY_TYPE_SEALED: u8 = 0x01;

/// Byte length of an AES-256-GCM nonce in a sealed `piv-data` entry.
const SEALED_NONCE_LEN: usize = 12;

/// Byte length of an AES-256-GCM authentication tag.
const SEALED_TAG_LEN: usize = 16;

/// Outer BER-TLV tag in the sealing key object (`0x5FC121`).
const SEALING_KEY_OUTER_TAG: u8 = 0xE1;

/// Inner BER-TLV tag holding the 32-byte AES-256-GCM sealing key.
const SEALING_KEY_TAG: u8 = 0xC1;

/// Required byte length of the AES-256-GCM sealing key in tag `0xC1`.
pub const SEALING_KEY_LEN: usize = 32;

/// 32-byte AES-256-GCM sealing key defined by `c2sp.org/piv-data`.
///
/// On PIV tokens this key is stored BER-TLV encoded inside the PIN-protected
/// Cardholder Iris Images object ([`SEALING_KEY_OBJECT_TAG`], `0x5FC121`).
/// Zeroized on drop and redacted in [`fmt::Debug`] output so key material
/// cannot be confused with other 32-byte values (such as SPKI bindings) or
/// logged.
#[derive(Debug)]
pub struct SealingKey(SecretBox<[u8; SEALING_KEY_LEN]>);

impl SealingKey {
    /// Wrap a 32-byte AES-256-GCM sealing key in a zeroizing [`SealingKey`].
    #[must_use]
    pub const fn from_bytes(key: SecretBox<[u8; SEALING_KEY_LEN]>) -> Self {
        Self(key)
    }

    /// Encode this sealing key into the BER-TLV payload for the PIN-protected
    /// Cardholder Iris Images object (`0x5FC121`): `E1 22 C1 20 <32-byte key>`.
    ///
    /// The returned buffer is zeroized on drop.
    ///
    /// # Panics
    ///
    /// Panics only if encoding the fixed-length 32-byte TLV fails, which is
    /// infallible.
    #[must_use]
    pub fn to_tlv(&self) -> Zeroizing<Vec<u8>> {
        let inner = Zeroizing::new(
            encode_ber_tlv(&[SEALING_KEY_TAG], self.as_bytes())
                .expect("32-byte sealing key fits in BER-TLV"),
        );
        Zeroizing::new(
            encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &inner)
                .expect("34-byte inner container fits in BER-TLV"),
        )
    }

    /// Decode the 32-byte AES-256-GCM sealing key from the BER-TLV payload of
    /// the PIN-protected sealing key object (`0x5FC121`, Cardholder Iris
    /// Images).
    ///
    /// Expects an outer `0xE1` BER-TLV container holding a single `0xC1` tag
    /// with a 32-byte value. Other reserved or unknown tags (including BER
    /// high-tag-number tags) are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`PivDataError::InvalidPivData`] if the BER-TLV structure is
    /// malformed, `0xE1` is missing or duplicated, `0xC1` is missing or
    /// duplicated, or the `0xC1` value is not exactly 32 bytes.
    pub fn from_tlv(bytes: &[u8]) -> Result<Self, PivDataError> {
        if bytes.is_empty() {
            return Err(PivDataError::InvalidPivData(
                "sealing key object (0x5fc121) is empty".into(),
            ));
        }

        let inner = find_unique_tlv(bytes, SEALING_KEY_OUTER_TAG, "0xE1 container")?;
        let key_bytes = find_unique_tlv(inner, SEALING_KEY_TAG, "0xC1 sealing key")?;

        if key_bytes.len() != SEALING_KEY_LEN {
            return Err(PivDataError::InvalidPivData(format!(
                "0xC1 sealing key must be {SEALING_KEY_LEN} bytes, got {}",
                key_bytes.len()
            )));
        }

        Ok(Self(SecretBox::init_with_mut(
            |buf: &mut [u8; SEALING_KEY_LEN]| {
                buf.copy_from_slice(key_bytes);
            },
        )))
    }

    fn as_bytes(&self) -> &[u8; SEALING_KEY_LEN] {
        self.0.expose_secret()
    }
}

/// Scan all BER-TLV elements in `bytes`, returning the value of the unique
/// single-byte `expected_tag` while validating the entire stream and rejecting
/// duplicates.
fn find_unique_tlv<'a>(
    bytes: &'a [u8],
    expected_tag: u8,
    label: &str,
) -> Result<&'a [u8], PivDataError> {
    let mut found = None;
    for entry in iter_ber_tlv(bytes) {
        let tlv = entry?;
        if tlv.tag == [expected_tag] {
            if found.is_some() {
                return Err(PivDataError::InvalidPivData(format!(
                    "duplicate {label} in sealing key object"
                )));
            }
            found = Some(tlv.value);
        }
    }
    found.ok_or_else(|| {
        PivDataError::InvalidPivData(format!("missing {label} in sealing key object"))
    })
}

/// Returns the 3-byte PIV data object tag (`0x5fa100 | slot`) for `slot`.
#[must_use]
pub const fn slot_data_object_tag(slot: Slot) -> [u8; 3] {
    [0x5F, 0xA1, slot.key_ref()]
}

/// Compute the 32-byte C2SP `piv-data` binding `SHA-256(normalized_p256_spki_der)`
/// for a P-256 slot public key.
///
/// The normalized SPKI DER uses `id-ecPublicKey` with `namedCurve` `secp256r1`
/// and the 65-byte uncompressed SEC-1 EC point.
///
/// # Panics
///
/// Panics only if encoding a validated [`p256::PublicKey`] to PKCS#8 SPKI DER fails,
/// which is infallible for valid P-256 keys.
#[must_use]
pub fn p256_spki_binding(public_key: &p256::PublicKey) -> [u8; BINDING_LEN] {
    let spki = public_key
        .to_public_key_der()
        .expect("validated P-256 public key encodes to normalized SPKI DER");
    Sha256::digest(spki.as_bytes()).into()
}

/// Classification of a slot's `0x5fa100 | slot` data object without unsealing
/// any entries or prompting for a PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotDataStatus {
    /// No PIV data object exists at `0x5fa100 | slot` (`6A82` / not found).
    Missing,
    /// Object does not carry the `c2sp.org/piv-data` magic or its binding does
    /// not match the slot's current P-256 public key.
    StaleOrUnknown,
    /// Object carries `c2sp.org/piv-data` with a matching binding (or a truncated
    /// header), but its framing or entry table is malformed.
    Unusable,
    /// Valid `piv-data` object bound to the slot's current P-256 public key.
    Bound {
        /// `true` iff a usable (`type = 0x00` or `type = 0x01`)
        /// `c2sp.org/piv-hybrid` entry is present.
        has_hybrid_key: bool,
    },
}

/// Decoded payload of a recognized `piv-data` entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PivDataEntryValue<'a> {
    /// Unsealed plaintext value (`type = 0x00`).
    Plaintext(&'a [u8]),
    /// AES-256-GCM sealed value (`type = 0x01`).
    Sealed {
        nonce: [u8; SEALED_NONCE_LEN],
        ciphertext: &'a [u8],
    },
}

impl fmt::Debug for PivDataEntryValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plaintext(_) => f.write_str("Plaintext([REDACTED])"),
            Self::Sealed { nonce, ciphertext } => f
                .debug_struct("Sealed")
                .field("nonce", nonce)
                .field("ciphertext_len", &ciphertext.len())
                .finish(),
        }
    }
}

impl PivDataEntryValue<'_> {
    /// Returns `true` if this entry is AES-256-GCM sealed (`type = 0x01`).
    #[must_use]
    const fn is_sealed(&self) -> bool {
        matches!(self, Self::Sealed { .. })
    }
}

/// A parsed `piv-data` entry with a recognized type (`0x00` or `0x01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PivDataEntry<'a> {
    /// Entry name (`1..=255` bytes of printable ASCII `0x21..=0x7E`).
    name: &'a str,
    /// Entry payload (plaintext or AES-256-GCM sealed).
    value: PivDataEntryValue<'a>,
}

impl PivDataEntry<'_> {
    /// Returns the entry name.
    #[must_use]
    pub const fn name(&self) -> &str {
        self.name
    }

    /// Returns `true` if this entry is AES-256-GCM sealed (`type = 0x01`).
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        self.value.is_sealed()
    }

    /// Return the plaintext bytes of this entry, unsealing with `sealing_key` if
    /// it is sealed (`type = 0x01`).
    ///
    /// # Errors
    ///
    /// Returns [`PivDataError::InvalidPivData`] if the entry is sealed and
    /// `sealing_key` is `None`, or [`PivDataError::Crypto`] if AES-256-GCM
    /// authentication fails.
    pub fn open(
        &self,
        object_id: [u8; 3],
        binding: &[u8; BINDING_LEN],
        sealing_key: Option<&SealingKey>,
    ) -> Result<SecretSlice<u8>, PivDataError> {
        match self.value {
            PivDataEntryValue::Plaintext(bytes) => Ok(SecretSlice::from(bytes.to_vec())),
            PivDataEntryValue::Sealed { nonce, ciphertext } => {
                let key = sealing_key.ok_or_else(|| {
                    PivDataError::InvalidPivData(format!(
                        "missing sealing key for sealed piv-data entry '{}'",
                        self.name
                    ))
                })?;
                unseal_piv_data_entry(object_id, binding, self.name, nonce, ciphertext, key)
            }
        }
    }
}

/// Parsed C2SP `piv-data` object whose binding matches the expected slot public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PivData<'a> {
    binding: [u8; BINDING_LEN],
    entries: Vec<PivDataEntry<'a>>,
}

impl<'a> PivData<'a> {
    /// Parse a raw `0x5fa100 | slot` data object and check its binding against
    /// `expected_binding`.
    ///
    /// - Returns `Ok(None)` if `raw` does not start with the `c2sp.org/piv-data`
    ///   magic (foreign object) or if its 32-byte binding does not match
    ///   `expected_binding` (stale data from a previous slot key).
    /// - Returns `Err(PivDataError::InvalidPivData)` if `raw` starts with the
    ///   `c2sp.org/piv-data` magic and either has a truncated binding or matches
    ///   `expected_binding` with malformed, empty, non-ASCII, or duplicate entries.
    /// - Entries with reserved types (`type > 0x01`) are validated for framing
    ///   and name uniqueness, then ignored per `c2sp.org/piv-data`.
    ///
    /// # Errors
    ///
    /// Returns [`PivDataError::InvalidPivData`] when a bound `piv-data` object is
    /// structurally invalid.
    pub fn parse_bound(
        raw: &'a [u8],
        expected_binding: &[u8; BINDING_LEN],
    ) -> Result<Option<Self>, PivDataError> {
        let Some(after_magic) = raw.strip_prefix(PIV_DATA_MAGIC) else {
            return Ok(None);
        };

        let Some((&binding, mut rest)) = after_magic.split_first_chunk::<BINDING_LEN>() else {
            return Err(PivDataError::InvalidPivData(
                "truncated piv-data binding".into(),
            ));
        };

        if !bool::from(binding.ct_eq(expected_binding)) {
            return Ok(None);
        }

        if rest.is_empty() {
            return Err(PivDataError::InvalidPivData(
                "piv-data object contains no entries".into(),
            ));
        }

        let mut seen_names = HashSet::new();
        let mut entries = Vec::new();

        while !rest.is_empty() {
            let (name, value, remaining) = parse_next_entry(rest)?;
            rest = remaining;

            if !seen_names.insert(name) {
                return Err(PivDataError::InvalidPivData(format!(
                    "duplicate piv-data entry name '{name}'"
                )));
            }
            if let Some(value) = value {
                entries.push(PivDataEntry { name, value });
            }
        }

        Ok(Some(Self { binding, entries }))
    }

    /// Returns the 32-byte SPKI binding hash from this object.
    #[must_use]
    pub const fn binding(&self) -> &[u8; BINDING_LEN] {
        &self.binding
    }

    /// Look up a recognized entry by `name`.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&PivDataEntry<'a>> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Look up the `c2sp.org/piv-hybrid` entry, if present with a recognized type.
    #[must_use]
    pub fn hybrid_entry(&self) -> Option<&PivDataEntry<'a>> {
        self.entry(PIV_HYBRID_ENTRY_NAME)
    }
}

/// Parse one framed `piv-data` entry (`name_len || name || type || val_len || value`)
/// from the front of `input`, returning `(name, recognized_value, remaining)`.
fn parse_next_entry(
    input: &[u8],
) -> Result<(&str, Option<PivDataEntryValue<'_>>, &[u8]), PivDataError> {
    let (&name_len, rest) = input
        .split_first()
        .ok_or_else(|| PivDataError::InvalidPivData("unexpected end of piv-data".into()))?;
    if name_len == 0 {
        return Err(PivDataError::InvalidPivData(
            "piv-data entry name length must be non-zero".into(),
        ));
    }

    let (name_bytes, rest) = rest
        .split_at_checked(usize::from(name_len))
        .ok_or_else(|| PivDataError::InvalidPivData("truncated piv-data entry header".into()))?;
    let name = parse_entry_name(name_bytes)?;

    let (&[entry_type, len_hi, len_lo], rest) = rest
        .split_first_chunk::<3>()
        .ok_or_else(|| PivDataError::InvalidPivData("truncated piv-data entry header".into()))?;
    let val_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));

    let (val_bytes, remaining) = rest.split_at_checked(val_len).ok_or_else(|| {
        PivDataError::InvalidPivData(format!("truncated piv-data value for entry '{name}'"))
    })?;

    let value = parse_entry_value(name, entry_type, val_bytes)?;
    Ok((name, value, remaining))
}

fn parse_entry_name(bytes: &[u8]) -> Result<&str, PivDataError> {
    if !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(PivDataError::InvalidPivData(
            "piv-data entry name must be printable ASCII (0x21..=0x7E)".into(),
        ));
    }
    std::str::from_utf8(bytes)
        .map_err(|_| PivDataError::InvalidPivData("piv-data entry name is not valid UTF-8".into()))
}

fn parse_entry_value<'a>(
    name: &'a str,
    entry_type: u8,
    val_bytes: &'a [u8],
) -> Result<Option<PivDataEntryValue<'a>>, PivDataError> {
    match entry_type {
        ENTRY_TYPE_PLAINTEXT => Ok(Some(PivDataEntryValue::Plaintext(val_bytes))),
        ENTRY_TYPE_SEALED => {
            let Some((&nonce, ciphertext)) = val_bytes
                .split_first_chunk::<SEALED_NONCE_LEN>()
                .filter(|(_, ct)| ct.len() >= SEALED_TAG_LEN)
            else {
                return Err(PivDataError::InvalidPivData(format!(
                    "sealed piv-data entry '{name}' is too short ({} bytes, minimum {})",
                    val_bytes.len(),
                    SEALED_NONCE_LEN + SEALED_TAG_LEN
                )));
            };
            Ok(Some(PivDataEntryValue::Sealed { nonce, ciphertext }))
        }
        // Per c2sp.org/piv-data, readers MUST ignore entries with reserved types (> 1).
        _ => Ok(None),
    }
}

/// Classify a slot's `0x5fa100 | slot` data object without unsealing any entries.
#[must_use]
pub fn classify_slot_data(
    raw: Option<&[u8]>,
    expected_binding: &[u8; BINDING_LEN],
) -> SlotDataStatus {
    let Some(bytes) = raw else {
        return SlotDataStatus::Missing;
    };

    match PivData::parse_bound(bytes, expected_binding) {
        Ok(None) => SlotDataStatus::StaleOrUnknown,
        Err(_) => SlotDataStatus::Unusable,
        Ok(Some(data)) => SlotDataStatus::Bound {
            has_hybrid_key: data.hybrid_entry().is_some(),
        },
    }
}

/// Unseal an AES-256-GCM sealed `piv-data` entry (`type = 0x01`).
///
/// The AAD is `object_id (3B BE) || binding (32B) || entry_name`.
///
/// # Errors
///
/// Returns [`PivDataError::Crypto`] if AES-256-GCM decryption/authentication fails.
fn unseal_piv_data_entry(
    object_id: [u8; 3],
    binding: &[u8; BINDING_LEN],
    entry_name: &str,
    nonce: [u8; SEALED_NONCE_LEN],
    ciphertext: &[u8],
    sealing_key: &SealingKey,
) -> Result<SecretSlice<u8>, PivDataError> {
    let nonce = Nonce::from(nonce);

    let aad = [object_id.as_slice(), binding, entry_name.as_bytes()].concat();

    let cipher = Aes256Gcm::new(sealing_key.as_bytes().into());
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            PivDataError::Crypto(format!(
                "AES-256-GCM unseal failed for piv-data entry '{entry_name}'"
            ))
        })?;

    Ok(SecretSlice::from(plaintext))
}

enum EntryInput<'a> {
    Plaintext(&'a [u8]),
    Sealed(&'a [u8]),
}

/// Builder for C2SP `piv-data` (`0x5fa100 | slot`) objects.
///
/// Derives the object ID and P-256 SPKI binding once from `slot` and
/// `public_key` so sealed entries cannot be authenticated under a mismatched
/// slot, binding, or entry name, and entry type bytes are always consistent
/// with the payload. A single sealing key is passed to [`Self::encode`], and a
/// fresh random AES-256-GCM nonce is generated for each sealed entry.
#[must_use]
pub struct PivDataBuilder<'a> {
    object_id: [u8; 3],
    binding: [u8; BINDING_LEN],
    entries: Vec<(&'a str, EntryInput<'a>)>,
}

impl<'a> PivDataBuilder<'a> {
    /// Start building a `piv-data` object bound to `slot` and `public_key`.
    pub fn new(slot: Slot, public_key: &p256::PublicKey) -> Self {
        Self {
            object_id: slot_data_object_tag(slot),
            binding: p256_spki_binding(public_key),
            entries: Vec::new(),
        }
    }

    /// Append a plaintext entry (`type = 0x00`).
    pub fn add_plaintext(mut self, name: &'a str, value: &'a [u8]) -> Self {
        self.entries.push((name, EntryInput::Plaintext(value)));
        self
    }

    /// Append an AES-256-GCM sealed entry (`type = 0x01`).
    ///
    /// Sealing is performed during [`Self::encode`] with the single card
    /// sealing key (`0x5FC121`), a fresh random 12-byte nonce, and this
    /// builder's slot object ID, SPKI binding, and `name` as the AAD.
    pub fn add_sealed(mut self, name: &'a str, plaintext: &'a [u8]) -> Self {
        self.entries.push((name, EntryInput::Sealed(plaintext)));
        self
    }

    /// Validate, seal any sealed entries, and encode the complete `piv-data`
    /// object.
    ///
    /// Returns [`Zeroizing<Vec<u8>>`] because plaintext entries (for example
    /// `PivPinPolicy::Never` `c2sp.org/piv-hybrid` seeds) may contain raw
    /// private key material.
    ///
    /// # Errors
    ///
    /// Returns [`PivDataError::InvalidPivData`] if no entries were added, any
    /// entry name is invalid or duplicated, a sealed entry was added with
    /// `sealing_key == None`, or any value exceeds 65,535 bytes; returns
    /// [`PivDataError::Crypto`] if nonce generation or AES-256-GCM sealing
    /// fails.
    pub fn encode(
        self,
        sealing_key: Option<&SealingKey>,
    ) -> Result<Zeroizing<Vec<u8>>, PivDataError> {
        if self.entries.is_empty() {
            return Err(PivDataError::InvalidPivData(
                "piv-data object must contain at least one entry".into(),
            ));
        }

        let mut seen_names = HashSet::with_capacity(self.entries.len());
        let mut out = Zeroizing::new(Vec::with_capacity(PIV_DATA_MAGIC.len() + BINDING_LEN));
        out.extend_from_slice(PIV_DATA_MAGIC);
        out.extend_from_slice(&self.binding);

        for (name, input) in self.entries {
            let name_len = u8::try_from(name.len()).map_err(|_| {
                PivDataError::InvalidPivData("piv-data entry name exceeds 255 bytes".into())
            })?;
            if name_len == 0 {
                return Err(PivDataError::InvalidPivData(
                    "piv-data entry name length must be non-zero".into(),
                ));
            }
            let validated_name = parse_entry_name(name.as_bytes())?;
            if !seen_names.insert(validated_name) {
                return Err(PivDataError::InvalidPivData(format!(
                    "duplicate piv-data entry name '{validated_name}'"
                )));
            }

            let (entry_type, value_len, owned_sealed) = match input {
                EntryInput::Plaintext(bytes) => {
                    let val_len = u16::try_from(bytes.len()).map_err(|_| {
                        PivDataError::InvalidPivData(format!(
                            "piv-data value for entry '{validated_name}' exceeds 65535 bytes"
                        ))
                    })?;
                    (ENTRY_TYPE_PLAINTEXT, val_len, None)
                }
                EntryInput::Sealed(plaintext) => {
                    let key = sealing_key.ok_or_else(|| {
                        PivDataError::InvalidPivData(format!(
                            "missing sealing key for sealed piv-data entry '{validated_name}'"
                        ))
                    })?;
                    let sealed = seal_piv_data_entry(
                        self.object_id,
                        &self.binding,
                        validated_name,
                        plaintext,
                        key,
                    )?;
                    let val_len = u16::try_from(sealed.len()).map_err(|_| {
                        PivDataError::InvalidPivData(format!(
                            "sealed piv-data value for entry '{validated_name}' exceeds 65535 bytes"
                        ))
                    })?;
                    (ENTRY_TYPE_SEALED, val_len, Some(sealed))
                }
            };

            out.push(name_len);
            out.extend_from_slice(validated_name.as_bytes());
            out.push(entry_type);
            out.extend_from_slice(&value_len.to_be_bytes());
            match (input, owned_sealed) {
                (EntryInput::Plaintext(bytes), None) => out.extend_from_slice(bytes),
                (_, Some(sealed)) => out.extend_from_slice(&sealed),
                (EntryInput::Sealed(_), None) => {
                    unreachable!("sealed entry always produces bytes")
                }
            }
        }

        Ok(out)
    }
}

/// Seal a `piv-data` entry value using AES-256-GCM (`type = 0x01`).
///
/// The AAD is `object_id (3B BE) || binding (32B) || entry_name`.
/// Returns `nonce (12B) || ciphertext || tag (16B)` wrapped in [`Zeroizing`].
///
/// # Errors
///
/// Returns [`PivDataError::InvalidPivData`] if `entry_name` is invalid or the
/// sealed payload exceeds 65,535 bytes, or [`PivDataError::Crypto`] if
/// AES-256-GCM encryption fails.
fn seal_piv_data_entry(
    object_id: [u8; 3],
    binding: &[u8; BINDING_LEN],
    entry_name: &str,
    plaintext: &[u8],
    sealing_key: &SealingKey,
) -> Result<Zeroizing<Vec<u8>>, PivDataError> {
    if entry_name.is_empty() || entry_name.len() > usize::from(u8::MAX) {
        return Err(PivDataError::InvalidPivData(
            "piv-data entry name length must be 1..=255 bytes".into(),
        ));
    }
    let _ = parse_entry_name(entry_name.as_bytes())?;

    let total_len = plaintext
        .len()
        .checked_add(SEALED_NONCE_LEN + SEALED_TAG_LEN)
        .ok_or_else(|| PivDataError::InvalidPivData("sealed piv-data entry overflows".into()))?;
    if u16::try_from(total_len).is_err() {
        return Err(PivDataError::InvalidPivData(format!(
            "sealed piv-data entry exceeds 65535 bytes ({total_len})"
        )));
    }

    let mut nonce = [0u8; SEALED_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|err| {
        PivDataError::Crypto(format!(
            "failed to generate random nonce for piv-data entry '{entry_name}': {err}"
        ))
    })?;

    let aad = [object_id.as_slice(), binding, entry_name.as_bytes()].concat();
    let cipher = Aes256Gcm::new(sealing_key.as_bytes().into());
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            PivDataError::Crypto(format!(
                "AES-256-GCM seal failed for piv-data entry '{entry_name}'"
            ))
        })?;

    let mut sealed = Zeroizing::new(Vec::with_capacity(SEALED_NONCE_LEN + ct.len()));
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ct);
    Ok(sealed)
}

/// Encode a 64-byte ML-KEM-768 private seed `(d || z)` into RFC 9935 seed-only
/// `OneAsymmetricKey` v1 PKCS#8 DER format (`id-alg-ml-kem-768`).
///
/// The returned DER buffer is zeroized on drop.
///
/// Note: `ml_kem::DecapsulationKey768::from_seed` takes `Seed` by value, and
/// `ml_kem::Seed` (`hybrid_array::Array<u8, U64>`) does not implement
/// `ZeroizeOnDrop`, so a transient 64-byte stack copy occurs at that crate
/// boundary.
///
/// # Errors
///
/// Returns [`PivDataError::InvalidPivData`] if PKCS#8 encoding fails.
pub fn encode_rfc9935_seed_der(
    seed: &SecretBox<[u8; 64]>,
) -> Result<Zeroizing<Vec<u8>>, PivDataError> {
    let dk = DecapsulationKey768::from_seed(Seed::from(*seed.expose_secret()));
    let doc = dk.to_pkcs8_der().map_err(|err| {
        PivDataError::InvalidPivData(format!(
            "encode RFC 9935 ML-KEM-768 PKCS#8 private key DER failed: {err}"
        ))
    })?;
    Ok(Zeroizing::new(doc.as_bytes().to_vec()))
}

/// Parse an RFC 9935 seed-only `OneAsymmetricKey` v1 DER encoding for `id-alg-ml-kem-768`,
/// expand it into a [`DecapsulationKey768`], and verify that the derived
/// encapsulation key matches `expected_ek`.
///
/// # Errors
///
/// Returns [`PivDataError::InvalidPivData`] if PKCS#8 / RFC 9935 DER parsing fails or
/// [`PivDataError::Crypto`] if the derived encapsulation key does not match `expected_ek`.
fn expand_and_verify_mlkem768_seed(
    der: &[u8],
    expected_ek: &EncapsulationKey768,
) -> Result<DecapsulationKey768, PivDataError> {
    let dk = DecapsulationKey768::from_pkcs8_der(der).map_err(|err| {
        PivDataError::InvalidPivData(format!(
            "invalid RFC 9935 ML-KEM-768 PKCS#8 private key DER: {err}"
        ))
    })?;
    if dk.encapsulation_key() != expected_ek {
        return Err(PivDataError::Crypto(
            "expanded ML-KEM-768 seed does not match certificate encapsulation key".into(),
        ));
    }
    Ok(dk)
}

/// Enforce `c2sp.org/piv-hybrid` PIN policy consistency on a `c2sp.org/piv-hybrid`
/// `piv-data` entry: `sealed == (pin_policy != Some(PivPinPolicy::Never))`.
///
/// # Errors
///
/// Returns [`PivDataError::InvalidPivData`] if a plaintext entry is used with a
/// non-`Never` (or unknown) PIN policy, or if a sealed entry is used with
/// `PivPinPolicy::Never`.
fn check_hybrid_pin_policy(
    entry: &PivDataEntry<'_>,
    pin_policy: Option<PivPinPolicy>,
) -> Result<(), PivDataError> {
    let expected_sealed = pin_policy != Some(PivPinPolicy::Never);
    if entry.is_sealed() != expected_sealed {
        return Err(PivDataError::InvalidPivData(format!(
            "c2sp.org/piv-hybrid entry sealing ({}) is inconsistent with slot PIN policy ({pin_policy:?})",
            if entry.is_sealed() {
                "sealed"
            } else {
                "plaintext"
            }
        )));
    }
    Ok(())
}

/// Enforce PIN policy consistency, open (and unseal if required) a
/// `c2sp.org/piv-hybrid` entry, expand the RFC 9935 seed, and verify it against
/// `expected_ek`.
///
/// # Errors
///
/// Returns [`PivDataError::InvalidPivData`] or [`PivDataError::Crypto`] if PIN policy
/// consistency, unsealing, DER parsing, or encapsulation key verification fails.
pub fn open_and_verify_hybrid_key(
    entry: &PivDataEntry<'_>,
    slot: Slot,
    binding: &[u8; BINDING_LEN],
    pin_policy: Option<PivPinPolicy>,
    sealing_key: Option<&SealingKey>,
    expected_ek: &EncapsulationKey768,
) -> Result<DecapsulationKey768, PivDataError> {
    check_hybrid_pin_policy(entry, pin_policy)?;
    let der = entry.open(slot_data_object_tag(slot), binding, sealing_key)?;
    expand_and_verify_mlkem768_seed(der.expose_secret(), expected_ek)
}

#[cfg(test)]
mod test_helpers {
    use super::PIV_DATA_MAGIC;

    pub(super) fn build_piv_data(binding: &[u8; 32], entries: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PIV_DATA_MAGIC);
        out.extend_from_slice(binding);
        for &(name, entry_type, value) in entries {
            out.push(u8::try_from(name.len()).unwrap());
            out.extend_from_slice(name);
            out.push(entry_type);
            out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            out.extend_from_slice(value);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use p256::{SecretKey, elliptic_curve::sec1::ToSec1Point};

    use super::test_helpers::build_piv_data;
    use super::*;
    use crate::tlv::encode_ber_tlv;

    /// Fixed 26-byte ASN.1 DER prefix for a normalized P-256 `SubjectPublicKeyInfo`
    /// (`id-ecPublicKey`, `namedCurve` `secp256r1`, uncompressed 65-byte point).
    const P256_SPKI_PREFIX: &[u8; 26] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08,
        0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    fn test_p256_key(seed: u8) -> p256::PublicKey {
        let mut raw = [0u8; 32];
        raw[31] = seed;
        SecretKey::from_slice(&raw).unwrap().public_key()
    }

    #[test]
    fn slot_data_object_tags_match_spec() {
        assert_eq!(
            slot_data_object_tag(Slot::Authentication),
            [0x5F, 0xA1, 0x9A]
        );
        assert_eq!(slot_data_object_tag(Slot::Signature), [0x5F, 0xA1, 0x9C]);
        assert_eq!(
            slot_data_object_tag(Slot::KeyManagement),
            [0x5F, 0xA1, 0x9D]
        );
        assert_eq!(
            slot_data_object_tag(Slot::CardAuthentication),
            [0x5F, 0xA1, 0x9E]
        );
        assert_eq!(slot_data_object_tag(Slot::Retired(1)), [0x5F, 0xA1, 0x82]);
        assert_eq!(slot_data_object_tag(Slot::Retired(20)), [0x5F, 0xA1, 0x95]);
        assert_eq!(SEALING_KEY_OBJECT_TAG, [0x5F, 0xC1, 0x21]);
    }

    #[test]
    fn p256_spki_binding_matches_normalized_uncompressed_der() {
        let pk = test_p256_key(7);
        let uncompressed = pk.to_sec1_point(false);
        assert_eq!(uncompressed.as_bytes().len(), 65);
        assert_eq!(uncompressed.as_bytes()[0], 0x04);

        let mut expected_der = Vec::with_capacity(91);
        expected_der.extend_from_slice(P256_SPKI_PREFIX);
        expected_der.extend_from_slice(uncompressed.as_bytes());
        let expected_hash: [u8; 32] = Sha256::digest(&expected_der).into();

        assert_eq!(p256_spki_binding(&pk), expected_hash);
    }

    #[test]
    fn parse_and_open_plaintext_piv_data() {
        let pk = test_p256_key(1);
        let binding = p256_spki_binding(&pk);
        let object_id = slot_data_object_tag(Slot::Retired(1));
        let seed_der = b"\x30\x54fake-rfc9935-seed-der";

        let raw = build_piv_data(
            &binding,
            &[
                (b"example.org/other", ENTRY_TYPE_PLAINTEXT, b"ignored"),
                (
                    PIV_HYBRID_ENTRY_NAME.as_bytes(),
                    ENTRY_TYPE_PLAINTEXT,
                    seed_der,
                ),
            ],
        );

        assert_eq!(
            classify_slot_data(Some(&raw), &binding),
            SlotDataStatus::Bound {
                has_hybrid_key: true
            }
        );

        let parsed = PivData::parse_bound(&raw, &binding)
            .expect("valid piv-data")
            .expect("bound to expected key");
        assert_eq!(parsed.binding(), &binding);

        let entry = parsed.hybrid_entry().expect("hybrid entry present");
        assert!(!entry.is_sealed());
        assert!(format!("{entry:?}").contains("Plaintext([REDACTED])"));
        let opened = entry
            .open(object_id, &binding, None)
            .expect("open plaintext");
        assert_eq!(opened.expose_secret(), seed_der);
    }

    #[test]
    fn parse_and_unseal_sealed_piv_data() {
        let pk = test_p256_key(2);
        let binding = p256_spki_binding(&pk);
        let object_id = slot_data_object_tag(Slot::Retired(5));
        let sealing_key = SealingKey::from_bytes(SecretBox::new(Box::new([0x42u8; 32])));
        let plaintext = b"secret-ml-kem-768-seed-der-payload";

        let sealed = seal_piv_data_entry(
            object_id,
            &binding,
            PIV_HYBRID_ENTRY_NAME,
            plaintext,
            &sealing_key,
        )
        .unwrap();
        let nonce: [u8; SEALED_NONCE_LEN] = sealed[..SEALED_NONCE_LEN].try_into().unwrap();
        let raw = build_piv_data(
            &binding,
            &[(PIV_HYBRID_ENTRY_NAME.as_bytes(), ENTRY_TYPE_SEALED, &sealed)],
        );

        assert_eq!(
            classify_slot_data(Some(&raw), &binding),
            SlotDataStatus::Bound {
                has_hybrid_key: true
            }
        );

        let parsed = PivData::parse_bound(&raw, &binding)
            .unwrap()
            .expect("bound");
        let entry = parsed.hybrid_entry().expect("hybrid entry");
        assert!(entry.is_sealed());

        // Missing sealing key is rejected.
        assert!(matches!(
            entry.open(object_id, &binding, None),
            Err(PivDataError::InvalidPivData(_))
        ));

        // Correct key and AAD succeeds.
        let unsealed = entry
            .open(object_id, &binding, Some(&sealing_key))
            .expect("unseal succeeds");
        assert_eq!(unsealed.expose_secret(), plaintext);

        // Wrong object_id (AAD mismatch) fails.
        let wrong_obj = slot_data_object_tag(Slot::Retired(6));
        assert!(matches!(
            entry.open(wrong_obj, &binding, Some(&sealing_key)),
            Err(PivDataError::Crypto(_))
        ));

        // Wrong binding (AAD mismatch) fails.
        let mut wrong_binding = binding;
        wrong_binding[0] ^= 0x01;
        assert!(matches!(
            entry.open(object_id, &wrong_binding, Some(&sealing_key)),
            Err(PivDataError::Crypto(_))
        ));

        // Wrong entry name (AAD mismatch) fails.
        assert!(matches!(
            unseal_piv_data_entry(
                object_id,
                &binding,
                "c2sp.org/other",
                nonce,
                &sealed[SEALED_NONCE_LEN..],
                &sealing_key
            ),
            Err(PivDataError::Crypto(_))
        ));

        // Wrong sealing key fails.
        let wrong_key = SealingKey::from_bytes(SecretBox::new(Box::new([0x99u8; 32])));
        assert!(matches!(
            entry.open(object_id, &binding, Some(&wrong_key)),
            Err(PivDataError::Crypto(_))
        ));
    }

    #[test]
    fn parse_rejects_truncated_sealed_payload() {
        let binding = [0xAAu8; 32];

        for len in [0, 11, 12, 27] {
            let short = vec![0u8; len];
            let raw = build_piv_data(
                &binding,
                &[(PIV_HYBRID_ENTRY_NAME.as_bytes(), ENTRY_TYPE_SEALED, &short)],
            );
            assert!(matches!(
                PivData::parse_bound(&raw, &binding),
                Err(PivDataError::InvalidPivData(_))
            ));
            assert_eq!(
                classify_slot_data(Some(&raw), &binding),
                SlotDataStatus::Unusable
            );
        }
    }

    #[test]
    fn classify_missing_foreign_and_stale_objects() {
        let pk1 = test_p256_key(1);
        let pk2 = test_p256_key(2);
        let binding1 = p256_spki_binding(&pk1);
        let binding2 = p256_spki_binding(&pk2);

        // Missing object.
        assert_eq!(classify_slot_data(None, &binding1), SlotDataStatus::Missing);

        // Foreign object (different magic / empty bytes).
        assert_eq!(
            classify_slot_data(Some(b""), &binding1),
            SlotDataStatus::StaleOrUnknown
        );
        assert_eq!(
            classify_slot_data(Some(b"some other app data"), &binding1),
            SlotDataStatus::StaleOrUnknown
        );
        assert!(
            PivData::parse_bound(b"some other app data", &binding1)
                .unwrap()
                .is_none()
        );

        // Stale piv-data bound to a different key (even if trailing entries are arbitrary).
        let stale = build_piv_data(
            &binding2,
            &[(
                PIV_HYBRID_ENTRY_NAME.as_bytes(),
                ENTRY_TYPE_PLAINTEXT,
                b"old",
            )],
        );
        assert_eq!(
            classify_slot_data(Some(&stale), &binding1),
            SlotDataStatus::StaleOrUnknown
        );
        assert!(PivData::parse_bound(&stale, &binding1).unwrap().is_none());
    }

    #[test]
    fn ignores_unknown_names_and_reserved_entry_types() {
        let binding = p256_spki_binding(&test_p256_key(3));

        // Unknown name only -> bound, no hybrid key.
        let unknown_only = build_piv_data(
            &binding,
            &[(b"example.org/foo", ENTRY_TYPE_PLAINTEXT, b"bar")],
        );
        assert_eq!(
            classify_slot_data(Some(&unknown_only), &binding),
            SlotDataStatus::Bound {
                has_hybrid_key: false
            }
        );

        // Hybrid entry with reserved type (> 1) MUST be ignored.
        for reserved_type in [0x02u8, 0x7F, 0xFF] {
            let raw = build_piv_data(
                &binding,
                &[(PIV_HYBRID_ENTRY_NAME.as_bytes(), reserved_type, b"future")],
            );
            assert_eq!(
                classify_slot_data(Some(&raw), &binding),
                SlotDataStatus::Bound {
                    has_hybrid_key: false
                }
            );
            let parsed = PivData::parse_bound(&raw, &binding)
                .unwrap()
                .expect("bound");
            assert!(parsed.hybrid_entry().is_none());
        }

        // Valid hybrid entry alongside a reserved-type unknown entry succeeds.
        let mixed = build_piv_data(
            &binding,
            &[
                (b"example.org/future", 0x05, b"future-value"),
                (
                    PIV_HYBRID_ENTRY_NAME.as_bytes(),
                    ENTRY_TYPE_PLAINTEXT,
                    b"ok",
                ),
            ],
        );
        assert_eq!(
            classify_slot_data(Some(&mixed), &binding),
            SlotDataStatus::Bound {
                has_hybrid_key: true
            }
        );
    }

    #[test]
    fn rejects_malformed_and_duplicate_piv_data_entries() {
        let binding = p256_spki_binding(&test_p256_key(4));

        // Truncated binding after magic.
        let mut trunc_binding = Vec::from(PIV_DATA_MAGIC.as_slice());
        trunc_binding.extend_from_slice(&binding[..16]);
        assert_eq!(
            classify_slot_data(Some(&trunc_binding), &binding),
            SlotDataStatus::Unusable
        );

        // Zero entries.
        let zero_entries = build_piv_data(&binding, &[]);
        assert_eq!(
            classify_slot_data(Some(&zero_entries), &binding),
            SlotDataStatus::Unusable
        );

        // Empty entry name (name_len = 0).
        let empty_name = build_piv_data(&binding, &[(b"", ENTRY_TYPE_PLAINTEXT, b"x")]);
        assert_eq!(
            classify_slot_data(Some(&empty_name), &binding),
            SlotDataStatus::Unusable
        );

        // Non-printable ASCII characters in entry name (space 0x20, DEL 0x7F, high bit 0x80, NUL).
        for bad_name in [b"a b".as_slice(), b"a\x7fb", b"a\x80b", b"a\x00b"] {
            let raw = build_piv_data(&binding, &[(bad_name, ENTRY_TYPE_PLAINTEXT, b"x")]);
            assert_eq!(
                classify_slot_data(Some(&raw), &binding),
                SlotDataStatus::Unusable
            );
        }

        // Duplicate entry names (including duplicates among unknown or reserved entries).
        let dup_known = build_piv_data(
            &binding,
            &[
                (PIV_HYBRID_ENTRY_NAME.as_bytes(), ENTRY_TYPE_PLAINTEXT, b"a"),
                (PIV_HYBRID_ENTRY_NAME.as_bytes(), ENTRY_TYPE_SEALED, b"b"),
            ],
        );
        assert_eq!(
            classify_slot_data(Some(&dup_known), &binding),
            SlotDataStatus::Unusable
        );

        let dup_reserved = build_piv_data(
            &binding,
            &[
                (b"example.org/dup", 0x02, b"a"),
                (b"example.org/dup", 0x03, b"b"),
            ],
        );
        assert_eq!(
            classify_slot_data(Some(&dup_reserved), &binding),
            SlotDataStatus::Unusable
        );

        // Truncated entry header and truncated entry value.
        let valid = build_piv_data(
            &binding,
            &[(
                PIV_HYBRID_ENTRY_NAME.as_bytes(),
                ENTRY_TYPE_PLAINTEXT,
                b"hello",
            )],
        );
        for trim in [1, 3, 6, 10] {
            let truncated = &valid[..valid.len() - trim];
            assert_eq!(
                classify_slot_data(Some(truncated), &binding),
                SlotDataStatus::Unusable
            );
        }
    }

    #[test]
    fn sealing_key_from_tlv_short_and_long_lengths_and_unknown_tags() {
        let expected_key = [0xABu8; 32];

        // Minimal 0xE1 { 0xC1 <32B> } with short-form lengths.
        let c1 = encode_ber_tlv(&[SEALING_KEY_TAG], &expected_key).unwrap();
        let minimal = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &c1).unwrap();
        let parsed = SealingKey::from_tlv(&minimal).unwrap();
        assert_eq!(parsed.as_bytes(), &expected_key);
        let debug_repr = format!("{parsed:?}");
        assert!(debug_repr.contains("SecretBox"));
        assert!(!debug_repr.contains("165"));

        // With unknown single-byte and BER high-tag-number tags inside 0xE1,
        // and a sibling 0xFE LRC tag outside 0xE1.
        let mut inner = Vec::new();
        inner.extend_from_slice(&encode_ber_tlv(&[0xC2], &[1, 2, 3]).unwrap());
        // 2-byte high-tag-number tag (0x9F 0x20).
        inner.extend_from_slice(&encode_ber_tlv(&[0x9F, 0x20], &[0xDE, 0xAD]).unwrap());
        // 3-byte high-tag-number tag (0xDF 0x81 0x01) with >127B value (0x81 length).
        inner.extend_from_slice(&encode_ber_tlv(&[0xDF, 0x81, 0x01], &[0x55; 140]).unwrap());
        inner.extend_from_slice(&c1);
        // Another unknown tag with >255B value (0x82 length).
        inner.extend_from_slice(&encode_ber_tlv(&[0xC9], &[0x77; 300]).unwrap());

        let mut obj = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &inner).unwrap();
        obj.extend_from_slice(&encode_ber_tlv(&[0xFE], &[]).unwrap());

        assert_eq!(
            SealingKey::from_tlv(&obj).unwrap().as_bytes(),
            &expected_key
        );

        // Explicit 0x81 length on 0xE1 when value is <= 255 bytes.
        let mut e1_81 = vec![SEALING_KEY_OUTER_TAG, 0x81, u8::try_from(c1.len()).unwrap()];
        e1_81.extend_from_slice(&c1);
        assert_eq!(
            SealingKey::from_tlv(&e1_81).unwrap().as_bytes(),
            &expected_key
        );
    }

    #[test]
    fn sealing_key_from_tlv_rejects_invalid_inputs() {
        let key = [0xCDu8; 32];
        let c1 = encode_ber_tlv(&[SEALING_KEY_TAG], &key).unwrap();

        // Empty object.
        assert!(SealingKey::from_tlv(&[]).is_err());

        // Missing 0xE1 outer container.
        assert!(SealingKey::from_tlv(&c1).is_err());
        assert!(SealingKey::from_tlv(&encode_ber_tlv(&[0xFE], &[]).unwrap()).is_err());

        // Duplicate 0xE1 outer containers.
        let e1 = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &c1).unwrap();
        let mut dup_e1 = e1.clone();
        dup_e1.extend_from_slice(&e1);
        assert!(SealingKey::from_tlv(&dup_e1).is_err());

        // Missing 0xC1 inside 0xE1.
        let no_c1 = encode_ber_tlv(
            &[SEALING_KEY_OUTER_TAG],
            &encode_ber_tlv(&[0xC2], &[1, 2]).unwrap(),
        )
        .unwrap();
        assert!(SealingKey::from_tlv(&no_c1).is_err());

        // Duplicate 0xC1 inside 0xE1.
        let mut dup_inner = c1.clone();
        dup_inner.extend_from_slice(&c1);
        let dup_key_obj = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &dup_inner).unwrap();
        assert!(SealingKey::from_tlv(&dup_key_obj).is_err());

        // Non-32-byte 0xC1 values.
        for bad_len in [0usize, 16, 31, 33, 64] {
            let bad_key_tlv = encode_ber_tlv(&[SEALING_KEY_TAG], &vec![0u8; bad_len]).unwrap();
            let bad_obj = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &bad_key_tlv).unwrap();
            assert!(SealingKey::from_tlv(&bad_obj).is_err());
        }

        // Indefinite BER length (0x80) and unsupported 3-byte length (0x83).
        assert!(SealingKey::from_tlv(&[SEALING_KEY_OUTER_TAG, 0x80, 0x00, 0x00]).is_err());
        assert!(
            SealingKey::from_tlv(&[SEALING_KEY_OUTER_TAG, 0x83, 0x00, 0x00, 0x01, 0x00]).is_err()
        );

        // Truncated 0xE1 value and truncated high-tag-number tag.
        assert!(SealingKey::from_tlv(&e1[..e1.len() - 1]).is_err());
        let trunc_high_tag = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &[0x9F, 0x81]).unwrap();
        assert!(SealingKey::from_tlv(&trunc_high_tag).is_err());

        // Invalid high-tag-number with leading 0x80 continuation byte.
        let bad_high_tag =
            encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &[0x9F, 0x80, 0x01, 0x00]).unwrap();
        assert!(SealingKey::from_tlv(&bad_high_tag).is_err());
    }

    #[test]
    fn rfc9935_seed_parse_expand_and_verify() {
        let seed_bytes = [0x37u8; 64];
        let der = encode_rfc9935_seed_der(&SecretBox::new(Box::new(seed_bytes))).unwrap();

        let dk_expected = DecapsulationKey768::from_seed(ml_kem::Seed::from(seed_bytes));
        let ek_expected = dk_expected.encapsulation_key().clone();

        let dk_verified = expand_and_verify_mlkem768_seed(&der, &ek_expected)
            .expect("expanded key matches certificate ek");
        assert_eq!(dk_verified.encapsulation_key(), &ek_expected);

        // Mismatched certificate encapsulation key must fail.
        let other_ek = DecapsulationKey768::from_seed(ml_kem::Seed::from([0x99u8; 64]))
            .encapsulation_key()
            .clone();
        assert!(matches!(
            expand_and_verify_mlkem768_seed(&der, &other_ek),
            Err(PivDataError::Crypto(_))
        ));

        // Reject wrong lengths and malformed DER headers.
        assert!(matches!(
            expand_and_verify_mlkem768_seed(&der[..der.len() - 1], &ek_expected),
            Err(PivDataError::InvalidPivData(_))
        ));
        let mut extra = der.clone();
        extra.push(0x00);
        assert!(matches!(
            expand_and_verify_mlkem768_seed(&extra, &ek_expected),
            Err(PivDataError::InvalidPivData(_))
        ));
        // Wrong OID (ML-KEM-512 instead of ML-KEM-768)
        let mut wrong_oid = der.clone();
        wrong_oid[17] = 0x01;
        assert!(matches!(
            expand_and_verify_mlkem768_seed(&wrong_oid, &ek_expected),
            Err(PivDataError::InvalidPivData(_))
        ));
        // Wrong version (v2 = 1 instead of v1 = 0)
        let mut wrong_ver = der;
        wrong_ver[4] = 0x01;
        assert!(matches!(
            expand_and_verify_mlkem768_seed(&wrong_ver, &ek_expected),
            Err(PivDataError::InvalidPivData(_))
        ));
    }

    #[test]
    fn hybrid_pin_policy_consistency_matrix() {
        let pk = test_p256_key(42);
        let binding = p256_spki_binding(&pk);
        let slot = Slot::Retired(1);
        let object_id = slot_data_object_tag(slot);
        let seed_bytes = [0x5Au8; 64];
        let der = encode_rfc9935_seed_der(&SecretBox::new(Box::new(seed_bytes))).unwrap();
        let ek = DecapsulationKey768::from_seed(ml_kem::Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();

        let sealing_key =
            SealingKey::from_bytes(SecretBox::new(Box::new([0x11u8; SEALING_KEY_LEN])));
        let nonce = [0x22u8; SEALED_NONCE_LEN];
        let mut aad = Vec::new();
        aad.extend_from_slice(&object_id);
        aad.extend_from_slice(&binding);
        aad.extend_from_slice(PIV_HYBRID_ENTRY_NAME.as_bytes());
        let ct = Aes256Gcm::new(sealing_key.as_bytes().into())
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &der,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut sealed_val = nonce.to_vec();
        sealed_val.extend_from_slice(&ct);

        let plaintext_raw = build_piv_data(
            &binding,
            &[(PIV_HYBRID_ENTRY_NAME.as_bytes(), ENTRY_TYPE_PLAINTEXT, &der)],
        );
        let plaintext_data = PivData::parse_bound(&plaintext_raw, &binding)
            .unwrap()
            .unwrap();
        let plaintext_entry = plaintext_data.hybrid_entry().unwrap();

        let sealed_raw = build_piv_data(
            &binding,
            &[(
                PIV_HYBRID_ENTRY_NAME.as_bytes(),
                ENTRY_TYPE_SEALED,
                &sealed_val,
            )],
        );
        let sealed_data = PivData::parse_bound(&sealed_raw, &binding)
            .unwrap()
            .unwrap();
        let sealed_entry = sealed_data.hybrid_entry().unwrap();

        // Plaintext entry: only valid with Some(Never); rejected for Once, Always, Default, None.
        assert!(
            open_and_verify_hybrid_key(
                plaintext_entry,
                slot,
                &binding,
                Some(PivPinPolicy::Never),
                None,
                &ek,
            )
            .is_ok()
        );
        for policy in [
            Some(PivPinPolicy::Once),
            Some(PivPinPolicy::Always),
            Some(PivPinPolicy::Default),
            None,
        ] {
            assert!(matches!(
                open_and_verify_hybrid_key(plaintext_entry, slot, &binding, policy, None, &ek),
                Err(PivDataError::InvalidPivData(_))
            ));
        }

        // Sealed entry: rejected for Some(Never); valid for Once, Always, Default, None.
        assert!(matches!(
            open_and_verify_hybrid_key(
                sealed_entry,
                slot,
                &binding,
                Some(PivPinPolicy::Never),
                Some(&sealing_key),
                &ek,
            ),
            Err(PivDataError::InvalidPivData(_))
        ));
        for policy in [
            Some(PivPinPolicy::Once),
            Some(PivPinPolicy::Always),
            Some(PivPinPolicy::Default),
            None,
        ] {
            assert!(
                open_and_verify_hybrid_key(
                    sealed_entry,
                    slot,
                    &binding,
                    policy,
                    Some(&sealing_key),
                    &ek,
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn round_trips_sealing_key_tlv_encode_and_decode() {
        let raw_key = [0xABu8; SEALING_KEY_LEN];
        let key = SealingKey::from_bytes(SecretBox::new(Box::new(raw_key)));
        let tlv = key.to_tlv();
        let parsed = SealingKey::from_tlv(&tlv).expect("decode sealing key TLV");
        assert_eq!(parsed.as_bytes(), &raw_key);
    }

    #[test]
    fn round_trips_seal_encode_parse_and_unseal_hybrid_key() {
        let slot = Slot::Retired(1);
        let pk = test_p256_key(42);
        let binding = p256_spki_binding(&pk);
        let sealing_key =
            SealingKey::from_bytes(SecretBox::new(Box::new([0x55u8; SEALING_KEY_LEN])));
        let seed = SecretBox::new(Box::new([0x99u8; 64]));
        let expected_ek = DecapsulationKey768::from_seed(Seed::from(*seed.expose_secret()))
            .encapsulation_key()
            .clone();

        let seed_der = encode_rfc9935_seed_der(&seed).expect("encode RFC 9935 seed DER");
        let raw = PivDataBuilder::new(slot, &pk)
            .add_plaintext("meta", b"v1")
            .add_sealed(PIV_HYBRID_ENTRY_NAME, &seed_der)
            .encode(Some(&sealing_key))
            .expect("encode piv-data");

        let parsed = PivData::parse_bound(&raw, &binding)
            .expect("parse bound piv-data")
            .expect("binding matches");
        assert_eq!(
            parsed
                .entry("meta")
                .expect("meta entry")
                .open(slot_data_object_tag(slot), &binding, None)
                .unwrap()
                .expose_secret(),
            b"v1"
        );
        let entry = parsed.hybrid_entry().expect("hybrid entry present");
        assert!(entry.is_sealed());
        assert_eq!(entry.name(), PIV_HYBRID_ENTRY_NAME);

        let dk = open_and_verify_hybrid_key(
            entry,
            slot,
            &binding,
            Some(PivPinPolicy::Once),
            Some(&sealing_key),
            &expected_ek,
        )
        .expect("open and verify hybrid key");
        assert_eq!(dk.encapsulation_key(), &expected_ek);
    }

    #[test]
    fn piv_data_builder_rejects_empty_duplicate_and_invalid_names() {
        let slot = Slot::Retired(1);
        let pk = test_p256_key(43);
        assert!(PivDataBuilder::new(slot, &pk).encode(None).is_err());
        assert!(
            PivDataBuilder::new(slot, &pk)
                .add_plaintext("", b"x")
                .encode(None)
                .is_err()
        );
        assert!(
            PivDataBuilder::new(slot, &pk)
                .add_plaintext("bad name", b"x")
                .encode(None)
                .is_err()
        );
        assert!(
            PivDataBuilder::new(slot, &pk)
                .add_plaintext("dup", b"1")
                .add_plaintext("dup", b"2")
                .encode(None)
                .is_err()
        );
        assert!(
            PivDataBuilder::new(slot, &pk)
                .add_sealed("secret", b"payload")
                .encode(None)
                .is_err()
        );
    }
}
