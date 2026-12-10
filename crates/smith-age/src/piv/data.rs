//! Read-only C2SP `piv-data` (`0x5fa100 | slot`) parser and AES-256-GCM
//! unsealer.
//!
//! Implements the read path of [`c2sp.org/piv-data`](https://c2sp.org/piv-data)
//! and the `c2sp.org/piv-hybrid` entry format from
//! [`c2sp.org/piv-hybrid`](https://c2sp.org/piv-hybrid).

use std::{collections::HashSet, fmt};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use ml_kem::{DecapsulationKey768, EncapsulationKey768, KeyExport, Seed};
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};
use smith_core::{
    card::{PivPinPolicy, PivSlot as Slot},
    secrecy::{ExposeSecret, SecretBox, SecretSlice},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::AgeError;

use super::tlv::iter_ber_tlv;

/// Magic header prefix for C2SP `piv-data` slot data objects.
const PIV_DATA_MAGIC: &[u8; 17] = b"c2sp.org/piv-data";

/// Entry name for C2SP `piv-hybrid` ML-KEM-768 private seeds stored in `piv-data`.
const PIV_HYBRID_ENTRY_NAME: &str = "c2sp.org/piv-hybrid";

/// PIV data object tag where `c2sp.org/piv-data` stores the PIN-protected
/// AES-256-GCM sealing key (NIST SP 800-73 Cardholder Iris Images, `0x5FC121`).
pub(crate) const SEALING_KEY_OBJECT_TAG: [u8; 3] = [0x5F, 0xC1, 0x21];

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
const SEALING_KEY_LEN: usize = 32;

/// Exact 22-byte DER prefix for RFC 9935 seed-only `OneAsymmetricKey` v1
/// (`2.16.840.1.101.3.4.4.2`, `[0] IMPLICIT OCTET STRING (SIZE(64))`, attributes omitted).
const RFC9935_MLKEM768_SEED_DER_PREFIX: [u8; 22] = [
    0x30, 0x54, // SEQUENCE (84 bytes)
    0x02, 0x01, 0x00, // INTEGER 0 (v1)
    0x30, 0x0B, // SEQUENCE (11 bytes) - AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x02, // OID 2.16.840.1.101.3.4.4.2 (id-alg-ml-kem-768)
    0x04, 0x42, // OCTET STRING (66 bytes) - privateKey
    0x80, 0x40, // [0] IMPLICIT OCTET STRING (64 bytes) - seed
];

/// Byte length of an ML-KEM-768 `(d || z)` seed.
const MLKEM768_SEED_LEN: usize = 64;

/// Total byte length of an RFC 9935 seed-only `OneAsymmetricKey` v1 DER encoding.
const RFC9935_MLKEM768_SEED_DER_LEN: usize =
    RFC9935_MLKEM768_SEED_DER_PREFIX.len() + MLKEM768_SEED_LEN;

/// 32-byte AES-256-GCM sealing key defined by `c2sp.org/piv-data`.
///
/// On PIV tokens this key is stored BER-TLV encoded inside the PIN-protected
/// Cardholder Iris Images object ([`SEALING_KEY_OBJECT_TAG`], `0x5FC121`).
/// Zeroized on drop and redacted in [`fmt::Debug`] output so key material
/// cannot be confused with other 32-byte values (such as SPKI bindings) or
/// logged.
#[derive(Debug)]
pub(crate) struct SealingKey(SecretBox<[u8; SEALING_KEY_LEN]>);

impl SealingKey {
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
    /// Returns [`AgeError::InvalidPivData`] if the BER-TLV structure is
    /// malformed, `0xE1` is missing or duplicated, `0xC1` is missing or
    /// duplicated, or the `0xC1` value is not exactly 32 bytes.
    pub(crate) fn from_tlv(bytes: &[u8]) -> Result<Self, AgeError> {
        if bytes.is_empty() {
            return Err(AgeError::InvalidPivData(
                "sealing key object (0x5fc121) is empty".into(),
            ));
        }

        let inner = find_unique_tlv(bytes, SEALING_KEY_OUTER_TAG, "0xE1 container")?;
        let key_bytes = find_unique_tlv(inner, SEALING_KEY_TAG, "0xC1 sealing key")?;

        if key_bytes.len() != SEALING_KEY_LEN {
            return Err(AgeError::InvalidPivData(format!(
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

    #[cfg(test)]
    fn from_raw_for_test(bytes: [u8; SEALING_KEY_LEN]) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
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
) -> Result<&'a [u8], AgeError> {
    let mut found = None;
    for entry in iter_ber_tlv(bytes) {
        let tlv = entry?;
        if tlv.tag == [expected_tag] {
            if found.is_some() {
                return Err(AgeError::InvalidPivData(format!(
                    "duplicate {label} in sealing key object"
                )));
            }
            found = Some(tlv.value);
        }
    }
    found.ok_or_else(|| AgeError::InvalidPivData(format!("missing {label} in sealing key object")))
}

/// Returns the 3-byte PIV data object tag (`0x5fa100 | slot`) for `slot`.
#[must_use]
pub(crate) const fn slot_data_object_tag(slot: Slot) -> [u8; 3] {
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
pub(crate) fn p256_spki_binding(public_key: &p256::PublicKey) -> [u8; BINDING_LEN] {
    let spki = public_key
        .to_public_key_der()
        .expect("validated P-256 public key encodes to normalized SPKI DER");
    Sha256::digest(spki.as_bytes()).into()
}

/// Classification of a slot's `0x5fa100 | slot` data object without unsealing
/// any entries or prompting for a PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotDataStatus {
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
pub(crate) struct PivDataEntry<'a> {
    /// Entry name (`1..=255` bytes of printable ASCII `0x21..=0x7E`).
    name: &'a str,
    /// Entry payload (plaintext or AES-256-GCM sealed).
    value: PivDataEntryValue<'a>,
}

impl PivDataEntry<'_> {
    /// Returns `true` if this entry is AES-256-GCM sealed (`type = 0x01`).
    #[must_use]
    pub(crate) const fn is_sealed(&self) -> bool {
        self.value.is_sealed()
    }

    /// Return the plaintext bytes of this entry, unsealing with `sealing_key` if
    /// it is sealed (`type = 0x01`).
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidPivData`] if the entry is sealed and
    /// `sealing_key` is `None`, or [`AgeError::Crypto`] if AES-256-GCM
    /// authentication fails.
    pub(crate) fn open(
        &self,
        object_id: [u8; 3],
        binding: &[u8; BINDING_LEN],
        sealing_key: Option<&SealingKey>,
    ) -> Result<SecretSlice<u8>, AgeError> {
        match self.value {
            PivDataEntryValue::Plaintext(bytes) => Ok(SecretSlice::from(bytes.to_vec())),
            PivDataEntryValue::Sealed { nonce, ciphertext } => {
                let key = sealing_key.ok_or_else(|| {
                    AgeError::InvalidPivData(format!(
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
pub(crate) struct PivData<'a> {
    binding: [u8; BINDING_LEN],
    entries: Vec<PivDataEntry<'a>>,
}

impl<'a> PivData<'a> {
    /// Parse a raw `0x5fa100 | slot` data object and check its binding against
    /// `expected_binding`.
    ///
    /// - Returns `Ok(None)` if `raw` does not start with [`PIV_DATA_MAGIC`]
    ///   (foreign object) or if its 32-byte binding does not match
    ///   `expected_binding` (stale data from a previous slot key).
    /// - Returns `Err(AgeError::InvalidPivData)` if `raw` starts with
    ///   [`PIV_DATA_MAGIC`] and either has a truncated binding or matches
    ///   `expected_binding` with malformed, empty, non-ASCII, or duplicate entries.
    /// - Entries with reserved types (`type > 0x01`) are validated for framing
    ///   and name uniqueness, then ignored per `c2sp.org/piv-data`.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidPivData`] when a bound `piv-data` object is
    /// structurally invalid.
    pub(crate) fn parse_bound(
        raw: &'a [u8],
        expected_binding: &[u8; BINDING_LEN],
    ) -> Result<Option<Self>, AgeError> {
        let Some(after_magic) = raw.strip_prefix(PIV_DATA_MAGIC) else {
            return Ok(None);
        };

        let Some((&binding, mut rest)) = after_magic.split_first_chunk::<BINDING_LEN>() else {
            return Err(AgeError::InvalidPivData(
                "truncated piv-data binding".into(),
            ));
        };

        if !bool::from(binding.ct_eq(expected_binding)) {
            return Ok(None);
        }

        if rest.is_empty() {
            return Err(AgeError::InvalidPivData(
                "piv-data object contains no entries".into(),
            ));
        }

        let mut seen_names = HashSet::new();
        let mut entries = Vec::new();

        while !rest.is_empty() {
            let name_len = usize::from(rest[0]);
            if name_len == 0 {
                return Err(AgeError::InvalidPivData(
                    "piv-data entry name length must be non-zero".into(),
                ));
            }
            // Need: 1B name_len + name_len + 1B type + 2B val_len
            let header_len = 1 + name_len + 1 + 2;
            if rest.len() < header_len {
                return Err(AgeError::InvalidPivData(
                    "truncated piv-data entry header".into(),
                ));
            }

            let name_bytes = &rest[1..=name_len];
            if !name_bytes.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
                return Err(AgeError::InvalidPivData(
                    "piv-data entry name must be printable ASCII (0x21..=0x7E)".into(),
                ));
            }
            let name = std::str::from_utf8(name_bytes).map_err(|_| {
                AgeError::InvalidPivData("piv-data entry name is not valid UTF-8".into())
            })?;

            if !seen_names.insert(name) {
                return Err(AgeError::InvalidPivData(format!(
                    "duplicate piv-data entry name '{name}'"
                )));
            }

            let entry_type = rest[1 + name_len];
            let val_len = usize::from(u16::from_be_bytes([
                rest[1 + name_len + 1],
                rest[1 + name_len + 2],
            ]));

            let after_header = &rest[header_len..];
            if after_header.len() < val_len {
                return Err(AgeError::InvalidPivData(format!(
                    "truncated piv-data value for entry '{name}'"
                )));
            }

            let (val_bytes, remaining) = after_header.split_at(val_len);
            rest = remaining;

            match entry_type {
                ENTRY_TYPE_PLAINTEXT => entries.push(PivDataEntry {
                    name,
                    value: PivDataEntryValue::Plaintext(val_bytes),
                }),
                ENTRY_TYPE_SEALED => {
                    let Some((&nonce, ciphertext)) =
                        val_bytes.split_first_chunk::<SEALED_NONCE_LEN>()
                    else {
                        return Err(AgeError::InvalidPivData(format!(
                            "sealed piv-data entry '{name}' is too short ({} bytes, minimum {})",
                            val_bytes.len(),
                            SEALED_NONCE_LEN + SEALED_TAG_LEN
                        )));
                    };
                    if ciphertext.len() < SEALED_TAG_LEN {
                        return Err(AgeError::InvalidPivData(format!(
                            "sealed piv-data entry '{name}' is too short ({} bytes, minimum {})",
                            val_bytes.len(),
                            SEALED_NONCE_LEN + SEALED_TAG_LEN
                        )));
                    }
                    entries.push(PivDataEntry {
                        name,
                        value: PivDataEntryValue::Sealed { nonce, ciphertext },
                    });
                }
                // Per c2sp.org/piv-data, readers MUST ignore entries with reserved types (> 1).
                _ => {}
            }
        }

        Ok(Some(Self { binding, entries }))
    }

    /// Returns the 32-byte SPKI binding hash from this object.
    #[must_use]
    pub(crate) const fn binding(&self) -> &[u8; BINDING_LEN] {
        &self.binding
    }

    /// Look up a recognized entry by `name`.
    #[must_use]
    fn entry(&self, name: &str) -> Option<&PivDataEntry<'a>> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Look up the `c2sp.org/piv-hybrid` entry, if present with a recognized type.
    #[must_use]
    pub(crate) fn hybrid_entry(&self) -> Option<&PivDataEntry<'a>> {
        self.entry(PIV_HYBRID_ENTRY_NAME)
    }
}

/// Classify a slot's `0x5fa100 | slot` data object without unsealing any entries.
#[must_use]
pub(crate) fn classify_slot_data(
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
/// Returns [`AgeError::Crypto`] if AES-256-GCM decryption/authentication fails.
fn unseal_piv_data_entry(
    object_id: [u8; 3],
    binding: &[u8; BINDING_LEN],
    entry_name: &str,
    nonce: [u8; SEALED_NONCE_LEN],
    ciphertext: &[u8],
    sealing_key: &SealingKey,
) -> Result<SecretSlice<u8>, AgeError> {
    let nonce = Nonce::from(nonce);

    let mut aad = Vec::with_capacity(object_id.len() + binding.len() + entry_name.len());
    aad.extend_from_slice(&object_id);
    aad.extend_from_slice(binding);
    aad.extend_from_slice(entry_name.as_bytes());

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
            AgeError::Crypto(format!(
                "AES-256-GCM unseal failed for piv-data entry '{entry_name}'"
            ))
        })?;

    Ok(SecretSlice::from(plaintext))
}

/// Parse an RFC 9935 seed-only `OneAsymmetricKey` v1 DER encoding for `id-alg-ml-kem-768`
/// (`2.16.840.1.101.3.4.4.2`, `[0] IMPLICIT OCTET STRING (SIZE(64))`, attributes omitted).
///
/// # Errors
///
/// Returns [`AgeError::InvalidPivData`] if `der` does not match the exact 86-byte
/// RFC 9935 seed-only DER structure.
pub(crate) fn parse_rfc9935_mlkem768_seed(der: &[u8]) -> Result<Zeroizing<Seed>, AgeError> {
    if der.len() != RFC9935_MLKEM768_SEED_DER_LEN {
        return Err(AgeError::InvalidPivData(format!(
            "RFC 9935 ML-KEM-768 seed DER must be {RFC9935_MLKEM768_SEED_DER_LEN} bytes, got {}",
            der.len()
        )));
    }
    let Some(seed_bytes) = der.strip_prefix(&RFC9935_MLKEM768_SEED_DER_PREFIX) else {
        return Err(AgeError::InvalidPivData(
            "invalid RFC 9935 ML-KEM-768 seed-only OneAsymmetricKey DER header".into(),
        ));
    };
    let mut seed_arr = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
    seed_arr.copy_from_slice(seed_bytes);
    Ok(Zeroizing::new(Seed::from(*seed_arr)))
}

/// Parse an RFC 9935 seed-only `OneAsymmetricKey` v1 DER encoding, expand it with
/// `MlKem768::from_seed`, and verify in constant time that the derived encapsulation
/// key matches `expected_ek`.
///
/// # Errors
///
/// Returns [`AgeError::InvalidPivData`] if DER parsing fails or [`AgeError::Crypto`]
/// if the derived encapsulation key does not match `expected_ek`.
pub(crate) fn expand_and_verify_mlkem768_seed(
    der: &[u8],
    expected_ek: &EncapsulationKey768,
) -> Result<DecapsulationKey768, AgeError> {
    let seed = parse_rfc9935_mlkem768_seed(der)?;
    let dk = DecapsulationKey768::from_seed(*seed);
    let derived_bytes = dk.encapsulation_key().to_bytes();
    let expected_bytes = expected_ek.to_bytes();
    if !bool::from(derived_bytes.as_slice().ct_eq(expected_bytes.as_slice())) {
        return Err(AgeError::Crypto(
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
/// Returns [`AgeError::InvalidPivData`] if a plaintext entry is used with a
/// non-`Never` (or unknown) PIN policy, or if a sealed entry is used with
/// `PivPinPolicy::Never`.
pub(crate) fn check_hybrid_pin_policy(
    entry: &PivDataEntry<'_>,
    pin_policy: Option<PivPinPolicy>,
) -> Result<(), AgeError> {
    let expected_sealed = pin_policy != Some(PivPinPolicy::Never);
    if entry.is_sealed() != expected_sealed {
        return Err(AgeError::InvalidPivData(format!(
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
/// Returns [`AgeError::InvalidPivData`] or [`AgeError::Crypto`] if PIN policy
/// consistency, unsealing, DER parsing, or encapsulation key verification fails.
pub(crate) fn open_and_verify_hybrid_key(
    entry: &PivDataEntry<'_>,
    slot: Slot,
    binding: &[u8; BINDING_LEN],
    pin_policy: Option<PivPinPolicy>,
    sealing_key: Option<&SealingKey>,
    expected_ek: &EncapsulationKey768,
) -> Result<DecapsulationKey768, AgeError> {
    check_hybrid_pin_policy(entry, pin_policy)?;
    let der = entry.open(slot_data_object_tag(slot), binding, sealing_key)?;
    expand_and_verify_mlkem768_seed(der.expose_secret(), expected_ek)
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit, Payload},
    };

    use super::{
        super::tlv::encode_ber_tlv, MLKEM768_SEED_LEN, PIV_DATA_MAGIC,
        RFC9935_MLKEM768_SEED_DER_LEN, RFC9935_MLKEM768_SEED_DER_PREFIX, SEALING_KEY_OUTER_TAG,
        SEALING_KEY_TAG,
    };

    pub(crate) fn build_piv_data(binding: &[u8; 32], entries: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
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

    pub(crate) fn seal_for_test(
        object_id: [u8; 3],
        binding: &[u8; 32],
        entry_name: &str,
        nonce: [u8; 12],
        plaintext: &[u8],
        sealing_key: &[u8; 32],
    ) -> Vec<u8> {
        let mut aad = Vec::new();
        aad.extend_from_slice(&object_id);
        aad.extend_from_slice(binding);
        aad.extend_from_slice(entry_name.as_bytes());

        let cipher = Aes256Gcm::new_from_slice(sealing_key).unwrap();
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut sealed = Vec::with_capacity(12 + ct.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ct);
        sealed
    }

    pub(crate) fn build_rfc9935_seed_der(seed: &[u8; MLKEM768_SEED_LEN]) -> Vec<u8> {
        let mut der = Vec::with_capacity(RFC9935_MLKEM768_SEED_DER_LEN);
        der.extend_from_slice(&RFC9935_MLKEM768_SEED_DER_PREFIX);
        der.extend_from_slice(seed);
        der
    }

    pub(crate) fn build_iris_tlv(sealing_key: &[u8; 32]) -> Vec<u8> {
        let inner = encode_ber_tlv(&[SEALING_KEY_TAG], sealing_key);
        encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &inner)
    }
}

#[cfg(test)]
mod tests {
    use p256::{SecretKey, elliptic_curve::sec1::ToSec1Point};

    use super::super::tlv::encode_ber_tlv;
    use super::test_helpers::{build_piv_data, build_rfc9935_seed_der, seal_for_test};
    use super::*;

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
        let sealing_key = SealingKey::from_raw_for_test([0x42u8; 32]);
        let nonce = [0x11u8; 12];
        let plaintext = b"secret-ml-kem-768-seed-der-payload";

        let sealed = seal_for_test(
            object_id,
            &binding,
            PIV_HYBRID_ENTRY_NAME,
            nonce,
            plaintext,
            sealing_key.as_bytes(),
        );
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
            Err(AgeError::InvalidPivData(_))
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
            Err(AgeError::Crypto(_))
        ));

        // Wrong binding (AAD mismatch) fails.
        let mut wrong_binding = binding;
        wrong_binding[0] ^= 0x01;
        assert!(matches!(
            entry.open(object_id, &wrong_binding, Some(&sealing_key)),
            Err(AgeError::Crypto(_))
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
            Err(AgeError::Crypto(_))
        ));

        // Wrong sealing key fails.
        let wrong_key = SealingKey::from_raw_for_test([0x99u8; 32]);
        assert!(matches!(
            entry.open(object_id, &binding, Some(&wrong_key)),
            Err(AgeError::Crypto(_))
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
                Err(AgeError::InvalidPivData(_))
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
        let c1 = encode_ber_tlv(&[SEALING_KEY_TAG], &expected_key);
        let minimal = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &c1);
        let parsed = SealingKey::from_tlv(&minimal).unwrap();
        assert_eq!(parsed.as_bytes(), &expected_key);
        let debug_repr = format!("{parsed:?}");
        assert!(debug_repr.contains("SecretBox"));
        assert!(!debug_repr.contains("165"));

        // With unknown single-byte and BER high-tag-number tags inside 0xE1,
        // and a sibling 0xFE LRC tag outside 0xE1.
        let mut inner = Vec::new();
        inner.extend_from_slice(&encode_ber_tlv(&[0xC2], &[1, 2, 3]));
        // 2-byte high-tag-number tag (0x9F 0x20).
        inner.extend_from_slice(&encode_ber_tlv(&[0x9F, 0x20], &[0xDE, 0xAD]));
        // 3-byte high-tag-number tag (0xDF 0x81 0x01) with >127B value (0x81 length).
        inner.extend_from_slice(&encode_ber_tlv(&[0xDF, 0x81, 0x01], &[0x55; 140]));
        inner.extend_from_slice(&c1);
        // Another unknown tag with >255B value (0x82 length).
        inner.extend_from_slice(&encode_ber_tlv(&[0xC9], &[0x77; 300]));

        let mut obj = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &inner);
        obj.extend_from_slice(&encode_ber_tlv(&[0xFE], &[]));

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
        let c1 = encode_ber_tlv(&[SEALING_KEY_TAG], &key);

        // Empty object.
        assert!(SealingKey::from_tlv(&[]).is_err());

        // Missing 0xE1 outer container.
        assert!(SealingKey::from_tlv(&c1).is_err());
        assert!(SealingKey::from_tlv(&encode_ber_tlv(&[0xFE], &[])).is_err());

        // Duplicate 0xE1 outer containers.
        let e1 = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &c1);
        let mut dup_e1 = e1.clone();
        dup_e1.extend_from_slice(&e1);
        assert!(SealingKey::from_tlv(&dup_e1).is_err());

        // Missing 0xC1 inside 0xE1.
        let no_c1 = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &encode_ber_tlv(&[0xC2], &[1, 2]));
        assert!(SealingKey::from_tlv(&no_c1).is_err());

        // Duplicate 0xC1 inside 0xE1.
        let mut dup_inner = c1.clone();
        dup_inner.extend_from_slice(&c1);
        let dup_key_obj = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &dup_inner);
        assert!(SealingKey::from_tlv(&dup_key_obj).is_err());

        // Non-32-byte 0xC1 values.
        for bad_len in [0usize, 16, 31, 33, 64] {
            let bad_key_tlv = encode_ber_tlv(&[SEALING_KEY_TAG], &vec![0u8; bad_len]);
            let bad_obj = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &bad_key_tlv);
            assert!(SealingKey::from_tlv(&bad_obj).is_err());
        }

        // Indefinite BER length (0x80) and unsupported 3-byte length (0x83).
        assert!(SealingKey::from_tlv(&[SEALING_KEY_OUTER_TAG, 0x80, 0x00, 0x00]).is_err());
        assert!(
            SealingKey::from_tlv(&[SEALING_KEY_OUTER_TAG, 0x83, 0x00, 0x00, 0x01, 0x00]).is_err()
        );

        // Truncated 0xE1 value and truncated high-tag-number tag.
        assert!(SealingKey::from_tlv(&e1[..e1.len() - 1]).is_err());
        let trunc_high_tag = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &[0x9F, 0x81]);
        assert!(SealingKey::from_tlv(&trunc_high_tag).is_err());

        // Invalid high-tag-number with leading 0x80 continuation byte.
        let bad_high_tag = encode_ber_tlv(&[SEALING_KEY_OUTER_TAG], &[0x9F, 0x80, 0x01, 0x00]);
        assert!(SealingKey::from_tlv(&bad_high_tag).is_err());
    }

    #[test]
    fn rfc9935_seed_parse_expand_and_verify() {
        let seed_bytes = [0x37u8; MLKEM768_SEED_LEN];
        let der = build_rfc9935_seed_der(&seed_bytes);
        let parsed_seed = parse_rfc9935_mlkem768_seed(&der).expect("parse valid RFC 9935 seed");
        assert_eq!(parsed_seed.as_slice(), &seed_bytes);

        let dk_expected = DecapsulationKey768::from_seed(Seed::from(seed_bytes));
        let ek_expected = dk_expected.encapsulation_key().clone();

        let dk_verified = expand_and_verify_mlkem768_seed(&der, &ek_expected)
            .expect("expanded key matches certificate ek");
        assert_eq!(dk_verified.encapsulation_key(), &ek_expected);

        // Mismatched certificate encapsulation key must fail.
        let other_ek = DecapsulationKey768::from_seed(Seed::from([0x99u8; MLKEM768_SEED_LEN]))
            .encapsulation_key()
            .clone();
        assert!(matches!(
            expand_and_verify_mlkem768_seed(&der, &other_ek),
            Err(AgeError::Crypto(_))
        ));

        // Reject wrong lengths and malformed DER headers.
        assert!(matches!(
            parse_rfc9935_mlkem768_seed(&der[..der.len() - 1]),
            Err(AgeError::InvalidPivData(_))
        ));
        let mut extra = der.clone();
        extra.push(0x00);
        assert!(matches!(
            parse_rfc9935_mlkem768_seed(&extra),
            Err(AgeError::InvalidPivData(_))
        ));
        // Wrong OID (ML-KEM-512 instead of ML-KEM-768)
        let mut wrong_oid = der.clone();
        wrong_oid[17] = 0x01;
        assert!(matches!(
            parse_rfc9935_mlkem768_seed(&wrong_oid),
            Err(AgeError::InvalidPivData(_))
        ));
        // Wrong version (v2 = 1 instead of v1 = 0)
        let mut wrong_ver = der;
        wrong_ver[4] = 0x01;
        assert!(matches!(
            parse_rfc9935_mlkem768_seed(&wrong_ver),
            Err(AgeError::InvalidPivData(_))
        ));
    }

    #[test]
    fn hybrid_pin_policy_consistency_matrix() {
        let pk = test_p256_key(42);
        let binding = p256_spki_binding(&pk);
        let slot = Slot::Retired(1);
        let object_id = slot_data_object_tag(slot);
        let seed_bytes = [0x5Au8; MLKEM768_SEED_LEN];
        let der = build_rfc9935_seed_der(&seed_bytes);
        let ek = DecapsulationKey768::from_seed(Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();

        let sealing_key = SealingKey::from_raw_for_test([0x11u8; SEALING_KEY_LEN]);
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
                Err(AgeError::InvalidPivData(_))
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
            Err(AgeError::InvalidPivData(_))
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
}
