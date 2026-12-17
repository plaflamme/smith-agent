use std::{fmt, num::NonZeroU32, str::FromStr};

use bech32::{Bech32, Hrp, primitives::decode::CheckedHrpstring};
use subtle::ConstantTimeEq;

use crate::{
    error::TagError,
    tag::{TaggedRecipient, TaggedStanza},
};

/// Age plugin name used in identity stubs and recipient/identity plugin invocation.
pub const PLUGIN_NAME: &str = "smith-agent";

/// Bech32 human-readable part (HRP) for `smith-agent` age identity stubs.
pub const IDENTITY_HRP: &str = "age-plugin-smith-agent-";

/// Stub format version for `p256tagv2`.
pub const STUB_VERSION_P256TAGV2: u8 = 1;

/// Stub format version for `mlkem768p256tagv2`.
pub const STUB_VERSION_MLKEM768P256TAGV2: u8 = 2;

/// Exact byte length of a v1/v2 binary stub payload (`4B serial || 1B slot || 1B version || 32B tag`).
pub const STUB_V1_LEN: usize = 38;

/// First PIV retired key management slot byte (`0x82`).
pub const RETIRED_SLOT_MIN: u8 = 0x82;

/// Last PIV retired key management slot byte (`0x95`).
pub const RETIRED_SLOT_MAX: u8 = 0x95;

/// Returns `true` if `byte` is a PIV retired key management slot (`0x82..=0x95`).
#[must_use]
pub const fn is_retired_slot(byte: u8) -> bool {
    byte >= RETIRED_SLOT_MIN && byte <= RETIRED_SLOT_MAX
}

/// Cryptographic key-binding payload stored in an identity stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StubBinding {
    /// Version 1 (`p256tagv2`): `SHA-256(compressed_33B_p256_point)`.
    Tag([u8; 32]),
    /// Version 2 (`mlkem768p256tagv2`): `SHA-256(ek_pq_1184B || uncompressed_p256_65B)`.
    TagPq([u8; 32]),
}

impl StubBinding {
    /// Construct the [`StubBinding`] corresponding to `recipient`.
    #[must_use]
    pub fn for_recipient(recipient: &TaggedRecipient) -> Self {
        match recipient {
            TaggedRecipient::P256(r) => Self::Tag(r.pk_sha256()),
            TaggedRecipient::MlKem768P256(r) => Self::TagPq(r.pk_sha256()),
        }
    }

    /// Constant-time check whether this stub binding matches `recipient`.
    #[must_use]
    pub fn matches_recipient(&self, recipient: &TaggedRecipient) -> bool {
        match (self, recipient) {
            (Self::Tag(expected), TaggedRecipient::P256(r)) => {
                bool::from(r.pk_sha256().ct_eq(expected))
            }
            (Self::TagPq(expected), TaggedRecipient::MlKem768P256(r)) => {
                bool::from(r.pk_sha256().ct_eq(expected))
            }
            _ => false,
        }
    }

    /// Constant-time check whether `stanza`'s 4-byte tag matches this stub binding.
    #[must_use]
    pub fn matches_stanza(&self, stanza: &TaggedStanza) -> bool {
        match (self, stanza) {
            (Self::Tag(pk_sha256), TaggedStanza::P256V2(line)) => line.matches_pk_sha256(pk_sha256),
            (Self::TagPq(pk_sha256), TaggedStanza::MlKem768P256V2(line)) => {
                line.matches_pk_sha256(pk_sha256)
            }
            _ => false,
        }
    }
}

/// Decoded `AGE-PLUGIN-SMITH-AGENT-1...` identity stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stub {
    /// Non-zero 32-bit PIV card serial number.
    pub serial: NonZeroU32,
    /// PIV retired slot byte (`0x82..=0x95`).
    pub slot: u8,
    /// Key-binding payload for this stub version.
    pub binding: StubBinding,
    /// Validated 38-byte binary representation, only constructible via [`Stub::new`]
    /// or [`Stub::from_bytes`].
    bytes: [u8; STUB_V1_LEN],
}

impl Stub {
    /// Construct a new identity stub, validating that `slot` is a PIV retired
    /// slot byte (`0x82..=0x95`).
    ///
    /// # Errors
    ///
    /// Returns [`TagError::InvalidStub`] if `slot` is not in `0x82..=0x95`.
    pub fn new(serial: NonZeroU32, slot: u8, binding: StubBinding) -> Result<Self, TagError> {
        if !is_retired_slot(slot) {
            return Err(TagError::InvalidStub(format!(
                "slot 0x{slot:02x} is not a PIV retired slot (0x82..=0x95)"
            )));
        }
        let mut bytes = [0u8; STUB_V1_LEN];
        bytes[0..4].copy_from_slice(&serial.get().to_le_bytes());
        bytes[4] = slot;
        match binding {
            StubBinding::Tag(tag) => {
                bytes[5] = STUB_VERSION_P256TAGV2;
                bytes[6..38].copy_from_slice(&tag);
            }
            StubBinding::TagPq(tag) => {
                bytes[5] = STUB_VERSION_MLKEM768P256TAGV2;
                bytes[6..38].copy_from_slice(&tag);
            }
        }
        Ok(Self {
            serial,
            slot,
            binding,
            bytes,
        })
    }

    /// Encode this stub into its 38-byte binary representation.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; STUB_V1_LEN] {
        self.bytes
    }

    /// Decode a binary stub payload, rejecting legacy 9-byte stubs, unknown
    /// versions, non-retired slots, zero serials, and truncated or trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TagError::InvalidStub`] if any structural or field check fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TagError> {
        if bytes.len() < 6 {
            return Err(TagError::InvalidStub(format!(
                "stub payload too short: expected {STUB_V1_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        if bytes.len() == 9 {
            return Err(TagError::InvalidStub(
                "legacy 9-byte stubs are not supported".into(),
            ));
        }

        let version = bytes[5];
        if version != STUB_VERSION_P256TAGV2 && version != STUB_VERSION_MLKEM768P256TAGV2 {
            return Err(TagError::InvalidStub(format!(
                "unsupported stub version {version}"
            )));
        }

        if bytes.len() != STUB_V1_LEN {
            return Err(TagError::InvalidStub(format!(
                "invalid stub length: expected {STUB_V1_LEN} bytes, got {}",
                bytes.len()
            )));
        }

        let serial_u32 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let serial = NonZeroU32::new(serial_u32)
            .ok_or_else(|| TagError::InvalidStub("stub serial must be non-zero".into()))?;

        let slot = bytes[4];
        if !is_retired_slot(slot) {
            return Err(TagError::InvalidStub(format!(
                "invalid PIV slot 0x{slot:02x}: expected retired slot 0x82..=0x95"
            )));
        }

        let mut tag = [0u8; 32];
        tag.copy_from_slice(&bytes[6..38]);
        let binding = match version {
            STUB_VERSION_P256TAGV2 => StubBinding::Tag(tag),
            STUB_VERSION_MLKEM768P256TAGV2 => StubBinding::TagPq(tag),
            _ => unreachable!("version validated above"),
        };
        Self::new(serial, slot, binding)
    }

    /// Encode this stub as an uppercase Bech32 age plugin identity string
    /// (`AGE-PLUGIN-SMITH-AGENT-1...`).
    #[must_use]
    pub fn to_bech32(self) -> String {
        let hrp = Hrp::parse_unchecked(IDENTITY_HRP);
        bech32::encode_upper::<Bech32>(hrp, &self.to_bytes()).unwrap_or_else(|_| String::new())
    }

    /// Parse a Bech32-encoded `AGE-PLUGIN-SMITH-AGENT-1...` identity stub
    /// (case-insensitive per Bech32).
    ///
    /// # Errors
    ///
    /// Returns [`TagError::InvalidStub`] if Bech32 decoding, HRP matching, or
    /// binary payload validation fails.
    pub fn from_bech32(s: &str) -> Result<Self, TagError> {
        let parsed = CheckedHrpstring::new::<Bech32>(s)
            .map_err(|err| TagError::InvalidStub(format!("invalid Bech32 encoding: {err}")))?;
        let expected_hrp = Hrp::parse_unchecked(IDENTITY_HRP);
        if parsed.hrp() != expected_hrp {
            return Err(TagError::InvalidStub(format!(
                "unexpected identity HRP '{}'",
                parsed.hrp()
            )));
        }
        let data: Vec<u8> = parsed.byte_iter().collect();
        Self::from_bytes(&data)
    }
}

impl fmt::Display for Stub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_bech32())
    }
}

impl FromStr for Stub {
    type Err = TagError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bech32(s)
    }
}

#[cfg(test)]
mod tests {
    use hpke::{Serializable, kem::Kem as _};

    use super::*;

    fn sample_serial() -> NonZeroU32 {
        NonZeroU32::new(0x1234_5678).expect("non-zero serial")
    }

    fn sample_tag() -> [u8; 32] {
        [0xAB; 32]
    }

    #[test]
    fn stub_v1_round_trip_binary_and_bech32() {
        let stub =
            Stub::new(sample_serial(), 0x82, StubBinding::Tag(sample_tag())).expect("valid stub");

        let bytes = stub.to_bytes();
        assert_eq!(bytes.len(), STUB_V1_LEN);
        assert_eq!(&bytes[0..4], &0x1234_5678_u32.to_le_bytes());
        assert_eq!(bytes[4], 0x82);
        assert_eq!(bytes[5], STUB_VERSION_P256TAGV2);
        assert_eq!(&bytes[6..38], &sample_tag());

        assert_eq!(Stub::from_bytes(&bytes).expect("decode bytes"), stub);

        let bech = stub.to_bech32();
        assert!(bech.starts_with("AGE-PLUGIN-SMITH-AGENT-1"));
        assert_eq!(bech, stub.to_string());
        assert_eq!(Stub::from_bech32(&bech).expect("decode upper"), stub);
        assert_eq!(
            Stub::from_bech32(&bech.to_ascii_lowercase()).expect("decode lower"),
            stub
        );
        assert_eq!(bech.parse::<Stub>().expect("from_str"), stub);
    }

    #[test]
    fn stub_rejects_non_retired_slots() {
        for slot in [0x00_u8, 0x81, 0x96, 0x9A, 0x9C, 0x9D, 0x9E, 0xFF] {
            assert!(matches!(
                Stub::new(sample_serial(), slot, StubBinding::Tag(sample_tag())),
                Err(TagError::InvalidStub(_))
            ));
        }
    }

    #[test]
    fn stub_rejects_legacy_truncated_trailing_zero_serial_bad_slot_and_unknown_version() {
        // Legacy 9-byte stub
        let legacy = [0x78, 0x56, 0x34, 0x12, 0x82, 0x01, 0xAA, 0xBB, 0xCC];
        assert!(matches!(
            Stub::from_bytes(&legacy),
            Err(TagError::InvalidStub(_))
        ));

        // Truncated payloads
        assert!(matches!(
            Stub::from_bytes(&[]),
            Err(TagError::InvalidStub(_))
        ));
        assert!(matches!(
            Stub::from_bytes(&[1, 2, 3, 4, 0x82]),
            Err(TagError::InvalidStub(_))
        ));

        let valid = Stub::new(sample_serial(), 0x86, StubBinding::Tag(sample_tag()))
            .unwrap()
            .to_bytes();

        // 37 bytes (truncated)
        assert!(matches!(
            Stub::from_bytes(&valid[..37]),
            Err(TagError::InvalidStub(_))
        ));

        // 39 bytes (trailing byte)
        let mut extra = valid.to_vec();
        extra.push(0x00);
        assert!(matches!(
            Stub::from_bytes(&extra),
            Err(TagError::InvalidStub(_))
        ));

        // Unknown versions (0, 3, 99)
        for ver in [0_u8, 3, 99] {
            let mut bad_ver = valid;
            bad_ver[5] = ver;
            assert!(matches!(
                Stub::from_bytes(&bad_ver),
                Err(TagError::InvalidStub(_))
            ));
        }

        // Zero serial
        let mut zero_serial = valid;
        zero_serial[0..4].copy_from_slice(&0_u32.to_le_bytes());
        assert!(matches!(
            Stub::from_bytes(&zero_serial),
            Err(TagError::InvalidStub(_))
        ));

        // Non-retired slot bytes
        for bad_slot in [0x81_u8, 0x96, 0x9A, 0x9C, 0x9D, 0x9E] {
            let mut bad = valid;
            bad[4] = bad_slot;
            assert!(matches!(
                Stub::from_bytes(&bad),
                Err(TagError::InvalidStub(_))
            ));
        }
    }

    #[test]
    fn stub_rejects_wrong_hrp_and_bad_bech32() {
        let wrong_hrp = bech32::encode_upper::<Bech32>(
            Hrp::parse_unchecked("age-plugin-other-"),
            &[0x01; STUB_V1_LEN],
        )
        .unwrap();
        assert!(matches!(
            Stub::from_bech32(&wrong_hrp),
            Err(TagError::InvalidStub(_))
        ));

        // Mixed-case Bech32 is invalid
        let valid = Stub::new(sample_serial(), 0x82, StubBinding::Tag(sample_tag()))
            .unwrap()
            .to_bech32();
        let idx = valid
            .rfind(|c: char| c.is_ascii_alphabetic())
            .expect("bech32 string has alphabetic chars");
        let flipped = valid[idx..=idx].to_ascii_lowercase();
        let mixed = format!("{}{}{}", &valid[..idx], flipped, &valid[idx + 1..]);
        assert!(matches!(
            Stub::from_bech32(&mixed),
            Err(TagError::InvalidStub(_))
        ));
    }

    #[test]
    fn stub_v2_tagpq_round_trip_and_cross_scheme_mismatch() {
        let stub = Stub::new(sample_serial(), 0x84, StubBinding::TagPq(sample_tag()))
            .expect("construct v2 stub");
        let bytes = stub.to_bytes();
        assert_eq!(bytes.len(), STUB_V1_LEN);
        assert_eq!(bytes[5], STUB_VERSION_MLKEM768P256TAGV2);
        assert_eq!(&bytes[6..38], &sample_tag());
        assert_eq!(Stub::from_bytes(&bytes).expect("decode v2 bytes"), stub);

        let bech = stub.to_bech32();
        assert_eq!(Stub::from_bech32(&bech).expect("decode v2 bech32"), stub);

        // Cross-scheme recipient/stanza matching must return false.
        let pq_recipient = TaggedRecipient::from_plugin_bytes(
            "tagpq",
            hpke::kem::MlKem768P256::derive_keypair(&[5u8; 32])
                .1
                .to_bytes()
                .as_slice(),
        )
        .expect("valid pq recipient");
        let pq_binding = StubBinding::for_recipient(&pq_recipient);
        assert!(matches!(pq_binding, StubBinding::TagPq(_)));
        assert!(pq_binding.matches_recipient(&pq_recipient));

        let p256_sk = p256::SecretKey::from_bytes(&[7u8; 32].into()).unwrap();
        let p256_recipient = TaggedRecipient::from_p256_public_key(p256_sk.public_key());
        assert!(!pq_binding.matches_recipient(&p256_recipient));
    }
}
