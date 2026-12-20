use std::{fmt, str::FromStr};

use age_core::{
    format::{FILE_KEY_BYTES, FileKey, Stanza},
    primitives::{bech32_decode, bech32_encode_to_fmt, hpke_open, hpke_seal},
    secrecy::ExposeSecret,
};
use bech32::Hrp;
use hpke::{
    Deserializable, Serializable,
    kem::{Kem as KemTrait, MlKem768P256},
};
use ml_kem::{EncapsulationKey768, KeyExport};
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use rand::CryptoRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::TagError;

use super::{BODY_LEN, TAG_LEN, compute_hkdf_tag, encode_two_arg_stanza, parse_two_arg_stanza};

/// Plugin recipient name (HRP suffix after `age1`) for `age1tagpq1...`.
pub const PLUGIN_RECIPIENT_NAME: &str = "tagpq";

/// Bech32 human-readable part (HRP) for C2SP `mlkem768p256tagv2` recipients (`age1tagpq1...`).
const RECIPIENT_HRP: &str = "age1tagpq";

/// Stanza tag for C2SP `mlkem768p256tagv2`.
pub const STANZA_TAG: &str = "mlkem768p256tagv2";

/// HPKE `info` domain-separation string and HKDF-Extract salt for `mlkem768p256tagv2`.
const HPKE_INFO: &[u8] = b"age-encryption.org/mlkem768p256tagv2";

/// Byte length of a FIPS 203 ML-KEM-768 encapsulation key (`ek_pq`).
pub const EK_PQ_LEN: usize = 1184;

/// Byte length of an uncompressed SEC-1 P-256 public key (`ek_t` / `ct_t`).
const P256_UNCOMPRESSED_LEN: usize = 65;

/// Total byte length of an `age1tagpq1...` recipient payload (`ek_pq || ek_t`).
pub const RECIPIENT_LEN: usize = EK_PQ_LEN + P256_UNCOMPRESSED_LEN;

/// Byte length of a FIPS 203 ML-KEM-768 ciphertext (`ct_pq`).
pub const CT_PQ_LEN: usize = 1088;

/// Byte length of a hybrid `mlkem768p256tagv2` encapsulated key (`ct_pq || ct_t`).
const ENC_LEN: usize = CT_PQ_LEN + P256_UNCOMPRESSED_LEN;

/// C2SP `mlkem768p256tagv2` recipient (`age1tagpq1...`) backed by `ek_pq (1184B) || ek_t (65B)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pk_recip: <MlKem768P256 as KemTrait>::PublicKey,
}

impl Recipient {
    /// Construct a [`Recipient`] from validated ML-KEM-768 and P-256 public keys.
    ///
    /// # Panics
    ///
    /// Panics only if validated [`EncapsulationKey768`] and [`p256::PublicKey`]
    /// fail to re-parse as an `MlKem768P256` public key, which is infallible.
    #[must_use]
    pub fn from_keys(ek_pq: &EncapsulationKey768, public_key: &p256::PublicKey) -> Self {
        let mut combined = [0u8; RECIPIENT_LEN];
        combined[..EK_PQ_LEN].copy_from_slice(&ek_pq.to_bytes());
        combined[EK_PQ_LEN..].copy_from_slice(public_key.to_sec1_point(false).as_bytes());
        Self::from_bytes(&combined)
            .expect("validated ML-KEM-768 and P-256 public keys form a valid MlKem768P256 key")
    }

    /// Parse a 1249-byte `ek_pq (1184B) || uncompressed_p256 (65B)` payload into a [`Recipient`].
    ///
    /// Rejects wrong lengths, non-canonical ML-KEM-768 encapsulation keys (coefficients >= 3329),
    /// compressed P-256 points, and off-curve P-256 points.
    ///
    /// # Errors
    ///
    /// Returns [`TagError::InvalidRecipient`] if `bytes` is not a valid `MlKem768P256` public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TagError> {
        if bytes.len() != RECIPIENT_LEN {
            return Err(TagError::InvalidRecipient(format!(
                "expected {RECIPIENT_LEN}-byte mlkem768p256 recipient, got {} bytes",
                bytes.len()
            )));
        }

        let pk_recip = <MlKem768P256 as KemTrait>::PublicKey::from_bytes(bytes).map_err(|_| {
            TagError::InvalidRecipient(
                "invalid ML-KEM-768 encapsulation key or P-256 public key".into(),
            )
        })?;

        Ok(Self { pk_recip })
    }

    /// Returns the 1249-byte `ek_pq (1184B) || uncompressed_p256 (65B)` encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.pk_recip.to_bytes().to_vec()
    }

    /// Returns the cached HPKE public key for this recipient.
    #[must_use]
    pub const fn hpke_public_key(&self) -> &<MlKem768P256 as KemTrait>::PublicKey {
        &self.pk_recip
    }

    /// Returns `SHA-256(ek_pq || uncompressed_p256)`.
    #[must_use]
    pub fn pk_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.pk_recip.to_bytes().as_slice()).into()
    }

    /// Compute the 4-byte `mlkem768p256tagv2` tag for an encapsulated key `enc_1153b`.
    #[must_use]
    fn compute_tag(&self, enc_1153b: &[u8; ENC_LEN]) -> [u8; TAG_LEN] {
        compute_mlkem768p256tagv2_tag(&self.pk_sha256(), enc_1153b)
    }

    /// Wrap an age [`FileKey`] for this recipient as an `mlkem768p256tagv2` [`RecipientLine`].
    ///
    /// # Panics
    ///
    /// Panics only if HPKE `ChaCha20Poly1305` encryption of a 16-byte [`FileKey`]
    /// does not produce a 32-byte ciphertext, which is infallible.
    #[must_use]
    pub fn wrap_file_key(&self, file_key: &FileKey, rng: &mut impl CryptoRng) -> RecipientLine {
        let (enc, ct) =
            hpke_seal::<MlKem768P256, _>(&self.pk_recip, HPKE_INFO, file_key.expose_secret(), rng);
        let body: [u8; BODY_LEN] = ct
            .try_into()
            .expect("HPKE ChaCha20Poly1305 ciphertext of 16-byte FileKey is 32 bytes");
        let tag = self.compute_tag(&enc.to_bytes().into());

        RecipientLine { tag, enc, body }
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bech32_encode_to_fmt(
            f,
            Hrp::parse_unchecked(RECIPIENT_HRP),
            self.pk_recip.to_bytes().as_slice(),
        )
    }
}

impl FromStr for Recipient {
    type Err = TagError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let expected_hrp = Hrp::parse_unchecked(RECIPIENT_HRP);
        bech32_decode(
            s,
            |err| TagError::InvalidRecipient(format!("invalid Bech32: {err}")),
            |hrp| {
                if hrp == expected_hrp {
                    Ok(())
                } else {
                    Err(TagError::InvalidRecipient(format!(
                        "unexpected recipient HRP '{hrp}'"
                    )))
                }
            },
            |_hrp, bytes| {
                let data: Vec<u8> = bytes.collect();
                Self::from_bytes(&data)
            },
        )
    }
}

/// A validated `mlkem768p256tagv2` recipient stanza used for both wrapping and unwrapping.
#[derive(Clone)]
pub struct RecipientLine {
    tag: [u8; TAG_LEN],
    enc: <MlKem768P256 as KemTrait>::EncappedKey,
    body: [u8; BODY_LEN],
}

impl From<RecipientLine> for Stanza {
    fn from(line: RecipientLine) -> Self {
        encode_two_arg_stanza(
            STANZA_TAG,
            line.tag,
            line.enc.to_bytes().as_slice(),
            line.body,
        )
    }
}

impl RecipientLine {
    /// Parse and structurally validate a [`Stanza`] as `mlkem768p256tagv2`.
    ///
    /// Enforces `tag == "mlkem768p256tagv2"`, `args.len() == 2`, canonical
    /// unpadded base64 for both arguments (4 bytes and 1153 bytes), valid
    /// uncompressed on-curve P-256 point in `ct_t`, and `body.len() == 32` before
    /// any hardware or HPKE operations are attempted.
    ///
    /// # Errors
    ///
    /// Returns [`TagError::InvalidStanza`] if any structural or encoding check fails.
    pub fn from_stanza(stanza: &Stanza) -> Result<Self, TagError> {
        let parsed = parse_two_arg_stanza::<ENC_LEN>(stanza, STANZA_TAG)?;

        let ct_t = p256::Sec1Point::from_bytes(&parsed.enc[CT_PQ_LEN..])
            .map_err(|err| TagError::InvalidStanza(format!("invalid P-256 enc point: {err}")))?;
        if ct_t.is_compressed() {
            return Err(TagError::InvalidStanza(
                "expected uncompressed P-256 enc point".into(),
            ));
        }
        if bool::from(p256::PublicKey::from_sec1_point(&ct_t).is_none()) {
            return Err(TagError::InvalidStanza(
                "P-256 enc point is not on curve".into(),
            ));
        }

        let enc = <MlKem768P256 as KemTrait>::EncappedKey::from_bytes(&parsed.enc)
            .map_err(|err| TagError::InvalidStanza(format!("invalid mlkem768p256 enc: {err}")))?;

        Ok(Self {
            tag: parsed.tag,
            enc,
            body: parsed.body,
        })
    }

    /// Returns the validated HPKE encapsulated key (`enc`) for this stanza.
    #[must_use]
    pub const fn enc(&self) -> &<MlKem768P256 as KemTrait>::EncappedKey {
        &self.enc
    }

    /// Constant-time check whether this stanza's 4-byte tag matches `pk_sha256`.
    #[must_use]
    pub fn matches_pk_sha256(&self, pk_sha256: &[u8; 32]) -> bool {
        let expected = compute_mlkem768p256tagv2_tag(pk_sha256, &self.enc.to_bytes().into());
        bool::from(expected.ct_eq(&self.tag))
    }

    /// Constant-time check whether this stanza's 4-byte tag matches `recipient`.
    #[must_use]
    fn matches_recipient(&self, recipient: &Recipient) -> bool {
        self.matches_pk_sha256(&recipient.pk_sha256())
    }

    /// Unwrap this `mlkem768p256tagv2` stanza using an HPKE `Kem` private key `sk_recip`.
    ///
    /// Enforces constant-time tag matching against `recipient` before attempting HPKE decapsulation.
    ///
    /// # Errors
    ///
    /// Returns [`TagError::TagMismatch`] if the 4-byte tag does not match `recipient`,
    /// or [`TagError::Crypto`] if HPKE decryption fails.
    pub fn unwrap_file_key<K>(
        &self,
        recipient: &Recipient,
        sk_recip: &K::PrivateKey,
    ) -> Result<FileKey, TagError>
    where
        K: KemTrait<EncappedKey = <MlKem768P256 as KemTrait>::EncappedKey>,
    {
        if !self.matches_recipient(recipient) {
            return Err(TagError::TagMismatch);
        }

        let plaintext = hpke_open::<K>(&self.enc, sk_recip, HPKE_INFO, &self.body)
            .map_err(|err| TagError::Crypto(format!("HPKE open failed: {err}")))?;

        if plaintext.expose_secret().len() != FILE_KEY_BYTES {
            return Err(TagError::Crypto(format!(
                "unexpected unwrapped file key length: {} bytes",
                plaintext.expose_secret().len()
            )));
        }

        Ok(FileKey::init_with_mut(|fk| {
            fk.copy_from_slice(plaintext.expose_secret());
        }))
    }
}

/// Compute the 4-byte `mlkem768p256tagv2` tag:
/// `HKDF-Extract-SHA256(salt = b"age-encryption.org/mlkem768p256tagv2", ikm = enc_1153B || pk_sha256_32B)[..4]`.
#[must_use]
fn compute_mlkem768p256tagv2_tag(pk_sha256: &[u8; 32], enc_1153b: &[u8; ENC_LEN]) -> [u8; TAG_LEN] {
    compute_hkdf_tag(HPKE_INFO, &[enc_1153b, pk_sha256])
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    use hpke::{
        OpModeR, OpModeS, aead::ChaCha20Poly1305, kdf::HkdfSha256, single_shot_open,
        single_shot_seal_with_rng,
    };

    use super::*;

    fn test_keypair(
        seed: u8,
    ) -> (
        <MlKem768P256 as KemTrait>::PrivateKey,
        <MlKem768P256 as KemTrait>::PublicKey,
        Recipient,
    ) {
        let ikm = [seed; 32];
        let (sk, pk) = MlKem768P256::derive_keypair(&ikm);
        let recipient = Recipient::from_bytes(pk.to_bytes().as_slice()).expect("valid recipient");
        (sk, pk, recipient)
    }

    fn test_file_key() -> FileKey {
        FileKey::init_with_mut(|fk| {
            fk.copy_from_slice(&[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
                0xEE, 0xFF,
            ]);
        })
    }

    fn clone_stanza(stanza: &Stanza) -> Stanza {
        Stanza {
            tag: stanza.tag.clone(),
            args: stanza.args.clone(),
            body: stanza.body.clone(),
        }
    }

    #[test]
    fn recipient_bech32_round_trip_and_prefix() {
        let (_sk, pk, recipient) = test_keypair(1);
        let encoded = recipient.to_string();
        assert!(
            encoded.starts_with("age1tagpq1"),
            "unexpected recipient prefix: {encoded}"
        );

        let decoded: Recipient = encoded.parse().expect("parse valid age1tagpq1 recipient");
        assert_eq!(decoded, recipient);
        assert_eq!(decoded.hpke_public_key(), &pk);
    }

    #[test]
    fn recipient_rejects_non_canonical_mlkem_key_and_bad_p256_point() {
        let (_sk, pk, _recipient) = test_keypair(2);
        let valid_bytes = pk.to_bytes();

        // Non-canonical ML-KEM-768 key: set first two bytes to 0xFF, 0x0F -> 12-bit coeff 0xFFF = 4095 >= 3329.
        let mut non_canonical = valid_bytes.to_vec();
        non_canonical[0] = 0xFF;
        non_canonical[1] = 0xFF;
        assert!(matches!(
            Recipient::from_bytes(&non_canonical),
            Err(TagError::InvalidRecipient(_))
        ));

        // Wrong lengths
        assert!(matches!(
            Recipient::from_bytes(&valid_bytes[..1248]),
            Err(TagError::InvalidRecipient(_))
        ));
        let mut too_long = valid_bytes.to_vec();
        too_long.push(0);
        assert!(matches!(
            Recipient::from_bytes(&too_long),
            Err(TagError::InvalidRecipient(_))
        ));

        // Off-curve P-256 tail
        let mut off_curve = valid_bytes.to_vec();
        off_curve[EK_PQ_LEN..].fill(0x04);
        assert!(matches!(
            Recipient::from_bytes(&off_curve),
            Err(TagError::InvalidRecipient(_))
        ));

        // Compressed P-256 tail (wrong tag byte 0x02)
        let mut compressed = valid_bytes.to_vec();
        compressed[EK_PQ_LEN] = 0x02;
        assert!(matches!(
            Recipient::from_bytes(&compressed),
            Err(TagError::InvalidRecipient(_))
        ));
    }

    #[test]
    fn wrap_and_unwrap_round_trip_and_hpke_interop() {
        let (sk, pk, recipient) = test_keypair(7);
        let file_key = test_file_key();
        let mut rng = rand::rng();

        let line = recipient.wrap_file_key(&file_key, &mut rng);
        let stanza: Stanza = line.clone().into();
        assert_eq!(stanza.tag, STANZA_TAG);
        assert_eq!(stanza.args.len(), 2);
        assert_eq!(stanza.body.len(), BODY_LEN);

        let parsed = RecipientLine::from_stanza(&stanza).expect("parse wrapped stanza");
        let unwrapped = parsed
            .unwrap_file_key::<MlKem768P256>(&recipient, &sk)
            .expect("unwrap file key");
        assert_eq!(unwrapped.expose_secret(), file_key.expose_secret());

        // Interop check: unwrap using raw hpke::single_shot_open directly
        let enc_bytes = STANDARD_NO_PAD
            .decode(&stanza.args[1])
            .expect("valid base64 enc");
        let enc = <MlKem768P256 as KemTrait>::EncappedKey::from_bytes(&enc_bytes)
            .expect("valid encapped key");
        let pt = single_shot_open::<ChaCha20Poly1305, HkdfSha256, MlKem768P256>(
            &OpModeR::Base,
            &sk,
            &enc,
            HPKE_INFO,
            &stanza.body,
            &[],
        )
        .expect("raw hpke open");
        assert_eq!(pt.as_slice(), file_key.expose_secret());

        // Reverse interop: wrap using raw hpke::single_shot_seal_with_rng, unwrap via RecipientLine
        let (enc2, ct2) = single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, MlKem768P256>(
            &OpModeS::Base,
            &pk,
            HPKE_INFO,
            file_key.expose_secret(),
            &[],
            &mut rng,
        )
        .expect("raw hpke seal");
        let sealed_enc_bytes: [u8; ENC_LEN] = enc2.to_bytes().into();
        let tag2 = compute_mlkem768p256tagv2_tag(&recipient.pk_sha256(), &sealed_enc_bytes);
        let stanza2 = Stanza {
            tag: STANZA_TAG.into(),
            args: vec![
                STANDARD_NO_PAD.encode(tag2),
                STANDARD_NO_PAD.encode(sealed_enc_bytes),
            ],
            body: ct2,
        };
        let line2 = RecipientLine::from_stanza(&stanza2).expect("parse standard hpke stanza");
        let unwrapped2 = line2
            .unwrap_file_key::<MlKem768P256>(&recipient, &sk)
            .expect("unwrap standard hpke seal");
        assert_eq!(unwrapped2.expose_secret(), file_key.expose_secret());
    }

    #[test]
    fn tag_mismatch_returns_error() {
        let (sk, _pk, recipient) = test_keypair(9);
        let (_other_sk, _other_pk, other_recipient) = test_keypair(10);

        let file_key = test_file_key();
        let mut rng = rand::rng();
        let line = other_recipient.wrap_file_key(&file_key, &mut rng);

        let err = line
            .unwrap_file_key::<MlKem768P256>(&recipient, &sk)
            .err()
            .expect("must fail with tag mismatch");
        assert!(matches!(err, TagError::TagMismatch));
    }

    #[test]
    fn stanza_validation_rejects_malformed_inputs() {
        let (_sk, _pk, recipient) = test_keypair(11);
        let file_key = test_file_key();
        let mut rng = rand::rng();
        let valid: Stanza = recipient.wrap_file_key(&file_key, &mut rng).into();

        // Wrong stanza tag
        let mut wrong_tag = clone_stanza(&valid);
        wrong_tag.tag = "p256tagv2".into();
        assert!(matches!(
            RecipientLine::from_stanza(&wrong_tag),
            Err(TagError::InvalidStanza(_))
        ));

        // Wrong arg counts (0, 1, 3)
        for args in [vec![], vec![valid.args[0].clone()], {
            let mut v = valid.args.clone();
            v.push("extra".into());
            v
        }] {
            let mut s = clone_stanza(&valid);
            s.args = args;
            assert!(matches!(
                RecipientLine::from_stanza(&s),
                Err(TagError::InvalidStanza(_))
            ));
        }

        // Body length != 32 (31 and 33)
        let mut short_body = clone_stanza(&valid);
        short_body.body.pop();
        assert!(matches!(
            RecipientLine::from_stanza(&short_body),
            Err(TagError::InvalidStanza(_))
        ));

        let mut long_body = clone_stanza(&valid);
        long_body.body.push(0);
        assert!(matches!(
            RecipientLine::from_stanza(&long_body),
            Err(TagError::InvalidStanza(_))
        ));

        // Padded base64 in args[0]
        let mut padded_tag = clone_stanza(&valid);
        padded_tag.args[0].push_str("==");
        assert!(matches!(
            RecipientLine::from_stanza(&padded_tag),
            Err(TagError::InvalidStanza(_))
        ));

        // Non-canonical trailing bits in base64
        let mut non_canonical = clone_stanza(&valid);
        non_canonical.args[0] = "AAAAAB".into();
        assert!(matches!(
            RecipientLine::from_stanza(&non_canonical),
            Err(TagError::InvalidStanza(_))
        ));

        // Wrong tag length (3 bytes / 5 bytes)
        let mut short_tag_arg = clone_stanza(&valid);
        short_tag_arg.args[0] = STANDARD_NO_PAD.encode([1u8; 3]);
        assert!(matches!(
            RecipientLine::from_stanza(&short_tag_arg),
            Err(TagError::InvalidStanza(_))
        ));
        let mut long_tag_arg = clone_stanza(&valid);
        long_tag_arg.args[0] = STANDARD_NO_PAD.encode([1u8; 5]);
        assert!(matches!(
            RecipientLine::from_stanza(&long_tag_arg),
            Err(TagError::InvalidStanza(_))
        ));

        // Wrong enc length (1152B, 1154B)
        let mut enc_1152 = clone_stanza(&valid);
        enc_1152.args[1] = STANDARD_NO_PAD.encode([0x04; ENC_LEN - 1]);
        assert!(matches!(
            RecipientLine::from_stanza(&enc_1152),
            Err(TagError::InvalidStanza(_))
        ));

        let mut enc_1154 = clone_stanza(&valid);
        enc_1154.args[1] = STANDARD_NO_PAD.encode([0x04; ENC_LEN + 1]);
        assert!(matches!(
            RecipientLine::from_stanza(&enc_1154),
            Err(TagError::InvalidStanza(_))
        ));

        // Invalid 65-byte P-256 point in ct_t (not on curve)
        let mut off_curve = valid;
        let mut enc_bad_pt = [0u8; ENC_LEN];
        enc_bad_pt[CT_PQ_LEN..].fill(0x04);
        off_curve.args[1] = STANDARD_NO_PAD.encode(enc_bad_pt);
        assert!(matches!(
            RecipientLine::from_stanza(&off_curve),
            Err(TagError::InvalidStanza(_))
        ));
    }
}
