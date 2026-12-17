use std::{fmt, str::FromStr};

use age_core::{
    format::{FILE_KEY_BYTES, FileKey, Stanza},
    primitives::{bech32_encode_to_fmt, hpke_open, hpke_seal},
    secrecy::ExposeSecret,
};
use bech32::{Bech32, Hrp, primitives::decode::CheckedHrpstring};
use hpke::{
    Deserializable, Serializable,
    kem::{DhP256HkdfSha256, Kem as KemTrait},
};
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use rand::CryptoRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::TagError;

use super::{BODY_LEN, TAG_LEN, compute_hkdf_tag, encode_two_arg_stanza, parse_two_arg_stanza};

/// Plugin recipient name (HRP suffix after `age1`) for `age1tag1...`.
pub const PLUGIN_RECIPIENT_NAME: &str = "tag";

/// Bech32 human-readable part (HRP) for C2SP `p256tagv2` recipients (`age1tag1...`).
const RECIPIENT_HRP: &str = "age1tag";

/// Stanza tag for C2SP `p256tagv2`.
pub const STANZA_TAG: &str = "p256tagv2";

/// HPKE `info` domain-separation string and HKDF-Extract salt for `p256tagv2`.
const HPKE_INFO: &[u8] = b"age-encryption.org/p256tagv2";

/// Byte length of an uncompressed SEC-1 P-256 ephemeral public key (`enc`).
const ENC_LEN: usize = 65;

/// C2SP `p256tagv2` recipient (`age1tag1...`) backed by a compressed 33-byte P-256 public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    compressed: p256::Sec1Point,
    pk_recip: <DhP256HkdfSha256 as KemTrait>::PublicKey,
}

impl Recipient {
    /// Construct a [`Recipient`] from a validated [`p256::PublicKey`].
    ///
    /// # Panics
    ///
    /// Panics only if a validated [`p256::PublicKey`] fails to re-parse as an
    /// HPKE P-256 public key, which is infallible.
    #[must_use]
    pub fn from_public_key(public_key: p256::PublicKey) -> Self {
        let compressed = public_key.to_sec1_point(true);
        let pk_recip = <DhP256HkdfSha256 as KemTrait>::PublicKey::from_bytes(
            public_key.to_sec1_point(false).as_bytes(),
        )
        .expect("validated p256::PublicKey is a valid HPKE P-256 public key");
        Self {
            compressed,
            pk_recip,
        }
    }

    /// Parse a compressed SEC-1 P-256 public key into a [`Recipient`].
    ///
    /// # Errors
    ///
    /// Returns [`TagError::InvalidRecipient`] if `bytes` is not a valid
    /// compressed P-256 curve point.
    ///
    /// # Panics
    ///
    /// Panics only if a validated [`p256::PublicKey`] fails to re-parse as an
    /// HPKE P-256 public key, which is infallible.
    pub fn from_compressed_bytes(bytes: &[u8]) -> Result<Self, TagError> {
        let compressed = p256::Sec1Point::from_bytes(bytes)
            .map_err(|err| TagError::InvalidRecipient(format!("invalid SEC-1 point: {err}")))?;

        if !compressed.is_compressed() {
            return Err(TagError::InvalidRecipient(
                "expected compressed P-256 point".into(),
            ));
        }

        let public_key = p256::PublicKey::from_sec1_point(&compressed)
            .ok_or_else(|| TagError::InvalidRecipient("point is not on P-256 curve".into()))?;

        let pk_recip = <DhP256HkdfSha256 as KemTrait>::PublicKey::from_bytes(
            public_key.to_sec1_point(false).as_bytes(),
        )
        .expect("validated p256::PublicKey is a valid HPKE P-256 public key");

        Ok(Self {
            compressed,
            pk_recip,
        })
    }

    /// Returns the compressed SEC-1 encoding of the public key (33 bytes).
    #[must_use]
    pub fn compressed_bytes(&self) -> &[u8] {
        self.compressed.as_bytes()
    }

    /// Returns the cached HPKE public key for this recipient.
    #[must_use]
    pub const fn hpke_public_key(&self) -> &<DhP256HkdfSha256 as KemTrait>::PublicKey {
        &self.pk_recip
    }

    /// Returns `SHA-256(compressed_bytes)`.
    #[must_use]
    pub fn pk_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.compressed.as_bytes()).into()
    }

    /// Compute the 4-byte `p256tagv2` tag for an encapsulated key `enc_65b`.
    #[must_use]
    fn compute_tag(&self, enc_65b: &[u8; ENC_LEN]) -> [u8; TAG_LEN] {
        compute_p256tagv2_tag(&self.pk_sha256(), enc_65b)
    }

    /// Wrap an age [`FileKey`] for this recipient as a `p256tagv2` [`RecipientLine`].
    ///
    /// # Panics
    ///
    /// Panics only if HPKE `ChaCha20Poly1305` encryption of a 16-byte [`FileKey`]
    /// does not produce a 32-byte ciphertext, which is infallible.
    #[must_use]
    pub fn wrap_file_key(&self, file_key: &FileKey, rng: &mut impl CryptoRng) -> RecipientLine {
        let (enc, ct) = hpke_seal::<DhP256HkdfSha256, _>(
            &self.pk_recip,
            HPKE_INFO,
            file_key.expose_secret(),
            rng,
        );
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
            self.compressed.as_bytes(),
        )
    }
}

impl FromStr for Recipient {
    type Err = TagError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parsed = CheckedHrpstring::new::<Bech32>(s)
            .map_err(|err| TagError::InvalidRecipient(format!("invalid Bech32: {err}")))?;
        let expected_hrp = Hrp::parse_unchecked(RECIPIENT_HRP);
        if parsed.hrp() != expected_hrp {
            return Err(TagError::InvalidRecipient(format!(
                "unexpected recipient HRP '{}'",
                parsed.hrp()
            )));
        }
        let data: Vec<u8> = parsed.byte_iter().collect();
        Self::from_compressed_bytes(&data)
    }
}

/// A validated `p256tagv2` recipient stanza used for both wrapping and unwrapping.
#[derive(Clone)]
pub struct RecipientLine {
    tag: [u8; TAG_LEN],
    enc: <DhP256HkdfSha256 as KemTrait>::EncappedKey,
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
    /// Parse and structurally validate a [`Stanza`] as `p256tagv2`.
    ///
    /// Enforces `tag == "p256tagv2"`, `args.len() == 2`, canonical unpadded
    /// base64 for both arguments (4 bytes and 65 bytes), valid uncompressed
    /// P-256 point in `args[1]`, and `body.len() == 32` before any hardware or
    /// HPKE operations are attempted.
    ///
    /// # Errors
    ///
    /// Returns [`TagError::InvalidStanza`] if any structural or encoding check fails.
    pub fn from_stanza(stanza: &Stanza) -> Result<Self, TagError> {
        let parsed = parse_two_arg_stanza::<ENC_LEN>(stanza, STANZA_TAG)?;
        let enc = <DhP256HkdfSha256 as KemTrait>::EncappedKey::from_bytes(&parsed.enc)
            .map_err(|err| TagError::InvalidStanza(format!("invalid P-256 enc point: {err}")))?;

        Ok(Self {
            tag: parsed.tag,
            enc,
            body: parsed.body,
        })
    }

    /// Returns the validated HPKE encapsulated key (`enc`) for this stanza.
    #[must_use]
    pub const fn enc(&self) -> &<DhP256HkdfSha256 as KemTrait>::EncappedKey {
        &self.enc
    }

    /// Constant-time check whether this stanza's 4-byte tag matches `pk_sha256`.
    #[must_use]
    pub fn matches_pk_sha256(&self, pk_sha256: &[u8; 32]) -> bool {
        let expected = compute_p256tagv2_tag(pk_sha256, &self.enc.to_bytes().into());
        bool::from(expected.ct_eq(&self.tag))
    }

    /// Constant-time check whether this stanza's 4-byte tag matches `recipient`.
    #[must_use]
    fn matches_recipient(&self, recipient: &Recipient) -> bool {
        self.matches_pk_sha256(&recipient.pk_sha256())
    }

    /// Unwrap this `p256tagv2` stanza using an HPKE `Kem` private key `sk_recip`.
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
        K: KemTrait<EncappedKey = <DhP256HkdfSha256 as KemTrait>::EncappedKey>,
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

/// Compute the 4-byte `p256tagv2` tag:
/// `HKDF-Extract-SHA256(salt = b"age-encryption.org/p256tagv2", ikm = enc_65B || pk_sha256_32B)[..4]`.
#[must_use]
fn compute_p256tagv2_tag(pk_sha256: &[u8; 32], enc_65b: &[u8; ENC_LEN]) -> [u8; TAG_LEN] {
    compute_hkdf_tag(HPKE_INFO, &[enc_65b, pk_sha256])
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    use hpke::{
        OpModeR, OpModeS, aead::ChaCha20Poly1305, kdf::HkdfSha256, single_shot_open,
        single_shot_seal_with_rng,
    };
    use p256::SecretKey;
    use rand::RngExt;

    use super::*;

    fn clone_stanza(s: &Stanza) -> Stanza {
        Stanza {
            tag: s.tag.clone(),
            args: s.args.clone(),
            body: s.body.clone(),
        }
    }

    fn hpke_sk(sk: &SecretKey) -> <DhP256HkdfSha256 as KemTrait>::PrivateKey {
        <DhP256HkdfSha256 as KemTrait>::PrivateKey::from_bytes(&sk.to_bytes()).unwrap()
    }

    fn test_keypair(seed_byte: u8) -> (SecretKey, Recipient) {
        let mut raw = [0u8; 32];
        raw[31] = seed_byte;
        let sk = SecretKey::from_slice(&raw).expect("non-zero scalar");
        let recipient = Recipient::from_public_key(sk.public_key());
        (sk, recipient)
    }

    fn test_file_key() -> FileKey {
        let mut rng = rand::rng();
        FileKey::init_with_mut(|fk| rng.fill(fk))
    }

    #[test]
    fn recipient_bech32_round_trip_and_prefix() {
        let (_sk, recipient) = test_keypair(7);
        let encoded = recipient.to_string();
        assert!(
            encoded.starts_with("age1tag1"),
            "expected age1tag1... prefix, got {encoded}"
        );
        assert_eq!(encoded, encoded.to_ascii_lowercase());

        let decoded: Recipient = encoded.parse().expect("valid age1tag1 recipient");
        assert_eq!(decoded, recipient);
        assert_eq!(decoded.compressed_bytes(), recipient.compressed_bytes());
        assert_eq!(decoded.pk_sha256(), recipient.pk_sha256());

        // Reject wrong HRP
        let wrong =
            bech32::encode::<Bech32>(Hrp::parse_unchecked("age"), recipient.compressed_bytes())
                .unwrap();
        assert!(matches!(
            wrong.parse::<Recipient>(),
            Err(TagError::InvalidRecipient(_))
        ));

        // Reject wrong payload length
        let short =
            bech32::encode::<Bech32>(Hrp::parse_unchecked(RECIPIENT_HRP), &[0x02; 32]).unwrap();
        assert!(matches!(
            short.parse::<Recipient>(),
            Err(TagError::InvalidRecipient(_))
        ));
    }

    #[test]
    fn wrap_and_unwrap_round_trip_and_hpke_interop() {
        let (sk, recipient) = test_keypair(42);
        let hpke_sk = hpke_sk(&sk);

        let file_key = test_file_key();
        let mut rng = rand::rng();
        let line = recipient.wrap_file_key(&file_key, &mut rng);
        let stanza: Stanza = line.clone().into();

        assert_eq!(stanza.tag, STANZA_TAG);
        assert_eq!(stanza.args.len(), 2);
        assert_eq!(stanza.body.len(), BODY_LEN);

        // 1. Round-trip through Stanza and unwrap via RecipientLine::unwrap_file_key
        let parsed = RecipientLine::from_stanza(&stanza).expect("parse");
        assert_eq!(parsed.tag, line.tag);
        assert_eq!(parsed.enc.to_bytes(), line.enc.to_bytes());
        assert_eq!(parsed.body, line.body);
        let unwrapped = parsed
            .unwrap_file_key::<DhP256HkdfSha256>(&recipient, &hpke_sk)
            .expect("unwrap");
        assert_eq!(unwrapped.expose_secret(), file_key.expose_secret());

        // 2. Interop check: standard `hpke` crate one-shot open decrypts our wrapped stanza
        let opened = single_shot_open::<ChaCha20Poly1305, HkdfSha256, DhP256HkdfSha256>(
            &OpModeR::Base,
            &hpke_sk,
            &parsed.enc,
            HPKE_INFO,
            &parsed.body,
            b"",
        )
        .expect("standard hpke open should succeed");
        assert_eq!(opened.as_slice(), file_key.expose_secret());

        // 3. Interop check: standard `hpke` one-shot seal can be unwrapped by RecipientLine
        let (enc2, ct2) =
            single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, DhP256HkdfSha256>(
                &OpModeS::Base,
                recipient.hpke_public_key(),
                HPKE_INFO,
                file_key.expose_secret(),
                b"",
                &mut rng,
            )
            .expect("standard hpke seal");
        let enc2_65: [u8; ENC_LEN] = enc2.to_bytes().into();
        let tag2 = recipient.compute_tag(&enc2_65);
        let stanza2 = Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![
                STANDARD_NO_PAD.encode(tag2),
                STANDARD_NO_PAD.encode(enc2_65),
            ],
            body: ct2,
        };
        let line2 = RecipientLine::from_stanza(&stanza2).expect("parse standard hpke stanza");
        let unwrapped2 = line2
            .unwrap_file_key::<DhP256HkdfSha256>(&recipient, &hpke_sk)
            .expect("unwrap standard hpke seal");
        assert_eq!(unwrapped2.expose_secret(), file_key.expose_secret());
    }

    #[test]
    fn tag_mismatch_returns_error() {
        let (sk, recipient) = test_keypair(9);
        let (_other_sk, other_recipient) = test_keypair(10);
        let hpke_sk = hpke_sk(&sk);

        let file_key = test_file_key();
        let mut rng = rand::rng();
        let line = other_recipient.wrap_file_key(&file_key, &mut rng);

        let err = line
            .unwrap_file_key::<DhP256HkdfSha256>(&recipient, &hpke_sk)
            .err()
            .expect("must fail with tag mismatch");
        assert!(matches!(err, TagError::TagMismatch));
    }

    #[test]
    fn stanza_validation_rejects_malformed_inputs() {
        let (_sk, recipient) = test_keypair(11);
        let file_key = test_file_key();
        let mut rng = rand::rng();
        let valid: Stanza = recipient.wrap_file_key(&file_key, &mut rng).into();

        // Wrong stanza tag
        let mut wrong_tag = clone_stanza(&valid);
        wrong_tag.tag = "X25519".into();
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

        // Non-canonical trailing bits in base64 (4 bytes = 6 base64 chars; last char encodes 2 bits)
        // 'B' (index 1) has non-zero trailing bits compared to 'A' (index 0) for 4-byte encoding
        let mut non_canonical = clone_stanza(&valid);
        let zero_tag_b64 = STANDARD_NO_PAD.encode([0u8; 4]);
        assert_eq!(zero_tag_b64, "AAAAAA");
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

        // Wrong enc length (33B compressed, 64B, 66B)
        let mut compressed_enc = clone_stanza(&valid);
        compressed_enc.args[1] = STANDARD_NO_PAD.encode(recipient.compressed_bytes());
        assert!(matches!(
            RecipientLine::from_stanza(&compressed_enc),
            Err(TagError::InvalidStanza(_))
        ));

        let mut enc_64 = clone_stanza(&valid);
        enc_64.args[1] = STANDARD_NO_PAD.encode([0x04; 64]);
        assert!(matches!(
            RecipientLine::from_stanza(&enc_64),
            Err(TagError::InvalidStanza(_))
        ));

        let mut enc_66 = clone_stanza(&valid);
        enc_66.args[1] = STANDARD_NO_PAD.encode([0x04; 66]);
        assert!(matches!(
            RecipientLine::from_stanza(&enc_66),
            Err(TagError::InvalidStanza(_))
        ));

        // Invalid 65-byte point (not on curve)
        let mut off_curve = valid;
        off_curve.args[1] = STANDARD_NO_PAD.encode([0x04; 65]);
        assert!(matches!(
            RecipientLine::from_stanza(&off_curve),
            Err(TagError::InvalidStanza(_))
        ));
    }
}
