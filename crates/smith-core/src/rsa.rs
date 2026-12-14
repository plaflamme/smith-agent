//! Shared RSA PKCS#1 v1.5 `DigestInfo` encoding and padding/unpadding helpers (RFC 8017).

use x509_cert::{
    der::{
        Encode, EncodeValue, FixedTag, Length, Result as DerResult, Tag, Writer,
        asn1::{AnyRef, Null, OctetStringRef},
        oid::{ObjectIdentifier, db::rfc5912},
    },
    spki::AlgorithmIdentifier,
};
use zeroize::Zeroizing;

use crate::Error;

/// `TeleTrusT` RIPEMD-160 hash OID (`1.3.36.3.2.1`, RFC 4880 / RFC 8017).
const OID_RIPEMD160: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.2.1");

/// Hash algorithms supported for RFC 8017 §9.2 `DigestInfo` encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaDigestHash {
    Sha1,
    Rmd160,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl RsaDigestHash {
    /// Returns the DER `ObjectIdentifier` for this hash algorithm.
    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha1 => rfc5912::ID_SHA_1,
            Self::Rmd160 => OID_RIPEMD160,
            Self::Sha224 => rfc5912::ID_SHA_224,
            Self::Sha256 => rfc5912::ID_SHA_256,
            Self::Sha384 => rfc5912::ID_SHA_384,
            Self::Sha512 => rfc5912::ID_SHA_512,
        }
    }
}

/// Equivalent to `pkcs12::digest_info::DigestInfo` (RFC 8017 §9.2), defined
/// here using `spki::AlgorithmIdentifier` to avoid pulling in an extra crate
/// for a two-field DER sequence.
struct DigestInfo<'a> {
    algorithm: AlgorithmIdentifier<AnyRef<'a>>,
    digest: &'a OctetStringRef,
}

impl FixedTag for DigestInfo<'_> {
    const TAG: Tag = Tag::Sequence;
}

impl EncodeValue for DigestInfo<'_> {
    fn value_len(&self) -> DerResult<Length> {
        self.algorithm.encoded_len()? + self.digest.encoded_len()?
    }

    fn encode_value(&self, encoder: &mut impl Writer) -> DerResult<()> {
        self.algorithm.encode(encoder)?;
        self.digest.encode(encoder)
    }
}

/// Build an RFC 8017 §9.2 DER-encoded `DigestInfo` for `hash` and raw `digest` bytes.
///
/// # Errors
///
/// Returns an error if DER encoding fails (for example, if `digest` exceeds DER length limits).
pub fn encode_digest_info(hash: RsaDigestHash, digest: &[u8]) -> Result<Vec<u8>, Error> {
    let digest_info = DigestInfo {
        algorithm: AlgorithmIdentifier {
            oid: hash.oid(),
            parameters: Some(Null.into()),
        },
        digest: OctetStringRef::new(digest)?,
    };
    Ok(digest_info.to_der()?)
}

/// Pad a DER-encoded `DigestInfo` to `modulus_len` bytes using EMSA-PKCS1-v1_5 (RFC 8017 §9.2).
///
/// # Errors
///
/// Returns an error if `modulus_len` is too short to fit the mandatory 11 framing/padding bytes
/// plus `digest_info`.
pub fn emsa_pkcs1_v15_pad(digest_info: &[u8], modulus_len: usize) -> Result<Vec<u8>, Error> {
    // RFC 8017 §9.2 requires at least 8 bytes of 0xFF padding plus 3 framing bytes.
    if modulus_len < digest_info.len() + 11 {
        return Err(Error::Card(
            "Modulus length too short for DigestInfo".into(),
        ));
    }

    let ps_len = modulus_len - digest_info.len() - 3;
    let mut em = Vec::with_capacity(modulus_len);

    em.push(0x00);
    em.push(0x01);
    em.extend(std::iter::repeat_n(0xFF, ps_len));
    em.push(0x00);
    em.extend_from_slice(digest_info);

    Ok(em)
}

/// Strip EME-PKCS1-v1_5 (RFC 8017 §7.2.2) type-2 framing (`0x00 || 0x02 || PS || 0x00 || M`)
/// from a raw RSA decryption block of `modulus_len` bytes into a [`Zeroizing`] buffer.
///
/// The validity scan is branch-free over the padding and message bytes so the padding
/// structure is not leaked through timing; the plaintext is only returned for structurally
/// valid blocks and stays zeroized end-to-end.
///
/// # Errors
///
/// Returns [`Error::Card`] when the block length does not match `modulus_len` or the
/// PKCS#1 v1.5 framing is malformed.
pub fn eme_pkcs1_v15_unpad(block: &[u8], modulus_len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    if block.len() != modulus_len || modulus_len < 11 {
        return Err(Error::Card(
            "RSA decryption block length does not match modulus".into(),
        ));
    }

    // Constant-time RFC 8017 §7.2.2 (EME-PKCS1-v1_5) validation:
    // block[0] == 0x00, block[1] == 0x02, PS is at least 8 non-zero octets
    // (0x01..=0xFF), terminated by the first 0x00 separator (at index >= 10).
    let invalid = u8::from(block[0] != 0x00) | u8::from(block[1] != 0x02);
    let mut sep_found = 0u8;
    let mut sep_idx = 0usize;
    for (i, &byte) in block.iter().enumerate().skip(2) {
        let is_zero = u8::from(byte == 0x00);
        let is_first_zero = is_zero & (sep_found ^ 1);
        sep_idx |= i * usize::from(is_first_zero);
        sep_found |= is_zero;
    }

    if invalid != 0 || sep_found == 0 || sep_idx < 10 {
        return Err(Error::Card("Malformed PKCS#1 v1.5 decryption block".into()));
    }

    Ok(Zeroizing::new(block[sep_idx + 1..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::{RsaDigestHash, eme_pkcs1_v15_unpad, emsa_pkcs1_v15_pad, encode_digest_info};

    #[test]
    fn encode_digest_info_matches_rfc8017_vectors() {
        let cases: &[(RsaDigestHash, usize, &[u8])] = &[
            (
                RsaDigestHash::Sha1,
                20,
                &[
                    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
                    0x04, 0x14,
                ],
            ),
            (
                RsaDigestHash::Rmd160,
                20,
                &[
                    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24, 0x03, 0x02, 0x01, 0x05, 0x00,
                    0x04, 0x14,
                ],
            ),
            (
                RsaDigestHash::Sha224,
                28,
                &[
                    0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x04, 0x05, 0x00, 0x04, 0x1c,
                ],
            ),
            (
                RsaDigestHash::Sha256,
                32,
                &[
                    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
                ],
            ),
            (
                RsaDigestHash::Sha384,
                48,
                &[
                    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
                ],
            ),
            (
                RsaDigestHash::Sha512,
                64,
                &[
                    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
                ],
            ),
        ];

        for &(hash, len, expected_prefix) in cases {
            let digest = vec![0xAB; len];
            let encoded = encode_digest_info(hash, &digest).unwrap();
            let mut expected = expected_prefix.to_vec();
            expected.extend_from_slice(&digest);
            assert_eq!(encoded, expected, "mismatch for {hash:?}");
        }
    }

    #[test]
    fn emsa_pkcs1_v15_pad_formats_block_and_rejects_short_modulus() {
        let di = encode_digest_info(RsaDigestHash::Sha256, &[0x42; 32]).unwrap();
        let padded = emsa_pkcs1_v15_pad(&di, 256).unwrap();
        assert_eq!(padded.len(), 256);
        assert_eq!(&padded[..2], &[0x00, 0x01]);
        assert!(padded[2..256 - di.len() - 1].iter().all(|&b| b == 0xFF));
        assert_eq!(padded[256 - di.len() - 1], 0x00);
        assert_eq!(&padded[256 - di.len()..], di.as_slice());

        assert!(emsa_pkcs1_v15_pad(&di, di.len() + 10).is_err());
    }

    #[test]
    fn eme_pkcs1_v15_unpad_strips_type2_framing() {
        // Message containing an embedded 0x00 byte to ensure only the first
        // separator after PS is consumed.
        let message = b"session\x00key-material";
        let ps_len = 256 - 3 - message.len();
        let mut block = vec![0x00, 0x02];
        // Type-2 padding consists of arbitrary non-zero octets (0x01..=0xFF).
        for i in 0..ps_len {
            block.push(u8::try_from((i % 255) + 1).unwrap());
        }
        block.push(0x00);
        block.extend_from_slice(message);

        let unpadded = eme_pkcs1_v15_unpad(&block, 256).unwrap();
        assert_eq!(&*unpadded, message);

        // Wrong block length.
        assert!(eme_pkcs1_v15_unpad(&block[..255], 256).is_err());

        // Bad leading byte.
        let mut bad_leading = block.clone();
        bad_leading[0] = 0x01;
        assert!(eme_pkcs1_v15_unpad(&bad_leading, 256).is_err());

        // Bad type byte.
        let mut bad_type = block.clone();
        bad_type[1] = 0x01;
        assert!(eme_pkcs1_v15_unpad(&bad_type, 256).is_err());

        // PS shorter than 8 bytes.
        let mut short_ps = vec![0x00, 0x02];
        short_ps.extend([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
        short_ps.push(0x00);
        short_ps.extend_from_slice(&vec![0u8; 256 - 10]);
        assert!(eme_pkcs1_v15_unpad(&short_ps, 256).is_err());

        // No separator at all.
        let mut no_sep = vec![0x00, 0x02];
        no_sep.extend(std::iter::repeat_n(0x42, 254));
        assert!(eme_pkcs1_v15_unpad(&no_sep, 256).is_err());
    }
}
