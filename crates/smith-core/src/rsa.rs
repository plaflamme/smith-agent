//! Shared RSA PKCS#1 v1.5 `DigestInfo` encoding and padding helpers (RFC 8017 §9.2).

use x509_cert::{
    der::{
        Encode, EncodeValue, FixedTag, Length, Result as DerResult, Tag, Writer,
        asn1::{AnyRef, Null, OctetStringRef},
        oid::{ObjectIdentifier, db::rfc5912},
    },
    spki::AlgorithmIdentifier,
};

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

#[cfg(test)]
mod tests {
    use super::{RsaDigestHash, emsa_pkcs1_v15_pad, encode_digest_info};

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
}
