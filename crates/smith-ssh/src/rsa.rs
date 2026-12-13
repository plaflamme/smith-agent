use sha2::{Digest, digest::const_oid::AssociatedOid};
use smith_core::card::PivKeyAlg;
use spki::der::{
    Encode, EncodeValue, FixedTag, Length, Result as DerResult, Tag, Writer,
    asn1::{AnyRef, Null, OctetStringRef},
    oid::ObjectIdentifier,
};
use ssh_agent_lib::ssh_key::HashAlg;

use crate::error::SshError;

/// Equivalent to `pkcs12::digest_info::DigestInfo` (RFC 8017 §9.2), defined
/// here to avoid pulling in an extra crate for a two-field DER sequence.
struct DigestInfo<'a> {
    algorithm: spki::AlgorithmIdentifier<AnyRef<'a>>,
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

/// Build an RFC 8017 §9.2 DER-encoded `DigestInfo` for an SSH RSA signature.
pub(crate) fn digest_info(data: &[u8], rsa_sig_hash: Option<HashAlg>) -> Result<Vec<u8>, SshError> {
    let (oid, digest): (ObjectIdentifier, Vec<u8>) = match rsa_sig_hash {
        Some(HashAlg::Sha256) => (sha2::Sha256::OID, sha2::Sha256::digest(data).to_vec()),
        Some(HashAlg::Sha512) => (sha2::Sha512::OID, sha2::Sha512::digest(data).to_vec()),
        Some(other) => {
            return Err(SshError::other(format!(
                "Unsupported RSA hash algorithm {other}"
            )));
        }
        None => {
            return Err(SshError::other(
                "Legacy SHA-1 RSA signatures are not supported",
            ));
        }
    };

    let digest_info = DigestInfo {
        algorithm: spki::AlgorithmIdentifier {
            oid,
            parameters: Some(Null.into()),
        },
        digest: OctetStringRef::new(&digest).map_err(SshError::other)?,
    };
    digest_info.to_der().map_err(SshError::other)
}

/// RSA modulus width in bytes for each supported PIV RSA key algorithm.
pub(crate) fn piv_modulus_len(key_alg: PivKeyAlg) -> Option<usize> {
    match key_alg {
        PivKeyAlg::Rsa2048 => Some(256),
        PivKeyAlg::Rsa3072 => Some(384),
        PivKeyAlg::Rsa4096 => Some(512),
        _ => None,
    }
}

/// Pad a DER-encoded `DigestInfo` to `modulus_len` using EMSA-PKCS1-v1_5 (RFC 8017 §9.2).
pub(crate) fn emsa_pkcs1_v15_pad(
    digest_info: &[u8],
    modulus_len: usize,
) -> Result<Vec<u8>, SshError> {
    // RFC 8017 §9.2 requires at least 8 bytes of 0xFF padding plus 3 framing bytes
    if modulus_len < digest_info.len() + 11 {
        return Err(SshError::Other(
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
