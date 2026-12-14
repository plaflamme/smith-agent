use sha2::Digest;
use smith_core::{
    card::PivKeyAlg,
    rsa::{RsaDigestHash, emsa_pkcs1_v15_pad as core_emsa_pkcs1_v15_pad, encode_digest_info},
};
use ssh_agent_lib::ssh_key::HashAlg;

use crate::error::SshError;

/// Build an RFC 8017 §9.2 DER-encoded `DigestInfo` for an SSH RSA signature.
pub(crate) fn digest_info(data: &[u8], rsa_sig_hash: Option<HashAlg>) -> Result<Vec<u8>, SshError> {
    let (hash, digest) = match rsa_sig_hash {
        Some(HashAlg::Sha256) => (RsaDigestHash::Sha256, sha2::Sha256::digest(data).to_vec()),
        Some(HashAlg::Sha512) => (RsaDigestHash::Sha512, sha2::Sha512::digest(data).to_vec()),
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

    encode_digest_info(hash, &digest).map_err(SshError::from)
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
    core_emsa_pkcs1_v15_pad(digest_info, modulus_len).map_err(SshError::from)
}
