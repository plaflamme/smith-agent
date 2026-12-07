//! X.509 certificate parsing for PIV age slots.

use p256::pkcs8::DecodePublicKey;
use x509_cert::der::Encode;

use crate::error::AgeError;

/// Parsed P-256 public key and optional subject metadata extracted from a PIV X.509 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedPivCertificate {
    /// Validated P-256 public key.
    pub(crate) public_key: p256::PublicKey,
    /// Optional Common Name (`2.5.4.3`) from the certificate subject.
    pub(crate) common_name: Option<String>,
    /// Optional formatted subject DN string.
    pub(crate) subject: Option<String>,
}

impl TryFrom<&x509_cert::Certificate> for ParsedPivCertificate {
    type Error = AgeError;

    fn try_from(value: &x509_cert::Certificate) -> Result<Self, Self::Error> {
        let spki_der = value
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|err| AgeError::InvalidCertificate(format!("SPKI encode failed: {err}")))?;

        let public_key = p256::PublicKey::from_public_key_der(&spki_der).map_err(|err| {
            AgeError::InvalidCertificate(format!("not a P-256 public key: {err}"))
        })?;

        let subject_rdn = value.tbs_certificate().subject();
        let common_name = subject_rdn
            .common_name()
            .ok()
            .flatten()
            .map(|cn| cn.value().into_owned());

        let subject_str = subject_rdn.to_string();
        let subject = if subject_str.is_empty() {
            None
        } else {
            Some(subject_str)
        };

        Ok(Self {
            public_key,
            common_name,
            subject,
        })
    }
}
