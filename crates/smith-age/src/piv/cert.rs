//! X.509 certificate parsing for PIV age slots.

use ml_kem::EncapsulationKey768;
use p256::pkcs8::DecodePublicKey;
use x509_cert::der::{Encode, oid::ObjectIdentifier};

use crate::{error::AgeError, tag::mlkem768p256::EK_PQ_LEN};

/// X.509 v3 certificate extension OID carrying the ML-KEM-768 SPKI per `c2sp.org/piv-hybrid`.
pub(crate) const PIV_HYBRID_MLKEM768_EXT_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.64829.3.1");

/// Exact 22-byte DER `SubjectPublicKeyInfo` prefix for `id-alg-ml-kem-768`
/// (`2.16.840.1.101.3.4.4.2`) with absent parameters and a 1184-byte BIT STRING
/// (0 unused bits).
const MLKEM768_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x04, 0xB2, // SEQUENCE (1202 bytes)
    0x30, 0x0B, // SEQUENCE (11 bytes) - AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x02, // OID 2.16.840.1.101.3.4.4.2 (id-alg-ml-kem-768)
    0x03, 0x82, 0x04, 0xA1, 0x00, // BIT STRING (1185 bytes, 0 unused bits)
];

/// Total byte length of a DER-encoded ML-KEM-768 `SubjectPublicKeyInfo`.
const MLKEM768_SPKI_LEN: usize = MLKEM768_SPKI_PREFIX.len() + EK_PQ_LEN;

/// Parsed P-256 public key, optional ML-KEM-768 encapsulation key, and optional
/// subject metadata extracted from a PIV X.509 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedPivCertificate {
    /// Validated P-256 public key.
    pub(crate) public_key: p256::PublicKey,
    /// Optional validated ML-KEM-768 encapsulation key from critical extension `1.3.6.1.4.1.64829.3.1`.
    pub(crate) mlkem768_ek: Option<EncapsulationKey768>,
    /// Optional Common Name (`2.5.4.3`) from the certificate subject.
    pub(crate) common_name: Option<String>,
    /// Optional formatted subject DN string.
    pub(crate) subject: Option<String>,
}

/// Parse the `c2sp.org/piv-hybrid` ML-KEM-768 SPKI extension value.
fn parse_mlkem768_spki(der: &[u8]) -> Result<EncapsulationKey768, AgeError> {
    if der.len() != MLKEM768_SPKI_LEN {
        return Err(AgeError::InvalidCertificate(format!(
            "ML-KEM-768 SPKI extension must be {MLKEM768_SPKI_LEN} bytes, got {}",
            der.len()
        )));
    }
    let Some(ek_bytes) = der.strip_prefix(&MLKEM768_SPKI_PREFIX) else {
        return Err(AgeError::InvalidCertificate(
            "ML-KEM-768 SPKI extension has invalid AlgorithmIdentifier or BIT STRING header".into(),
        ));
    };
    let ek_arr: [u8; EK_PQ_LEN] = ek_bytes
        .try_into()
        .expect("strip_prefix of 22 bytes from 1206 bytes leaves 1184 bytes");
    EncapsulationKey768::new(&ek_arr.into()).map_err(|_| {
        AgeError::InvalidCertificate(
            "ML-KEM-768 encapsulation key in certificate extension is non-canonical".into(),
        )
    })
}

impl TryFrom<&x509_cert::Certificate> for ParsedPivCertificate {
    type Error = AgeError;

    fn try_from(value: &x509_cert::Certificate) -> Result<Self, Self::Error> {
        let tbs = value.tbs_certificate();
        let spki_der = tbs
            .subject_public_key_info()
            .to_der()
            .map_err(|err| AgeError::InvalidCertificate(format!("SPKI encode failed: {err}")))?;

        let public_key = p256::PublicKey::from_public_key_der(&spki_der).map_err(|err| {
            AgeError::InvalidCertificate(format!("not a P-256 public key: {err}"))
        })?;

        let mut mlkem768_ek = None;
        if let Some(extensions) = tbs.extensions() {
            for ext in extensions {
                if ext.extn_id == PIV_HYBRID_MLKEM768_EXT_OID {
                    if mlkem768_ek.is_some() {
                        return Err(AgeError::InvalidCertificate(
                            "duplicate ML-KEM-768 certificate extension".into(),
                        ));
                    }
                    if !ext.critical {
                        return Err(AgeError::InvalidCertificate(
                            "ML-KEM-768 certificate extension (1.3.6.1.4.1.64829.3.1) must be critical"
                                .into(),
                        ));
                    }
                    mlkem768_ek = Some(parse_mlkem768_spki(ext.extn_value.as_bytes())?);
                }
            }
        }

        let subject_rdn = tbs.subject();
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
            mlkem768_ek,
            common_name,
            subject,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ml_kem::{DecapsulationKey768, KeyExport, Seed};
    use p256::{SecretKey, ecdsa::SigningKey};
    use x509_cert::{
        Certificate,
        builder::{Builder, CertificateBuilder, profile::cabf::Root},
        der::{
            Decode, Encode,
            asn1::{BitString, OctetString, UtcTime},
        },
        ext::{Extension, ToExtension},
        name::Name,
        serial_number::SerialNumber,
        spki::SubjectPublicKeyInfo,
        time::{Time, Validity},
    };

    use super::*;

    struct RawExtension(Extension);

    impl ToExtension for RawExtension {
        type Error = std::convert::Infallible;

        fn to_extension(
            self,
            _subject: &Name,
            _extensions: &[Extension],
        ) -> Result<Extension, Self::Error> {
            Ok(self.0)
        }
    }

    fn test_ek() -> EncapsulationKey768 {
        let seed = Seed::from([0x42u8; 64]);
        DecapsulationKey768::from_seed(seed)
            .encapsulation_key()
            .clone()
    }

    fn build_unsigned_cert(extensions: Option<Vec<Extension>>) -> Certificate {
        let secret_key = SecretKey::from_bytes(&[0x11u8; 32].into()).unwrap();
        let signing_key = SigningKey::from(&secret_key);
        let public_key = secret_key.public_key();
        let subject: Name = "CN=HybridSlot,O=SomeOrg,C=CA".parse().unwrap();
        let validity = Validity::new(
            Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1_700_000_000)).unwrap()),
            Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(2_000_000_000)).unwrap()),
        );
        let spki = SubjectPublicKeyInfo::from_key(&public_key).unwrap();

        let mut builder = CertificateBuilder::new(
            Root::new(false, subject).unwrap(),
            SerialNumber::new(&[0x01, 0x02, 0x03, 0x04]).unwrap(),
            validity,
            spki,
        )
        .unwrap();

        if let Some(exts) = extensions {
            for ext in exts {
                builder.add_extension(RawExtension(ext)).unwrap();
            }
        }

        // Finalize populates tbs.extensions, then assemble with an empty
        // signature (unsigned / unverified) to confirm certificate parsing
        // does not require or verify the signature.
        let _tbs_der = builder.finalize(&signing_key).unwrap();
        let cert = builder
            .assemble(BitString::from_bytes(&[]).unwrap(), &signing_key)
            .unwrap();

        let der = cert.to_der().expect("encode unsigned cert");
        Certificate::from_der(&der).expect("decode unsigned cert")
    }

    fn mlkem_spki_der(ek: &EncapsulationKey768) -> Vec<u8> {
        let mut out = Vec::with_capacity(MLKEM768_SPKI_LEN);
        out.extend_from_slice(&MLKEM768_SPKI_PREFIX);
        out.extend_from_slice(&ek.to_bytes());
        out
    }

    #[test]
    fn parses_unsigned_rfc9925_cert_with_critical_mlkem768_extension() {
        let ek = test_ek();
        let ext = Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(mlkem_spki_der(&ek)).unwrap(),
        };
        let cert = build_unsigned_cert(Some(vec![ext]));
        let parsed = ParsedPivCertificate::try_from(&cert).expect("parse unsigned hybrid cert");
        assert_eq!(parsed.mlkem768_ek, Some(ek));
        assert_eq!(parsed.common_name.as_deref(), Some("HybridSlot"));
    }

    #[test]
    fn parses_cert_without_mlkem768_extension_as_none() {
        let cert = build_unsigned_cert(None);
        let parsed = ParsedPivCertificate::try_from(&cert).expect("parse classical cert");
        assert_eq!(parsed.mlkem768_ek, None);
    }

    #[test]
    fn rejects_non_critical_malformed_duplicate_and_non_canonical_mlkem768_extensions() {
        let ek = test_ek();
        let valid_spki = mlkem_spki_der(&ek);

        // Non-critical extension
        let non_critical = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: false,
            extn_value: OctetString::new(valid_spki.clone()).unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&non_critical),
            Err(AgeError::InvalidCertificate(_))
        ));

        // Duplicate extension
        let dup = build_unsigned_cert(Some(vec![
            Extension {
                extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
                critical: true,
                extn_value: OctetString::new(valid_spki.clone()).unwrap(),
            },
            Extension {
                extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
                critical: true,
                extn_value: OctetString::new(valid_spki.clone()).unwrap(),
            },
        ]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&dup),
            Err(AgeError::InvalidCertificate(_))
        ));

        // Malformed SPKI prefix (e.g. non-absent NULL parameters or wrong OID)
        let mut bad_prefix = valid_spki.clone();
        bad_prefix[16] = 0x01; // ML-KEM-512 OID instead of ML-KEM-768
        let bad_oid_cert = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(bad_prefix).unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&bad_oid_cert),
            Err(AgeError::InvalidCertificate(_))
        ));

        // Wrong length
        let short_cert = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(valid_spki[..MLKEM768_SPKI_LEN - 1].to_vec()).unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&short_cert),
            Err(AgeError::InvalidCertificate(_))
        ));

        // Non-canonical ML-KEM-768 key (coefficients >= 3329)
        let mut non_canonical = valid_spki;
        non_canonical[MLKEM768_SPKI_PREFIX.len()] = 0xFF;
        non_canonical[MLKEM768_SPKI_PREFIX.len() + 1] = 0xFF;
        let non_canonical_cert = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(non_canonical).unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&non_canonical_cert),
            Err(AgeError::InvalidCertificate(_))
        ));
    }
}
