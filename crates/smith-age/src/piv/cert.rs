//! X.509 certificate parsing for PIV age slots.

use ml_kem::EncapsulationKey768;
use p256::pkcs8::DecodePublicKey;
use x509_cert::{
    der::{
        Decode, Encode,
        oid::{ObjectIdentifier, db::fips203::ID_ALG_ML_KEM_768},
    },
    spki::SubjectPublicKeyInfoRef,
};

use crate::{error::AgeError, tag::mlkem768p256::EK_PQ_LEN};

/// X.509 v3 certificate extension OID carrying the ML-KEM-768 SPKI per `c2sp.org/piv-hybrid`.
pub(crate) const PIV_HYBRID_MLKEM768_EXT_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.64829.3.1");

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

/// Parse the `c2sp.org/piv-hybrid` ML-KEM-768 `SubjectPublicKeyInfo` extension value.
fn parse_mlkem768_spki(der: &[u8]) -> Result<EncapsulationKey768, AgeError> {
    let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(|err| {
        AgeError::InvalidCertificate(format!("invalid ML-KEM-768 SPKI DER: {err}"))
    })?;

    if spki.algorithm.oid != ID_ALG_ML_KEM_768 {
        return Err(AgeError::InvalidCertificate(format!(
            "unexpected ML-KEM-768 SPKI algorithm OID: {}",
            spki.algorithm.oid
        )));
    }
    if spki.algorithm.parameters.is_some() {
        return Err(AgeError::InvalidCertificate(
            "ML-KEM-768 SPKI AlgorithmIdentifier parameters must be absent".into(),
        ));
    }

    let ek_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
        AgeError::InvalidCertificate("ML-KEM-768 SPKI BIT STRING must have 0 unused bits".into())
    })?;
    let ek_arr: [u8; EK_PQ_LEN] = ek_bytes.try_into().map_err(|_| {
        AgeError::InvalidCertificate(format!(
            "ML-KEM-768 encapsulation key must be {EK_PQ_LEN} bytes, got {}",
            ek_bytes.len()
        ))
    })?;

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
pub(crate) fn build_hybrid_cert_for_test(
    secret_key: &p256::SecretKey,
    ek_pq: &EncapsulationKey768,
    cn: &str,
) -> x509_cert::Certificate {
    use ml_kem::KeyExport;
    use std::time::Duration;
    use x509_cert::{
        Certificate,
        builder::{Builder, CertificateBuilder, Profile},
        certificate::TbsCertificate,
        der::{
            Encode,
            asn1::{BitString, OctetString, UtcTime},
        },
        ext::Extension,
        name::Name,
        serial_number::SerialNumber,
        spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfo},
        time::{Time, Validity},
    };

    struct HybridTestProfile {
        subject: Name,
        extension: Extension,
    }

    impl Profile for HybridTestProfile {
        fn get_issuer(&self, subject: &Name) -> Name {
            subject.clone()
        }

        fn get_subject(&self) -> Name {
            self.subject.clone()
        }

        fn build_extensions(
            &self,
            _spk: SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: SubjectPublicKeyInfoRef<'_>,
            _tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            Ok(vec![self.extension.clone()])
        }
    }

    let signing_key = p256::ecdsa::SigningKey::from(secret_key);
    let public_key = secret_key.public_key();
    let subject: Name = format!("CN={cn},O=SomeOrg,C=CA").parse().unwrap();
    let validity = Validity::new(
        Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1_700_000_000)).unwrap()),
        Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(2_000_000_000)).unwrap()),
    );
    let spki = SubjectPublicKeyInfo::from_key(&public_key).unwrap();
    let ek_spki_der = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifierOwned {
            oid: ID_ALG_ML_KEM_768,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(&ek_pq.to_bytes()).unwrap(),
    }
    .to_der()
    .unwrap();
    let extension = Extension {
        extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
        critical: true,
        extn_value: OctetString::new(ek_spki_der).unwrap(),
    };

    let mut builder = CertificateBuilder::new(
        HybridTestProfile { subject, extension },
        SerialNumber::new(&[0x01, 0x02, 0x03, 0x04]).unwrap(),
        validity,
        spki,
    )
    .unwrap();
    let _tbs = builder.finalize(&signing_key).unwrap();
    let cert = builder
        .assemble(BitString::from_bytes(&[]).unwrap(), &signing_key)
        .unwrap();
    let der = cert.to_der().expect("encode hybrid cert");
    Certificate::from_der(&der).expect("decode hybrid cert")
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
            Any, Decode, Encode,
            asn1::{BitString, Null, OctetString, UtcTime},
            oid::db::fips203::ID_ALG_ML_KEM_512,
        },
        ext::{Extension, ToExtension},
        name::Name,
        serial_number::SerialNumber,
        spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfo},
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

    fn mlkem_spki_der(oid: ObjectIdentifier, parameters: Option<Any>, key_bytes: &[u8]) -> Vec<u8> {
        SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifierOwned { oid, parameters },
            subject_public_key: BitString::from_bytes(key_bytes).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    #[test]
    fn parses_unsigned_rfc9925_cert_with_critical_mlkem768_extension() {
        let ek = test_ek();
        let ext = Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(mlkem_spki_der(ID_ALG_ML_KEM_768, None, &ek.to_bytes()))
                .unwrap(),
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
        let ek_bytes = ek.to_bytes();
        let valid_spki = mlkem_spki_der(ID_ALG_ML_KEM_768, None, &ek_bytes);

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
                extn_value: OctetString::new(valid_spki).unwrap(),
            },
        ]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&dup),
            Err(AgeError::InvalidCertificate(_))
        ));

        // Wrong OID (ML-KEM-512 instead of ML-KEM-768)
        let bad_oid = mlkem_spki_der(ID_ALG_ML_KEM_512, None, &ek_bytes);
        let bad_oid_cert = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(bad_oid).unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&bad_oid_cert),
            Err(AgeError::InvalidCertificate(_))
        ));

        // Non-absent parameters (NULL)
        let with_null_params = mlkem_spki_der(ID_ALG_ML_KEM_768, Some(Any::from(Null)), &ek_bytes);
        let null_params_cert = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(with_null_params).unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&null_params_cert),
            Err(AgeError::InvalidCertificate(_))
        ));

        // Wrong key length
        let short_spki = mlkem_spki_der(ID_ALG_ML_KEM_768, None, &ek_bytes[..EK_PQ_LEN - 1]);
        let short_cert = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(short_spki).unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&short_cert),
            Err(AgeError::InvalidCertificate(_))
        ));

        // Non-canonical ML-KEM-768 key (coefficients >= 3329)
        let mut non_canonical_ek = ek_bytes.to_vec();
        non_canonical_ek[0] = 0xFF;
        non_canonical_ek[1] = 0xFF;
        let non_canonical_cert = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(mlkem_spki_der(
                ID_ALG_ML_KEM_768,
                None,
                &non_canonical_ek,
            ))
            .unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&non_canonical_cert),
            Err(AgeError::InvalidCertificate(_))
        ));
    }
}
