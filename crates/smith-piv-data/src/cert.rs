//! X.509 certificate parsing and (with the `cert-gen` feature) self-signed
//! certificate generation for PIV age slots (`c2sp.org/piv-hybrid`).

use ml_kem::EncapsulationKey768;
#[cfg(any(test, feature = "cert-gen"))]
use ml_kem::KeyExport;
use p256::pkcs8::DecodePublicKey;
use x509_cert::{
    Certificate,
    der::{
        Decode, Encode,
        oid::{ObjectIdentifier, db::fips203::ID_ALG_ML_KEM_768},
    },
    spki::SubjectPublicKeyInfoRef,
};
#[cfg(any(test, feature = "cert-gen"))]
use x509_cert::{
    der::asn1::{BitString, OctetString},
    ext::Extension,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfo},
};

use crate::error::PivDataError;

/// Byte length of a FIPS 203 ML-KEM-768 encapsulation key.
const MLKEM768_EK_LEN: usize = 1184;

/// X.509 v3 certificate extension OID carrying the ML-KEM-768 SPKI per `c2sp.org/piv-hybrid`.
pub const PIV_HYBRID_MLKEM768_EXT_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.64829.3.1");

/// RFC 5758 §3.2 `ecdsa-with-SHA256` signature algorithm OID.
#[cfg(feature = "cert-gen")]
const ID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

/// Parsed P-256 public key, optional ML-KEM-768 encapsulation key, and optional
/// subject metadata extracted from a PIV X.509 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPivCertificate {
    /// Validated P-256 public key.
    pub public_key: p256::PublicKey,
    /// Optional validated ML-KEM-768 encapsulation key from critical extension `1.3.6.1.4.1.64829.3.1`.
    pub mlkem768_ek: Option<EncapsulationKey768>,
    /// Optional Common Name (`2.5.4.3`) from the certificate subject.
    pub common_name: Option<String>,
    /// Optional formatted subject DN string.
    pub subject: Option<String>,
}

/// Parse the `c2sp.org/piv-hybrid` ML-KEM-768 `SubjectPublicKeyInfo` extension value.
fn parse_mlkem768_spki(der: &[u8]) -> Result<EncapsulationKey768, PivDataError> {
    let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(|err| {
        PivDataError::InvalidCertificate(format!("invalid ML-KEM-768 SPKI DER: {err}"))
    })?;

    if spki.algorithm.oid != ID_ALG_ML_KEM_768 {
        return Err(PivDataError::InvalidCertificate(format!(
            "unexpected ML-KEM-768 SPKI algorithm OID: {}",
            spki.algorithm.oid
        )));
    }
    if spki.algorithm.parameters.is_some() {
        return Err(PivDataError::InvalidCertificate(
            "ML-KEM-768 SPKI AlgorithmIdentifier parameters must be absent".into(),
        ));
    }

    let ek_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
        PivDataError::InvalidCertificate(
            "ML-KEM-768 SPKI BIT STRING must have 0 unused bits".into(),
        )
    })?;
    let ek_arr: [u8; MLKEM768_EK_LEN] = ek_bytes.try_into().map_err(|_| {
        PivDataError::InvalidCertificate(format!(
            "ML-KEM-768 encapsulation key must be {MLKEM768_EK_LEN} bytes, got {}",
            ek_bytes.len()
        ))
    })?;

    EncapsulationKey768::new(&ek_arr.into()).map_err(|_| {
        PivDataError::InvalidCertificate(
            "ML-KEM-768 encapsulation key in certificate extension is non-canonical".into(),
        )
    })
}

/// Build the critical `c2sp.org/piv-hybrid` X.509 v3 extension carrying an
/// ML-KEM-768 `SubjectPublicKeyInfo`.
///
/// # Errors
///
/// Returns [`PivDataError::InvalidCertificate`] if encoding the SPKI or
/// extension `OCTET STRING` fails.
#[cfg(any(test, feature = "cert-gen"))]
fn build_mlkem768_extension(ek_pq: &EncapsulationKey768) -> Result<Extension, PivDataError> {
    let bit_string = BitString::from_bytes(&ek_pq.to_bytes()).map_err(|err| {
        PivDataError::InvalidCertificate(format!("encode ML-KEM-768 BIT STRING failed: {err}"))
    })?;
    let ek_spki_der = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifierOwned {
            oid: ID_ALG_ML_KEM_768,
            parameters: None,
        },
        subject_public_key: bit_string,
    }
    .to_der()
    .map_err(|err| {
        PivDataError::InvalidCertificate(format!("encode ML-KEM-768 SPKI DER failed: {err}"))
    })?;
    let extn_value = OctetString::new(ek_spki_der).map_err(|err| {
        PivDataError::InvalidCertificate(format!("encode ML-KEM-768 extension value failed: {err}"))
    })?;
    Ok(Extension {
        extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
        critical: true,
        extn_value,
    })
}

#[cfg(feature = "cert-gen")]
struct PivSlotProfile {
    subject: x509_cert::name::Name,
    extensions: Vec<Extension>,
}

#[cfg(feature = "cert-gen")]
impl x509_cert::builder::Profile for PivSlotProfile {
    fn get_issuer(&self, subject: &x509_cert::name::Name) -> x509_cert::name::Name {
        subject.clone()
    }

    fn get_subject(&self) -> x509_cert::name::Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::certificate::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(self.extensions.clone())
    }
}

#[cfg(feature = "cert-gen")]
struct EcdsaSha256Alg(p256::ecdsa::VerifyingKey);

#[cfg(feature = "cert-gen")]
impl AsRef<p256::ecdsa::VerifyingKey> for EcdsaSha256Alg {
    fn as_ref(&self) -> &p256::ecdsa::VerifyingKey {
        &self.0
    }
}

#[cfg(feature = "cert-gen")]
impl p256::ecdsa::signature::KeypairRef for EcdsaSha256Alg {
    type VerifyingKey = p256::ecdsa::VerifyingKey;
}

#[cfg(feature = "cert-gen")]
impl x509_cert::spki::DynSignatureAlgorithmIdentifier for EcdsaSha256Alg {
    fn signature_algorithm_identifier(&self) -> x509_cert::spki::Result<AlgorithmIdentifierOwned> {
        Ok(AlgorithmIdentifierOwned {
            oid: ID_ECDSA_WITH_SHA256,
            parameters: None,
        })
    }
}

/// Build and sign a self-signed X.509 v3 certificate for a PIV P-256 slot key,
/// optionally embedding the critical `c2sp.org/piv-hybrid` ML-KEM-768 SPKI
/// extension (`1.3.6.1.4.1.64829.3.1`).
///
/// `sign_tbs_digest` receives the 32-byte SHA-256 digest of the DER-encoded
/// `TBSCertificate` and returns an ASN.1 DER-encoded ECDSA-SHA256 signature.
/// Hardware PIV adapters can pass this digest directly to the card's sign
/// APDU. Accepting `FnOnce` allows callers to mutably borrow a live PIV
/// session without `RefCell` or `Mutex`.
///
/// # Errors
///
/// Returns [`PivDataError::InvalidCertificate`] if encoding the SPKI,
/// extensions, TBS certificate, or signature fails, or propagates any error
/// returned by `sign_tbs_digest`.
#[cfg(feature = "cert-gen")]
pub fn build_self_signed_piv_cert<F>(
    public_key: &p256::PublicKey,
    mlkem768_ek: Option<&EncapsulationKey768>,
    subject: x509_cert::name::Name,
    serial_number: x509_cert::serial_number::SerialNumber,
    validity: x509_cert::time::Validity,
    sign_tbs_digest: F,
) -> Result<Certificate, PivDataError>
where
    F: FnOnce(&[u8; 32]) -> Result<p256::ecdsa::DerSignature, PivDataError>,
{
    use sha2::{Digest, Sha256};
    use x509_cert::builder::{Builder, CertificateBuilder};

    let spki = SubjectPublicKeyInfo::from_key(public_key).map_err(|err| {
        PivDataError::InvalidCertificate(format!("encode P-256 SPKI failed: {err}"))
    })?;
    let mut extensions = Vec::new();
    if let Some(ek_pq) = mlkem768_ek {
        extensions.push(build_mlkem768_extension(ek_pq)?);
    }

    let mut builder = CertificateBuilder::new(
        PivSlotProfile {
            subject,
            extensions,
        },
        serial_number,
        validity,
        spki,
    )
    .map_err(|err| {
        PivDataError::InvalidCertificate(format!("init X.509 certificate builder failed: {err}"))
    })?;

    let alg = EcdsaSha256Alg(p256::ecdsa::VerifyingKey::from(public_key));
    let tbs_der = builder.finalize(&alg).map_err(|err| {
        PivDataError::InvalidCertificate(format!("finalize X.509 TBS certificate failed: {err}"))
    })?;
    let digest: [u8; 32] = Sha256::digest(&tbs_der).into();
    let signature = sign_tbs_digest(&digest)?;
    let sig_bits = BitString::from_bytes(signature.as_bytes()).map_err(|err| {
        PivDataError::InvalidCertificate(format!("encode signature BIT STRING failed: {err}"))
    })?;
    builder.assemble(sig_bits, &alg).map_err(|err| {
        PivDataError::InvalidCertificate(format!("assemble X.509 certificate failed: {err}"))
    })
}

impl TryFrom<&Certificate> for ParsedPivCertificate {
    type Error = PivDataError;

    fn try_from(value: &Certificate) -> Result<Self, Self::Error> {
        let tbs = value.tbs_certificate();
        let spki_der = tbs.subject_public_key_info().to_der().map_err(|err| {
            PivDataError::InvalidCertificate(format!("SPKI encode failed: {err}"))
        })?;

        let public_key = p256::PublicKey::from_public_key_der(&spki_der).map_err(|err| {
            PivDataError::InvalidCertificate(format!("not a P-256 public key: {err}"))
        })?;

        let mut mlkem768_ek = None;
        if let Some(extensions) = tbs.extensions() {
            for ext in extensions {
                if ext.extn_id == PIV_HYBRID_MLKEM768_EXT_OID {
                    if mlkem768_ek.is_some() {
                        return Err(PivDataError::InvalidCertificate(
                            "duplicate ML-KEM-768 certificate extension".into(),
                        ));
                    }
                    if !ext.critical {
                        return Err(PivDataError::InvalidCertificate(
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

    fn test_validity() -> Validity {
        Validity::new(
            Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1_700_000_000)).unwrap()),
            Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(2_000_000_000)).unwrap()),
        )
    }

    fn build_unsigned_cert(extensions: Option<Vec<Extension>>) -> Certificate {
        let secret_key = SecretKey::from_bytes(&[0x11u8; 32].into()).unwrap();
        let signing_key = SigningKey::from(&secret_key);
        let public_key = secret_key.public_key();
        let subject: Name = "CN=HybridSlot,O=SomeOrg,C=CA".parse().unwrap();
        let spki = SubjectPublicKeyInfo::from_key(&public_key).unwrap();

        let mut builder = CertificateBuilder::new(
            Root::new(false, subject).unwrap(),
            SerialNumber::new(&[0x01, 0x02, 0x03, 0x04]).unwrap(),
            test_validity(),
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

    #[cfg(feature = "cert-gen")]
    #[test]
    fn round_trips_build_self_signed_classical_and_hybrid_certs() {
        use p256::ecdsa::signature::hazmat::PrehashSigner;

        let secret_key = SecretKey::from_bytes(&[0x22u8; 32].into()).unwrap();
        let signing_key = SigningKey::from(&secret_key);
        let public_key = secret_key.public_key();
        let ek = test_ek();
        let subject: Name = "CN=ProvisionedSlot,O=Smith,C=CA".parse().unwrap();
        let serial = SerialNumber::new(&[0x0A, 0x0B, 0x0C, 0x0D]).unwrap();

        let classical = build_self_signed_piv_cert(
            &public_key,
            None,
            subject.clone(),
            serial.clone(),
            test_validity(),
            |digest| {
                signing_key
                    .sign_prehash(digest)
                    .map_err(|e| PivDataError::Crypto(e.to_string()))
            },
        )
        .expect("build classical cert");
        let parsed_classical =
            ParsedPivCertificate::try_from(&classical).expect("parse classical cert");
        assert_eq!(parsed_classical.public_key, public_key);
        assert_eq!(parsed_classical.mlkem768_ek, None);
        assert_eq!(
            parsed_classical.common_name.as_deref(),
            Some("ProvisionedSlot")
        );

        let hybrid = build_self_signed_piv_cert(
            &public_key,
            Some(&ek),
            subject,
            serial,
            test_validity(),
            |digest| {
                signing_key
                    .sign_prehash(digest)
                    .map_err(|e| PivDataError::Crypto(e.to_string()))
            },
        )
        .expect("build hybrid cert");
        let parsed_hybrid = ParsedPivCertificate::try_from(&hybrid).expect("parse hybrid cert");
        assert_eq!(parsed_hybrid.public_key, public_key);
        assert_eq!(parsed_hybrid.mlkem768_ek, Some(ek));
        assert_eq!(
            parsed_hybrid.common_name.as_deref(),
            Some("ProvisionedSlot")
        );
    }

    #[test]
    fn parses_unsigned_rfc9925_cert_with_critical_mlkem768_extension() {
        let ek = test_ek();
        let ext = build_mlkem768_extension(&ek).expect("build extension");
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
            Err(PivDataError::InvalidCertificate(_))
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
            Err(PivDataError::InvalidCertificate(_))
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
            Err(PivDataError::InvalidCertificate(_))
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
            Err(PivDataError::InvalidCertificate(_))
        ));

        // Wrong key length
        let short_spki = mlkem_spki_der(ID_ALG_ML_KEM_768, None, &ek_bytes[..MLKEM768_EK_LEN - 1]);
        let short_cert = build_unsigned_cert(Some(vec![Extension {
            extn_id: PIV_HYBRID_MLKEM768_EXT_OID,
            critical: true,
            extn_value: OctetString::new(short_spki).unwrap(),
        }]));
        assert!(matches!(
            ParsedPivCertificate::try_from(&short_cert),
            Err(PivDataError::InvalidCertificate(_))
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
            Err(PivDataError::InvalidCertificate(_))
        ));
    }
}
