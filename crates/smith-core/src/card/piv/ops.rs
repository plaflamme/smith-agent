use keyroost_piv::{KeyAlg, PinPolicy, Slot};
use keyroost_transport::TransportError;
use x509_cert::der::Decode;
use zeroize::Zeroizing;

use crate::{
    card::{
        CardOperationOutcome, Serial,
        piv::{PivCertificateInfo, PivHybridKeyAgreeOutput, PivKeyInfo},
    },
    pinentry::{
        PinProvider, PinRequest, PinVerifyResult, PromptContext, PromptOperation, PromptOrigin,
        PromptSlot,
    },
};

pub(super) trait PivSigner {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError>;
    fn sign(&mut self, slot: Slot, alg: KeyAlg, prepared: &[u8])
    -> Result<Vec<u8>, TransportError>;
    fn key_agree(
        &mut self,
        slot: Slot,
        alg: KeyAlg,
        peer_public_key: &[u8],
    ) -> Result<Vec<u8>, TransportError>;
    fn decrypt(
        &mut self,
        slot: Slot,
        alg: KeyAlg,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, TransportError>;
}

pub(super) trait PivSlotSession: PivSigner {
    fn refresh(&mut self) -> Result<Serial, crate::Error>;
    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError>;
    fn read_data_object(
        &mut self,
        tag: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, TransportError>;
    fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)>;
}

fn collect_slot_entries<T, S: PivSlotSession + ?Sized>(
    slots: &[Slot],
    session: &mut S,
    mut read_slot: impl FnMut(&mut S, Slot) -> Result<Option<T>, crate::Error>,
) -> Result<Vec<T>, crate::Error> {
    let mut entries = Vec::new();
    for &slot in slots {
        match read_slot(session, slot) {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => {}
            Err(err) if err.is_transport_error() => return Err(err),
            Err(err) => {
                tracing::warn!("failed to read PIV slot {slot:?}: {err}");
            }
        }
    }
    Ok(entries)
}

pub(super) fn list_keys_in_session(
    slots: &[Slot],
    session: &mut (impl PivSlotSession + ?Sized),
    serial: Serial,
) -> Result<Vec<PivKeyInfo>, crate::Error> {
    collect_slot_entries(slots, session, |s, slot| read_slot_key(s, slot, serial))
}

pub(super) fn read_certificates_in_session(
    slots: &[Slot],
    session: &mut (impl PivSlotSession + ?Sized),
    serial: Serial,
) -> Result<Vec<PivCertificateInfo>, crate::Error> {
    collect_slot_entries(slots, session, |s, slot| {
        read_slot_certificate(s, slot, serial)
    })
}

pub(super) fn read_certificate_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    current_serial: Serial,
    expected_serial: Serial,
) -> Result<CardOperationOutcome<PivCertificateInfo>, crate::Error> {
    if current_serial != expected_serial {
        tracing::debug!(
            %expected_serial,
            %current_serial,
            "PIV card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    match read_slot_certificate(session, slot, current_serial)? {
        Some(cert) => Ok(CardOperationOutcome::Completed(cert)),
        None => Ok(CardOperationOutcome::NotFound),
    }
}

pub(super) fn read_data_object_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    tag: &[u8],
    current_serial: Serial,
    expected_serial: Serial,
) -> Result<CardOperationOutcome<Option<Zeroizing<Vec<u8>>>>, crate::Error> {
    if current_serial != expected_serial {
        tracing::debug!(
            %expected_serial,
            %current_serial,
            "PIV card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    let data = session.read_data_object(tag)?;
    Ok(CardOperationOutcome::Completed(data))
}

fn read_slot_certificate(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    serial: Serial,
) -> Result<Option<PivCertificateInfo>, crate::Error> {
    let Some(cert_der) = session.read_certificate(slot)? else {
        return Ok(None);
    };
    let cert = x509_cert::Certificate::from_der(&cert_der)?;
    let (pin_policy, touch_policy) = match session.slot_policy(slot) {
        Some((pin, touch)) => (Some(pin), Some(touch)),
        None => (None, None),
    };
    Ok(Some(PivCertificateInfo {
        slot,
        serial,
        cert,
        pin_policy,
        touch_policy,
    }))
}

fn read_slot_key(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    serial: Serial,
) -> Result<Option<PivKeyInfo>, crate::Error> {
    let Some(cert) = session.read_certificate(slot)? else {
        return Ok(None);
    };

    let cert = x509_cert::Certificate::from_der(&cert)?;
    let spki = cert.tbs_certificate().subject_public_key_info();
    let algorithm = &spki.algorithm;
    let Some(public_key_bytes) = spki.subject_public_key.as_bytes() else {
        return Ok(None);
    };

    let (key_alg, public_key) = match algorithm.oid {
        x509_cert::der::oid::db::rfc5912::RSA_ENCRYPTION => {
            use x509_cert::der::Reader;
            let mut reader = x509_cert::der::SliceReader::new(public_key_bytes)?;
            let (bits, public_key) = reader.sequence(|seq| {
                let modulus: x509_cert::der::asn1::UintRef<'_> = seq.decode()?;
                let exponent: x509_cert::der::asn1::UintRef<'_> = seq.decode()?;
                let modulus = modulus.as_bytes().to_vec();
                let bits = modulus.len() * 8;
                let result: Result<_, x509_cert::der::Error> = Ok((
                    bits,
                    keyroost_piv::PublicKey::Rsa {
                        modulus,
                        exponent: exponent.as_bytes().to_vec(),
                    },
                ));
                result
            })?;

            let key_alg = match bits {
                1024 => KeyAlg::Rsa1024,
                2048 => KeyAlg::Rsa2048,
                3072 => KeyAlg::Rsa3072,
                4096 => KeyAlg::Rsa4096,
                _ => return Ok(None),
            };

            (key_alg, public_key)
        }
        x509_cert::der::oid::db::rfc5912::ID_EC_PUBLIC_KEY => {
            let Some(params) = algorithm.parameters.as_ref() else {
                return Ok(None);
            };
            let oid: x509_cert::der::oid::ObjectIdentifier = params.decode_as()?;
            let public_key = keyroost_piv::PublicKey::Ecc {
                point: public_key_bytes.to_vec(),
            };
            let key_alg = match oid {
                x509_cert::der::oid::db::rfc5912::SECP_256_R_1 => KeyAlg::EccP256,
                x509_cert::der::oid::db::rfc5912::SECP_384_R_1 => KeyAlg::EccP384,
                x509_cert::der::oid::db::rfc5912::SECP_521_R_1 => KeyAlg::EccP521,
                _ => return Ok(None),
            };
            (key_alg, public_key)
        }
        x509_cert::der::oid::db::rfc8410::ID_ED_25519 => (
            KeyAlg::Ed25519,
            keyroost_piv::PublicKey::Ecc {
                point: public_key_bytes.to_vec(),
            },
        ),
        x509_cert::der::oid::db::rfc8410::ID_X_25519 => (
            KeyAlg::X25519,
            keyroost_piv::PublicKey::Ecc {
                point: public_key_bytes.to_vec(),
            },
        ),
        _ => return Ok(None),
    };

    Ok(Some(PivKeyInfo {
        slot,
        key_alg,
        public_key,
        serial,
    }))
}

fn is_piv_stale_apdu_error(err: &crate::Error) -> bool {
    matches!(
        err,
        crate::Error::Transport(
            TransportError::Apdu {
                sw1: 0x6A,
                sw2: 0x80 | 0x88,
                ..
            } | TransportError::Apdu {
                sw1: 0x69,
                sw2: 0x85,
                ..
            }
        )
    )
}

fn run_slot_op_in_session<T, S: PivSlotSession + ?Sized>(
    session: &mut S,
    slot: Slot,
    current_serial: Serial,
    expected_serial: Serial,
    pin_provider: &dyn PinProvider,
    context: PromptContext,
    op: impl FnMut(&mut S) -> Result<T, TransportError>,
) -> Result<CardOperationOutcome<T>, crate::Error> {
    if current_serial != expected_serial {
        tracing::debug!(
            %expected_serial,
            %current_serial,
            "PIV card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    let pin_policy = session.slot_policy(slot).map(|(pin, _touch)| pin);
    tracing::debug!("slot {:?} PIN policy: {:?}", slot, pin_policy);

    let operation = context.operation;
    match run_with_pin_policy(
        session,
        slot,
        pin_policy,
        current_serial,
        pin_provider,
        context,
        op,
    ) {
        Ok(Some(value)) => Ok(CardOperationOutcome::Completed(value)),
        Ok(None) => Ok(CardOperationOutcome::UserCancelled),
        Err(err) if is_piv_stale_apdu_error(&err) => {
            tracing::debug!(
                slot = ?slot,
                op = %operation,
                "PIV slot operation failed with stale APDU error: {err}"
            );
            Ok(CardOperationOutcome::NotFound)
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sign_raw_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    key_alg: KeyAlg,
    current_serial: Serial,
    expected_serial: Serial,
    prepared: &[u8],
    origin: PromptOrigin,
    pin_provider: &dyn PinProvider,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    run_slot_op_in_session(
        session,
        slot,
        current_serial,
        expected_serial,
        pin_provider,
        PromptContext {
            operation: PromptOperation::Sign,
            slot: PromptSlot::Piv(slot),
            origin,
        },
        |s| s.sign(slot, key_alg, prepared),
    )
}

pub(super) fn key_agree_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    key_alg: KeyAlg,
    current_serial: Serial,
    expected_serial: Serial,
    peer_public_key: &[u8],
    pin_provider: &dyn PinProvider,
) -> Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, crate::Error> {
    run_slot_op_in_session(
        session,
        slot,
        current_serial,
        expected_serial,
        pin_provider,
        PromptContext {
            operation: PromptOperation::Decrypt,
            slot: PromptSlot::Piv(slot),
            origin: PromptOrigin::Unspecified,
        },
        |s| {
            s.key_agree(slot, key_alg, peer_public_key)
                .map(Zeroizing::new)
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn hybrid_key_agree_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    key_alg: KeyAlg,
    current_serial: Serial,
    expected_serial: Serial,
    peer_public_key: &[u8],
    sealing_key_object_tag: Option<&[u8]>,
    pin_provider: &dyn PinProvider,
) -> Result<CardOperationOutcome<PivHybridKeyAgreeOutput>, crate::Error> {
    if current_serial != expected_serial {
        tracing::debug!(
            %expected_serial,
            %current_serial,
            "PIV card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    let pin_policy = session.slot_policy(slot).map(|(pin, _touch)| pin);
    tracing::debug!("slot {:?} PIN policy: {:?}", slot, pin_policy);

    let context = PromptContext {
        operation: PromptOperation::Decrypt,
        slot: PromptSlot::Piv(slot),
        origin: PromptOrigin::Unspecified,
    };
    let operation = context.operation;
    match run_with_pin_policy(
        session,
        slot,
        pin_policy,
        current_serial,
        pin_provider,
        context,
        |s| {
            let shared_secret = Zeroizing::new(s.key_agree(slot, key_alg, peer_public_key)?);
            let sealing_key_object = match sealing_key_object_tag {
                Some(tag) => s.read_data_object(tag)?,
                None => None,
            };
            Ok(PivHybridKeyAgreeOutput {
                shared_secret,
                sealing_key_object,
                pin_policy,
            })
        },
    ) {
        Ok(Some(value)) => Ok(CardOperationOutcome::Completed(value)),
        Ok(None) => Ok(CardOperationOutcome::UserCancelled),
        Err(err) if is_piv_stale_apdu_error(&err) => {
            tracing::debug!(
                slot = ?slot,
                op = %operation,
                "PIV slot operation failed with stale APDU error: {err}"
            );
            Ok(CardOperationOutcome::NotFound)
        }
        Err(err) => Err(err),
    }
}

pub(super) fn decrypt_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    key_alg: KeyAlg,
    current_serial: Serial,
    expected_serial: Serial,
    ciphertext: &[u8],
    pin_provider: &dyn PinProvider,
) -> Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, crate::Error> {
    run_slot_op_in_session(
        session,
        slot,
        current_serial,
        expected_serial,
        pin_provider,
        PromptContext {
            operation: PromptOperation::Decrypt,
            slot: PromptSlot::Piv(slot),
            origin: PromptOrigin::Unspecified,
        },
        |s| s.decrypt(slot, key_alg, ciphertext).map(Zeroizing::new),
    )
}

fn is_piv_wrong_pin(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::PivPinRejected {
            tries_remaining: Some(1..),
        } | TransportError::PivBadPinLength
    )
}

fn classify_piv_verify(res: Result<(), TransportError>) -> Result<PinVerifyResult, crate::Error> {
    match res {
        Ok(()) => Ok(PinVerifyResult::Accepted),
        Err(err) if is_piv_wrong_pin(&err) => Ok(PinVerifyResult::Rejected(err.into())),
        Err(err) => Err(err.into()),
    }
}

const fn resolve_pin_policy(slot: Slot, pin_policy: Option<PinPolicy>) -> PinPolicy {
    match pin_policy {
        Some(PinPolicy::Never) => PinPolicy::Never,
        Some(PinPolicy::Always) => PinPolicy::Always,
        Some(PinPolicy::Once) => PinPolicy::Once,
        Some(PinPolicy::Default) => match slot {
            Slot::Signature => PinPolicy::Always,
            Slot::CardAuthentication => PinPolicy::Never,
            Slot::Authentication | Slot::KeyManagement | Slot::Retired(_) => PinPolicy::Once,
        },
        None => match slot {
            Slot::Signature => PinPolicy::Always,
            // Without GET METADATA, trying the operation first and prompting on
            // 6982 handles both NIST default 9E (Never) and cards with custom
            // 9E PIN policies.
            Slot::CardAuthentication
            | Slot::Authentication
            | Slot::KeyManagement
            | Slot::Retired(_) => PinPolicy::Once,
        },
    }
}

fn run_with_pin_policy<T, S: PivSigner + ?Sized>(
    signer: &mut S,
    slot: Slot,
    pin_policy: Option<PinPolicy>,
    serial: Serial,
    pin_provider: &dyn PinProvider,
    context: PromptContext,
    mut op: impl FnMut(&mut S) -> Result<T, TransportError>,
) -> Result<Option<T>, crate::Error> {
    match resolve_pin_policy(slot, pin_policy) {
        PinPolicy::Never => Ok(Some(op(signer)?)),
        PinPolicy::Always => {
            if !pin_provider.verify_pin(
                PinRequest {
                    serial,
                    allow_cache: false,
                    context,
                },
                &mut |pin| classify_piv_verify(signer.verify_pin(pin)),
            )? {
                return Ok(None);
            }
            Ok(Some(op(signer)?))
        }
        PinPolicy::Once | PinPolicy::Default => match op(signer) {
            Ok(result) => Ok(Some(result)),
            Err(TransportError::PivSecurityNotSatisfied) => {
                if !pin_provider.verify_pin(
                    PinRequest {
                        serial,
                        allow_cache: true,
                        context,
                    },
                    &mut |pin| classify_piv_verify(signer.verify_pin(pin)),
                )? {
                    return Ok(None);
                }
                Ok(Some(op(signer)?))
            }
            Err(err) => Err(err.into()),
        },
    }
}

#[cfg(test)]
fn sign_with_policy(
    signer: &mut (impl PivSigner + ?Sized),
    slot: Slot,
    alg: KeyAlg,
    prepared: &[u8],
    pin_policy: Option<PinPolicy>,
    serial: Serial,
    pin_provider: &dyn PinProvider,
) -> Result<Option<Vec<u8>>, crate::Error> {
    run_with_pin_policy(
        signer,
        slot,
        pin_policy,
        serial,
        pin_provider,
        PromptContext {
            operation: PromptOperation::Sign,
            slot: PromptSlot::Piv(slot),
            origin: PromptOrigin::Unspecified,
        },
        |s| s.sign(slot, alg, prepared),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        PivSigner, PivSlotSession, decrypt_in_session, hybrid_key_agree_in_session,
        key_agree_in_session, list_keys_in_session, read_certificate_in_session,
        read_certificates_in_session, sign_raw_in_session, sign_with_policy,
    };
    use crate::{
        card::{
            CardOperationOutcome, Serial,
            piv::{PivCertificateInfo, PivHybridKeyAgreeOutput},
            test_support::{MockPinentry, secret, serial},
        },
        pin_cache::MemoryCachedPinProvider,
        pinentry::{
            DirectPinProvider, ExternalCachedPinProvider, PinPromptOptions, Pinentry,
            PromptContext, PromptOperation, PromptOrigin, PromptSlot,
        },
    };
    use keyroost_piv::{KeyAlg, PinPolicy, Slot, TouchPolicy};
    use keyroost_transport::TransportError;
    use p256::elliptic_curve::Generate;
    use secrecy::SecretBox;
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;
    use std::time::Duration;
    use x509_cert::der::Encode;
    use zeroize::Zeroizing;

    struct SequencePinentry {
        responses: Mutex<VecDeque<Option<&'static str>>>,
        prompts: Mutex<usize>,
    }

    impl SequencePinentry {
        fn new(responses: Vec<Option<&'static str>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                prompts: Mutex::new(0),
            }
        }

        fn prompts(&self) -> usize {
            *self.prompts.lock().unwrap()
        }
    }

    impl Pinentry for SequencePinentry {
        fn prompt_pin(
            &self,
            _serial: Serial,
            _options: PinPromptOptions<'_>,
        ) -> Result<Option<SecretBox<str>>, crate::Error> {
            *self.prompts.lock().unwrap() += 1;
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .flatten()
                .map(secret))
        }
    }

    type VerifyHandler = fn(&[u8]) -> Result<(), TransportError>;

    struct MockSigner {
        verified: bool,
        verifies: usize,
        verified_pins: Vec<Vec<u8>>,
        signs: usize,
        key_agrees: usize,
        decrypts: usize,
        sign_result: Vec<u8>,
        key_agree_result: Vec<u8>,
        decrypt_result: Vec<u8>,
        sign_error: Option<fn() -> TransportError>,
        key_agree_error: Option<fn() -> TransportError>,
        decrypt_error: Option<fn() -> TransportError>,
        verify_handler: VerifyHandler,
    }

    impl MockSigner {
        fn new(verified: bool, sign_result: Vec<u8>) -> Self {
            Self {
                verified,
                verifies: 0,
                verified_pins: Vec::new(),
                signs: 0,
                key_agrees: 0,
                decrypts: 0,
                sign_result,
                key_agree_result: vec![0xCC; 32],
                decrypt_result: vec![0xDD; 32],
                sign_error: None,
                key_agree_error: None,
                decrypt_error: None,
                verify_handler: |pin| {
                    if pin == b"123456" {
                        Ok(())
                    } else {
                        Err(TransportError::PivPinRejected {
                            tries_remaining: Some(2),
                        })
                    }
                },
            }
        }
    }

    impl PivSigner for MockSigner {
        fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
            self.verifies += 1;
            self.verified_pins.push(pin.to_vec());
            (self.verify_handler)(pin)?;
            self.verified = true;
            Ok(())
        }

        fn sign(
            &mut self,
            _slot: Slot,
            _alg: KeyAlg,
            _prepared: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.signs += 1;
            if let Some(err) = self.sign_error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::PivSecurityNotSatisfied);
            }
            Ok(self.sign_result.clone())
        }

        fn key_agree(
            &mut self,
            _slot: Slot,
            _alg: KeyAlg,
            _peer_public_key: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.key_agrees += 1;
            if let Some(err) = self.key_agree_error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::PivSecurityNotSatisfied);
            }
            Ok(self.key_agree_result.clone())
        }

        fn decrypt(
            &mut self,
            _slot: Slot,
            _alg: KeyAlg,
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.decrypts += 1;
            if let Some(err) = self.decrypt_error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::PivSecurityNotSatisfied);
            }
            Ok(self.decrypt_result.clone())
        }
    }

    fn build_x509_cert<T: x509_cert::spki::EncodePublicKey>(
        cn: &str,
        public_key: &T,
    ) -> x509_cert::builder::CertificateBuilder<x509_cert::builder::profile::cabf::Root> {
        let subject: x509_cert::name::Name = format!("CN={cn},O=SomeOrg,C=CA")
            .parse()
            .expect("valid subject");
        let validity = x509_cert::time::Validity::<x509_cert::certificate::Rfc5280>::new(
            x509_cert::time::Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(
                    1_700_000_000,
                ))
                .unwrap(),
            ),
            x509_cert::time::Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_hours(
                    500_000,
                ))
                .unwrap(),
            ),
        );

        x509_cert::builder::CertificateBuilder::new(
            x509_cert::builder::profile::cabf::Root::new(false, subject).expect("valid root"),
            x509_cert::serial_number::SerialNumber::new(&[0x01, 0x02, 0x03, 0x04])
                .expect("valid serial"),
            validity,
            x509_cert::spki::SubjectPublicKeyInfo::from_key(public_key).expect("valid key"),
        )
        .expect("valid cert")
    }

    fn build_p256_x509_cert(cn: &str) -> x509_cert::Certificate {
        use x509_cert::builder::Builder;
        let secret_key = p256::SecretKey::generate();
        build_x509_cert(cn, &secret_key.public_key())
            .build::<_, p256::ecdsa::DerSignature>(&p256::ecdsa::SigningKey::from(secret_key))
            .expect("self signed")
    }

    fn build_rsa_x509_cert(cn: &str) -> x509_cert::Certificate {
        use x509_cert::builder::Builder;
        let secret_key = rsa::PrivateKey::generate();
        build_x509_cert(cn, secret_key.as_public_key())
            .build::<_, _>(&rsa::pkcs1v15::SigningKey::<sha2::Sha256>::from(
                secret_key.clone(),
            ))
            .expect("self signed")
    }
    #[test]
    fn never_policy_signs_without_prompting_or_verifying() {
        let mut signer = MockSigner::new(false, vec![1, 2, 3]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let res = sign_with_policy(
            &mut signer,
            Slot::CardAuthentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Never),
            serial(1234),
            &provider,
        )
        .unwrap_err();
        assert!(matches!(res, crate::Error::Transport(_)));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verifies, 0);
        assert_eq!(signer.signs, 1);

        let mut verified_signer = MockSigner::new(true, vec![1, 2, 3]);
        let res = sign_with_policy(
            &mut verified_signer,
            Slot::CardAuthentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Never),
            serial(1234),
            &provider,
        )
        .unwrap();
        assert_eq!(res, Some(vec![1, 2, 3]));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(verified_signer.verifies, 0);
        assert_eq!(verified_signer.signs, 1);
    }

    #[test]
    fn always_policy_always_prompts_and_verifies_before_signing() {
        let mut signer = MockSigner::new(true, vec![4, 5, 6]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let res = sign_with_policy(
            &mut signer,
            Slot::Signature,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Always),
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, Some(vec![4, 5, 6]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(
            provider.pinentry().contexts(),
            vec![PromptContext {
                operation: PromptOperation::Sign,
                slot: PromptSlot::Piv(Slot::Signature),
                origin: PromptOrigin::Unspecified,
            }]
        );
        assert_eq!(signer.verifies, 1);
        assert_eq!(signer.signs, 1);
    }

    #[test]
    fn always_policy_returns_none_when_prompt_cancelled() {
        let mut signer = MockSigner::new(false, vec![4, 5, 6]);
        let provider = DirectPinProvider::new(MockPinentry::new(None));

        let res = sign_with_policy(
            &mut signer,
            Slot::Signature,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Always),
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, None);
        assert_eq!(signer.verifies, 0);
        assert_eq!(signer.signs, 0);
    }

    #[test]
    fn once_policy_skips_prompt_when_already_verified() {
        let mut signer = MockSigner::new(true, vec![7, 8, 9]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let res = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, Some(vec![7, 8, 9]));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verifies, 0);
        assert_eq!(signer.signs, 1);
    }

    #[test]
    fn once_policy_prompts_and_verifies_when_security_not_satisfied() {
        let mut signer = MockSigner::new(false, vec![10, 11, 12]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let res = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, Some(vec![10, 11, 12]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verifies, 1);
        assert_eq!(signer.signs, 2);
    }

    #[test]
    fn once_policy_returns_none_when_prompt_cancelled() {
        let mut signer = MockSigner::new(false, vec![10, 11, 12]);
        let provider = DirectPinProvider::new(MockPinentry::new(None));

        let res = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, None);
        assert_eq!(signer.verifies, 0);
        assert_eq!(signer.signs, 1);
    }

    #[test]
    fn missing_and_default_policy_fall_back_safely() {
        for policy in [None, Some(PinPolicy::Default)] {
            let mut signer = MockSigner::new(false, vec![42]);
            let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

            let res = sign_with_policy(
                &mut signer,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                policy,
                serial(1234),
                &provider,
            )
            .unwrap();
            assert_eq!(res, Some(vec![42]));
            assert_eq!(provider.pinentry().prompts(), 1);
            assert_eq!(signer.verifies, 1);
            assert_eq!(signer.signs, 2);

            let mut signer_cached = MockSigner::new(true, vec![43]);
            let provider_cached = DirectPinProvider::new(MockPinentry::new(Some("123456")));
            let res_cached = sign_with_policy(
                &mut signer_cached,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                policy,
                serial(1234),
                &provider_cached,
            )
            .unwrap();
            assert_eq!(res_cached, Some(vec![43]));
            assert_eq!(provider_cached.pinentry().prompts(), 0);
            assert_eq!(signer_cached.verifies, 0);
            assert_eq!(signer_cached.signs, 1);
        }
    }

    #[test]
    fn once_policy_propagates_non_security_sign_errors_without_prompting() {
        let mut signer = MockSigner::new(false, vec![]);
        signer.sign_error = Some(|| TransportError::PivBadPinLength);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let err = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            serial(1234),
            &provider,
        )
        .unwrap_err();

        assert!(matches!(err, crate::Error::Transport(_)));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verifies, 0);
    }

    #[test]
    fn classify_piv_verify_maps_wrong_pin_to_rejected_and_other_errors_to_fatal() {
        assert!(matches!(
            super::classify_piv_verify(Ok(())),
            Ok(crate::pinentry::PinVerifyResult::Accepted)
        ));
        for err in [
            TransportError::PivPinRejected {
                tries_remaining: Some(2),
            },
            TransportError::PivBadPinLength,
        ] {
            assert!(matches!(
                super::classify_piv_verify(Err(err)),
                Ok(crate::pinentry::PinVerifyResult::Rejected(_))
            ));
        }
        for err in [
            TransportError::PivPinRejected {
                tries_remaining: Some(0),
            },
            TransportError::PivPinRejected {
                tries_remaining: None,
            },
            TransportError::Apdu {
                label: "VERIFY",
                sw1: 0x69,
                sw2: 0x83,
            },
        ] {
            assert!(super::classify_piv_verify(Err(err)).is_err());
        }
    }

    #[tokio::test]
    async fn always_policy_disallows_pin_cache_while_once_policy_allows_it() {
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );

        let mut once1 = MockSigner::new(false, vec![1, 2, 3]);
        assert_eq!(
            sign_with_policy(
                &mut once1,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Once),
                serial(1234),
                &provider,
            )
            .unwrap(),
            Some(vec![1, 2, 3])
        );
        let mut once2 = MockSigner::new(false, vec![4, 5, 6]);
        assert_eq!(
            sign_with_policy(
                &mut once2,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Once),
                serial(1234),
                &provider,
            )
            .unwrap(),
            Some(vec![4, 5, 6])
        );
        assert_eq!(provider.pinentry().prompts(), 1);

        // PinPolicy::Always must bypass both cache reads and writes.
        let mut always = MockSigner::new(true, vec![7, 8, 9]);
        assert_eq!(
            sign_with_policy(
                &mut always,
                Slot::Signature,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Always),
                serial(1234),
                &provider,
            )
            .unwrap(),
            Some(vec![7, 8, 9])
        );
        assert_eq!(provider.pinentry().prompts(), 2);
        assert_eq!(always.verifies, 1);
    }

    struct MockSlotSession {
        signer: MockSigner,
        refreshes: usize,
        cert_reads: usize,
        refreshed_serial: Serial,
        certs: HashMap<u8, x509_cert::Certificate>,
        policy: Option<(PinPolicy, TouchPolicy)>,
        slot_policies: HashMap<u8, (PinPolicy, TouchPolicy)>,
    }

    impl MockSlotSession {
        fn new(verified: bool, sign_result: Vec<u8>) -> Self {
            Self {
                signer: MockSigner::new(verified, sign_result),
                refreshes: 0,
                cert_reads: 0,
                refreshed_serial: serial(42),
                certs: HashMap::new(),
                policy: Some((PinPolicy::Once, TouchPolicy::Never)),
                slot_policies: HashMap::new(),
            }
        }
    }

    impl PivSigner for MockSlotSession {
        fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
            self.signer.verify_pin(pin)
        }

        fn sign(
            &mut self,
            slot: Slot,
            alg: KeyAlg,
            prepared: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.signer.sign(slot, alg, prepared)
        }

        fn key_agree(
            &mut self,
            slot: Slot,
            alg: KeyAlg,
            peer_public_key: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.signer.key_agree(slot, alg, peer_public_key)
        }

        fn decrypt(
            &mut self,
            slot: Slot,
            alg: KeyAlg,
            ciphertext: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.signer.decrypt(slot, alg, ciphertext)
        }
    }

    impl PivSlotSession for MockSlotSession {
        fn refresh(&mut self) -> Result<Serial, crate::Error> {
            self.refreshes += 1;
            Ok(self.refreshed_serial)
        }

        fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError> {
            self.cert_reads += 1;
            Ok(self
                .certs
                .get(&slot.key_ref())
                .cloned()
                .map(|c| c.to_der().unwrap()))
        }

        fn read_data_object(
            &mut self,
            _tag: &[u8],
        ) -> Result<Option<Zeroizing<Vec<u8>>>, TransportError> {
            Ok(None)
        }

        fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, TouchPolicy)> {
            self.slot_policies
                .get(&slot.key_ref())
                .copied()
                .or(self.policy)
        }
    }

    #[test]
    fn sign_raw_signs_directly_when_serial_matches() {
        let mut session = MockSlotSession::new(true, vec![0xAA; 64]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = sign_raw_in_session(
            &mut session,
            Slot::Authentication,
            KeyAlg::Ed25519,
            serial(42),
            serial(42),
            b"challenge",
            PromptOrigin::Unspecified,
            &provider,
        )
        .unwrap();

        assert_eq!(outcome, CardOperationOutcome::Completed(vec![0xAA; 64]));
        assert_eq!(session.refreshes, 0);
        assert_eq!(session.cert_reads, 0);
        assert_eq!(session.signer.signs, 1);
    }

    #[test]
    fn sign_raw_returns_not_found_on_serial_mismatch_without_signing() {
        let mut session = MockSlotSession::new(true, vec![0xAA; 64]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = sign_raw_in_session(
            &mut session,
            Slot::Authentication,
            KeyAlg::Ed25519,
            serial(99),
            serial(42),
            b"challenge",
            PromptOrigin::Unspecified,
            &provider,
        )
        .unwrap();

        assert_eq!(outcome, CardOperationOutcome::NotFound);
        assert_eq!(session.signer.signs, 0);
        assert_eq!(provider.pinentry().prompts(), 0);
    }

    #[test]
    fn sign_raw_returns_not_found_on_stale_apdu_and_user_cancelled_on_cancel() {
        let mut stale_session = MockSlotSession::new(true, vec![]);
        stale_session.signer.sign_error = Some(|| TransportError::Apdu {
            label: "GENERAL AUTHENTICATE",
            sw1: 0x6A,
            sw2: 0x88,
        });
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = sign_raw_in_session(
            &mut stale_session,
            Slot::Authentication,
            KeyAlg::Ed25519,
            serial(42),
            serial(42),
            b"challenge",
            PromptOrigin::Unspecified,
            &provider,
        )
        .unwrap();
        assert_eq!(outcome, CardOperationOutcome::NotFound);

        let mut cancel_session = MockSlotSession::new(false, vec![0xAA; 64]);
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        let cancel_outcome = sign_raw_in_session(
            &mut cancel_session,
            Slot::Authentication,
            KeyAlg::Ed25519,
            serial(42),
            serial(42),
            b"challenge",
            PromptOrigin::Unspecified,
            &cancel_provider,
        )
        .unwrap();
        assert_eq!(cancel_outcome, CardOperationOutcome::UserCancelled);
        assert_eq!(cancel_provider.pinentry().prompts(), 1);
    }

    #[tokio::test]
    async fn key_agree_enforces_never_once_and_always_pin_policies() {
        let peer_point = [0x04u8; 65];
        let expected_secret = Zeroizing::new(vec![0xCC; 32]);

        // PinPolicy::Never: calls key_agree directly without prompting or verifying.
        let mut never_session = MockSlotSession::new(true, vec![]);
        never_session.policy = Some((PinPolicy::Never, TouchPolicy::Never));
        let never_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = key_agree_in_session(
            &mut never_session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &never_provider,
        )
        .unwrap();
        assert_eq!(
            res,
            CardOperationOutcome::Completed(expected_secret.clone())
        );
        assert_eq!(never_provider.pinentry().prompts(), 0);
        assert_eq!(never_session.signer.verifies, 0);
        assert_eq!(never_session.signer.key_agrees, 1);

        // PinPolicy::Once: prompts and verifies on PivSecurityNotSatisfied, then retries.
        let mut once_session = MockSlotSession::new(false, vec![]);
        once_session.policy = Some((PinPolicy::Once, TouchPolicy::Never));
        let once_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = key_agree_in_session(
            &mut once_session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &once_provider,
        )
        .unwrap();
        assert_eq!(
            res,
            CardOperationOutcome::Completed(expected_secret.clone())
        );
        assert_eq!(once_provider.pinentry().prompts(), 1);
        assert_eq!(once_session.signer.verifies, 1);
        assert_eq!(once_session.signer.key_agrees, 2);

        // PinPolicy::Always: always prompts with allow_cache=false even if already verified.
        let (cached_provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );
        let mut prime_session = MockSlotSession::new(false, vec![]);
        prime_session.policy = Some((PinPolicy::Once, TouchPolicy::Never));
        let _ = key_agree_in_session(
            &mut prime_session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &cached_provider,
        )
        .unwrap();
        assert_eq!(cached_provider.pinentry().prompts(), 1);

        let mut always_session = MockSlotSession::new(true, vec![]);
        always_session.policy = Some((PinPolicy::Always, TouchPolicy::Cached));
        let res = key_agree_in_session(
            &mut always_session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &cached_provider,
        )
        .unwrap();
        assert_eq!(res, CardOperationOutcome::Completed(expected_secret));
        assert_eq!(cached_provider.pinentry().prompts(), 2);
        assert_eq!(always_session.signer.verifies, 1);
        assert_eq!(always_session.signer.key_agrees, 1);
    }

    #[test]
    fn key_agree_handles_wrong_pin_retry_cancel_stale_apdu_and_serial_mismatch() {
        let peer_point = [0x04u8; 65];

        // Wrong PIN first (from external cache), then correct PIN on retry.
        let mut retry_session = MockSlotSession::new(false, vec![]);
        let retry_provider = ExternalCachedPinProvider::new(SequencePinentry::new(vec![
            Some("000000"),
            Some("123456"),
        ]));
        let res = key_agree_in_session(
            &mut retry_session,
            Slot::Retired(2),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &retry_provider,
        )
        .unwrap();
        assert_eq!(
            res,
            CardOperationOutcome::Completed(Zeroizing::new(vec![0xCC; 32]))
        );
        assert_eq!(retry_provider.pinentry().prompts(), 2);
        assert_eq!(retry_session.signer.verifies, 2);
        assert_eq!(retry_session.signer.key_agrees, 2);

        // Wrong PIN with DirectPinProvider propagates PivPinRejected.
        let mut wrong_session = MockSlotSession::new(false, vec![]);
        let wrong_provider = DirectPinProvider::new(MockPinentry::new(Some("000000")));
        let wrong_err = key_agree_in_session(
            &mut wrong_session,
            Slot::Retired(2),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &wrong_provider,
        )
        .unwrap_err();
        assert!(matches!(wrong_err, crate::Error::Transport(_)));

        // User cancellation.
        let mut cancel_session = MockSlotSession::new(false, vec![]);
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        let res = key_agree_in_session(
            &mut cancel_session,
            Slot::Retired(2),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &cancel_provider,
        )
        .unwrap();
        assert_eq!(res, CardOperationOutcome::UserCancelled);
    }

    #[test]
    fn key_agree_handles_stale_apdu_and_serial_mismatch() {
        let peer_point = [0x04u8; 65];

        // Stale APDU errors map to NotFound.
        for (sw1, sw2) in [(0x6A, 0x80), (0x6A, 0x88), (0x69, 0x85)] {
            let mut stale_session = MockSlotSession::new(true, vec![]);
            stale_session.signer.key_agree_error = match (sw1, sw2) {
                (0x6A, 0x80) => Some(|| TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x6A,
                    sw2: 0x80,
                }),
                (0x6A, 0x88) => Some(|| TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x6A,
                    sw2: 0x88,
                }),
                _ => Some(|| TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x69,
                    sw2: 0x85,
                }),
            };
            let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
            let res = key_agree_in_session(
                &mut stale_session,
                Slot::Retired(2),
                KeyAlg::EccP256,
                serial(42),
                serial(42),
                &peer_point,
                &provider,
            )
            .unwrap();
            assert_eq!(res, CardOperationOutcome::NotFound);
        }

        // Serial mismatch returns NotFound without touching key_agree or pinentry.
        let mut mismatch_session = MockSlotSession::new(true, vec![]);
        let mismatch_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = key_agree_in_session(
            &mut mismatch_session,
            Slot::Retired(2),
            KeyAlg::EccP256,
            serial(99),
            serial(42),
            &peer_point,
            &mismatch_provider,
        )
        .unwrap();
        assert_eq!(res, CardOperationOutcome::NotFound);
        assert_eq!(mismatch_session.signer.key_agrees, 0);
        assert_eq!(mismatch_provider.pinentry().prompts(), 0);
    }

    #[test]
    fn decrypt_returns_zeroized_plaintext_when_serial_matches() {
        let mut session = MockSlotSession::new(true, vec![]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = decrypt_in_session(
            &mut session,
            Slot::KeyManagement,
            KeyAlg::Rsa2048,
            serial(42),
            serial(42),
            &[0x00; 256],
            &provider,
        )
        .unwrap();

        assert_eq!(
            outcome,
            CardOperationOutcome::Completed(Zeroizing::new(vec![0xDD; 32]))
        );
        assert_eq!(session.signer.decrypts, 1);
        assert_eq!(session.refreshes, 0);
        assert_eq!(session.cert_reads, 0);
    }

    #[test]
    fn decrypt_prompts_with_decrypt_context_and_user_cancelled_on_cancel() {
        let mut session = MockSlotSession::new(false, vec![]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        // Once policy: prompts with a Decrypt context after 6982.
        let outcome = decrypt_in_session(
            &mut session,
            Slot::KeyManagement,
            KeyAlg::Rsa2048,
            serial(42),
            serial(42),
            &[0x00; 256],
            &provider,
        )
        .unwrap();
        assert_eq!(
            outcome,
            CardOperationOutcome::Completed(Zeroizing::new(vec![0xDD; 32]))
        );
        assert_eq!(
            provider.pinentry().contexts(),
            vec![PromptContext {
                operation: PromptOperation::Decrypt,
                slot: PromptSlot::Piv(Slot::KeyManagement),
                origin: PromptOrigin::Unspecified,
            }]
        );

        // Cancellation returns UserCancelled without decrypting.
        let mut cancel_session = MockSlotSession::new(false, vec![]);
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        let res = decrypt_in_session(
            &mut cancel_session,
            Slot::KeyManagement,
            KeyAlg::Rsa2048,
            serial(42),
            serial(42),
            &[0x00; 256],
            &cancel_provider,
        )
        .unwrap();
        assert_eq!(res, CardOperationOutcome::UserCancelled);
        // Exactly one failed attempt (6982) before the prompt, then no retry.
        assert_eq!(cancel_session.signer.decrypts, 1);
        assert_eq!(cancel_provider.pinentry().prompts(), 1);
    }

    #[test]
    fn decrypt_handles_stale_apdu_and_serial_mismatch() {
        // Stale APDU errors map to NotFound.
        for (sw1, sw2) in [(0x6A, 0x80), (0x6A, 0x88), (0x69, 0x85)] {
            let mut stale_session = MockSlotSession::new(true, vec![]);
            stale_session.signer.decrypt_error = Some(match (sw1, sw2) {
                (0x6A, 0x80) => || TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x6A,
                    sw2: 0x80,
                },
                (0x6A, 0x88) => || TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x6A,
                    sw2: 0x88,
                },
                _ => || TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x69,
                    sw2: 0x85,
                },
            });
            let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
            let res = decrypt_in_session(
                &mut stale_session,
                Slot::KeyManagement,
                KeyAlg::Rsa2048,
                serial(42),
                serial(42),
                &[0x00; 256],
                &provider,
            )
            .unwrap();
            assert_eq!(res, CardOperationOutcome::NotFound);
        }

        // Serial mismatch returns NotFound without touching decrypt or pinentry.
        let mut mismatch_session = MockSlotSession::new(true, vec![]);
        let mismatch_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = decrypt_in_session(
            &mut mismatch_session,
            Slot::KeyManagement,
            KeyAlg::Rsa2048,
            serial(99),
            serial(42),
            &[0x00; 256],
            &mismatch_provider,
        )
        .unwrap();
        assert_eq!(res, CardOperationOutcome::NotFound);
        assert_eq!(mismatch_session.signer.decrypts, 0);
        assert_eq!(mismatch_provider.pinentry().prompts(), 0);
    }

    #[test]
    fn decrypt_propagates_non_stale_transport_errors() {
        let mut session = MockSlotSession::new(true, vec![]);
        session.signer.decrypt_error = Some(|| TransportError::Apdu {
            label: "GENERAL AUTHENTICATE",
            sw1: 0x6A,
            sw2: 0x82,
        });
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let err = decrypt_in_session(
            &mut session,
            Slot::KeyManagement,
            KeyAlg::Rsa2048,
            serial(42),
            serial(42),
            &[0x00; 256],
            &provider,
        )
        .unwrap_err();
        assert!(matches!(err, crate::Error::Transport(_)));
    }

    #[test]
    fn read_certificates_skips_empty_slots_and_returns_der_and_policies() {
        let mut session = MockSlotSession::new(true, vec![]);
        let retired_1_cert = build_p256_x509_cert("retired-1");
        let retired_3_cert = build_rsa_x509_cert("retired-3");
        session
            .certs
            .insert(Slot::Retired(1).key_ref(), retired_1_cert.clone());
        session
            .certs
            .insert(Slot::Retired(3).key_ref(), retired_3_cert.clone());
        session.slot_policies.insert(
            Slot::Retired(1).key_ref(),
            (PinPolicy::Once, TouchPolicy::Never),
        );
        session.slot_policies.insert(
            Slot::Retired(3).key_ref(),
            (PinPolicy::Always, TouchPolicy::Always),
        );

        let certs = read_certificates_in_session(
            &[Slot::Retired(1), Slot::Retired(2), Slot::Retired(3)],
            &mut session,
            serial(42),
        )
        .unwrap();

        assert_eq!(
            certs,
            vec![
                PivCertificateInfo {
                    slot: Slot::Retired(1),
                    serial: serial(42),
                    cert: retired_1_cert.clone(),
                    pin_policy: Some(PinPolicy::Once),
                    touch_policy: Some(TouchPolicy::Never),
                },
                PivCertificateInfo {
                    slot: Slot::Retired(3),
                    serial: serial(42),
                    cert: retired_3_cert,
                    pin_policy: Some(PinPolicy::Always),
                    touch_policy: Some(TouchPolicy::Always),
                },
            ]
        );

        assert_eq!(
            read_certificate_in_session(&mut session, Slot::Retired(2), serial(42), serial(42))
                .unwrap(),
            CardOperationOutcome::NotFound
        );
        assert_eq!(
            read_certificate_in_session(&mut session, Slot::Retired(1), serial(99), serial(42))
                .unwrap(),
            CardOperationOutcome::NotFound
        );
        assert_eq!(
            read_certificate_in_session(&mut session, Slot::Retired(1), serial(42), serial(42))
                .unwrap(),
            CardOperationOutcome::Completed(PivCertificateInfo {
                slot: Slot::Retired(1),
                serial: serial(42),
                cert: retired_1_cert,
                pin_policy: Some(PinPolicy::Once),
                touch_policy: Some(TouchPolicy::Never),
            })
        );

        assert_eq!(
            list_keys_in_session(
                &[Slot::Retired(1), Slot::Retired(2), Slot::Retired(3)],
                &mut session,
                serial(42)
            )
            .expect("list keys")
            .into_iter()
            .map(|info| info.slot)
            .collect::<Vec<_>>(),
            vec![Slot::Retired(1), Slot::Retired(3)]
        );
    }

    #[tokio::test]
    async fn slot_signature_default_and_none_prompt_every_time_with_memory_cache() {
        for policy in [Some(PinPolicy::Default), None] {
            let (provider, _sweeper) = MemoryCachedPinProvider::new(
                MockPinentry::new(Some("123456")),
                Duration::from_secs(60),
                None,
            );

            // Prime the in-memory PIN cache via Slot::Authentication (Once).
            let mut auth = MockSigner::new(false, vec![1]);
            assert_eq!(
                sign_with_policy(
                    &mut auth,
                    Slot::Authentication,
                    KeyAlg::EccP256,
                    b"auth",
                    Some(PinPolicy::Once),
                    serial(1234),
                    &provider,
                )
                .unwrap(),
                Some(vec![1])
            );
            assert_eq!(provider.pinentry().prompts(), 1);

            // Slot::Signature (9C) with Default or None must prompt on every signature
            // and never replay the cached PIN.
            for expected in [vec![2], vec![3]] {
                let mut sig = MockSigner::new(false, expected.clone());
                assert_eq!(
                    sign_with_policy(
                        &mut sig,
                        Slot::Signature,
                        KeyAlg::EccP256,
                        b"msg",
                        policy,
                        serial(1234),
                        &provider,
                    )
                    .unwrap(),
                    Some(expected)
                );
                assert_eq!(sig.verifies, 1);
                assert_eq!(sig.signs, 1);
            }
            assert_eq!(provider.pinentry().prompts(), 3);
        }
    }

    #[test]
    fn slot_signature_default_and_none_disable_external_cache_and_prompt_every_time() {
        for policy in [Some(PinPolicy::Default), None] {
            let provider = ExternalCachedPinProvider::new(MockPinentry::new(Some("123456")));

            let mut auth = MockSigner::new(false, vec![1]);
            assert_eq!(
                sign_with_policy(
                    &mut auth,
                    Slot::Authentication,
                    KeyAlg::EccP256,
                    b"auth",
                    Some(PinPolicy::Once),
                    serial(1234),
                    &provider,
                )
                .unwrap(),
                Some(vec![1])
            );

            for expected in [vec![2], vec![3]] {
                let mut sig = MockSigner::new(false, expected.clone());
                assert_eq!(
                    sign_with_policy(
                        &mut sig,
                        Slot::Signature,
                        KeyAlg::EccP256,
                        b"msg",
                        policy,
                        serial(1234),
                        &provider,
                    )
                    .unwrap(),
                    Some(expected)
                );
                assert_eq!(sig.verifies, 1);
                assert_eq!(sig.signs, 1);
            }

            let calls = provider.pinentry().full_calls();
            assert_eq!(calls.len(), 3);
            assert!(calls[0].allow_external_cache);
            assert!(!calls[1].allow_external_cache);
            assert!(!calls[2].allow_external_cache);
        }
    }

    #[test]
    fn card_authentication_default_and_none_behave_safely() {
        // Explicit Default on Slot::CardAuthentication (9E) resolves to Never.
        let mut signer_default = MockSigner::new(true, vec![9]);
        let provider_default = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        assert_eq!(
            sign_with_policy(
                &mut signer_default,
                Slot::CardAuthentication,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Default),
                serial(1234),
                &provider_default,
            )
            .unwrap(),
            Some(vec![9])
        );
        assert_eq!(provider_default.pinentry().prompts(), 0);
        assert_eq!(signer_default.verifies, 0);

        // Missing metadata (None) on 9E tries the operation without prompting first...
        let mut signer_none_no_pin = MockSigner::new(true, vec![10]);
        let provider_none_no_pin = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        assert_eq!(
            sign_with_policy(
                &mut signer_none_no_pin,
                Slot::CardAuthentication,
                KeyAlg::EccP256,
                b"msg",
                None,
                serial(1234),
                &provider_none_no_pin,
            )
            .unwrap(),
            Some(vec![10])
        );
        assert_eq!(provider_none_no_pin.pinentry().prompts(), 0);

        // ...and prompts if the card has a custom PIN policy and returns 6982.
        let mut signer_none_custom_pin = MockSigner::new(false, vec![11]);
        let provider_none_custom_pin = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        assert_eq!(
            sign_with_policy(
                &mut signer_none_custom_pin,
                Slot::CardAuthentication,
                KeyAlg::EccP256,
                b"msg",
                None,
                serial(1234),
                &provider_none_custom_pin,
            )
            .unwrap(),
            Some(vec![11])
        );
        assert_eq!(provider_none_custom_pin.pinentry().prompts(), 1);
        assert_eq!(signer_none_custom_pin.verifies, 1);
    }

    #[derive(Debug, PartialEq, Eq)]
    enum RecordedPivCall {
        SlotPolicy(Slot),
        VerifyPin,
        KeyAgree(Slot),
        ReadDataObject(Vec<u8>),
    }

    struct RecordingPivSlotSession {
        verified: bool,
        policy: Option<(PinPolicy, TouchPolicy)>,
        key_agree_result: Vec<u8>,
        data_objects: HashMap<Vec<u8>, Vec<u8>>,
        calls: Vec<RecordedPivCall>,
    }

    impl RecordingPivSlotSession {
        fn new(verified: bool, policy: Option<(PinPolicy, TouchPolicy)>) -> Self {
            Self {
                verified,
                policy,
                key_agree_result: vec![0xA5; 32],
                data_objects: HashMap::new(),
                calls: Vec::new(),
            }
        }
    }

    impl PivSigner for RecordingPivSlotSession {
        fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
            self.calls.push(RecordedPivCall::VerifyPin);
            if pin == b"123456" {
                self.verified = true;
                Ok(())
            } else {
                Err(TransportError::PivPinRejected {
                    tries_remaining: Some(2),
                })
            }
        }

        fn sign(
            &mut self,
            _slot: Slot,
            _alg: KeyAlg,
            _prepared: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            unreachable!("sign not expected in RecordingPivSlotSession")
        }

        fn key_agree(
            &mut self,
            slot: Slot,
            _alg: KeyAlg,
            _peer_public_key: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.calls.push(RecordedPivCall::KeyAgree(slot));
            if !self.verified && !matches!(self.policy, Some((PinPolicy::Never, _))) {
                return Err(TransportError::PivSecurityNotSatisfied);
            }
            Ok(self.key_agree_result.clone())
        }

        fn decrypt(
            &mut self,
            _slot: Slot,
            _alg: KeyAlg,
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            unreachable!("decrypt not expected in RecordingPivSlotSession")
        }
    }

    impl PivSlotSession for RecordingPivSlotSession {
        fn refresh(&mut self) -> Result<Serial, crate::Error> {
            Ok(serial(42))
        }

        fn read_certificate(&mut self, _slot: Slot) -> Result<Option<Vec<u8>>, TransportError> {
            Ok(None)
        }

        fn read_data_object(
            &mut self,
            tag: &[u8],
        ) -> Result<Option<Zeroizing<Vec<u8>>>, TransportError> {
            self.calls
                .push(RecordedPivCall::ReadDataObject(tag.to_vec()));
            Ok(self.data_objects.get(tag).cloned().map(Zeroizing::new))
        }

        fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, TouchPolicy)> {
            self.calls.push(RecordedPivCall::SlotPolicy(slot));
            self.policy
        }
    }

    #[test]
    fn hybrid_key_agree_always_policy_verifies_without_cache_then_agrees_then_reads_object() {
        let tag = [0x5F, 0xC1, 0x21];
        let mut session =
            RecordingPivSlotSession::new(false, Some((PinPolicy::Always, TouchPolicy::Never)));
        session.data_objects.insert(tag.to_vec(), vec![0x5E; 48]);
        let provider = ExternalCachedPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = hybrid_key_agree_in_session(
            &mut session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &[0x04; 65],
            Some(&tag),
            &provider,
        )
        .unwrap();

        assert_eq!(
            outcome,
            CardOperationOutcome::Completed(PivHybridKeyAgreeOutput {
                shared_secret: Zeroizing::new(vec![0xA5; 32]),
                sealing_key_object: Some(Zeroizing::new(vec![0x5E; 48])),
                pin_policy: Some(PinPolicy::Always),
            })
        );
        assert_eq!(
            session.calls,
            vec![
                RecordedPivCall::SlotPolicy(Slot::Retired(1)),
                RecordedPivCall::VerifyPin,
                RecordedPivCall::KeyAgree(Slot::Retired(1)),
                RecordedPivCall::ReadDataObject(tag.to_vec()),
            ]
        );
        let pin_calls = provider.pinentry().full_calls();
        assert_eq!(pin_calls.len(), 1);
        assert!(!pin_calls[0].allow_external_cache);
    }

    #[test]
    fn hybrid_key_agree_never_policy_without_tag_runs_key_agree_only() {
        let mut session =
            RecordingPivSlotSession::new(false, Some((PinPolicy::Never, TouchPolicy::Never)));
        let provider = ExternalCachedPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = hybrid_key_agree_in_session(
            &mut session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &[0x04; 65],
            None,
            &provider,
        )
        .unwrap();

        assert_eq!(
            outcome,
            CardOperationOutcome::Completed(PivHybridKeyAgreeOutput {
                shared_secret: Zeroizing::new(vec![0xA5; 32]),
                sealing_key_object: None,
                pin_policy: Some(PinPolicy::Never),
            })
        );
        assert_eq!(
            session.calls,
            vec![
                RecordedPivCall::SlotPolicy(Slot::Retired(1)),
                RecordedPivCall::KeyAgree(Slot::Retired(1)),
            ]
        );
        assert_eq!(provider.pinentry().prompts(), 0);
    }
}
