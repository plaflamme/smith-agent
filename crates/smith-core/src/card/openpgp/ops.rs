use keyroost_openpgp::{self as pgp, KeyCrt, PW1_OTHER, PW1_SIGN, PublicKey};
use keyroost_transport::{OpenPgpSession, TransportError};
use zeroize::Zeroizing;

use crate::{
    card::{
        CardOperationOutcome, Serial,
        openpgp::{OpenPgpKeyInfo, session::OpenPgpStatusView},
    },
    pinentry::{
        PinProvider, PinRequest, PinVerifyResult, PromptContext, PromptOperation, PromptOrigin,
        PromptSlot,
    },
};

pub(super) trait OpenPgpOps {
    fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError>;
    fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError>;

    /// Re-open the underlying PC/SC session and re-select the `OpenPGP` applet.
    ///
    /// Returns `Ok(true)` if the reconnected card still has `expected_serial`,
    /// or `Ok(false)` if reconnection is unsupported or a different card is now
    /// present (so callers must not send a PIN intended for `expected_serial`).
    fn reconnect(&mut self, _expected_serial: Serial) -> Result<bool, crate::Error> {
        Ok(false)
    }
}

pub(super) trait OpenPgpSlotSession: OpenPgpOps {
    fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError>;
}

impl OpenPgpOps for OpenPgpSession {
    fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError> {
        Self::verify_pin(self, pw_ref, pin)
    }

    fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::sign(self, digest_info)
    }

    fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::internal_authenticate(self, auth_input)
    }

    fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::decrypt(self, cryptogram)
    }

    fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::decrypt_ecdh(self, ephemeral_point)
    }
}

impl OpenPgpSlotSession for OpenPgpSession {
    fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError> {
        Self::read_public_key(self, crt)
    }
}

fn is_openpgp_stale_apdu_error(err: &crate::Error) -> bool {
    matches!(
        err,
        crate::Error::Transport(TransportError::Apdu {
            sw1: 0x6A,
            sw2: 0x88,
            ..
        })
    )
}

pub(super) fn list_keys_in_session(
    session: &mut (impl OpenPgpSlotSession + ?Sized),
    status: &OpenPgpStatusView<'_>,
    slots: &[KeyCrt],
) -> Result<Vec<OpenPgpKeyInfo>, crate::Error> {
    let mut keys = Vec::new();
    for &slot in slots {
        match read_slot_key(session, status, slot) {
            Ok(Some(key)) => keys.push(key),
            Ok(None) => {}
            Err(err) if err.is_transport_error() => return Err(err),
            Err(err) => {
                tracing::warn!("failed to read OpenPGP slot {slot:?}: {err}");
            }
        }
    }
    Ok(keys)
}

fn read_slot_key(
    session: &mut (impl OpenPgpSlotSession + ?Sized),
    status: &OpenPgpStatusView<'_>,
    slot: KeyCrt,
) -> Result<Option<OpenPgpKeyInfo>, crate::Error> {
    let (raw_attrs, fingerprint) = match slot {
        KeyCrt::Sign => (status.sig_attrs, status.fingerprint_sig),
        KeyCrt::Decrypt => (status.dec_attrs, status.fingerprint_dec),
        KeyCrt::Auth => (status.aut_attrs, status.fingerprint_aut),
    };

    if raw_attrs.is_empty() {
        return Ok(None);
    }

    let attrs = match pgp::parse_algorithm_attributes(raw_attrs) {
        Ok(attrs) => attrs,
        Err(pgp::ParseError::UnsupportedAlgorithm) => return Ok(None),
        Err(err) => return Err(crate::Error::Card(err.to_string())),
    };

    let public_key = match session.read_public_key(slot) {
        Ok(key) => key,
        Err(
            TransportError::OpenPgpParse(_)
            | TransportError::Apdu {
                sw1: 0x6A,
                sw2: 0x88,
                ..
            },
        ) => return Ok(None),
        Err(err) => return Err(err.into()),
    };

    Ok(Some(OpenPgpKeyInfo {
        slot,
        attrs,
        public_key,
        fingerprint,
        aid: status.aid.to_vec(),
        serial: status.serial,
        full_serial: status.full_serial,
    }))
}

fn is_openpgp_wrong_pin(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::OpenPgpPinRejected {
            tries_remaining: Some(1..),
        } | TransportError::Apdu {
            sw1: 0x63,
            sw2: 0xC1..=0xCF,
            ..
        }
    )
}

fn is_openpgp_session_reset_error(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::Pcsc(_)
            | TransportError::Apdu {
                sw1: 0x6A,
                sw2: 0x86 | 0x88,
                ..
            }
            | TransportError::Apdu {
                sw1: 0x6D | 0x6E,
                ..
            }
    )
}

fn classify_openpgp_verify(
    res: Result<(), TransportError>,
) -> Result<PinVerifyResult, crate::Error> {
    match res {
        Ok(()) => Ok(PinVerifyResult::Accepted),
        Err(err) if is_openpgp_wrong_pin(&err) => Ok(PinVerifyResult::Rejected(err.into())),
        Err(err) => Err(err.into()),
    }
}

fn verify_pin_with_reconnect<S: OpenPgpOps + ?Sized>(
    ops: &mut S,
    pw_ref: u8,
    serial: Serial,
    pin: &[u8],
) -> Result<PinVerifyResult, crate::Error> {
    match ops.verify_pin(pw_ref, pin) {
        Ok(()) => Ok(PinVerifyResult::Accepted),
        Err(err) if is_openpgp_wrong_pin(&err) => Ok(PinVerifyResult::Rejected(err.into())),
        Err(err) if is_openpgp_session_reset_error(&err) => {
            tracing::debug!(
                %serial,
                "OpenPGP verify_pin hit reset/deselected session; reconnecting: {err}"
            );
            if ops.reconnect(serial)? {
                classify_openpgp_verify(ops.verify_pin(pw_ref, pin))
            } else {
                Err(err.into())
            }
        }
        Err(err) => Err(err.into()),
    }
}

fn execute_with_pin<S: OpenPgpOps + ?Sized>(
    ops: &mut S,
    pw_ref: u8,
    serial: Serial,
    allow_cache: bool,
    pin_provider: &dyn PinProvider,
    prompt: PromptContext,
    mut op: impl FnMut(&mut S) -> Result<Vec<u8>, TransportError>,
) -> Result<Option<Vec<u8>>, crate::Error> {
    if !allow_cache {
        if !pin_provider.verify_pin(
            PinRequest {
                serial,
                allow_cache: false,
                context: prompt,
            },
            &mut |pin| verify_pin_with_reconnect(ops, pw_ref, serial, pin),
        )? {
            return Ok(None);
        }
        return Ok(Some(op(ops)?));
    }

    match op(ops) {
        Ok(out) => Ok(Some(out)),
        Err(TransportError::Apdu {
            sw1: 0x69,
            sw2: 0x82,
            ..
        }) => {
            if !pin_provider.verify_pin(
                PinRequest {
                    serial,
                    allow_cache: true,
                    context: prompt,
                },
                &mut |pin| verify_pin_with_reconnect(ops, pw_ref, serial, pin),
            )? {
                return Ok(None);
            }
            Ok(Some(op(ops)?))
        }
        Err(err) => Err(err.into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_checked<S: OpenPgpOps + ?Sized>(
    ops: &mut S,
    pw_ref: u8,
    current_serial: Serial,
    expected_serial: Serial,
    allow_cache: bool,
    pin_provider: &dyn PinProvider,
    prompt: PromptContext,
    op: impl FnMut(&mut S) -> Result<Vec<u8>, TransportError>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    if current_serial != expected_serial {
        tracing::debug!(
            %expected_serial,
            %current_serial,
            "OpenPGP card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    match execute_with_pin(
        ops,
        pw_ref,
        current_serial,
        allow_cache,
        pin_provider,
        prompt,
        op,
    ) {
        Ok(Some(output)) => Ok(CardOperationOutcome::Completed(output)),
        Ok(None) => Ok(CardOperationOutcome::UserCancelled),
        Err(err) if is_openpgp_stale_apdu_error(&err) => {
            tracing::debug!("OpenPGP card operation failed with stale APDU error: {err}");
            Ok(CardOperationOutcome::NotFound)
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sign_raw_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    slot: KeyCrt,
    current_serial: Serial,
    expected_serial: Serial,
    pw1_valid_multiple: bool,
    data: &[u8],
    origin: PromptOrigin,
    pin_provider: &dyn PinProvider,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    let (pw_ref, allow_cache) = match slot {
        KeyCrt::Sign => (PW1_SIGN, pw1_valid_multiple),
        KeyCrt::Auth => (PW1_OTHER, true),
        KeyCrt::Decrypt => {
            return Err(crate::Error::Card(
                "OpenPGP decrypt slot cannot be used for signing".into(),
            ));
        }
    };

    execute_checked(
        ops,
        pw_ref,
        current_serial,
        expected_serial,
        allow_cache,
        pin_provider,
        PromptContext {
            operation: PromptOperation::Sign,
            slot: PromptSlot::OpenPgp(slot),
            origin,
        },
        |s| match slot {
            KeyCrt::Sign => s.sign(data),
            KeyCrt::Auth => s.internal_authenticate(data),
            KeyCrt::Decrypt => unreachable!(),
        },
    )
}

fn wrap_zeroizing_outcome(
    outcome: CardOperationOutcome<Vec<u8>>,
) -> CardOperationOutcome<Zeroizing<Vec<u8>>> {
    match outcome {
        CardOperationOutcome::Completed(bytes) => {
            CardOperationOutcome::Completed(Zeroizing::new(bytes))
        }
        CardOperationOutcome::UserCancelled => CardOperationOutcome::UserCancelled,
        CardOperationOutcome::NotFound => CardOperationOutcome::NotFound,
    }
}

pub(super) fn decrypt_rsa_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    current_serial: Serial,
    expected_serial: Serial,
    cryptogram: &[u8],
    pin_provider: &dyn PinProvider,
) -> Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, crate::Error> {
    execute_checked(
        ops,
        PW1_OTHER,
        current_serial,
        expected_serial,
        true,
        pin_provider,
        PromptContext {
            operation: PromptOperation::Decrypt,
            slot: PromptSlot::OpenPgp(KeyCrt::Decrypt),
            origin: PromptOrigin::Unspecified,
        },
        |s| s.decrypt(cryptogram),
    )
    .map(wrap_zeroizing_outcome)
}

pub(super) fn decrypt_ecdh_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    current_serial: Serial,
    expected_serial: Serial,
    ephemeral_point: &[u8],
    pin_provider: &dyn PinProvider,
) -> Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, crate::Error> {
    execute_checked(
        ops,
        PW1_OTHER,
        current_serial,
        expected_serial,
        true,
        pin_provider,
        PromptContext {
            operation: PromptOperation::Decrypt,
            slot: PromptSlot::OpenPgp(KeyCrt::Decrypt),
            origin: PromptOrigin::Unspecified,
        },
        |s| s.decrypt_ecdh(ephemeral_point),
    )
    .map(wrap_zeroizing_outcome)
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::{
        OpenPgpOps, OpenPgpSlotSession, decrypt_ecdh_in_session, decrypt_rsa_in_session,
        execute_with_pin, list_keys_in_session, sign_raw_in_session,
    };
    use crate::{
        card::{
            CardOperationOutcome,
            openpgp::session::OpenPgpStatusView,
            test_support::{MockPinentry, PromptCall, serial},
        },
        pin_cache::MemoryCachedPinProvider,
        pinentry::{
            DirectPinProvider, PinProvider, PromptContext, PromptOperation, PromptOrigin,
            PromptSlot,
        },
    };
    use keyroost_openpgp::{
        AlgorithmAttributes, Curve, EccKind, KeyCrt, PW1_OTHER, PW1_SIGN, PublicKey,
    };
    use keyroost_transport::TransportError;
    use std::time::Duration;

    type VerifyHandler = fn(&[u8]) -> Result<(), TransportError>;

    struct MockOps {
        verified: bool,
        verified_refs: Vec<u8>,
        verified_pins: Vec<Vec<u8>>,
        signs: usize,
        authenticates: usize,
        rsa_decrypts: usize,
        ecdh_decrypts: usize,
        last_input: Vec<u8>,
        result: Vec<u8>,
        error: Option<fn() -> TransportError>,
        verify_handler: VerifyHandler,
    }

    impl MockOps {
        fn new(verified: bool, result: Vec<u8>) -> Self {
            Self {
                verified,
                verified_refs: Vec::new(),
                verified_pins: Vec::new(),
                signs: 0,
                authenticates: 0,
                rsa_decrypts: 0,
                ecdh_decrypts: 0,
                last_input: Vec::new(),
                result,
                error: None,
                verify_handler: |pin| {
                    if pin == b"123456" {
                        Ok(())
                    } else {
                        Err(TransportError::OpenPgpPinRejected {
                            tries_remaining: Some(2),
                        })
                    }
                },
            }
        }
    }

    impl OpenPgpOps for MockOps {
        fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError> {
            self.verified_refs.push(pw_ref);
            self.verified_pins.push(pin.to_vec());
            (self.verify_handler)(pin)?;
            self.verified = true;
            Ok(())
        }

        fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.signs += 1;
            self.last_input = digest_info.to_vec();
            if let Some(err) = self.error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "PSO:CDS",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(self.result.clone())
        }

        fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.authenticates += 1;
            self.last_input = auth_input.to_vec();
            if let Some(err) = self.error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "INTERNAL AUTHENTICATE",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(self.result.clone())
        }

        fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.rsa_decrypts += 1;
            self.last_input = cryptogram.to_vec();
            if let Some(err) = self.error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "PSO:DECIPHER",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(self.result.clone())
        }

        fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ecdh_decrypts += 1;
            self.last_input = ephemeral_point.to_vec();
            if let Some(err) = self.error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "PSO:DECIPHER",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(self.result.clone())
        }
    }

    fn sign_with_pin_helper(
        ops: &mut impl OpenPgpOps,
        slot: KeyCrt,
        prepared: &[u8],
        serial: crate::card::Serial,
        pin_provider: &dyn PinProvider,
    ) -> Result<Option<Vec<u8>>, crate::Error> {
        let pw_ref = match slot {
            KeyCrt::Sign => PW1_SIGN,
            KeyCrt::Auth => PW1_OTHER,
            KeyCrt::Decrypt => {
                return Err(crate::Error::Card(
                    "OpenPGP decrypt slot cannot be used for signing".into(),
                ));
            }
        };
        execute_with_pin(
            ops,
            pw_ref,
            serial,
            true,
            pin_provider,
            PromptContext {
                operation: PromptOperation::Sign,
                slot: PromptSlot::OpenPgp(slot),
                origin: PromptOrigin::Unspecified,
            },
            |s| match slot {
                KeyCrt::Sign => s.sign(prepared),
                KeyCrt::Auth => s.internal_authenticate(prepared),
                KeyCrt::Decrypt => unreachable!(),
            },
        )
    }

    #[test]
    fn already_verified_card_signs_without_prompting() {
        let mut signer = MockOps::new(true, vec![1, 2, 3]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = sign_with_pin_helper(
            &mut signer,
            KeyCrt::Sign,
            b"digest",
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, Some(vec![1, 2, 3]));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verified_refs, [] as [u8; 0]);
        assert_eq!(signer.signs, 1);
        assert_eq!(signer.authenticates, 0);

        let mut auth_signer = MockOps::new(true, vec![4, 5, 6]);
        let auth_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let auth_res = sign_with_pin_helper(
            &mut auth_signer,
            KeyCrt::Auth,
            b"digest",
            serial(1234),
            &auth_provider,
        )
        .unwrap();

        assert_eq!(auth_res, Some(vec![4, 5, 6]));
        assert_eq!(auth_provider.pinentry().prompts(), 0);
        assert_eq!(auth_signer.verified_refs, [] as [u8; 0]);
        assert_eq!(auth_signer.signs, 0);
        assert_eq!(auth_signer.authenticates, 1);
    }

    #[test]
    fn sign_slot_verifies_pw1_sign_and_retries_pso_sign() {
        let mut signer = MockOps::new(false, vec![1, 2, 3]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = sign_with_pin_helper(
            &mut signer,
            KeyCrt::Sign,
            b"digest",
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, Some(vec![1, 2, 3]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verified_refs, vec![PW1_SIGN]);
        assert_eq!(signer.signs, 2);
        assert_eq!(signer.authenticates, 0);
    }

    #[test]
    fn auth_slot_verifies_pw1_other_and_retries_internal_authenticate() {
        let mut signer = MockOps::new(false, vec![4, 5, 6]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = sign_with_pin_helper(
            &mut signer,
            KeyCrt::Auth,
            b"digest",
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, Some(vec![4, 5, 6]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verified_refs, vec![PW1_OTHER]);
        assert_eq!(signer.signs, 0);
        assert_eq!(signer.authenticates, 2);
    }

    #[test]
    fn cancelled_pin_returns_none_without_verifying() {
        let mut signer = MockOps::new(false, vec![7, 8, 9]);
        let provider = DirectPinProvider::new(MockPinentry::new(None));
        let res = sign_with_pin_helper(
            &mut signer,
            KeyCrt::Auth,
            b"digest",
            serial(1234),
            &provider,
        )
        .unwrap();

        assert_eq!(res, None);
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verified_refs, [] as [u8; 0]);
        assert_eq!(signer.signs, 0);
        assert_eq!(signer.authenticates, 1);
    }

    #[test]
    fn non_security_error_propagates_without_prompting() {
        let mut signer = MockOps::new(false, vec![]);
        signer.error = Some(|| TransportError::Apdu {
            label: "INTERNAL AUTHENTICATE",
            sw1: 0x6A,
            sw2: 0x88,
        });
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let err = sign_with_pin_helper(
            &mut signer,
            KeyCrt::Auth,
            b"digest",
            serial(1234),
            &provider,
        )
        .unwrap_err();

        assert!(matches!(err, crate::Error::Transport(_)));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verified_refs, [] as [u8; 0]);
        assert_eq!(signer.signs, 0);
        assert_eq!(signer.authenticates, 1);
    }

    #[test]
    fn classify_openpgp_verify_maps_wrong_pin_to_rejected_and_other_errors_to_fatal() {
        assert!(matches!(
            super::classify_openpgp_verify(Ok(())),
            Ok(crate::pinentry::PinVerifyResult::Accepted)
        ));
        for err in [
            TransportError::OpenPgpPinRejected {
                tries_remaining: Some(2),
            },
            TransportError::Apdu {
                label: "VERIFY",
                sw1: 0x63,
                sw2: 0xC1,
            },
        ] {
            assert!(matches!(
                super::classify_openpgp_verify(Err(err)),
                Ok(crate::pinentry::PinVerifyResult::Rejected(_))
            ));
        }
        for err in [
            TransportError::OpenPgpPinRejected {
                tries_remaining: Some(0),
            },
            TransportError::OpenPgpPinRejected {
                tries_remaining: None,
            },
            TransportError::Apdu {
                label: "VERIFY",
                sw1: 0x69,
                sw2: 0x83,
            },
        ] {
            assert!(super::classify_openpgp_verify(Err(err)).is_err());
        }
    }

    #[tokio::test]
    async fn execute_with_pin_allows_caching_across_operations() {
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );

        let mut ops1 = MockOps::new(false, vec![1, 2, 3]);
        assert_eq!(
            sign_with_pin_helper(&mut ops1, KeyCrt::Sign, b"digest", serial(1234), &provider)
                .unwrap(),
            Some(vec![1, 2, 3])
        );

        let mut ops2 = MockOps::new(false, vec![4, 5, 6]);
        assert_eq!(
            sign_with_pin_helper(&mut ops2, KeyCrt::Auth, b"digest", serial(1234), &provider)
                .unwrap(),
            Some(vec![4, 5, 6])
        );
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(ops2.verified_refs, vec![PW1_OTHER]);
    }

    struct MockSlotSession {
        ops: MockOps,
        pubkey_reads: Vec<KeyCrt>,
        sign_key: Option<PublicKey>,
        decrypt_key: Option<PublicKey>,
        auth_key: Option<PublicKey>,
    }

    impl MockSlotSession {
        fn new(verified: bool, result: Vec<u8>) -> Self {
            Self {
                ops: MockOps::new(verified, result),
                pubkey_reads: Vec::new(),
                sign_key: None,
                decrypt_key: None,
                auth_key: None,
            }
        }
    }

    impl OpenPgpOps for MockSlotSession {
        fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError> {
            self.ops.verify_pin(pw_ref, pin)
        }

        fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ops.sign(digest_info)
        }

        fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ops.internal_authenticate(auth_input)
        }

        fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ops.decrypt(cryptogram)
        }

        fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ops.decrypt_ecdh(ephemeral_point)
        }
    }

    impl OpenPgpSlotSession for MockSlotSession {
        fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError> {
            self.pubkey_reads.push(crt);
            let key = match crt {
                KeyCrt::Sign => self.sign_key.clone(),
                KeyCrt::Decrypt => self.decrypt_key.clone(),
                KeyCrt::Auth => self.auth_key.clone(),
            };
            key.ok_or(TransportError::Apdu {
                label: "GET PUBLIC KEY",
                sw1: 0x6A,
                sw2: 0x88,
            })
        }
    }

    #[test]
    fn list_keys_discovers_all_three_slots_including_decrypt() {
        // EdDSA (0x16) + Ed25519 OID (1.3.6.1.4.1.11591.15.1)
        let ed25519_raw = [0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
        // ECDH (0x12) + X25519 OID (1.3.6.1.4.1.3029.1.5.1)
        let x25519_raw = [
            0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
        ];

        let aid = [
            0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06, 0x01, 0x02, 0x03, 0x04,
            0x00, 0x00,
        ];
        let status = OpenPgpStatusView {
            aid: &aid,
            sig_attrs: &ed25519_raw,
            dec_attrs: &x25519_raw,
            aut_attrs: &ed25519_raw,
            fingerprint_sig: [0x11; 20],
            fingerprint_dec: [0x22; 20],
            fingerprint_aut: [0x33; 20],
            serial: Some(0x0102_0304),
            full_serial: serial(0x0102_0304),
        };

        let mut session = MockSlotSession::new(true, vec![]);
        session.sign_key = Some(PublicKey::Ecc {
            point: vec![0xA1; 32],
        });
        session.decrypt_key = Some(PublicKey::Ecc {
            point: vec![0xB2; 32],
        });
        session.auth_key = Some(PublicKey::Ecc {
            point: vec![0xC3; 32],
        });

        let keys = list_keys_in_session(
            &mut session,
            &status,
            &[KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth],
        )
        .unwrap();

        assert_eq!(
            session.pubkey_reads,
            vec![KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth]
        );
        assert_eq!(keys.len(), 3);

        assert_eq!(keys[0].slot, KeyCrt::Sign);
        assert_eq!(keys[0].fingerprint, [0x11; 20]);
        assert_eq!(keys[0].aid, aid);
        assert_eq!(keys[0].serial, Some(0x0102_0304));
        assert_eq!(keys[0].full_serial, serial(0x0102_0304));
        assert_eq!(
            keys[0].attrs,
            AlgorithmAttributes::Ecc {
                kind: EccKind::EdDsa,
                curve: Curve::Ed25519,
                import_with_public_key: false,
            }
        );

        assert_eq!(keys[1].slot, KeyCrt::Decrypt);
        assert_eq!(keys[1].fingerprint, [0x22; 20]);
        assert_eq!(
            keys[1].attrs,
            AlgorithmAttributes::Ecc {
                kind: EccKind::Ecdh,
                curve: Curve::X25519,
                import_with_public_key: false,
            }
        );

        assert_eq!(keys[2].slot, KeyCrt::Auth);
        assert_eq!(keys[2].fingerprint, [0x33; 20]);
    }

    #[test]
    fn sign_raw_handles_serial_mismatch_stale_apdu_and_cancel() {
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let mut ops = MockOps::new(true, vec![0xBB; 64]);

        // Serial mismatch -> NotFound without signing
        let mismatch = sign_raw_in_session(
            &mut ops,
            KeyCrt::Auth,
            serial(88),
            serial(77),
            true,
            b"challenge",
            PromptOrigin::Unspecified,
            &provider,
        )
        .unwrap();
        assert_eq!(mismatch, CardOperationOutcome::NotFound);
        assert_eq!(ops.authenticates, 0);

        // Stale APDU (6A88) -> NotFound
        let mut stale_ops = MockOps::new(true, vec![]);
        stale_ops.error = Some(|| TransportError::Apdu {
            label: "INTERNAL AUTHENTICATE",
            sw1: 0x6A,
            sw2: 0x88,
        });
        let stale = sign_raw_in_session(
            &mut stale_ops,
            KeyCrt::Auth,
            serial(77),
            serial(77),
            true,
            b"challenge",
            PromptOrigin::Unspecified,
            &provider,
        )
        .unwrap();
        assert_eq!(stale, CardOperationOutcome::NotFound);

        // User cancel -> UserCancelled
        let mut cancel_ops = MockOps::new(false, vec![0xBB; 64]);
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        let cancelled = sign_raw_in_session(
            &mut cancel_ops,
            KeyCrt::Auth,
            serial(77),
            serial(77),
            true,
            b"challenge",
            PromptOrigin::Unspecified,
            &cancel_provider,
        )
        .unwrap();
        assert_eq!(cancelled, CardOperationOutcome::UserCancelled);
        assert_eq!(cancel_provider.pinentry().prompts(), 1);
    }

    #[test]
    fn decrypt_rsa_verifies_pw1_other_forwards_prompt_context_and_returns_plaintext() {
        let mut ops = MockOps::new(false, b"recovered-session-key".to_vec());
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = decrypt_rsa_in_session(
            &mut ops,
            serial(42),
            serial(42),
            b"rsa-cryptogram",
            &provider,
        )
        .unwrap();

        assert_eq!(
            outcome,
            CardOperationOutcome::Completed(Zeroizing::new(b"recovered-session-key".to_vec()))
        );
        assert_eq!(ops.rsa_decrypts, 2);
        assert_eq!(ops.ecdh_decrypts, 0);
        assert_eq!(ops.last_input, b"rsa-cryptogram");
        assert_eq!(ops.verified_refs, vec![PW1_OTHER]);
        assert_eq!(
            provider.pinentry().full_calls(),
            vec![PromptCall {
                allow_external_cache: false,
                error: None,
                context: PromptContext {
                    operation: PromptOperation::Decrypt,
                    slot: PromptSlot::OpenPgp(KeyCrt::Decrypt),
                    origin: PromptOrigin::Unspecified,
                },
            }]
        );
    }

    #[test]
    fn decrypt_rsa_handles_serial_mismatch_stale_apdu_and_cancel() {
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let mut ops = MockOps::new(true, b"plain".to_vec());

        assert_eq!(
            decrypt_rsa_in_session(&mut ops, serial(99), serial(42), b"ct", &provider).unwrap(),
            CardOperationOutcome::NotFound
        );
        assert_eq!(ops.rsa_decrypts, 0);

        let mut stale_ops = MockOps::new(true, vec![]);
        stale_ops.error = Some(|| TransportError::Apdu {
            label: "PSO:DECIPHER",
            sw1: 0x6A,
            sw2: 0x88,
        });
        assert_eq!(
            decrypt_rsa_in_session(&mut stale_ops, serial(42), serial(42), b"ct", &provider)
                .unwrap(),
            CardOperationOutcome::NotFound
        );

        let mut cancel_ops = MockOps::new(false, b"plain".to_vec());
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        assert_eq!(
            decrypt_rsa_in_session(
                &mut cancel_ops,
                serial(42),
                serial(42),
                b"ct",
                &cancel_provider,
            )
            .unwrap(),
            CardOperationOutcome::UserCancelled
        );
    }

    #[tokio::test]
    async fn decrypt_ecdh_verifies_pw1_other_and_returns_shared_secret() {
        let mut ops = MockOps::new(false, vec![0x55; 32]);
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );

        let outcome =
            decrypt_ecdh_in_session(&mut ops, serial(77), serial(77), &[0x40; 33], &provider)
                .unwrap();

        assert_eq!(
            outcome,
            CardOperationOutcome::Completed(Zeroizing::new(vec![0x55; 32]))
        );
        assert_eq!(ops.ecdh_decrypts, 2);
        assert_eq!(ops.rsa_decrypts, 0);
        assert_eq!(ops.last_input, vec![0x40; 33]);
        assert_eq!(ops.verified_refs, vec![PW1_OTHER]);
        assert_eq!(
            provider.pinentry().full_calls(),
            vec![PromptCall {
                allow_external_cache: false,
                error: None,
                context: PromptContext {
                    operation: PromptOperation::Decrypt,
                    slot: PromptSlot::OpenPgp(KeyCrt::Decrypt),
                    origin: PromptOrigin::Unspecified,
                },
            }]
        );

        // Second call hits PIN cache without re-prompting.
        let mut ops2 = MockOps::new(false, vec![0x66; 32]);
        let outcome2 =
            decrypt_ecdh_in_session(&mut ops2, serial(77), serial(77), &[0x41; 33], &provider)
                .unwrap();
        assert_eq!(
            outcome2,
            CardOperationOutcome::Completed(Zeroizing::new(vec![0x66; 32]))
        );
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(ops2.verified_refs, vec![PW1_OTHER]);
    }

    #[tokio::test]
    async fn forcesig_disables_pin_cache_for_pw1_sign_and_prompts_every_signature() {
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );

        // Prime the in-memory PIN cache via Auth (PW1_OTHER).
        let mut auth_ops = MockOps::new(false, vec![0xAA; 64]);
        assert_eq!(
            sign_raw_in_session(
                &mut auth_ops,
                KeyCrt::Auth,
                serial(77),
                serial(77),
                false,
                b"challenge",
                PromptOrigin::Unspecified,
                &provider,
            )
            .unwrap(),
            CardOperationOutcome::Completed(vec![0xAA; 64])
        );
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(auth_ops.verified_refs, vec![PW1_OTHER]);

        // With pw1_valid_multiple = false (forcesig), every Sign (PW1_SIGN) must
        // prompt pinentry directly and bypass the cached PIN.
        for expected in [vec![0x11; 64], vec![0x22; 64]] {
            let mut sig_ops = MockOps::new(false, expected.clone());
            assert_eq!(
                sign_raw_in_session(
                    &mut sig_ops,
                    KeyCrt::Sign,
                    serial(77),
                    serial(77),
                    false,
                    b"digest",
                    PromptOrigin::Unspecified,
                    &provider,
                )
                .unwrap(),
                CardOperationOutcome::Completed(expected)
            );
            assert_eq!(sig_ops.verified_refs, vec![PW1_SIGN]);
            assert_eq!(sig_ops.signs, 1);
        }
        assert_eq!(provider.pinentry().prompts(), 3);

        // With pw1_valid_multiple = true, Sign may reuse the cached PIN.
        let mut cached_sig_ops = MockOps::new(false, vec![0x33; 64]);
        assert_eq!(
            sign_raw_in_session(
                &mut cached_sig_ops,
                KeyCrt::Sign,
                serial(77),
                serial(77),
                true,
                b"digest",
                PromptOrigin::Unspecified,
                &provider,
            )
            .unwrap(),
            CardOperationOutcome::Completed(vec![0x33; 64])
        );
        assert_eq!(provider.pinentry().prompts(), 3);
        assert_eq!(cached_sig_ops.verified_refs, vec![PW1_SIGN]);
    }

    #[test]
    fn forcesig_disables_external_pin_cache_for_pw1_sign() {
        use crate::pinentry::ExternalCachedPinProvider;

        let provider = ExternalCachedPinProvider::new(MockPinentry::new(Some("123456")));

        let mut sig_forcesig = MockOps::new(false, vec![0x11; 64]);
        assert_eq!(
            sign_raw_in_session(
                &mut sig_forcesig,
                KeyCrt::Sign,
                serial(77),
                serial(77),
                false,
                b"digest",
                PromptOrigin::Unspecified,
                &provider,
            )
            .unwrap(),
            CardOperationOutcome::Completed(vec![0x11; 64])
        );

        let mut sig_multi = MockOps::new(false, vec![0x22; 64]);
        assert_eq!(
            sign_raw_in_session(
                &mut sig_multi,
                KeyCrt::Sign,
                serial(77),
                serial(77),
                true,
                b"digest",
                PromptOrigin::Unspecified,
                &provider,
            )
            .unwrap(),
            CardOperationOutcome::Completed(vec![0x22; 64])
        );

        let calls = provider.pinentry().full_calls();
        assert_eq!(calls.len(), 2);
        assert!(!calls[0].allow_external_cache);
        assert!(calls[1].allow_external_cache);
    }

    struct ReconnectingMockOps {
        first_verify_err: Option<TransportError>,
        reconnect_result: bool,
        reconnect_calls: usize,
        verify_calls: usize,
        verified: bool,
    }

    impl OpenPgpOps for ReconnectingMockOps {
        fn verify_pin(&mut self, _pw_ref: u8, _pin: &[u8]) -> Result<(), TransportError> {
            self.verify_calls += 1;
            if let Some(err) = self.first_verify_err.take() {
                return Err(err);
            }
            self.verified = true;
            Ok(())
        }

        fn sign(&mut self, _digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "PSO:CDS",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(vec![0x77; 64])
        }

        fn internal_authenticate(&mut self, _auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
            unreachable!()
        }

        fn decrypt(&mut self, _cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
            unreachable!()
        }

        fn decrypt_ecdh(&mut self, _ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
            unreachable!()
        }

        fn reconnect(&mut self, _expected_serial: super::Serial) -> Result<bool, crate::Error> {
            self.reconnect_calls += 1;
            Ok(self.reconnect_result)
        }
    }

    #[test]
    fn sign_reconnects_once_on_reset_or_deselected_session_during_verify_pin() {
        for err in [
            TransportError::Pcsc(pcsc::Error::ResetCard),
            TransportError::Apdu {
                label: "VERIFY",
                sw1: 0x6A,
                sw2: 0x86,
            },
        ] {
            let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
            let mut ops = ReconnectingMockOps {
                first_verify_err: Some(err),
                reconnect_result: true,
                reconnect_calls: 0,
                verify_calls: 0,
                verified: false,
            };

            let outcome = sign_raw_in_session(
                &mut ops,
                KeyCrt::Sign,
                serial(77),
                serial(77),
                false,
                b"digest",
                PromptOrigin::Unspecified,
                &provider,
            )
            .unwrap();

            assert_eq!(outcome, CardOperationOutcome::Completed(vec![0x77; 64]));
            assert_eq!(ops.reconnect_calls, 1);
            assert_eq!(ops.verify_calls, 2);
            assert_eq!(provider.pinentry().prompts(), 1);
        }
    }

    #[test]
    fn sign_does_not_retry_pin_when_reconnect_sees_different_card() {
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let mut ops = ReconnectingMockOps {
            first_verify_err: Some(TransportError::Pcsc(pcsc::Error::ResetCard)),
            reconnect_result: false,
            reconnect_calls: 0,
            verify_calls: 0,
            verified: false,
        };

        let err = sign_raw_in_session(
            &mut ops,
            KeyCrt::Sign,
            serial(77),
            serial(77),
            false,
            b"digest",
            PromptOrigin::Unspecified,
            &provider,
        )
        .unwrap_err();

        assert!(err.is_transport_error());
        assert_eq!(ops.reconnect_calls, 1);
        assert_eq!(ops.verify_calls, 1);
        assert_eq!(provider.pinentry().prompts(), 1);
    }

    // Ed25519 OpenPGP algorithm attributes: alg_id 0x16 + Ed25519 OID (9 bytes).
}
