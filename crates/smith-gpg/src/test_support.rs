use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use keyroost_openpgp::{AlgorithmAttributes, KeyCrt};
use zeroize::Zeroizing;

use smith_core::{
    BoxFuture, Error,
    card::{CardOperationOutcome, OpenPgpCardStatus, OpenPgpKeyInfo, Serial},
};

use crate::{
    backend::{
        GpgApplet, GpgDecryptOutput, GpgHashAlgo, GpgKeyInfo, GpgOpError, normalize_rsa_cryptogram,
    },
    keygrip::compute_keygrip,
    openpgp::{OpenPgpCachedKey, ecdh_card_point, prepare_sign_input, x25519_shared_secret_output},
    server::GPG_OPENPGP_SLOTS,
    sexp::EncVal,
};

#[derive(Clone)]
pub(super) struct MockCallRecord {
    pub(super) slot: Option<KeyCrt>,
    pub(super) expected_serial: Serial,
    pub(super) input: Vec<u8>,
}

struct MockCardState {
    status: Option<OpenPgpCardStatus>,
    keys: Vec<OpenPgpKeyInfo>,
    list_calls: usize,
    disconnect_calls: usize,
    sign_responses: VecDeque<Result<CardOperationOutcome<Vec<u8>>, Error>>,
    rsa_decrypt_responses: VecDeque<Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, Error>>,
    ecdh_decrypt_responses: VecDeque<Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, Error>>,
    sign_calls: Vec<MockCallRecord>,
    rsa_decrypt_calls: Vec<MockCallRecord>,
    ecdh_decrypt_calls: Vec<MockCallRecord>,
}

#[derive(Clone)]
pub(super) struct MockCard {
    state: Arc<Mutex<MockCardState>>,
}

impl MockCard {
    pub(super) fn new(keys: Vec<OpenPgpKeyInfo>) -> Self {
        Self::build(None, keys)
    }

    pub(super) fn with_status(status: OpenPgpCardStatus, keys: Vec<OpenPgpKeyInfo>) -> Self {
        Self::build(Some(status), keys)
    }

    fn build(status: Option<OpenPgpCardStatus>, keys: Vec<OpenPgpKeyInfo>) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockCardState {
                status,
                keys,
                list_calls: 0,
                disconnect_calls: 0,
                sign_responses: VecDeque::new(),
                rsa_decrypt_responses: VecDeque::new(),
                ecdh_decrypt_responses: VecDeque::new(),
                sign_calls: Vec::new(),
                rsa_decrypt_calls: Vec::new(),
                ecdh_decrypt_calls: Vec::new(),
            })),
        }
    }

    pub(super) fn push_sign(&self, resp: Result<CardOperationOutcome<Vec<u8>>, Error>) {
        self.state.lock().unwrap().sign_responses.push_back(resp);
    }

    pub(super) fn push_rsa_decrypt(&self, resp: Result<CardOperationOutcome<Vec<u8>>, Error>) {
        self.state
            .lock()
            .unwrap()
            .rsa_decrypt_responses
            .push_back(resp.map(wrap_zeroizing));
    }

    pub(super) fn push_ecdh_decrypt(&self, resp: Result<CardOperationOutcome<Vec<u8>>, Error>) {
        self.state
            .lock()
            .unwrap()
            .ecdh_decrypt_responses
            .push_back(resp.map(wrap_zeroizing));
    }

    pub(super) fn set_keys(&self, keys: Vec<OpenPgpKeyInfo>) {
        self.state.lock().unwrap().keys = keys;
    }

    pub(super) fn list_calls(&self) -> usize {
        self.state.lock().unwrap().list_calls
    }

    pub(super) fn disconnect_calls(&self) -> usize {
        self.state.lock().unwrap().disconnect_calls
    }

    pub(super) fn sign_calls(&self) -> Vec<MockCallRecord> {
        self.state.lock().unwrap().sign_calls.clone()
    }

    pub(super) fn rsa_decrypt_calls(&self) -> Vec<MockCallRecord> {
        self.state.lock().unwrap().rsa_decrypt_calls.clone()
    }

    pub(super) fn ecdh_decrypt_calls(&self) -> Vec<MockCallRecord> {
        self.state.lock().unwrap().ecdh_decrypt_calls.clone()
    }
}

fn wrap_zeroizing(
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

fn default_test_aid() -> Vec<u8> {
    vec![0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04]
}

fn synthesize_status(st: &MockCardState) -> OpenPgpCardStatus {
    let aid = st
        .keys
        .first()
        .map_or_else(default_test_aid, |k| k.aid.clone());
    let full_serial = st
        .keys
        .first()
        .map_or_else(|| Serial::new(1).unwrap(), |k| k.full_serial);
    let mut status = OpenPgpCardStatus {
        reader: "Mock Reader 00 00".to_owned(),
        aid,
        sig_attrs: Vec::new(),
        dec_attrs: Vec::new(),
        aut_attrs: Vec::new(),
        fingerprint_sig: [0u8; 20],
        fingerprint_dec: [0u8; 20],
        fingerprint_aut: [0u8; 20],
        tries_pw1: 3,
        tries_rc: 0,
        tries_pw3: 3,
        pw1_valid_multiple: true,
        signature_count: Some(0),
        serial: u32::try_from(full_serial.get()).ok(),
        full_serial,
    };
    for key in &st.keys {
        match key.slot {
            KeyCrt::Sign => status.fingerprint_sig = key.fingerprint,
            KeyCrt::Decrypt => status.fingerprint_dec = key.fingerprint,
            KeyCrt::Auth => status.fingerprint_aut = key.fingerprint,
        }
    }
    status
}

fn key_info_for(info: &smith_core::card::OpenPgpKeyInfo) -> GpgKeyInfo {
    let card_id = if info.aid.is_empty() {
        "-".to_owned()
    } else {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(info.aid.len() * 2);
        for b in &info.aid {
            let _ = write!(out, "{b:02X}");
        }
        out
    };
    let idstr = match info.slot {
        KeyCrt::Sign => "OPENPGP.1",
        KeyCrt::Decrypt => "OPENPGP.2",
        KeyCrt::Auth => "OPENPGP.3",
    };
    GpgKeyInfo {
        keygrip: compute_keygrip(info.attrs, &info.public_key)
            .expect("test keys must have valid keygrips"),
        card_id,
        idstr: idstr.to_owned(),
    }
}

impl GpgApplet for MockCard {
    type Meta = OpenPgpCachedKey;

    fn name(&self) -> &'static str {
        "MockOpenPGP"
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        self.state.lock().unwrap().disconnect_calls += 1;
        Box::pin(std::future::ready(()))
    }

    fn list_keys(&self) -> BoxFuture<'_, Result<Vec<(GpgKeyInfo, Self::Meta)>, Error>> {
        let mut st = self.state.lock().unwrap();
        st.list_calls += 1;
        let keys: Vec<(GpgKeyInfo, OpenPgpCachedKey)> = st
            .keys
            .iter()
            .filter(|k| GPG_OPENPGP_SLOTS.contains(&k.slot))
            .map(|k| {
                (
                    key_info_for(k),
                    OpenPgpCachedKey {
                        slot: k.slot,
                        attrs: k.attrs,
                        serial: k.full_serial,
                    },
                )
            })
            .collect();
        Box::pin(std::future::ready(Ok(keys)))
    }

    fn sign_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        hash_algo: Option<GpgHashAlgo>,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<CardOperationOutcome<Vec<u8>>, GpgOpError>> {
        Box::pin(async move {
            let prepared = prepare_sign_input(meta.attrs, hash_algo, digest)?;
            let mut st = self.state.lock().unwrap();
            st.sign_calls.push(MockCallRecord {
                slot: Some(meta.slot),
                expected_serial: meta.serial,
                input: prepared,
            });
            let outcome = st
                .sign_responses
                .pop_front()
                .unwrap_or(Ok(CardOperationOutcome::NotFound))
                .map_err(GpgOpError::Card)?;
            encode_mock_signature(meta.attrs, outcome)
        })
    }

    fn decrypt_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        enc_val: &'a EncVal,
    ) -> BoxFuture<'a, Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError>> {
        Box::pin(async move {
            match (enc_val, meta.attrs) {
                (EncVal::Rsa { a }, AlgorithmAttributes::Rsa(rsa)) => {
                    let cryptogram = normalize_rsa_cryptogram(a, rsa.n_bits)
                        .map_err(|msg| GpgOpError::InvalidData(msg.to_owned()))?;
                    let mut st = self.state.lock().unwrap();
                    st.rsa_decrypt_calls.push(MockCallRecord {
                        slot: None,
                        expected_serial: meta.serial,
                        input: cryptogram.into_owned(),
                    });
                    let outcome = st
                        .rsa_decrypt_responses
                        .pop_front()
                        .unwrap_or(Ok(CardOperationOutcome::NotFound))
                        .map_err(GpgOpError::Card)?;
                    Ok(map_mock_decrypt_output(outcome, |pt| pt))
                }
                (
                    EncVal::Ecdh { e },
                    AlgorithmAttributes::Ecc {
                        kind: keyroost_openpgp::EccKind::Ecdh,
                        curve,
                        ..
                    },
                ) => {
                    let point = ecdh_card_point(curve, e);
                    let mut st = self.state.lock().unwrap();
                    st.ecdh_decrypt_calls.push(MockCallRecord {
                        slot: None,
                        expected_serial: meta.serial,
                        input: point.to_vec(),
                    });
                    let outcome = st
                        .ecdh_decrypt_responses
                        .pop_front()
                        .unwrap_or(Ok(CardOperationOutcome::NotFound))
                        .map_err(GpgOpError::Card)?;
                    Ok(map_mock_decrypt_output(outcome, |pt| {
                        x25519_shared_secret_output(curve, pt)
                    }))
                }
                _ => Err(GpgOpError::InvalidData(
                    "Ciphertext algorithm does not match selected key".to_owned(),
                )),
            }
        })
    }

    fn openpgp_status(&self) -> BoxFuture<'_, Result<Option<OpenPgpCardStatus>, Error>> {
        let st = self.state.lock().unwrap();
        let status = st.status.clone().unwrap_or_else(|| synthesize_status(&st));
        Box::pin(std::future::ready(Ok(Some(status))))
    }

    fn read_public_key_sexp<'a>(
        &'a self,
        keyref: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, GpgOpError>> {
        Box::pin(async move {
            let slot = match keyref.to_ascii_uppercase().as_str() {
                "OPENPGP.1" => Some(KeyCrt::Sign),
                "OPENPGP.2" => Some(KeyCrt::Decrypt),
                "OPENPGP.3" => Some(KeyCrt::Auth),
                _ => None,
            };
            let Some(slot) = slot else {
                return Ok(None);
            };

            let st = self.state.lock().unwrap();
            let Some(key) = st.keys.iter().find(|k| k.slot == slot) else {
                return Err(GpgOpError::NoData("No key in requested slot".to_owned()));
            };

            let encoded =
                crate::openpgp::encode_openpgp_public_key_sexp(key.attrs, &key.public_key)
                    .map_err(GpgOpError::InvalidData)?;
            Ok(Some(encoded))
        })
    }
}

fn encode_mock_signature(
    attrs: AlgorithmAttributes,
    outcome: CardOperationOutcome<Vec<u8>>,
) -> Result<CardOperationOutcome<Vec<u8>>, GpgOpError> {
    match outcome {
        CardOperationOutcome::Completed(raw_sig) => {
            let sexp = crate::openpgp::encode_gpg_signature(attrs, &raw_sig)
                .map_err(|msg| GpgOpError::InvalidData(msg.to_owned()))?;
            Ok(CardOperationOutcome::Completed(sexp))
        }
        CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
        CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
    }
}

fn map_mock_decrypt_output(
    outcome: CardOperationOutcome<Zeroizing<Vec<u8>>>,
    f: impl FnOnce(Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>>,
) -> CardOperationOutcome<GpgDecryptOutput> {
    match outcome {
        CardOperationOutcome::Completed(plaintext) => {
            CardOperationOutcome::Completed(GpgDecryptOutput {
                plaintext: f(plaintext),
                emit_padding_zero: true,
            })
        }
        CardOperationOutcome::UserCancelled => CardOperationOutcome::UserCancelled,
        CardOperationOutcome::NotFound => CardOperationOutcome::NotFound,
    }
}
