use std::future::Future;

use keyroost_openpgp::{AlgorithmAttributes, KeyCrt};
use smith_core::{
    Cache, Error,
    card::{CardOperationOutcome, OpenPgpCard, OpenPgpCardStatus, OpenPgpKeyInfo, Serial},
    pinentry::PinentryEnv,
};

use crate::keygrip::Keygrip;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GpgCachedKey {
    pub(crate) slot: KeyCrt,
    pub(crate) attrs: AlgorithmAttributes,
    pub(crate) aid: Vec<u8>,
    pub(crate) serial: Serial,
}

pub(crate) type GpgKeyCache = Cache<Keygrip, GpgCachedKey>;

/// Internal card backend abstraction allowing the Assuan server loop to be
/// unit-tested with a mock card.
pub(crate) trait GpgCardBackend: Clone + Send + Sync + 'static {
    fn card_status(&self) -> impl Future<Output = Result<OpenPgpCardStatus, Error>> + Send;

    fn list_keys(
        &self,
        slots: &[KeyCrt],
    ) -> impl Future<Output = Result<Vec<OpenPgpKeyInfo>, Error>> + Send;

    fn sign_raw(
        &self,
        slot: KeyCrt,
        expected_serial: Serial,
        data: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, Error>> + Send;

    fn decrypt_rsa(
        &self,
        expected_serial: Serial,
        cryptogram: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, Error>> + Send;

    fn decrypt_ecdh(
        &self,
        expected_serial: Serial,
        ephemeral_point: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, Error>> + Send;

    fn disconnect(&self) -> impl Future<Output = ()> + Send;
}

impl GpgCardBackend for OpenPgpCard {
    fn card_status(&self) -> impl Future<Output = Result<OpenPgpCardStatus, Error>> + Send {
        OpenPgpCard::card_status(self)
    }

    fn list_keys(
        &self,
        slots: &[KeyCrt],
    ) -> impl Future<Output = Result<Vec<OpenPgpKeyInfo>, Error>> + Send {
        OpenPgpCard::list_keys(self, slots)
    }

    fn sign_raw(
        &self,
        slot: KeyCrt,
        expected_serial: Serial,
        data: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, Error>> + Send {
        OpenPgpCard::sign_raw(self, slot, expected_serial, data, prompt_desc, prompt_env)
    }

    fn decrypt_rsa(
        &self,
        expected_serial: Serial,
        cryptogram: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, Error>> + Send {
        OpenPgpCard::decrypt_rsa(self, expected_serial, cryptogram, prompt_desc, prompt_env)
    }

    fn decrypt_ecdh(
        &self,
        expected_serial: Serial,
        ephemeral_point: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, Error>> + Send {
        OpenPgpCard::decrypt_ecdh(
            self,
            expected_serial,
            ephemeral_point,
            prompt_desc,
            prompt_env,
        )
    }

    fn disconnect(&self) -> impl Future<Output = ()> + Send {
        OpenPgpCard::disconnect(self)
    }
}
