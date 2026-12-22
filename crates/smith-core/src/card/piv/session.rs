use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use keyroost_piv::{KeyAlg, PinPolicy, Slot};
use keyroost_transport::{PivSession, PivSessionState, PivStatus, TransportError};
use zeroize::Zeroizing;

use crate::card::{
    Serial,
    discovery::{ReaderDiscovery, SystemReaderDiscovery},
    piv::ops::{PivSigner, PivSlotSession},
    worker::TransactionExit,
};

pub(super) fn resolve_piv_serial(status: &PivStatus) -> Result<Serial, crate::Error> {
    status
        .serial
        .and_then(Serial::new)
        .ok_or_else(|| crate::Error::Card("PIV card did not report a serial number".into()))
}

pub(super) trait PivSessionOpener: Send + Sync {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error>;

    fn with_session_transaction(
        &self,
        reader: &str,
        f: &mut dyn FnMut(&mut dyn PivSlotSession, Serial) -> Result<TransactionExit, crate::Error>,
    ) -> Result<TransactionExit, crate::Error>;

    fn clear_session_states(&self) {}
}

pub(super) struct BoundPivSession<'a, 'b> {
    pub(super) session: &'a mut PivSession<'b>,
}

impl PivSigner for BoundPivSession<'_, '_> {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
        self.session.verify_pin(pin)
    }

    fn sign(
        &mut self,
        slot: Slot,
        alg: KeyAlg,
        prepared: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        self.session.sign(slot, alg, prepared)
    }

    fn key_agree(
        &mut self,
        slot: Slot,
        alg: KeyAlg,
        peer_public_key: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        self.session.key_agree(slot, alg, peer_public_key)
    }

    fn decrypt(
        &mut self,
        slot: Slot,
        alg: KeyAlg,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        self.session.decrypt(slot, alg, ciphertext)
    }
}

impl PivSlotSession for BoundPivSession<'_, '_> {
    fn refresh(&mut self) -> Result<Serial, crate::Error> {
        self.session.refresh()?;
        let status = self.session.status()?;
        resolve_piv_serial(&status)
    }

    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError> {
        self.session.read_certificate(slot)
    }

    fn read_data_object(
        &mut self,
        tag: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, TransportError> {
        self.session
            .read_data_object(tag)
            .map(|opt| opt.map(Zeroizing::new))
    }

    fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)> {
        self.session.slot_policy(slot)
    }
}

#[derive(Default)]
pub(super) struct SystemPivOpener {
    session_states: Mutex<HashMap<String, Arc<Mutex<PivSessionState>>>>,
}

impl SystemPivOpener {
    fn session_state_for(&self, reader: &str) -> Arc<Mutex<PivSessionState>> {
        let mut guard = self
            .session_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(reader.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(PivSessionState::default()))),
        )
    }
}

impl PivSessionOpener for SystemPivOpener {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        SystemReaderDiscovery.list_readers()
    }

    fn with_session_transaction(
        &self,
        reader: &str,
        f: &mut dyn FnMut(&mut dyn PivSlotSession, Serial) -> Result<TransactionExit, crate::Error>,
    ) -> Result<TransactionExit, crate::Error> {
        let session_state = self.session_state_for(reader);
        let exit = with_piv_transaction(reader, &session_state, |session| {
            // Read serial ONCE when the transaction opens: on Token2 cards,
            // `status()` performs a cross-applet OTP read which resets PIV PIN state.
            let serial = resolve_piv_serial(&session.status()?)?;
            let mut bound = BoundPivSession { session };
            f(&mut bound, serial)
        })?;
        if matches!(exit, TransactionExit::TransportError) {
            *session_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = PivSessionState::default();
        }
        Ok(exit)
    }

    fn clear_session_states(&self) {
        self.session_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

fn with_piv_transaction<R>(
    reader: &str,
    cached_state: &Mutex<PivSessionState>,
    f: impl FnOnce(&mut PivSession<'_>) -> Result<R, crate::Error>,
) -> Result<R, crate::Error> {
    let snapshot = cached_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let result = PivSession::with_cached_transaction(reader, snapshot, |session| {
        let res = f(session);
        let next_state = if res
            .as_ref()
            .err()
            .is_some_and(crate::Error::is_transport_error)
        {
            PivSessionState::default()
        } else {
            session.state()
        };
        *cached_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_state;
        res
    });
    if result
        .as_ref()
        .err()
        .is_some_and(crate::Error::is_transport_error)
    {
        *cached_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = PivSessionState::default();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::resolve_piv_serial;
    use crate::card::test_support::serial;
    use keyroost_piv::fingerprint::AppletFingerprint;
    use keyroost_transport::PivStatus;

    #[test]
    fn resolve_piv_serial_returns_status_serial() {
        let mut status = PivStatus::default();
        status.applet_fingerprint = AppletFingerprint::YubiKey;
        status.serial = Some(0xDEAD_BEEF);

        assert_eq!(resolve_piv_serial(&status).unwrap(), serial(0xDEAD_BEEF));
    }

    #[test]
    fn resolve_piv_serial_errors_when_no_serial_even_with_chuid() {
        let mut status = PivStatus::default();
        status.applet_fingerprint = AppletFingerprint::YubiKey;
        status.chuid = Some(keyroost_piv::Chuid {
            fasc_n: vec![0x99; 25],
            guid: vec![0x11; 16],
            expiration: Vec::new(),
            signature: Vec::new(),
            lrc: Vec::new(),
        });

        let err = super::resolve_piv_serial(&status).unwrap_err();
        assert!(
            err.to_string().contains("did not report a serial number"),
            "unexpected error: {err}"
        );
    }
}
