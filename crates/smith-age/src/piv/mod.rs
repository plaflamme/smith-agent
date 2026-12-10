//! Smart-card PIV backend abstractions, certificate parsing, C2SP `piv-data`
//! unsealing, and PIV-backed HPKE KEM adapters.

pub(crate) mod cert;
pub(crate) mod data;
pub(crate) mod kem_hybrid;
pub(crate) mod kem_p256;
mod tlv;

use std::sync::Arc;

use smith_core::{
    BoxFuture,
    card::{
        CardOperationOutcome, PivCard, PivCertificateInfo, PivKeyAlg as KeyAlg, PivPinPolicy,
        PivSlot as Slot, Serial,
    },
    pinentry::PromptContext,
    secrecy::{SecretBox, SecretSlice},
};
use zeroize::Zeroizing;

pub(crate) use cert::ParsedPivCertificate;

/// All 20 PIV retired key management slots (`0x82..=0x95`) scanned for age identities.
pub const AGE_PIV_SLOTS: &[Slot] = &[
    Slot::Retired(1),
    Slot::Retired(2),
    Slot::Retired(3),
    Slot::Retired(4),
    Slot::Retired(5),
    Slot::Retired(6),
    Slot::Retired(7),
    Slot::Retired(8),
    Slot::Retired(9),
    Slot::Retired(10),
    Slot::Retired(11),
    Slot::Retired(12),
    Slot::Retired(13),
    Slot::Retired(14),
    Slot::Retired(15),
    Slot::Retired(16),
    Slot::Retired(17),
    Slot::Retired(18),
    Slot::Retired(19),
    Slot::Retired(20),
];

/// Convert a PIV retired slot byte (`0x82..=0x95`) into a [`Slot`].
///
/// Non-retired slots (such as `0x9a`, `0x9c`, `0x9d`, `0x9e`) return `None`.
#[must_use]
pub(crate) const fn retired_slot_from_byte(byte: u8) -> Option<Slot> {
    if byte >= 0x82 && byte <= 0x95 {
        Some(Slot::Retired(byte - 0x81))
    } else {
        None
    }
}

/// Convert a [`Slot`] into its PIV retired slot byte (`0x82..=0x95`).
///
/// Non-retired slots return `None`.
#[must_use]
pub(crate) const fn retired_slot_to_byte(slot: Slot) -> Option<u8> {
    match slot {
        Slot::Retired(n @ 1..=20) => Some(0x81 + n),
        _ => None,
    }
}

/// Output of an atomic PIV hybrid key agreement operation.
#[derive(Debug)]
pub(crate) struct HybridKeyAgreeOutput {
    /// Raw 32-byte P-256 ECDH shared secret (`ss_t`).
    pub(crate) shared_secret: SecretBox<[u8; 32]>,
    /// Raw bytes of the PIN-protected sealing key data object, read immediately
    /// after `key_agree` when `sealing_key_object_tag` is `Some(_)`.
    pub(crate) sealing_key_object: Option<SecretSlice<u8>>,
    /// Resolved slot PIN policy (used to enforce `sealed == (pin_policy != Some(Never))`).
    pub(crate) pin_policy: Option<PivPinPolicy>,
}

/// Async abstraction over PIV certificate discovery, data-object reads, and
/// P-256 / hybrid ECDH key agreement.
pub(crate) trait AgePivBackend: Send + Sync {
    /// Scan all 20 PIV retired slots (`0x82..=0x95`) across connected cards.
    fn list_certificates(
        &self,
    ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>>;

    /// Read the certificate from `slot` on the card matching `serial`.
    fn read_certificate(
        &self,
        serial: Serial,
        slot: Slot,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>>;

    /// Perform P-256 ECDH key agreement with `peer_public_key` using `slot` on `serial`.
    fn key_agree(
        &self,
        serial: Serial,
        slot: Slot,
        peer_public_key: &[u8],
        prompt: &PromptContext,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>>;

    /// Read a non-PIN-protected PIV data object (e.g. `0x5FA100 | slot`) from the card
    /// matching `serial`.
    ///
    /// Returns `Completed(None)` when the card is present but the data object does not
    /// exist (`6A82`).
    fn read_data_object(
        &self,
        serial: Serial,
        tag: [u8; 3],
    ) -> BoxFuture<'_, Result<CardOperationOutcome<Option<SecretSlice<u8>>>, smith_core::Error>>;

    /// Atomically perform P-256 ECDH key agreement with `peer_public_key` using `slot`
    /// on `serial`, and optionally read a PIN-protected sealing key data object
    /// (`sealing_key_object_tag`) immediately after `key_agree` within the same
    /// authenticated PIV session.
    fn hybrid_key_agree(
        &self,
        serial: Serial,
        slot: Slot,
        peer_public_key: &[u8],
        sealing_key_object_tag: Option<[u8; 3]>,
        prompt: &PromptContext,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>>;

    /// Tear down any cached card sessions when idle.
    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Blocking adapter around [`AgePivBackend`] for synchronous `age-plugin` and HPKE
/// `Kem::decap` call sites running inside `spawn_blocking`.
#[derive(Clone)]
pub(crate) struct SyncAgePivBackend {
    backend: Arc<dyn AgePivBackend>,
    rt: tokio::runtime::Handle,
}

impl SyncAgePivBackend {
    /// Wrap `backend` with a Tokio runtime handle for blocking calls.
    #[must_use]
    pub(crate) fn new(backend: Arc<dyn AgePivBackend>, rt: tokio::runtime::Handle) -> Self {
        Self { backend, rt }
    }

    pub(crate) fn read_certificate(
        &self,
        serial: Serial,
        slot: Slot,
    ) -> Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error> {
        self.rt
            .block_on(self.backend.read_certificate(serial, slot))
    }

    pub(crate) fn key_agree(
        &self,
        serial: Serial,
        slot: Slot,
        peer_public_key: &[u8],
        prompt: &PromptContext,
    ) -> Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error> {
        self.rt.block_on(
            self.backend
                .key_agree(serial, slot, peer_public_key, prompt),
        )
    }

    pub(crate) fn read_data_object(
        &self,
        serial: Serial,
        tag: [u8; 3],
    ) -> Result<CardOperationOutcome<Option<SecretSlice<u8>>>, smith_core::Error> {
        self.rt.block_on(self.backend.read_data_object(serial, tag))
    }

    pub(crate) fn hybrid_key_agree(
        &self,
        serial: Serial,
        slot: Slot,
        peer_public_key: &[u8],
        sealing_key_object_tag: Option<[u8; 3]>,
        prompt: &PromptContext,
    ) -> Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error> {
        self.rt.block_on(self.backend.hybrid_key_agree(
            serial,
            slot,
            peer_public_key,
            sealing_key_object_tag,
            prompt,
        ))
    }
}

impl AgePivBackend for PivCard {
    fn list_certificates(
        &self,
    ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
        Box::pin(async move { self.read_certificates(AGE_PIV_SLOTS).await })
    }

    fn read_certificate(
        &self,
        serial: Serial,
        slot: Slot,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>> {
        Box::pin(async move { self.read_certificate(serial, slot).await })
    }

    fn key_agree(
        &self,
        serial: Serial,
        slot: Slot,
        peer_public_key: &[u8],
        prompt: &PromptContext,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>> {
        let peer_public_key = peer_public_key.to_vec();
        let prompt = prompt.clone();
        Box::pin(async move {
            match self
                .key_agree(slot, KeyAlg::EccP256, serial, &peer_public_key, &prompt)
                .await?
            {
                CardOperationOutcome::Completed(dh) => {
                    if dh.len() != 32 {
                        return Err(smith_core::Error::Card(format!(
                            "unexpected P-256 ECDH shared secret length: {} bytes",
                            dh.len()
                        )));
                    }
                    let mut out = Zeroizing::new([0u8; 32]);
                    out.copy_from_slice(&dh);
                    Ok(CardOperationOutcome::Completed(out))
                }
                CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
            }
        })
    }

    fn read_data_object(
        &self,
        _serial: Serial,
        _tag: [u8; 3],
    ) -> BoxFuture<'_, Result<CardOperationOutcome<Option<SecretSlice<u8>>>, smith_core::Error>>
    {
        // Wired to PivCard::read_data_object in smith-agent-lee.1 once keyroost-transport exposes it.
        Box::pin(async {
            Err(smith_core::Error::Card(
                "PIV data object reads are not yet implemented in smith-core".into(),
            ))
        })
    }

    fn hybrid_key_agree(
        &self,
        _serial: Serial,
        _slot: Slot,
        _peer_public_key: &[u8],
        _sealing_key_object_tag: Option<[u8; 3]>,
        _prompt: &PromptContext,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>> {
        // Wired to PivCard::hybrid_key_agree in smith-agent-lee.1 once keyroost-transport exposes it.
        Box::pin(async {
            Err(smith_core::Error::Card(
                "PIV hybrid key agreement is not yet implemented in smith-core".into(),
            ))
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.disconnect().await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_slots_cover_0x82_through_0x95() {
        assert_eq!(AGE_PIV_SLOTS.len(), 20);
        for (idx, &slot) in AGE_PIV_SLOTS.iter().enumerate() {
            let expected_byte = 0x82_u8 + u8::try_from(idx).unwrap();
            assert_eq!(retired_slot_to_byte(slot), Some(expected_byte));
            assert_eq!(retired_slot_from_byte(expected_byte), Some(slot));
        }

        for non_retired in [
            Slot::Authentication,
            Slot::Signature,
            Slot::KeyManagement,
            Slot::CardAuthentication,
        ] {
            assert_eq!(retired_slot_to_byte(non_retired), None);
        }
        assert_eq!(retired_slot_from_byte(0x81), None);
        assert_eq!(retired_slot_from_byte(0x96), None);
        assert_eq!(retired_slot_from_byte(0x9A), None);
    }
}
