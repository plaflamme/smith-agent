//! Smart-card PIV backend abstractions, certificate parsing, C2SP `piv-data`
//! unsealing, and PIV-backed HPKE KEM adapters.

pub(crate) mod cert;
pub(crate) mod data;
pub(crate) mod kem;
mod tlv;

use smith_core::{
    BoxFuture,
    card::{
        CardOperationOutcome, PivCard, PivCertificateInfo, PivKeyAlg as KeyAlg, PivPinPolicy,
        PivSlot as Slot, Serial,
    },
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

/// All standard and retired PIV slots (`0x9a`, `0x9c`, `0x9d`, `0x9e`, `0x82..=0x95`).
pub(crate) const ALL_PIV_SLOTS: &[Slot] = &[
    Slot::Authentication,
    Slot::Signature,
    Slot::KeyManagement,
    Slot::CardAuthentication,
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
#[cfg(test)]
#[must_use]
pub(crate) const fn retired_slot_to_byte(slot: Slot) -> Option<u8> {
    match slot {
        Slot::Retired(n @ 1..=20) => Some(0x81 + n),
        _ => None,
    }
}

/// Convert any standard or retired PIV slot byte (`0x82..=0x95`, `0x9a`, `0x9c`, `0x9d`, `0x9e`)
/// into a [`Slot`].
#[must_use]
pub(crate) const fn slot_from_byte(byte: u8) -> Option<Slot> {
    match byte {
        0x9a => Some(Slot::Authentication),
        0x9c => Some(Slot::Signature),
        0x9d => Some(Slot::KeyManagement),
        0x9e => Some(Slot::CardAuthentication),
        0x82..=0x95 => Some(Slot::Retired(byte - 0x81)),
        _ => None,
    }
}

/// Convert a [`Slot`] into its PIV slot byte (`0x82..=0x95`, `0x9a`, `0x9c`, `0x9d`, `0x9e`).
#[must_use]
pub(crate) const fn slot_to_byte(slot: Slot) -> Option<u8> {
    match slot {
        Slot::Authentication => Some(0x9a),
        Slot::Signature => Some(0x9c),
        Slot::KeyManagement => Some(0x9d),
        Slot::CardAuthentication => Some(0x9e),
        Slot::Retired(n @ 1..=20) => Some(0x81 + n),
        Slot::Retired(_) => None,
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
    /// Scan the requested PIV `slots` across connected cards.
    fn list_certificates<'a>(
        &'a self,
        slots: &'a [Slot],
    ) -> BoxFuture<'a, Result<Vec<PivCertificateInfo>, smith_core::Error>>;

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
    ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>>;

    /// Tear down any cached card sessions when idle.
    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

impl AgePivBackend for PivCard {
    fn list_certificates<'a>(
        &'a self,
        slots: &'a [Slot],
    ) -> BoxFuture<'a, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
        Box::pin(async move { self.read_certificates(slots).await })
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
    ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>> {
        let peer_public_key = peer_public_key.to_vec();
        Box::pin(async move {
            match self
                .key_agree(slot, KeyAlg::EccP256, serial, &peer_public_key)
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
        serial: Serial,
        tag: [u8; 3],
    ) -> BoxFuture<'_, Result<CardOperationOutcome<Option<SecretSlice<u8>>>, smith_core::Error>>
    {
        Box::pin(async move {
            match self.read_data_object(serial, &tag).await? {
                CardOperationOutcome::Completed(opt) => {
                    Ok(CardOperationOutcome::Completed(opt.map(|v| {
                        SecretSlice::from(Box::<[u8]>::from(v.as_slice()))
                    })))
                }
                CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
            }
        })
    }

    fn hybrid_key_agree(
        &self,
        serial: Serial,
        slot: Slot,
        peer_public_key: &[u8],
        sealing_key_object_tag: Option<[u8; 3]>,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>> {
        let peer_public_key = peer_public_key.to_vec();
        Box::pin(async move {
            match self
                .hybrid_key_agree(
                    slot,
                    KeyAlg::EccP256,
                    serial,
                    &peer_public_key,
                    sealing_key_object_tag.as_ref().map(<[u8; 3]>::as_slice),
                )
                .await?
            {
                CardOperationOutcome::Completed(out) => {
                    if out.shared_secret.len() != 32 {
                        return Err(smith_core::Error::Card(format!(
                            "unexpected P-256 ECDH shared secret length: {} bytes",
                            out.shared_secret.len()
                        )));
                    }
                    let shared_secret = SecretBox::init_with_mut(|buf: &mut [u8; 32]| {
                        buf.copy_from_slice(&out.shared_secret);
                    });
                    let sealing_key_object = out
                        .sealing_key_object
                        .map(|v| SecretSlice::from(Box::<[u8]>::from(v.as_slice())));
                    Ok(CardOperationOutcome::Completed(HybridKeyAgreeOutput {
                        shared_secret,
                        sealing_key_object,
                        pin_policy: out.pin_policy,
                    }))
                }
                CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
            }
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
            assert_eq!(slot_to_byte(slot), Some(expected_byte));
            assert_eq!(slot_from_byte(expected_byte), Some(slot));
        }

        for (slot, byte) in [
            (Slot::Authentication, 0x9a),
            (Slot::Signature, 0x9c),
            (Slot::KeyManagement, 0x9d),
            (Slot::CardAuthentication, 0x9e),
        ] {
            assert_eq!(retired_slot_to_byte(slot), None);
            assert_eq!(slot_to_byte(slot), Some(byte));
            assert_eq!(slot_from_byte(byte), Some(slot));
        }
        assert_eq!(retired_slot_from_byte(0x81), None);
        assert_eq!(retired_slot_from_byte(0x96), None);
        assert_eq!(retired_slot_from_byte(0x9A), None);
        assert_eq!(slot_from_byte(0x81), None);
        assert_eq!(slot_from_byte(0x96), None);
    }
}
