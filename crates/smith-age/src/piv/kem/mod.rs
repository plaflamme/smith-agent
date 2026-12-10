//! Decapsulation-only PIV-backed HPKE KEM adapters (`DHKEM(P-256)` and `MLKEM768-P256`).

mod hybrid;
mod p256;

use std::{cell::Cell, rc::Rc};

use hpke::{Deserializable, HpkeError, Serializable, kem::Kem as KemTrait};
use smith_core::{
    card::{PivSlot as Slot, Serial},
    pinentry::PromptContext,
};
use subtle::ConstantTimeEq;

use crate::{error::AgeError, stub::Stub};

use super::SyncAgePivBackend;

pub(crate) use hybrid::{HybridKeyRef, PivMlKem768P256};
pub(crate) use p256::PivDhP256HkdfSha256;

/// Stand-in HPKE private key backed by a PIV card slot via [`SyncAgePivBackend`].
///
/// Parameterized over the target HPKE KEM `K` and optional scheme-specific
/// key material `Extra` (`()` for P-256, [`HybridKeyRef`] for hybrid).
pub(crate) struct PivKemPrivateKey<'a, K: KemTrait, Extra = ()> {
    pub(super) backend: &'a SyncAgePivBackend,
    pub(super) serial: Serial,
    pub(super) slot: Slot,
    prompt_description: String,
    pub(super) pk_recip: &'a K::PublicKey,
    pub(super) extra: Extra,
    // Smuggles the actual error because we cannot pass it through HpkeError
    error: Rc<Cell<Option<AgeError>>>,
}

impl<'a, K: KemTrait, Extra> PivKemPrivateKey<'a, K, Extra> {
    /// Construct a [`PivKemPrivateKey`] for `stub` with recipient public key `pk_recip`.
    #[must_use]
    pub(crate) fn new(
        backend: &'a SyncAgePivBackend,
        stub: &Stub,
        pk_recip: &'a K::PublicKey,
        extra: Extra,
    ) -> Self {
        Self {
            backend,
            serial: stub.serial,
            slot: stub.slot,
            prompt_description: stub.pin_prompt_description(),
            pk_recip,
            extra,
            error: Rc::new(Cell::new(None)),
        }
    }

    /// Build the [`PromptContext`] for PIN entry prompts.
    #[must_use]
    pub(super) fn prompt(&self) -> PromptContext {
        PromptContext {
            description: Some(self.prompt_description.clone()),
            env: None,
        }
    }

    /// Record a structured [`AgeError`] and return [`HpkeError::DecapError`].
    pub(super) fn record_err(&self, err: AgeError) -> HpkeError {
        self.error.set(Some(err));
        HpkeError::DecapError
    }

    /// Take any structured [`AgeError`] recorded during [`hpke::Kem::decap`].
    #[must_use]
    pub(crate) fn take_error(&self) -> Option<AgeError> {
        self.error.take()
    }
}

impl<K: KemTrait, Extra: Clone> Clone for PivKemPrivateKey<'_, K, Extra> {
    fn clone(&self) -> Self {
        Self {
            backend: self.backend,
            serial: self.serial,
            slot: self.slot,
            prompt_description: self.prompt_description.clone(),
            pk_recip: self.pk_recip,
            extra: self.extra.clone(),
            error: Rc::clone(&self.error),
        }
    }
}

impl<K: KemTrait, Extra> ConstantTimeEq for PivKemPrivateKey<'_, K, Extra> {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.pk_recip
            .to_bytes()
            .as_slice()
            .ct_eq(other.pk_recip.to_bytes().as_slice())
    }
}

impl<K: KemTrait, Extra> Serializable for PivKemPrivateKey<'_, K, Extra> {
    type OutputSize = <K::PrivateKey as Serializable>::OutputSize;

    fn write_exact(&self, _buf: &mut [u8]) {
        unreachable!("PivKemPrivateKey cannot be serialized")
    }
}

impl<K: KemTrait, Extra> Deserializable for PivKemPrivateKey<'_, K, Extra> {
    fn from_bytes(_encoded: &[u8]) -> Result<Self, HpkeError> {
        unreachable!("PivKemPrivateKey cannot be deserialized")
    }
}
