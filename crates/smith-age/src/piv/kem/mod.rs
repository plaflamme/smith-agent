//! Async PIV key agreement paired with synchronous, precomputed HPKE KEM
//! decapsulation adapters (`DHKEM(P-256)` and `MLKEM768-P256`).

mod hybrid;
mod p256;

use hpke::{Deserializable, HpkeError, Serializable, kem::Kem as KemTrait};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) use hybrid::unwrap_hybrid_stanza;
pub(crate) use p256::unwrap_p256_stanza;

/// Precomputed synchronous HPKE private key stand-in carrying a recipient public
/// key reference and a zeroizing 32-byte secret derived asynchronously from PIV
/// hardware (raw ECDH `dh` for `DHKEM(P-256)`, or combined `ss` for `MLKEM768-P256`).
pub(super) struct PrecomputedKemKey<'a, K: KemTrait> {
    pub(super) pk_recip: &'a K::PublicKey,
    pub(super) secret: Zeroizing<[u8; 32]>,
}

impl<K: KemTrait> Clone for PrecomputedKemKey<'_, K> {
    fn clone(&self) -> Self {
        Self {
            pk_recip: self.pk_recip,
            secret: self.secret.clone(),
        }
    }
}

impl<'a, K: KemTrait> PrecomputedKemKey<'a, K> {
    #[must_use]
    pub(super) const fn new(pk_recip: &'a K::PublicKey, secret: Zeroizing<[u8; 32]>) -> Self {
        Self { pk_recip, secret }
    }
}

impl<K: KemTrait> ConstantTimeEq for PrecomputedKemKey<'_, K> {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.pk_recip
            .to_bytes()
            .as_slice()
            .ct_eq(other.pk_recip.to_bytes().as_slice())
            & self.secret.as_slice().ct_eq(other.secret.as_slice())
    }
}

impl<K: KemTrait> Serializable for PrecomputedKemKey<'_, K> {
    type OutputSize = <K::PrivateKey as Serializable>::OutputSize;

    fn write_exact(&self, _buf: &mut [u8]) {
        unreachable!("PrecomputedKemKey cannot be serialized")
    }
}

impl<K: KemTrait> Deserializable for PrecomputedKemKey<'_, K> {
    fn from_bytes(_encoded: &[u8]) -> Result<Self, HpkeError> {
        unreachable!("PrecomputedKemKey cannot be deserialized")
    }
}
