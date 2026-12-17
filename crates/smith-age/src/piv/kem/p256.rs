use std::marker::PhantomData;

use age_core::format::FileKey;
use hpke::{
    HpkeError, Serializable,
    kdf::{HkdfSha256, Kdf as KdfTrait},
    kem::{DhP256HkdfSha256, Kem as KemTrait, SharedSecret},
};
use rand::CryptoRng;
use smith_core::card::CardOperationOutcome;

use crate::{
    error::AgeError,
    piv::AgePivBackend,
    stub::{Stub, stub_serial, stub_slot},
    tag::p256::{Recipient, RecipientLine},
};

use super::PrecomputedKemKey;

/// RFC 9180 §4.1 KEM suite ID for `DHKEM(P-256, HKDF-SHA256)` (`"KEM" || I2OSP(0x0010, 2)`).
const P256_KEM_SUITE_ID: &[u8; 5] = b"KEM\x00\x10";

/// Decapsulation-only `DHKEM(P-256, HKDF-SHA256)` adapter fed by a precomputed
/// PIV ECDH shared secret (`dh`).
struct PrecomputedDhP256HkdfSha256<'a>(PhantomData<&'a ()>);

impl<'a> KemTrait for PrecomputedDhP256HkdfSha256<'a> {
    type PublicKey = <DhP256HkdfSha256 as KemTrait>::PublicKey;
    type PrivateKey = PrecomputedKemKey<'a, DhP256HkdfSha256>;
    type EncappedKey = <DhP256HkdfSha256 as KemTrait>::EncappedKey;
    type NSecret = <DhP256HkdfSha256 as KemTrait>::NSecret;
    const KEM_ID: u16 = <DhP256HkdfSha256 as KemTrait>::KEM_ID;

    fn sk_to_pk(sk: &Self::PrivateKey) -> Self::PublicKey {
        sk.pk_recip.clone()
    }

    fn derive_keypair(_ikm: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        unreachable!("derive_keypair is never called during HPKE decapsulation")
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        assert!(
            pk_sender_id.is_none(),
            "PrecomputedDhP256HkdfSha256 only supports OpModeR::Base without sender authentication"
        );

        // RFC 9180 §4.1 DHKEM(P-256, HKDF-SHA256):
        // kem_context = concat(enc, pkRm)
        // shared_secret = ExtractAndExpand(dh, kem_context)
        let enc_bytes = encapped_key.to_bytes();
        let pk_rm_bytes = sk_recip.pk_recip.to_bytes();
        let kem_context = [enc_bytes.as_slice(), pk_rm_bytes.as_slice()].concat();

        let mut shared_secret = SharedSecret::<Self>::default();
        HkdfSha256::extract_and_expand(
            sk_recip.secret.as_slice(),
            P256_KEM_SUITE_ID,
            &kem_context,
            &mut shared_secret.0,
        )
        .map_err(|_| HpkeError::DecapError)?;

        Ok(shared_secret)
    }

    fn encap_with_rng(
        _pk_recip: &Self::PublicKey,
        _sender_id_keypair: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        _csprng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        unreachable!("encap_with_rng is never called during HPKE decapsulation")
    }
}

/// Asynchronously perform PIV P-256 ECDH key agreement and unwrap a `p256tagv2`
/// stanza into an age [`FileKey`].
///
/// Verifies the 4-byte stanza tag against `recipient` before performing any
/// smart-card I/O.
pub(crate) async fn unwrap_p256_stanza(
    backend: &dyn AgePivBackend,
    stub: &Stub,
    recipient: &Recipient,
    line: &RecipientLine,
) -> Result<FileKey, AgeError> {
    if !line.matches_pk_sha256(&recipient.pk_sha256()) {
        return Err(AgeError::TagMismatch);
    }

    let enc_bytes = line.enc().to_bytes();
    let dh = match backend
        .key_agree(stub_serial(stub), stub_slot(stub), enc_bytes.as_slice())
        .await?
    {
        CardOperationOutcome::Completed(dh) => dh,
        CardOperationOutcome::UserCancelled => return Err(AgeError::UserCancelled),
        CardOperationOutcome::NotFound => return Err(AgeError::NotFound),
    };

    let precomputed = PrecomputedKemKey::new(recipient.hpke_public_key(), dh);
    line.unwrap_file_key::<PrecomputedDhP256HkdfSha256<'_>>(recipient, &precomputed)
        .map_err(AgeError::from)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use age_core::{
        format::{FILE_KEY_BYTES, FileKey},
        secrecy::ExposeSecret,
    };
    use p256::{SecretKey, ecdh::diffie_hellman};
    use rand::RngExt;
    use smith_core::{
        BoxFuture,
        card::{PivCertificateInfo, PivSlot as Slot, Serial},
        secrecy::SecretSlice,
    };
    use zeroize::Zeroizing;

    use super::*;
    use crate::{
        piv::HybridKeyAgreeOutput,
        stub::{StubBinding, stub_from_piv},
    };

    #[derive(Clone, Copy)]
    enum MockOutcome {
        Ok,
        UserCancelled,
        NotFound,
    }

    struct MockPivBackend {
        secret_key: SecretKey,
        outcome: MockOutcome,
        calls: AtomicUsize,
    }

    impl MockPivBackend {
        fn new(secret_key: SecretKey, outcome: MockOutcome) -> Self {
            Self {
                secret_key,
                outcome,
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl AgePivBackend for MockPivBackend {
        fn list_certificates<'a>(
            &'a self,
            _slots: &'a [Slot],
        ) -> BoxFuture<'a, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn read_certificate(
            &self,
            _serial: Serial,
            _slot: Slot,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>>
        {
            Box::pin(async { Ok(CardOperationOutcome::NotFound) })
        }

        fn key_agree(
            &self,
            _serial: Serial,
            _slot: Slot,
            peer_public_key: &[u8],
        ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let peer = peer_public_key.to_vec();
            let outcome = self.outcome;
            let scalar = self.secret_key.to_nonzero_scalar();
            Box::pin(async move {
                match outcome {
                    MockOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                    MockOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
                    MockOutcome::Ok => {
                        let peer_pk = p256::PublicKey::from_sec1_bytes(&peer).unwrap();
                        let shared = diffie_hellman(scalar, peer_pk.as_affine());
                        Ok(CardOperationOutcome::Completed(Zeroizing::new(
                            (*shared.raw_secret_bytes()).into(),
                        )))
                    }
                }
            })
        }

        fn read_data_object(
            &self,
            _serial: Serial,
            _tag: [u8; 3],
        ) -> BoxFuture<'_, Result<CardOperationOutcome<Option<SecretSlice<u8>>>, smith_core::Error>>
        {
            Box::pin(async { Ok(CardOperationOutcome::Completed(None)) })
        }

        fn hybrid_key_agree(
            &self,
            _serial: Serial,
            _slot: Slot,
            _peer_public_key: &[u8],
            _sealing_key_object_tag: Option<[u8; 3]>,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>>
        {
            Box::pin(async { Ok(CardOperationOutcome::NotFound) })
        }
    }

    #[tokio::test]
    async fn piv_p256_unwrap_round_trip_and_error_propagation() {
        let mut raw = [0u8; 32];
        raw[31] = 21;
        let sk = SecretKey::from_slice(&raw).unwrap();
        let recipient = Recipient::from_public_key(sk.public_key());
        let stub = stub_from_piv(
            Serial::new(0x1122_3344).unwrap(),
            Slot::Retired(1),
            StubBinding::Tag(recipient.pk_sha256()),
        )
        .unwrap();

        let mut rng = rand::rng();
        let file_key = FileKey::init_with_mut(|fk| rng.fill(fk));
        let line = recipient.wrap_file_key(&file_key, &mut rng);

        // Successful decapsulation
        let ok_backend = Arc::new(MockPivBackend::new(sk.clone(), MockOutcome::Ok));
        let unwrapped = unwrap_p256_stanza(&*ok_backend, &stub, &recipient, &line)
            .await
            .expect("unwrap");
        assert_eq!(unwrapped.expose_secret().len(), FILE_KEY_BYTES);
        assert_eq!(unwrapped.expose_secret(), file_key.expose_secret());
        assert_eq!(ok_backend.calls.load(Ordering::SeqCst), 1);

        // UserCancelled propagates directly
        let cancel_backend = Arc::new(MockPivBackend::new(sk.clone(), MockOutcome::UserCancelled));
        let err = unwrap_p256_stanza(&*cancel_backend, &stub, &recipient, &line)
            .await
            .err()
            .expect("must fail");
        assert!(matches!(err, AgeError::UserCancelled));
        assert_eq!(cancel_backend.calls.load(Ordering::SeqCst), 1);

        // NotFound propagates directly
        let missing_backend = Arc::new(MockPivBackend::new(sk, MockOutcome::NotFound));
        let err = unwrap_p256_stanza(&*missing_backend, &stub, &recipient, &line)
            .await
            .err()
            .expect("must fail");
        assert!(matches!(err, AgeError::NotFound));
        assert_eq!(missing_backend.calls.load(Ordering::SeqCst), 1);
    }
}
