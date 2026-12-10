use std::{cell::Cell, marker::PhantomData, rc::Rc};

use hpke::{
    Deserializable, HpkeError, Serializable,
    kem::{Kem as KemTrait, MlKem768P256, SharedSecret},
};
use ml_kem::{EncapsulationKey768, kem::Decapsulate};
use rand::CryptoRng;
use sha3::{Digest, Sha3_256};
use smith_core::{
    card::{CardOperationOutcome, PivSlot as Slot, Serial},
    secrecy::ExposeSecret,
};
use subtle::ConstantTimeEq;

use crate::{
    error::AgeError,
    tag::mlkem768p256::{CT_PQ_LEN, EK_PQ_LEN},
};

use super::{
    SyncAgePivBackend,
    data::{
        PivData, SEALING_KEY_OBJECT_TAG, SealingKey, open_and_verify_hybrid_key, p256_spki_binding,
        slot_data_object_tag,
    },
};

/// `draft-ietf-hpke-pq-03` combiner label for `MLKEM768-P256`.
const MLKEM768_P256_LABEL: &[u8] = b"MLKEM768-P256";

/// Stand-in HPKE private key for `MLKEM768-P256` backed by a PIV card slot via
/// [`SyncAgePivBackend`] and its C2SP `piv-data` (`0x5fa100 | slot`) object.
#[derive(Clone)]
pub(crate) struct PivHybridKemPrivateKey<'a> {
    backend: &'a SyncAgePivBackend,
    serial: Serial,
    slot: Slot,
    prompt_description: String,
    pk_recip: &'a <MlKem768P256 as KemTrait>::PublicKey,
    ek_pq: &'a EncapsulationKey768,
    p256_public_key: &'a p256::PublicKey,
    // Smuggles the actual error because we cannot pass it through HpkeError
    error: Rc<Cell<Option<AgeError>>>,
}

impl<'a> PivHybridKemPrivateKey<'a> {
    /// Construct a [`PivHybridKemPrivateKey`] for `(serial, slot)` with hybrid recipient
    /// public key `pk_recip` (`ek_pq || ek_t`).
    #[must_use]
    pub(crate) fn new(
        backend: &'a SyncAgePivBackend,
        serial: Serial,
        slot: Slot,
        prompt_description: String,
        pk_recip: &'a <MlKem768P256 as KemTrait>::PublicKey,
        ek_pq: &'a EncapsulationKey768,
        p256_public_key: &'a p256::PublicKey,
    ) -> Self {
        Self {
            backend,
            serial,
            slot,
            prompt_description,
            pk_recip,
            ek_pq,
            p256_public_key,
            error: Rc::new(Cell::new(None)),
        }
    }

    /// Take any structured [`AgeError`] recorded during [`hpke::Kem::decap`].
    #[must_use]
    pub(crate) fn take_error(&self) -> Option<AgeError> {
        self.error.take()
    }
}

impl ConstantTimeEq for PivHybridKemPrivateKey<'_> {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.pk_recip
            .to_bytes()
            .as_slice()
            .ct_eq(other.pk_recip.to_bytes().as_slice())
    }
}

impl Serializable for PivHybridKemPrivateKey<'_> {
    type OutputSize = <<MlKem768P256 as KemTrait>::PrivateKey as Serializable>::OutputSize;

    fn write_exact(&self, _buf: &mut [u8]) {
        unreachable!("PivHybridKemPrivateKey cannot be serialized")
    }
}

impl Deserializable for PivHybridKemPrivateKey<'_> {
    fn from_bytes(_encoded: &[u8]) -> Result<Self, HpkeError> {
        unreachable!("PivHybridKemPrivateKey cannot be deserialized")
    }
}

/// Decapsulation-only `MLKEM768-P256` HPKE KEM implementation backed by [`PivHybridKemPrivateKey`].
pub(crate) struct PivMlKem768P256<'a>(PhantomData<&'a ()>);

impl<'a> KemTrait for PivMlKem768P256<'a> {
    type PublicKey = <MlKem768P256 as KemTrait>::PublicKey;
    type PrivateKey = PivHybridKemPrivateKey<'a>;
    type EncappedKey = <MlKem768P256 as KemTrait>::EncappedKey;
    type NSecret = <MlKem768P256 as KemTrait>::NSecret;
    const KEM_ID: u16 = <MlKem768P256 as KemTrait>::KEM_ID;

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
            "PivMlKem768P256 only supports OpModeR::Base without sender authentication"
        );

        let record_err = |err: AgeError| {
            sk_recip.error.set(Some(err));
            HpkeError::DecapError
        };

        // 1. Read non-PIN-protected piv-data (0x5fa100 | slot) before prompting for PIN.
        let raw_piv_data = match sk_recip
            .backend
            .read_data_object(sk_recip.serial, slot_data_object_tag(sk_recip.slot))
        {
            Ok(CardOperationOutcome::Completed(Some(bytes))) => bytes,
            Ok(CardOperationOutcome::Completed(None)) => {
                return Err(record_err(AgeError::InvalidPivData(
                    "missing piv-data object for hybrid slot".into(),
                )));
            }
            Ok(CardOperationOutcome::UserCancelled) => {
                return Err(record_err(AgeError::UserCancelled));
            }
            Ok(CardOperationOutcome::NotFound) => return Err(record_err(AgeError::NotFound)),
            Err(err) => return Err(record_err(AgeError::Card(err))),
        };

        let binding = p256_spki_binding(sk_recip.p256_public_key);
        let piv_data = PivData::parse_bound(raw_piv_data.expose_secret(), &binding)
            .map_err(record_err)?
            .ok_or_else(|| {
                record_err(AgeError::InvalidPivData(
                    "piv-data object is stale or not bound to slot P-256 key".into(),
                ))
            })?;
        let hybrid_entry = piv_data.hybrid_entry().ok_or_else(|| {
            record_err(AgeError::InvalidPivData(
                "piv-data object does not contain a c2sp.org/piv-hybrid entry".into(),
            ))
        })?;
        let is_sealed = hybrid_entry.is_sealed();

        // 2. Atomically execute P-256 ECDH key_agree and (if sealed) read the sealing key object.
        let enc_bytes = encapped_key.to_bytes();
        let (ct_pq_slice, ct_t_bytes) = enc_bytes.as_slice().split_at(CT_PQ_LEN);
        let prompt = smith_core::pinentry::PromptContext {
            description: Some(sk_recip.prompt_description.clone()),
            env: None,
        };
        let sealing_key_tag = is_sealed.then_some(SEALING_KEY_OBJECT_TAG);
        let hybrid_out = match sk_recip.backend.hybrid_key_agree(
            sk_recip.serial,
            sk_recip.slot,
            ct_t_bytes,
            sealing_key_tag,
            &prompt,
        ) {
            Ok(CardOperationOutcome::Completed(out)) => out,
            Ok(CardOperationOutcome::UserCancelled) => {
                return Err(record_err(AgeError::UserCancelled));
            }
            Ok(CardOperationOutcome::NotFound) => return Err(record_err(AgeError::NotFound)),
            Err(err) => return Err(record_err(AgeError::Card(err))),
        };

        // 3. Parse sealing key (if sealed), check PIN policy, unseal, expand, and verify seed.
        let sealing_key = if is_sealed {
            let sealing_bytes = hybrid_out.sealing_key_object.as_ref().ok_or_else(|| {
                record_err(AgeError::InvalidPivData(
                    "missing sealing key object for sealed c2sp.org/piv-hybrid entry".into(),
                ))
            })?;
            Some(SealingKey::from_tlv(sealing_bytes.expose_secret()).map_err(record_err)?)
        } else {
            None
        };

        let dk = open_and_verify_hybrid_key(
            hybrid_entry,
            sk_recip.slot,
            piv_data.binding(),
            hybrid_out.pin_policy,
            sealing_key.as_ref(),
            sk_recip.ek_pq,
        )
        .map_err(record_err)?;

        // 4. Decapsulate ML-KEM-768 ciphertext and combine per draft-ietf-hpke-pq-03.
        let ct_pq: &[u8; CT_PQ_LEN] = ct_pq_slice.try_into().expect("ct_pq is 1088 bytes");
        let ss_pq = dk.decapsulate(ct_pq.into());

        let pk_bytes = sk_recip.pk_recip.to_bytes();
        let ek_t_bytes = &pk_bytes.as_slice()[EK_PQ_LEN..];

        let mut hasher = Sha3_256::new();
        hasher.update(ss_pq.as_slice());
        hasher.update(hybrid_out.shared_secret.expose_secret());
        hasher.update(ct_t_bytes);
        hasher.update(ek_t_bytes);
        hasher.update(MLKEM768_P256_LABEL);
        let combined = hasher.finalize();

        let mut shared_secret = SharedSecret::<Self>::default();
        shared_secret.0.copy_from_slice(&combined);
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

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use age_core::{
        format::FileKey,
        primitives::{hpke_open, hpke_seal},
    };
    use ml_kem::{DecapsulationKey768, KeyExport, Seed};
    use p256::{SecretKey, ecdh::diffie_hellman, elliptic_curve::sec1::ToSec1Point};
    use rand::RngExt;
    use smith_core::{
        BoxFuture,
        card::{PivCertificateInfo, PivPinPolicy, PivSlot as Slot, Serial},
        secrecy::{SecretBox, SecretSlice},
    };
    use zeroize::Zeroizing;

    use super::*;
    use crate::{
        piv::{
            AgePivBackend, HybridKeyAgreeOutput,
            data::test_helpers::{
                build_iris_tlv, build_piv_data, build_rfc9935_seed_der, seal_for_test,
            },
        },
        stub::{Stub, StubBinding},
    };

    #[derive(Clone, Copy)]
    enum MockOutcome {
        Ok,
        UserCancelled,
    }

    struct MockHybridPivBackend {
        secret_key: SecretKey,
        outcome: MockOutcome,
        piv_data: Option<Vec<u8>>,
        sealing_key_object: Option<Vec<u8>>,
        pin_policy: Option<PivPinPolicy>,
        calls: AtomicUsize,
        read_data_calls: AtomicUsize,
        sealing_key_tags: std::sync::Mutex<Vec<Option<[u8; 3]>>>,
    }

    impl MockHybridPivBackend {
        fn new(
            secret_key: SecretKey,
            outcome: MockOutcome,
            piv_data: Option<Vec<u8>>,
            sealing_key_object: Option<Vec<u8>>,
            pin_policy: Option<PivPinPolicy>,
        ) -> Self {
            Self {
                secret_key,
                outcome,
                piv_data,
                sealing_key_object,
                pin_policy,
                calls: AtomicUsize::new(0),
                read_data_calls: AtomicUsize::new(0),
                sealing_key_tags: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl AgePivBackend for MockHybridPivBackend {
        fn list_certificates(
            &self,
        ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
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
            _peer_public_key: &[u8],
            _prompt: &smith_core::pinentry::PromptContext,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>>
        {
            Box::pin(async { Ok(CardOperationOutcome::NotFound) })
        }

        fn read_data_object(
            &self,
            _serial: Serial,
            _tag: [u8; 3],
        ) -> BoxFuture<'_, Result<CardOperationOutcome<Option<SecretSlice<u8>>>, smith_core::Error>>
        {
            self.read_data_calls.fetch_add(1, Ordering::SeqCst);
            let data = self.piv_data.clone().map(SecretSlice::from);
            Box::pin(async move { Ok(CardOperationOutcome::Completed(data)) })
        }

        fn hybrid_key_agree(
            &self,
            _serial: Serial,
            _slot: Slot,
            peer_public_key: &[u8],
            sealing_key_object_tag: Option<[u8; 3]>,
            _prompt: &smith_core::pinentry::PromptContext,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.sealing_key_tags
                .lock()
                .unwrap()
                .push(sealing_key_object_tag);
            let peer = peer_public_key.to_vec();
            let outcome = self.outcome;
            let scalar = self.secret_key.to_nonzero_scalar();
            let sealing_key_object = sealing_key_object_tag
                .and_then(|_| self.sealing_key_object.clone())
                .map(SecretSlice::from);
            let pin_policy = self.pin_policy;
            Box::pin(async move {
                match outcome {
                    MockOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                    MockOutcome::Ok => {
                        let peer_pk = p256::PublicKey::from_sec1_bytes(&peer).unwrap();
                        let shared = diffie_hellman(scalar, peer_pk.as_affine());
                        Ok(CardOperationOutcome::Completed(HybridKeyAgreeOutput {
                            shared_secret: SecretBox::new(Box::new(
                                (*shared.raw_secret_bytes()).into(),
                            )),
                            sealing_key_object,
                            pin_policy,
                        }))
                    }
                }
            })
        }
    }

    #[test]
    fn piv_hybrid_kem_round_trip_sealed_and_plaintext() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut raw = [0u8; 32];
        raw[31] = 29;
        let secret_key = SecretKey::from_slice(&raw).unwrap();
        let public_key = secret_key.public_key();
        let seed_bytes = [0x42u8; 64];
        let dk = DecapsulationKey768::from_seed(Seed::from(seed_bytes));
        let ek_pq = dk.encapsulation_key().clone();
        let seed_der = build_rfc9935_seed_der(&seed_bytes);

        let mut combined_pk = [0u8; EK_PQ_LEN + 65];
        combined_pk[..EK_PQ_LEN].copy_from_slice(&ek_pq.to_bytes());
        combined_pk[EK_PQ_LEN..].copy_from_slice(public_key.to_sec1_point(false).as_bytes());
        let pk_recip = <MlKem768P256 as KemTrait>::PublicKey::from_bytes(&combined_pk).unwrap();

        let mut rng = rand::rng();
        let file_key = FileKey::init_with_mut(|fk| rng.fill(fk));
        let info = b"age-encryption.org/mlkem768p256tagv2";
        let (enc, ct) =
            hpke_seal::<MlKem768P256, _>(&pk_recip, info, file_key.expose_secret(), &mut rng);

        let stub = Stub::new(
            Serial::new(0x1122_3344).unwrap(),
            Slot::Retired(1),
            StubBinding::TagPq([0xBB; 32]),
        )
        .unwrap();
        let binding = p256_spki_binding(&public_key);
        let obj_id = slot_data_object_tag(stub.slot);

        // 1. Sealed (PIN=once) with sealing key object
        let sealing_key = [0x7Au8; 32];
        let sealed_val = seal_for_test(
            obj_id,
            &binding,
            "c2sp.org/piv-hybrid",
            [0x13u8; 12],
            &seed_der,
            &sealing_key,
        );
        let sealed_piv_data =
            build_piv_data(&binding, &[(b"c2sp.org/piv-hybrid", 0x01, &sealed_val)]);
        let sealing_tlv = build_iris_tlv(&sealing_key);

        let sealed_backend = Arc::new(MockHybridPivBackend::new(
            secret_key.clone(),
            MockOutcome::Ok,
            Some(sealed_piv_data),
            Some(sealing_tlv),
            Some(PivPinPolicy::Once),
        ));
        let sealed_sync =
            SyncAgePivBackend::new(Arc::clone(&sealed_backend) as _, rt.handle().clone());
        let piv_sk = PivHybridKemPrivateKey::new(
            &sealed_sync,
            stub.serial,
            stub.slot,
            stub.pin_prompt_description(),
            &pk_recip,
            &ek_pq,
            &public_key,
        );
        let pt = hpke_open::<PivMlKem768P256<'_>>(&enc, &piv_sk, info, &ct).expect("sealed open");
        assert_eq!(pt.expose_secret(), file_key.expose_secret());
        assert!(piv_sk.take_error().is_none());
        assert_eq!(sealed_backend.read_data_calls.load(Ordering::SeqCst), 1);
        assert_eq!(sealed_backend.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *sealed_backend.sealing_key_tags.lock().unwrap(),
            vec![Some(SEALING_KEY_OBJECT_TAG)]
        );

        // 2. Plaintext (PIN=never) without sealing key object
        let plain_piv_data = build_piv_data(&binding, &[(b"c2sp.org/piv-hybrid", 0x00, &seed_der)]);
        let plain_backend = Arc::new(MockHybridPivBackend::new(
            secret_key,
            MockOutcome::Ok,
            Some(plain_piv_data),
            None,
            Some(PivPinPolicy::Never),
        ));
        let plain_sync =
            SyncAgePivBackend::new(Arc::clone(&plain_backend) as _, rt.handle().clone());
        let plain_sk = PivHybridKemPrivateKey::new(
            &plain_sync,
            stub.serial,
            stub.slot,
            stub.pin_prompt_description(),
            &pk_recip,
            &ek_pq,
            &public_key,
        );
        let pt = hpke_open::<PivMlKem768P256<'_>>(&enc, &plain_sk, info, &ct).expect("plain open");
        assert_eq!(pt.expose_secret(), file_key.expose_secret());
        assert_eq!(*plain_backend.sealing_key_tags.lock().unwrap(), vec![None]);
    }

    #[test]
    fn piv_hybrid_kem_error_propagation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut raw = [0u8; 32];
        raw[31] = 29;
        let secret_key = SecretKey::from_slice(&raw).unwrap();
        let public_key = secret_key.public_key();
        let seed_bytes = [0x42u8; 64];
        let ek_pq = DecapsulationKey768::from_seed(Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();
        let seed_der = build_rfc9935_seed_der(&seed_bytes);

        let mut combined_pk = [0u8; EK_PQ_LEN + 65];
        combined_pk[..EK_PQ_LEN].copy_from_slice(&ek_pq.to_bytes());
        combined_pk[EK_PQ_LEN..].copy_from_slice(public_key.to_sec1_point(false).as_bytes());
        let pk_recip = <MlKem768P256 as KemTrait>::PublicKey::from_bytes(&combined_pk).unwrap();

        let mut rng = rand::rng();
        let file_key = FileKey::init_with_mut(|fk| rng.fill(fk));
        let info = b"age-encryption.org/mlkem768p256tagv2";
        let (enc, ct) =
            hpke_seal::<MlKem768P256, _>(&pk_recip, info, file_key.expose_secret(), &mut rng);

        let stub = Stub::new(
            Serial::new(0x1122_3344).unwrap(),
            Slot::Retired(1),
            StubBinding::TagPq([0xBB; 32]),
        )
        .unwrap();
        let binding = p256_spki_binding(&public_key);
        let plain_piv_data = build_piv_data(&binding, &[(b"c2sp.org/piv-hybrid", 0x00, &seed_der)]);
        let sealing_key = [0x7Au8; 32];
        let sealed_val = seal_for_test(
            slot_data_object_tag(stub.slot),
            &binding,
            "c2sp.org/piv-hybrid",
            [0x13u8; 12],
            &seed_der,
            &sealing_key,
        );
        let sealed_piv_data =
            build_piv_data(&binding, &[(b"c2sp.org/piv-hybrid", 0x01, &sealed_val)]);
        let sealing_tlv = build_iris_tlv(&sealing_key);

        let run_decap = |backend: Arc<MockHybridPivBackend>| {
            let sync = SyncAgePivBackend::new(backend, rt.handle().clone());
            let sk = PivHybridKemPrivateKey::new(
                &sync,
                stub.serial,
                stub.slot,
                stub.pin_prompt_description(),
                &pk_recip,
                &ek_pq,
                &public_key,
            );
            assert!(hpke_open::<PivMlKem768P256<'_>>(&enc, &sk, info, &ct).is_err());
            sk.take_error()
        };

        // 1. Missing piv-data fails before hybrid_key_agree (0 PIN/ECDH calls)
        let missing = Arc::new(MockHybridPivBackend::new(
            secret_key.clone(),
            MockOutcome::Ok,
            None,
            None,
            Some(PivPinPolicy::Once),
        ));
        assert!(matches!(
            run_decap(Arc::clone(&missing)),
            Some(AgeError::InvalidPivData(_))
        ));
        assert_eq!(missing.calls.load(Ordering::SeqCst), 0);

        // 2. PIN policy mismatch: plaintext entry with PIN=once must be rejected
        let mismatch = Arc::new(MockHybridPivBackend::new(
            secret_key.clone(),
            MockOutcome::Ok,
            Some(plain_piv_data),
            None,
            Some(PivPinPolicy::Once),
        ));
        assert!(matches!(
            run_decap(mismatch),
            Some(AgeError::InvalidPivData(_))
        ));

        // 3. UserCancelled propagates
        let cancelled = Arc::new(MockHybridPivBackend::new(
            secret_key,
            MockOutcome::UserCancelled,
            Some(sealed_piv_data),
            Some(sealing_tlv),
            Some(PivPinPolicy::Once),
        ));
        assert!(matches!(
            run_decap(cancelled),
            Some(AgeError::UserCancelled)
        ));
    }
}
