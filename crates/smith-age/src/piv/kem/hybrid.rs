use std::marker::PhantomData;

use age_core::format::FileKey;
use hpke::{
    HpkeError, Serializable,
    kem::{Kem as KemTrait, MlKem768P256, SharedSecret},
};
use ml_kem::{EncapsulationKey768, kem::Decapsulate};
use rand::CryptoRng;
use sha3::{Digest, Sha3_256};
use smith_core::{card::CardOperationOutcome, secrecy::ExposeSecret};
use zeroize::Zeroizing;

use crate::{
    error::AgeError,
    piv::{
        AgePivBackend,
        data::{
            PivData, SEALING_KEY_OBJECT_TAG, SealingKey, open_and_verify_hybrid_key,
            p256_spki_binding, slot_data_object_tag,
        },
    },
    stub::{Stub, stub_serial, stub_slot},
    tag::mlkem768p256::{CT_PQ_LEN, EK_PQ_LEN, Recipient, RecipientLine},
};

use super::PrecomputedKemKey;

/// `draft-ietf-hpke-pq-03` combiner label for `MLKEM768-P256`.
const MLKEM768_P256_LABEL: &[u8] = b"MLKEM768-P256";

/// Decapsulation-only `MLKEM768-P256` HPKE KEM adapter fed by a precomputed
/// combined hybrid shared secret.
struct PrecomputedMlKem768P256<'a>(PhantomData<&'a ()>);

impl<'a> KemTrait for PrecomputedMlKem768P256<'a> {
    type PublicKey = <MlKem768P256 as KemTrait>::PublicKey;
    type PrivateKey = PrecomputedKemKey<'a, MlKem768P256>;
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
        _encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        assert!(
            pk_sender_id.is_none(),
            "PrecomputedMlKem768P256 only supports OpModeR::Base without sender authentication"
        );

        let mut shared_secret = SharedSecret::<Self>::default();
        shared_secret.0.copy_from_slice(sk_recip.secret.as_slice());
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

/// Asynchronously read `piv-data`, perform atomic PIV hybrid key agreement,
/// unseal and verify the ML-KEM-768 decapsulation key, and unwrap an
/// `mlkem768p256tagv2` stanza into an age [`FileKey`].
///
/// Verifies the 4-byte stanza tag against `recipient` before performing any
/// smart-card I/O.
pub(crate) async fn unwrap_hybrid_stanza(
    backend: &dyn AgePivBackend,
    stub: &Stub,
    recipient: &Recipient,
    ek_pq: &EncapsulationKey768,
    p256_public_key: &p256::PublicKey,
    line: &RecipientLine,
) -> Result<FileKey, AgeError> {
    if !line.matches_pk_sha256(&recipient.pk_sha256()) {
        return Err(AgeError::TagMismatch);
    }

    let serial = stub_serial(stub);
    let slot = stub_slot(stub);

    // 1. Read non-PIN-protected piv-data (0x5fa100 | slot) before prompting for PIN.
    let raw_piv_data = match backend
        .read_data_object(serial, slot_data_object_tag(slot))
        .await?
    {
        CardOperationOutcome::Completed(Some(bytes)) => bytes,
        CardOperationOutcome::Completed(None) => {
            return Err(AgeError::InvalidPivData(
                "missing piv-data object for hybrid slot".into(),
            ));
        }
        CardOperationOutcome::UserCancelled => return Err(AgeError::UserCancelled),
        CardOperationOutcome::NotFound => return Err(AgeError::NotFound),
    };

    let binding = p256_spki_binding(p256_public_key);
    let piv_data =
        PivData::parse_bound(raw_piv_data.expose_secret(), &binding)?.ok_or_else(|| {
            AgeError::InvalidPivData(
                "piv-data object is stale or not bound to slot P-256 key".into(),
            )
        })?;
    let hybrid_entry = piv_data.hybrid_entry().ok_or_else(|| {
        AgeError::InvalidPivData(
            "piv-data object does not contain a c2sp.org/piv-hybrid entry".into(),
        )
    })?;
    let is_sealed = hybrid_entry.is_sealed();

    // 2. Atomically execute P-256 ECDH key_agree and (if sealed) read the sealing key object.
    let enc_bytes = line.enc().to_bytes();
    let (ct_pq_slice, ct_t_bytes) = enc_bytes.as_slice().split_at(CT_PQ_LEN);
    let sealing_key_tag = is_sealed.then_some(SEALING_KEY_OBJECT_TAG);
    let hybrid_out = match backend
        .hybrid_key_agree(serial, slot, ct_t_bytes, sealing_key_tag)
        .await?
    {
        CardOperationOutcome::Completed(out) => out,
        CardOperationOutcome::UserCancelled => return Err(AgeError::UserCancelled),
        CardOperationOutcome::NotFound => return Err(AgeError::NotFound),
    };

    // 3. Parse sealing key (if sealed), check PIN policy, unseal, expand, and verify seed.
    let sealing_key = if is_sealed {
        let sealing_bytes = hybrid_out.sealing_key_object.as_ref().ok_or_else(|| {
            AgeError::InvalidPivData(
                "missing sealing key object for sealed c2sp.org/piv-hybrid entry".into(),
            )
        })?;
        Some(SealingKey::from_tlv(sealing_bytes.expose_secret())?)
    } else {
        None
    };

    let dk = open_and_verify_hybrid_key(
        hybrid_entry,
        slot,
        piv_data.binding(),
        hybrid_out.pin_policy,
        sealing_key.as_ref(),
        ek_pq,
    )?;

    // 4. Decapsulate ML-KEM-768 ciphertext and combine per draft-ietf-hpke-pq-03.
    let ct_pq: &[u8; CT_PQ_LEN] = ct_pq_slice.try_into().expect("ct_pq is 1088 bytes");
    let ss_pq = Zeroizing::new(dk.decapsulate(ct_pq.into()));

    let pk_bytes = recipient.hpke_public_key().to_bytes();
    let ek_t_bytes = &pk_bytes.as_slice()[EK_PQ_LEN..];

    let mut hasher = Sha3_256::new();
    hasher.update(ss_pq.as_slice());
    hasher.update(hybrid_out.shared_secret.expose_secret());
    hasher.update(ct_t_bytes);
    hasher.update(ek_t_bytes);
    hasher.update(MLKEM768_P256_LABEL);
    let mut combined = Zeroizing::new([0u8; 32]);
    hasher.finalize_into((&mut *combined).into());

    let precomputed = PrecomputedKemKey::new(recipient.hpke_public_key(), combined);
    line.unwrap_file_key::<PrecomputedMlKem768P256<'_>>(recipient, &precomputed)
        .map_err(AgeError::from)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use age_core::format::FileKey;
    use ml_kem::{DecapsulationKey768, Seed};
    use p256::{SecretKey, ecdh::diffie_hellman};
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
            HybridKeyAgreeOutput,
            data::test_helpers::{
                build_iris_tlv, build_piv_data, build_rfc9935_seed_der, seal_for_test,
            },
        },
        stub::{StubBinding, stub_from_piv},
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
        read_data_calls: AtomicUsize,
        calls: AtomicUsize,
        sealing_key_tags: Mutex<Vec<Option<[u8; 3]>>>,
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
                read_data_calls: AtomicUsize::new(0),
                calls: AtomicUsize::new(0),
                sealing_key_tags: Mutex::new(Vec::new()),
            }
        }
    }

    impl AgePivBackend for MockHybridPivBackend {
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
            _peer_public_key: &[u8],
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
            let sealing_obj = if sealing_key_object_tag.is_some() {
                self.sealing_key_object.clone().map(SecretSlice::from)
            } else {
                None
            };
            let pin_policy = self.pin_policy;
            Box::pin(async move {
                match outcome {
                    MockOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                    MockOutcome::Ok => {
                        let peer_pk = p256::PublicKey::from_sec1_bytes(&peer).unwrap();
                        let shared = diffie_hellman(scalar, peer_pk.as_affine());
                        let ss: [u8; 32] = (*shared.raw_secret_bytes()).into();
                        Ok(CardOperationOutcome::Completed(HybridKeyAgreeOutput {
                            shared_secret: SecretBox::new(Box::new(ss)),
                            sealing_key_object: sealing_obj,
                            pin_policy,
                        }))
                    }
                }
            })
        }
    }

    #[tokio::test]
    async fn piv_hybrid_unwrap_sealed_and_plaintext_round_trip() {
        let mut raw = [0u8; 32];
        raw[31] = 27;
        let secret_key = SecretKey::from_slice(&raw).unwrap();
        let public_key = secret_key.public_key();
        let seed_bytes = [0x33u8; 64];
        let ek_pq = DecapsulationKey768::from_seed(Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();
        let seed_der = build_rfc9935_seed_der(&seed_bytes);

        let recipient = Recipient::from_keys(&ek_pq, &public_key);
        let stub = stub_from_piv(
            Serial::new(0x1122_3344).unwrap(),
            Slot::Retired(1),
            StubBinding::TagPq(recipient.pk_sha256()),
        )
        .unwrap();

        let mut rng = rand::rng();
        let file_key = FileKey::init_with_mut(|fk| rng.fill(fk));
        let line = recipient.wrap_file_key(&file_key, &mut rng);

        let binding = p256_spki_binding(&public_key);

        // 1. Sealed (PIN=once) with sealing key object
        let sealing_key = [0x6Au8; 32];
        let sealed_val = seal_for_test(
            slot_data_object_tag(stub_slot(&stub)),
            &binding,
            "c2sp.org/piv-hybrid",
            [0x11u8; 12],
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
        let pt = unwrap_hybrid_stanza(
            &*sealed_backend,
            &stub,
            &recipient,
            &ek_pq,
            &public_key,
            &line,
        )
        .await
        .expect("sealed unwrap");
        assert_eq!(pt.expose_secret(), file_key.expose_secret());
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
        let pt = unwrap_hybrid_stanza(
            &*plain_backend,
            &stub,
            &recipient,
            &ek_pq,
            &public_key,
            &line,
        )
        .await
        .expect("plain unwrap");
        assert_eq!(pt.expose_secret(), file_key.expose_secret());
        assert_eq!(*plain_backend.sealing_key_tags.lock().unwrap(), vec![None]);
    }

    #[tokio::test]
    async fn piv_hybrid_unwrap_error_propagation() {
        let mut raw = [0u8; 32];
        raw[31] = 29;
        let secret_key = SecretKey::from_slice(&raw).unwrap();
        let public_key = secret_key.public_key();
        let seed_bytes = [0x42u8; 64];
        let ek_pq = DecapsulationKey768::from_seed(Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();
        let seed_der = build_rfc9935_seed_der(&seed_bytes);

        let recipient = Recipient::from_keys(&ek_pq, &public_key);
        let stub = stub_from_piv(
            Serial::new(0x1122_3344).unwrap(),
            Slot::Retired(1),
            StubBinding::TagPq(recipient.pk_sha256()),
        )
        .unwrap();

        let mut rng = rand::rng();
        let file_key = FileKey::init_with_mut(|fk| rng.fill(fk));
        let line = recipient.wrap_file_key(&file_key, &mut rng);

        let binding = p256_spki_binding(&public_key);
        let plain_piv_data = build_piv_data(&binding, &[(b"c2sp.org/piv-hybrid", 0x00, &seed_der)]);
        let sealing_key = [0x7Au8; 32];
        let sealed_val = seal_for_test(
            slot_data_object_tag(stub_slot(&stub)),
            &binding,
            "c2sp.org/piv-hybrid",
            [0x13u8; 12],
            &seed_der,
            &sealing_key,
        );
        let sealed_piv_data =
            build_piv_data(&binding, &[(b"c2sp.org/piv-hybrid", 0x01, &sealed_val)]);
        let sealing_tlv = build_iris_tlv(&sealing_key);

        // 1. Missing piv-data fails before hybrid_key_agree (0 PIN/ECDH calls)
        let missing = Arc::new(MockHybridPivBackend::new(
            secret_key.clone(),
            MockOutcome::Ok,
            None,
            None,
            Some(PivPinPolicy::Once),
        ));
        let err = unwrap_hybrid_stanza(&*missing, &stub, &recipient, &ek_pq, &public_key, &line)
            .await
            .err()
            .expect("must fail");
        assert!(matches!(err, AgeError::InvalidPivData(_)));
        assert_eq!(missing.calls.load(Ordering::SeqCst), 0);

        // 2. PIN policy mismatch: plaintext entry with PIN=once must be rejected
        let mismatch = Arc::new(MockHybridPivBackend::new(
            secret_key.clone(),
            MockOutcome::Ok,
            Some(plain_piv_data),
            None,
            Some(PivPinPolicy::Once),
        ));
        let err = unwrap_hybrid_stanza(&*mismatch, &stub, &recipient, &ek_pq, &public_key, &line)
            .await
            .err()
            .expect("must fail");
        assert!(matches!(err, AgeError::InvalidPivData(_)));

        // 3. UserCancelled propagates
        let cancelled = Arc::new(MockHybridPivBackend::new(
            secret_key,
            MockOutcome::UserCancelled,
            Some(sealed_piv_data),
            Some(sealing_tlv),
            Some(PivPinPolicy::Once),
        ));
        let err = unwrap_hybrid_stanza(&*cancelled, &stub, &recipient, &ek_pq, &public_key, &line)
            .await
            .err()
            .expect("must fail");
        assert!(matches!(err, AgeError::UserCancelled));
    }
}
