//! `age-plugin` `recipient-v1` handler backed by [`AgePivBackend`].

use std::{collections::HashSet, io, sync::Arc};

use age_core::format::{FileKey, Stanza};
use age_plugin::{
    Callbacks,
    recipient::{self, RecipientPluginV1},
};
use smith_core::card::CardOperationOutcome;

use crate::{
    piv::{AgePivBackend, ParsedPivCertificate},
    stub::{PLUGIN_NAME, Stub, StubBinding},
    tag::TaggedRecipient,
};

/// `age-plugin` `recipient-v1` implementation backed by [`AgePivBackend`].
pub(crate) struct AgeRecipientPlugin {
    backend: Arc<dyn AgePivBackend>,
    rt: tokio::runtime::Handle,
    recipients: Vec<TaggedRecipient>,
}

impl AgeRecipientPlugin {
    /// Construct a new recipient plugin handler using `backend` and `rt` for async PIV calls.
    #[must_use]
    pub(crate) fn new(backend: Arc<dyn AgePivBackend>, rt: tokio::runtime::Handle) -> Self {
        Self {
            backend,
            rt,
            recipients: Vec::new(),
        }
    }
}

impl RecipientPluginV1 for AgeRecipientPlugin {
    fn add_recipient(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        let recipient = TaggedRecipient::from_plugin_bytes(plugin_name, bytes).map_err(|err| {
            recipient::Error::Recipient {
                index,
                message: err.to_string(),
            }
        })?;
        self.recipients.push(recipient);
        Ok(())
    }

    fn add_identity(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        if plugin_name != PLUGIN_NAME {
            return Err(recipient::Error::Identity {
                index,
                message: format!("unsupported identity plugin '{plugin_name}'"),
            });
        }

        let stub = Stub::from_bytes(bytes).map_err(|err| recipient::Error::Identity {
            index,
            message: err.to_string(),
        })?;

        let outcome = self
            .rt
            .block_on(self.backend.read_certificate(stub.serial, stub.slot))
            .map_err(|err| recipient::Error::Identity {
                index,
                message: err.to_string(),
            })?;

        let cert_info = match outcome {
            CardOperationOutcome::Completed(cert) => cert,
            CardOperationOutcome::NotFound => {
                return Err(recipient::Error::Identity {
                    index,
                    message: "smart card or PIV slot not found".into(),
                });
            }
            CardOperationOutcome::UserCancelled => {
                return Err(recipient::Error::Identity {
                    index,
                    message: "PIN entry cancelled by user".into(),
                });
            }
        };

        let parsed = ParsedPivCertificate::try_from(&cert_info.cert).map_err(|err| {
            recipient::Error::Identity {
                index,
                message: err.to_string(),
            }
        })?;

        let recipient = match (&stub.binding, &parsed.mlkem768_ek) {
            (StubBinding::Tag(_), _) => TaggedRecipient::from_p256_public_key(parsed.public_key),
            (StubBinding::TagPq(_), Some(ek_pq)) => {
                TaggedRecipient::from_hybrid_keys(ek_pq, &parsed.public_key)
            }
            (StubBinding::TagPq(_), None) => {
                return Err(recipient::Error::Identity {
                    index,
                    message:
                        "PIV slot certificate does not contain an ML-KEM-768 public key extension"
                            .into(),
                });
            }
        };

        if !stub.binding.matches_recipient(&recipient) {
            return Err(recipient::Error::Identity {
                index,
                message: "PIV slot certificate public key does not match identity stub".into(),
            });
        }

        self.recipients.push(recipient);
        Ok(())
    }

    fn labels(&mut self) -> HashSet<String> {
        if !self.recipients.is_empty()
            && self.recipients.iter().all(TaggedRecipient::is_postquantum)
        {
            HashSet::from(["postquantum".to_owned()])
        } else {
            HashSet::new()
        }
    }

    fn wrap_file_keys(
        &mut self,
        file_keys: Vec<FileKey>,
        _callbacks: impl Callbacks<recipient::Error>,
    ) -> io::Result<Result<Vec<Vec<Stanza>>, Vec<recipient::Error>>> {
        if let Some(first) = self.recipients.first() {
            let first_is_pq = first.is_postquantum();
            if self
                .recipients
                .iter()
                .any(|r| r.is_postquantum() != first_is_pq)
            {
                return Ok(Err(vec![recipient::Error::Internal {
                    message: "cannot mix post-quantum and classical recipients".into(),
                }]));
            }
        }

        let mut rng = rand::rng();
        let wrapped_files = file_keys
            .iter()
            .map(|file_key| {
                self.recipients
                    .iter()
                    .map(|recipient| recipient.wrap_file_key(file_key, &mut rng))
                    .collect()
            })
            .collect();

        Ok(Ok(wrapped_files))
    }
}

#[cfg(test)]
mod tests {
    use age_core::secrecy::ExposeSecret;
    use hpke::{
        Serializable,
        kem::{Kem as KemTrait, MlKem768P256},
    };
    use p256::SecretKey;
    use smith_core::{
        BoxFuture,
        card::{PivCertificateInfo, PivSlot, Serial},
        pinentry::PromptContext,
        secrecy::SecretSlice,
    };
    use zeroize::Zeroizing;

    use crate::{
        piv::HybridKeyAgreeOutput,
        tag::mlkem768p256::{Recipient as PqRecipient, RecipientLine as PqRecipientLine},
    };

    use super::*;

    struct NoopBackend;

    impl AgePivBackend for NoopBackend {
        fn list_certificates(
            &self,
        ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn read_certificate(
            &self,
            _serial: Serial,
            _slot: PivSlot,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>>
        {
            Box::pin(async { Ok(CardOperationOutcome::NotFound) })
        }

        fn key_agree(
            &self,
            _serial: Serial,
            _slot: PivSlot,
            _peer_public_key: &[u8],
            _prompt: &PromptContext,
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
            Box::pin(async { Ok(CardOperationOutcome::Completed(None)) })
        }

        fn hybrid_key_agree(
            &self,
            _serial: Serial,
            _slot: PivSlot,
            _peer_public_key: &[u8],
            _sealing_key_object_tag: Option<[u8; 3]>,
            _prompt: &PromptContext,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>>
        {
            Box::pin(async { Ok(CardOperationOutcome::NotFound) })
        }
    }

    struct DummyCallbacks;

    impl Callbacks<recipient::Error> for DummyCallbacks {
        fn message(&mut self, _message: &str) -> age_core::plugin::Result<()> {
            Ok(Ok(()))
        }

        fn confirm(
            &mut self,
            _message: &str,
            _yes_string: &str,
            _no_string: Option<&str>,
        ) -> age_core::plugin::Result<bool> {
            Ok(Ok(true))
        }

        fn request_public(&mut self, _message: &str) -> age_core::plugin::Result<String> {
            Ok(Ok(String::new()))
        }

        fn request_secret(
            &mut self,
            _message: &str,
        ) -> age_core::plugin::Result<age_core::secrecy::SecretString> {
            unreachable!()
        }

        fn error(&mut self, _error: recipient::Error) -> age_core::plugin::Result<()> {
            unreachable!()
        }
    }

    fn test_file_key() -> FileKey {
        FileKey::init_with_mut(|fk| {
            fk.copy_from_slice(&[0x55u8; 16]);
        })
    }

    #[tokio::test]
    async fn recipient_plugin_tagpq_encryption_and_postquantum_label() {
        let backend: Arc<dyn AgePivBackend> = Arc::new(NoopBackend);
        let mut plugin = AgeRecipientPlugin::new(backend, tokio::runtime::Handle::current());
        assert!(plugin.labels().is_empty());

        let (sk, pk) = MlKem768P256::derive_keypair(&[0x21u8; 32]);
        assert!(
            plugin
                .add_recipient(0, "tagpq", pk.to_bytes().as_slice())
                .is_ok()
        );
        assert_eq!(plugin.labels(), HashSet::from(["postquantum".to_owned()]));

        let fk = test_file_key();
        let Ok(wrapped) = plugin
            .wrap_file_keys(vec![test_file_key()], DummyCallbacks)
            .expect("io ok")
        else {
            panic!("wrap_file_keys should succeed");
        };
        assert_eq!(wrapped.len(), 1);
        assert_eq!(wrapped[0].len(), 1);

        let stanza = &wrapped[0][0];
        assert_eq!(stanza.tag, "mlkem768p256tagv2");
        let recipient = PqRecipient::from_bytes(pk.to_bytes().as_slice()).unwrap();
        let line = PqRecipientLine::from_stanza(stanza).unwrap();
        let unwrapped = line
            .unwrap_file_key::<MlKem768P256>(&recipient, &sk)
            .unwrap();
        assert_eq!(unwrapped.expose_secret(), fk.expose_secret());
    }

    #[tokio::test]
    async fn recipient_plugin_classical_has_no_postquantum_label() {
        let backend: Arc<dyn AgePivBackend> = Arc::new(NoopBackend);
        let mut plugin = AgeRecipientPlugin::new(backend, tokio::runtime::Handle::current());

        let sk = SecretKey::from_bytes(&[0x33u8; 32].into()).unwrap();
        let compressed =
            p256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&sk.public_key(), true);
        assert!(
            plugin
                .add_recipient(0, "tag", compressed.as_bytes())
                .is_ok()
        );
        assert!(plugin.labels().is_empty());
    }

    #[tokio::test]
    async fn recipient_plugin_refuses_mixed_pq_and_classical_recipients() {
        let backend: Arc<dyn AgePivBackend> = Arc::new(NoopBackend);
        let mut plugin = AgeRecipientPlugin::new(backend, tokio::runtime::Handle::current());

        let (_pq_sk, pq_pk) = MlKem768P256::derive_keypair(&[0x22u8; 32]);
        let p256_sk = SecretKey::from_bytes(&[0x44u8; 32].into()).unwrap();
        let p256_compressed =
            p256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&p256_sk.public_key(), true);

        assert!(
            plugin
                .add_recipient(0, "tagpq", pq_pk.to_bytes().as_slice())
                .is_ok()
        );
        assert!(
            plugin
                .add_recipient(1, "tag", p256_compressed.as_bytes())
                .is_ok()
        );

        assert!(plugin.labels().is_empty());

        let Err(errs) = plugin
            .wrap_file_keys(vec![test_file_key()], DummyCallbacks)
            .expect("io ok")
        else {
            panic!("mixed PQ and classical must be rejected");
        };
        assert_eq!(errs.len(), 1);
        assert!(matches!(errs[0], recipient::Error::Internal { .. }));
    }
}
