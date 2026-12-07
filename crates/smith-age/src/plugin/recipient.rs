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
    stub::{PLUGIN_NAME, Stub},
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

        let recipient = TaggedRecipient::from_p256_public_key(parsed.public_key);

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
