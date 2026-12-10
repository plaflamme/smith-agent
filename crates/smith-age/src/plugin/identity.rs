//! `age-plugin` `identity-v1` handler backed by [`AgePivBackend`].

use std::{collections::HashMap, io, sync::Arc};

use age_core::format::{FileKey, Stanza};
use age_plugin::{
    Callbacks,
    identity::{self, IdentityPluginV1},
};
use smith_core::card::{CardOperationOutcome, Serial};

use crate::{
    error::AgeError,
    piv::{
        AgePivBackend, ParsedPivCertificate,
        kem_hybrid::{PivHybridKemPrivateKey, PivMlKem768P256},
        kem_p256::{PivDhP256HkdfSha256, PivKemPrivateKey},
        retired_slot_to_byte,
    },
    stub::{PLUGIN_NAME, Stub, StubBinding},
    tag::{TaggedRecipient, TaggedStanza},
};

/// `age-plugin` `identity-v1` implementation backed by [`AgePivBackend`].
pub(crate) struct AgeIdentityPlugin {
    backend: Arc<dyn AgePivBackend>,
    rt: tokio::runtime::Handle,
    stubs: Vec<(usize, Stub)>,
}

impl AgeIdentityPlugin {
    /// Construct a new identity plugin handler using `backend` and `rt` for async PIV calls.
    #[must_use]
    pub(crate) fn new(backend: Arc<dyn AgePivBackend>, rt: tokio::runtime::Handle) -> Self {
        Self {
            backend,
            rt,
            stubs: Vec::new(),
        }
    }

    fn resolve_stub_recipient(
        &self,
        stub: &Stub,
        cache: &mut HashMap<(Serial, u8), Result<ParsedPivCertificate, String>>,
    ) -> Result<(TaggedRecipient, ParsedPivCertificate), String> {
        let slot_byte = retired_slot_to_byte(stub.slot)
            .ok_or_else(|| "slot is not a PIV retired slot".to_owned())?;
        let key = (stub.serial, slot_byte);

        let parsed = if let Some(cached) = cache.get(&key) {
            cached.clone()?
        } else {
            let result = match self
                .rt
                .block_on(self.backend.read_certificate(stub.serial, stub.slot))
            {
                Ok(CardOperationOutcome::Completed(cert_info)) => {
                    ParsedPivCertificate::try_from(&cert_info.cert).map_err(|err| err.to_string())
                }
                Ok(CardOperationOutcome::NotFound) => {
                    Err("smart card or PIV slot not found".into())
                }
                Ok(CardOperationOutcome::UserCancelled) => {
                    Err("PIN entry cancelled by user".into())
                }
                Err(err) => Err(err.to_string()),
            };
            cache.insert(key, result.clone());
            result?
        };

        let recipient = match (&stub.binding, &parsed.mlkem768_ek) {
            (StubBinding::Tag(_), _) => TaggedRecipient::from_p256_public_key(parsed.public_key),
            (StubBinding::TagPq(_), Some(ek_pq)) => {
                TaggedRecipient::from_hybrid_keys(ek_pq, &parsed.public_key)
            }
            (StubBinding::TagPq(_), None) => {
                return Err(
                    "PIV slot certificate does not contain an ML-KEM-768 public key extension"
                        .into(),
                );
            }
        };

        if stub.binding.matches_recipient(&recipient) {
            Ok((recipient, parsed))
        } else {
            Err("PIV slot certificate public key does not match identity stub".into())
        }
    }

    fn unwrap_stanza(
        &self,
        stanza: &TaggedStanza,
        stub: &Stub,
        recipient: &TaggedRecipient,
        parsed_cert: &ParsedPivCertificate,
    ) -> Result<FileKey, AgeError> {
        match (stanza, recipient) {
            (TaggedStanza::P256V2(line), TaggedRecipient::P256(p256_recipient)) => {
                let sk_recip = PivKemPrivateKey::new(
                    &*self.backend,
                    &self.rt,
                    stub.serial,
                    stub.slot,
                    stub.pin_prompt_description(),
                    p256_recipient.hpke_public_key(),
                );
                line.unwrap_file_key::<PivDhP256HkdfSha256<'_>>(p256_recipient, &sk_recip)
                    .map_err(|err| sk_recip.take_error().unwrap_or(err))
            }
            (
                TaggedStanza::MlKem768P256V2(line),
                TaggedRecipient::MlKem768P256(hybrid_recipient),
            ) => {
                let Some(ek_pq) = parsed_cert.mlkem768_ek.as_ref() else {
                    return Err(AgeError::InvalidCertificate(
                        "PIV slot certificate does not contain an ML-KEM-768 public key extension"
                            .into(),
                    ));
                };
                let sk_recip = PivHybridKemPrivateKey::new(
                    &*self.backend,
                    &self.rt,
                    stub.serial,
                    stub.slot,
                    stub.pin_prompt_description(),
                    hybrid_recipient.hpke_public_key(),
                    ek_pq,
                    &parsed_cert.public_key,
                );
                line.unwrap_file_key::<PivMlKem768P256<'_>>(hybrid_recipient, &sk_recip)
                    .map_err(|err| sk_recip.take_error().unwrap_or(err))
            }
            _ => Err(AgeError::InvalidStanza(
                "stanza scheme does not match recipient".into(),
            )),
        }
    }
}

impl IdentityPluginV1 for AgeIdentityPlugin {
    fn add_identity(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), identity::Error> {
        if plugin_name != PLUGIN_NAME {
            return Err(identity::Error::Identity {
                index,
                message: format!("unsupported identity plugin '{plugin_name}'"),
            });
        }

        let stub = Stub::from_bytes(bytes).map_err(|err| identity::Error::Identity {
            index,
            message: err.to_string(),
        })?;
        self.stubs.push((index, stub));
        Ok(())
    }

    fn unwrap_file_keys(
        &mut self,
        files: Vec<Vec<Stanza>>,
        _callbacks: impl Callbacks<identity::Error>,
    ) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
        let mut results = HashMap::new();
        let mut cert_cache: HashMap<(Serial, u8), Result<ParsedPivCertificate, String>> =
            HashMap::new();

        for (file_index, stanzas) in files.into_iter().enumerate() {
            let mut file_errors = Vec::new();
            let mut unwrapped: Option<FileKey> = None;
            let mut user_cancelled = false;

            for (stanza_index, stanza) in stanzas.iter().enumerate() {
                let Some(parsed) = TaggedStanza::parse(stanza) else {
                    continue;
                };

                let tagged_stanza = match parsed {
                    Ok(stanza) => stanza,
                    Err(err) => {
                        file_errors.push(identity::Error::Stanza {
                            file_index,
                            stanza_index,
                            message: err.to_string(),
                        });
                        continue;
                    }
                };

                // Filter candidate stubs using the 4-byte tag before any smart-card I/O.
                let matching_stubs: Vec<(usize, Stub)> = self
                    .stubs
                    .iter()
                    .filter(|(_, stub)| stub.binding.matches_stanza(&tagged_stanza))
                    .copied()
                    .collect();

                for (stub_index, stub) in matching_stubs {
                    let (recipient, parsed_cert) =
                        match self.resolve_stub_recipient(&stub, &mut cert_cache) {
                            Ok(resolved) => resolved,
                            Err(message) => {
                                file_errors.push(identity::Error::Identity {
                                    index: stub_index,
                                    message,
                                });
                                continue;
                            }
                        };

                    match self.unwrap_stanza(&tagged_stanza, &stub, &recipient, &parsed_cert) {
                        Ok(file_key) => {
                            unwrapped = Some(file_key);
                            break;
                        }
                        Err(AgeError::UserCancelled) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message: "PIN entry cancelled by user".into(),
                            });
                            user_cancelled = true;
                            break;
                        }
                        Err(AgeError::NotFound) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message: "smart card or PIV slot not found".into(),
                            });
                        }
                        Err(err) => {
                            file_errors.push(identity::Error::Stanza {
                                file_index,
                                stanza_index,
                                message: err.to_string(),
                            });
                        }
                    }
                }

                if unwrapped.is_some() || user_cancelled {
                    break;
                }
            }

            if let Some(file_key) = unwrapped {
                results.insert(file_index, Ok(file_key));
            } else if !file_errors.is_empty() {
                results.insert(file_index, Err(file_errors));
            }
        }

        Ok(results)
    }
}
