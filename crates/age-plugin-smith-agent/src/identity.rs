use std::collections::HashMap;
use std::io::{self, Read, Write};

use age_core::format::{FileKey, Stanza};
use age_plugin::{
    Callbacks,
    identity::{self, IdentityPluginV1},
};
use smith_agent_age_ipc::{
    IpcError,
    client::Client,
    ipc::ErrorCode,
    stub::{PLUGIN_NAME, Stub},
    tag::TaggedStanza,
};

use crate::client::{LazyClient, format_ipc_error};

/// `age-plugin` `identity-v1` handler that pre-filters tagged stanzas by their
/// 4-byte tag locally before lazily connecting to `smithd` over CBOR IPC.
pub(crate) struct SmithIdentityPlugin<S, F> {
    client: LazyClient<S, F>,
    stubs: Vec<(usize, Stub)>,
}

impl<S, F> SmithIdentityPlugin<S, F>
where
    S: Read + Write,
    F: FnMut() -> Result<Client<S>, String>,
{
    pub(crate) const fn new(connect: F) -> Self {
        Self {
            client: LazyClient::new(connect),
            stubs: Vec::new(),
        }
    }
}

impl<S, F> IdentityPluginV1 for SmithIdentityPlugin<S, F>
where
    S: Read + Write,
    F: FnMut() -> Result<Client<S>, String>,
{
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
        mut callbacks: impl Callbacks<identity::Error>,
    ) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
        let mut results = HashMap::new();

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

                // Pre-filter candidate stubs using the 4-byte tag before any IPC I/O.
                let matching_stubs: Vec<(usize, Stub)> = self
                    .stubs
                    .iter()
                    .filter(|(_, stub)| stub.binding.matches_stanza(&tagged_stanza))
                    .copied()
                    .collect();

                for (stub_index, stub) in matching_stubs {
                    let client = match self.client.get_or_connect() {
                        Ok(client) => client,
                        Err(message) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message,
                            });
                            continue;
                        }
                    };

                    match client.unwrap_stanza(&stub, stanza, |status| {
                        let _ = callbacks.message(&status.message);
                    }) {
                        Ok(file_key) => {
                            unwrapped = Some(file_key);
                            break;
                        }
                        Err(IpcError::Remote {
                            code: ErrorCode::UserCancelled,
                            message,
                        }) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message: if message.is_empty() {
                                    "PIN entry cancelled by user".to_owned()
                                } else {
                                    message
                                },
                            });
                            user_cancelled = true;
                            break;
                        }
                        Err(IpcError::Remote {
                            code:
                                ErrorCode::NotFound
                                | ErrorCode::InvalidStub
                                | ErrorCode::InvalidCertificate
                                | ErrorCode::InvalidPivData
                                | ErrorCode::IdentityMismatch,
                            message,
                        }) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message,
                            });
                        }
                        Err(IpcError::Remote { message, .. }) => {
                            file_errors.push(identity::Error::Stanza {
                                file_index,
                                stanza_index,
                                message,
                            });
                        }
                        Err(err) => {
                            self.client.reset();
                            file_errors.push(identity::Error::Internal {
                                message: format_ipc_error(&err),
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

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::os::unix::net::UnixStream;
    use std::thread;

    use age_core::secrecy::{ExposeSecret, SecretString};
    use hpke::{
        Serializable,
        kem::{Kem as KemTrait, MlKem768P256},
    };
    use p256::SecretKey;
    use smith_agent_age_ipc::{
        ipc::{IpcFileKey, Reply, Request, StatusItem, StreamItem},
        server::ServerConn,
        stub::StubBinding,
        tag::TaggedRecipient,
    };

    use super::*;

    #[derive(Default)]
    struct RecordingCallbacks {
        messages: Vec<String>,
    }

    impl Callbacks<identity::Error> for &mut RecordingCallbacks {
        fn message(&mut self, message: &str) -> age_core::plugin::Result<()> {
            self.messages.push(message.to_owned());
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

        fn request_secret(&mut self, _message: &str) -> age_core::plugin::Result<SecretString> {
            unreachable!()
        }

        fn error(&mut self, _error: identity::Error) -> age_core::plugin::Result<()> {
            unreachable!()
        }
    }

    fn test_file_key(fill: u8) -> FileKey {
        FileKey::init_with_mut(|fk| fk.copy_from_slice(&[fill; 16]))
    }

    fn panic_connector() -> Result<Client<UnixStream>, String> {
        panic!("smithd must not be contacted when no stanza matches 4-byte tag");
    }

    #[test]
    fn non_matching_stanzas_skip_ipc_via_four_byte_tag_prefilter() {
        let sk_ours = SecretKey::from_bytes(&[0x11u8; 32].into()).unwrap();
        let recip_ours = TaggedRecipient::from_p256_public_key(sk_ours.public_key());
        let stub_ours = Stub::new(
            NonZeroU32::new(1001).unwrap(),
            0x82,
            StubBinding::for_recipient(&recip_ours),
        )
        .unwrap();

        let sk_other = SecretKey::from_bytes(&[0x22u8; 32].into()).unwrap();
        let recip_other = TaggedRecipient::from_p256_public_key(sk_other.public_key());
        let mut rng = rand::rng();
        let other_stanza = recip_other.wrap_file_key(&test_file_key(0xAA), &mut rng);

        let unknown_stanza = Stanza {
            tag: "X25519".to_owned(),
            args: vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()],
            body: vec![0u8; 32],
        };

        let mut plugin = SmithIdentityPlugin::new(panic_connector);
        assert!(
            plugin
                .add_identity(0, PLUGIN_NAME, &stub_ours.to_bytes())
                .is_ok()
        );

        let mut cbs = RecordingCallbacks::default();
        let results = plugin
            .unwrap_file_keys(vec![vec![unknown_stanza, other_stanza]], &mut cbs)
            .expect("io ok");

        assert!(results.is_empty());
        assert_eq!(cbs.messages, Vec::<String>::new());
    }

    #[test]
    fn malformed_tagged_stanza_reports_stanza_error_without_daemon() {
        let sk = SecretKey::from_bytes(&[0x15u8; 32].into()).unwrap();
        let recip = TaggedRecipient::from_p256_public_key(sk.public_key());
        let stub = Stub::new(
            NonZeroU32::new(2002).unwrap(),
            0x82,
            StubBinding::for_recipient(&recip),
        )
        .unwrap();

        let malformed = Stanza {
            tag: "p256tagv2".to_owned(),
            args: vec!["only-one-arg".to_owned()],
            body: vec![0u8; 32],
        };

        let mut plugin = SmithIdentityPlugin::new(panic_connector);
        assert!(
            plugin
                .add_identity(0, PLUGIN_NAME, &stub.to_bytes())
                .is_ok()
        );

        let mut cbs = RecordingCallbacks::default();
        let results = plugin
            .unwrap_file_keys(vec![vec![malformed]], &mut cbs)
            .expect("io ok");
        let Err(errs) = results.get(&0).expect("file 0 present") else {
            panic!("expected stanza error");
        };
        assert_eq!(errs.len(), 1);
        assert!(matches!(
            &errs[0],
            identity::Error::Stanza {
                file_index: 0,
                stanza_index: 0,
                ..
            }
        ));
    }

    #[test]
    fn unwrap_via_mock_ipc_forwards_status_and_ignores_unknown_stream_items() {
        let (_pq_sk, pq_pk) = MlKem768P256::derive_keypair(&[0x31u8; 32]);
        let pq_recip = TaggedRecipient::from_plugin_bytes("tagpq", &pq_pk.to_bytes()).unwrap();
        let stub = Stub::new(
            NonZeroU32::new(87_654_321).unwrap(),
            0x85,
            StubBinding::for_recipient(&pq_recip),
        )
        .unwrap();

        let expected_fk = test_file_key(0xCD);
        let mut rng = rand::rng();
        let matching_stanza = pq_recip.wrap_file_key(&expected_fk, &mut rng);

        // Non-matching stanza placed first; must be skipped before IPC.
        let other_sk = SecretKey::from_bytes(&[0x44u8; 32].into()).unwrap();
        let other_recip = TaggedRecipient::from_p256_public_key(other_sk.public_key());
        let non_matching_stanza = other_recip.wrap_file_key(&expected_fk, &mut rng);

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let expected_stub = stub.to_bytes();
        let expected_tag = matching_stanza.tag.clone();
        let expected_args = matching_stanza.args.clone();
        let expected_body = matching_stanza.body.clone();
        let server_fk = test_file_key(0xCD);
        let server_handle = thread::spawn(move || {
            let mut conn = ServerConn::accept(server_stream).unwrap();
            let req = conn.read_request().unwrap().unwrap();
            assert_eq!(
                req,
                Request::Unwrap {
                    stub: expected_stub,
                    stanza_tag: expected_tag,
                    args: expected_args,
                    body: expected_body,
                }
            );
            conn.send_stream(StreamItem::Unknown(7)).unwrap();
            conn.send_stream(StreamItem::Status(StatusItem {
                message: "Touch your YubiKey".to_owned(),
            }))
            .unwrap();
            conn.send_stream(StreamItem::Unknown(42)).unwrap();
            conn.send_ok(Reply::Unwrapped {
                file_key: IpcFileKey(server_fk),
            })
            .unwrap();
            // Only the single matching stanza should have triggered an IPC call.
            assert!(conn.read_request().unwrap().is_none());
        });

        let mut opt_stream = Some(client_stream);
        let mut plugin = SmithIdentityPlugin::new(move || {
            let stream = opt_stream.take().expect("connected once");
            Client::connect(stream).map_err(|err| format_ipc_error(&err))
        });
        assert!(
            plugin
                .add_identity(0, PLUGIN_NAME, &stub.to_bytes())
                .is_ok()
        );

        let mut cbs = RecordingCallbacks::default();
        let results = plugin
            .unwrap_file_keys(vec![vec![non_matching_stanza, matching_stanza]], &mut cbs)
            .expect("io ok");
        drop(plugin);
        server_handle.join().unwrap();

        assert_eq!(cbs.messages, vec!["Touch your YubiKey"]);
        let Ok(unwrapped) = results.get(&0).expect("file 0 present") else {
            panic!("expected file 0 to unwrap successfully");
        };
        assert_eq!(unwrapped.expose_secret(), expected_fk.expose_secret());
    }

    #[test]
    fn user_cancelled_stops_further_attempts_on_file() {
        let sk = SecretKey::from_bytes(&[0x66u8; 32].into()).unwrap();
        let recip = TaggedRecipient::from_p256_public_key(sk.public_key());
        let stub = Stub::new(
            NonZeroU32::new(5555).unwrap(),
            0x82,
            StubBinding::for_recipient(&recip),
        )
        .unwrap();

        let mut rng = rand::rng();
        let stanza1 = recip.wrap_file_key(&test_file_key(0x01), &mut rng);
        let stanza2 = recip.wrap_file_key(&test_file_key(0x02), &mut rng);

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let server_handle = thread::spawn(move || {
            let mut conn = ServerConn::accept(server_stream).unwrap();
            let _req = conn.read_request().unwrap().unwrap();
            conn.send_error(ErrorCode::UserCancelled, "PIN entry cancelled by user")
                .unwrap();
            // Must not attempt stanza2 after UserCancelled.
            assert!(conn.read_request().unwrap().is_none());
        });

        let mut opt_stream = Some(client_stream);
        let mut plugin = SmithIdentityPlugin::new(move || {
            let stream = opt_stream.take().expect("connected once");
            Client::connect(stream).map_err(|err| format_ipc_error(&err))
        });
        assert!(
            plugin
                .add_identity(0, PLUGIN_NAME, &stub.to_bytes())
                .is_ok()
        );

        let mut cbs = RecordingCallbacks::default();
        let results = plugin
            .unwrap_file_keys(vec![vec![stanza1, stanza2]], &mut cbs)
            .expect("io ok");
        drop(plugin);
        server_handle.join().unwrap();

        let errs = results
            .get(&0)
            .expect("file 0 error")
            .as_ref()
            .err()
            .expect("expected error");
        assert_eq!(errs.len(), 1);
        assert!(matches!(
            &errs[0],
            identity::Error::Identity { index: 0, message } if message == "PIN entry cancelled by user"
        ));
    }
}
