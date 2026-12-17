use std::collections::HashSet;
use std::io::{self, Read, Write};

use age_core::format::{FileKey, Stanza};
use age_plugin::{
    Callbacks,
    recipient::{self, RecipientPluginV1},
};
use smith_agent_age_ipc::{
    IpcError,
    client::Client,
    stub::{PLUGIN_NAME, Stub, StubBinding},
    tag::TaggedRecipient,
};

use crate::client::{LazyClient, format_ipc_error};

enum RecipientTarget {
    Public(TaggedRecipient),
    Identity { index: usize, stub: Stub },
}

impl RecipientTarget {
    const fn is_postquantum(&self) -> bool {
        match self {
            Self::Public(recipient) => recipient.is_postquantum(),
            Self::Identity { stub, .. } => matches!(stub.binding, StubBinding::TagPq(_)),
        }
    }
}

/// `age-plugin` `recipient-v1` handler that encrypts locally to public tagged
/// recipients without contacting `smithd`, and lazily connects over CBOR IPC
/// only when resolving `AGE-PLUGIN-SMITH-AGENT-1...` identity stubs.
pub(crate) struct SmithRecipientPlugin<S, F> {
    client: LazyClient<S, F>,
    targets: Vec<RecipientTarget>,
}

impl<S, F> SmithRecipientPlugin<S, F>
where
    S: Read + Write,
    F: FnMut() -> Result<Client<S>, String>,
{
    pub(crate) const fn new(connect: F) -> Self {
        Self {
            client: LazyClient::new(connect),
            targets: Vec::new(),
        }
    }
}

impl<S, F> RecipientPluginV1 for SmithRecipientPlugin<S, F>
where
    S: Read + Write,
    F: FnMut() -> Result<Client<S>, String>,
{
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
        self.targets.push(RecipientTarget::Public(recipient));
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
        self.targets.push(RecipientTarget::Identity { index, stub });
        Ok(())
    }

    fn labels(&mut self) -> HashSet<String> {
        if !self.targets.is_empty() && self.targets.iter().all(RecipientTarget::is_postquantum) {
            HashSet::from(["postquantum".to_owned()])
        } else {
            HashSet::new()
        }
    }

    fn wrap_file_keys(
        &mut self,
        file_keys: Vec<FileKey>,
        mut callbacks: impl Callbacks<recipient::Error>,
    ) -> io::Result<Result<Vec<Vec<Stanza>>, Vec<recipient::Error>>> {
        if let Some(first) = self.targets.first() {
            let first_is_pq = first.is_postquantum();
            if self
                .targets
                .iter()
                .any(|target| target.is_postquantum() != first_is_pq)
            {
                return Ok(Err(vec![recipient::Error::Internal {
                    message: "cannot mix post-quantum and classical recipients".to_owned(),
                }]));
            }
        }

        let mut recipients = Vec::with_capacity(self.targets.len());
        let mut errors = Vec::new();

        for target in &self.targets {
            match target {
                RecipientTarget::Public(recipient) => recipients.push(recipient.clone()),
                RecipientTarget::Identity { index, stub } => {
                    let client = match self.client.get_or_connect() {
                        Ok(client) => client,
                        Err(message) => {
                            errors.push(recipient::Error::Identity {
                                index: *index,
                                message,
                            });
                            continue;
                        }
                    };

                    match client.resolve_identity(stub, |status| {
                        let _ = callbacks.message(&status.message);
                    }) {
                        Ok(resolved) => {
                            if stub.binding.matches_recipient(&resolved) {
                                recipients.push(resolved);
                            } else {
                                errors.push(recipient::Error::Identity {
                                    index: *index,
                                    message: "PIV slot certificate public key does not match identity stub"
                                        .to_owned(),
                                });
                            }
                        }
                        Err(err) => {
                            if !matches!(err, IpcError::Remote { .. }) {
                                self.client.reset();
                            }
                            errors.push(recipient::Error::Identity {
                                index: *index,
                                message: format_ipc_error(&err),
                            });
                        }
                    }
                }
            }
        }

        if !errors.is_empty() {
            return Ok(Err(errors));
        }

        let mut rng = rand::rng();
        let wrapped_files = file_keys
            .iter()
            .map(|file_key| {
                recipients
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
    use std::num::NonZeroU32;
    use std::os::unix::net::UnixStream;
    use std::thread;

    use age_core::secrecy::{ExposeSecret, SecretString};
    use hpke::{
        Serializable,
        kem::{DhP256HkdfSha256, Kem as KemTrait, MlKem768P256},
    };
    use p256::{SecretKey, elliptic_curve::sec1::ToSec1Point};
    use smith_agent_age_ipc::{
        ipc::{ErrorCode, Reply, Request, ResolvedRecipient, StatusItem, StreamItem},
        server::ServerConn,
        tag::{
            mlkem768p256::{Recipient as PqRecipient, RecipientLine as PqRecipientLine},
            p256::{Recipient as P256Recipient, RecipientLine as P256RecipientLine},
        },
    };

    use super::*;

    #[derive(Default)]
    struct RecordingCallbacks {
        messages: Vec<String>,
    }

    impl Callbacks<recipient::Error> for &mut RecordingCallbacks {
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

        fn error(&mut self, _error: recipient::Error) -> age_core::plugin::Result<()> {
            unreachable!()
        }
    }

    fn test_file_key(fill: u8) -> FileKey {
        FileKey::init_with_mut(|fk| fk.copy_from_slice(&[fill; 16]))
    }

    fn panic_connector() -> Result<Client<UnixStream>, String> {
        panic!("smithd must not be contacted for public recipients");
    }

    #[test]
    fn public_classical_and_pq_encrypt_without_daemon() {
        // Classical p256tagv2 without daemon
        let mut classical = SmithRecipientPlugin::new(panic_connector);
        let p256_sk = SecretKey::from_bytes(&[0x33u8; 32].into()).unwrap();
        let p256_compressed = p256_sk.public_key().to_sec1_point(true);
        assert!(
            classical
                .add_recipient(0, "tag", p256_compressed.as_bytes())
                .is_ok()
        );
        assert!(classical.labels().is_empty());

        let mut cbs = RecordingCallbacks::default();
        let fk = test_file_key(0x55);
        let Ok(wrapped) = classical
            .wrap_file_keys(vec![test_file_key(0x55)], &mut cbs)
            .expect("io ok")
        else {
            panic!("wrap_file_keys should succeed");
        };
        assert_eq!(wrapped.len(), 1);
        assert_eq!(wrapped[0].len(), 1);
        assert_eq!(wrapped[0][0].tag, "p256tagv2");

        let p256_recipient =
            P256Recipient::from_compressed_bytes(p256_compressed.as_bytes()).unwrap();
        let p256_line = P256RecipientLine::from_stanza(&wrapped[0][0]).unwrap();
        assert!(p256_line.matches_pk_sha256(&p256_recipient.pk_sha256()));

        // Verify full HPKE unwrap round-trip with DhP256HkdfSha256 keypair.
        let (hpke_secret, hpke_public) = DhP256HkdfSha256::derive_keypair(&[0x33u8; 32]);
        let hpke_p256_pk = p256::PublicKey::from_sec1_bytes(&hpke_public.to_bytes()).unwrap();
        let hpke_compressed = hpke_p256_pk.to_sec1_point(true);
        let mut classical_rt = SmithRecipientPlugin::new(panic_connector);
        assert!(
            classical_rt
                .add_recipient(0, "tag", hpke_compressed.as_bytes())
                .is_ok()
        );
        let Ok(wrapped_rt) = classical_rt
            .wrap_file_keys(vec![test_file_key(0x55)], &mut cbs)
            .expect("io ok")
        else {
            panic!("wrap_file_keys should succeed");
        };
        let rt_recipient =
            P256Recipient::from_compressed_bytes(hpke_compressed.as_bytes()).unwrap();
        let rt_line = P256RecipientLine::from_stanza(&wrapped_rt[0][0]).unwrap();
        let rt_unwrapped = rt_line
            .unwrap_file_key::<DhP256HkdfSha256>(&rt_recipient, &hpke_secret)
            .unwrap();
        assert_eq!(rt_unwrapped.expose_secret(), fk.expose_secret());

        // Hybrid mlkem768p256tagv2 without daemon
        let mut pq = SmithRecipientPlugin::new(panic_connector);
        let (pq_secret, pq_public) = MlKem768P256::derive_keypair(&[0x21u8; 32]);
        assert!(
            pq.add_recipient(0, "tagpq", pq_public.to_bytes().as_slice())
                .is_ok()
        );
        assert_eq!(pq.labels(), HashSet::from(["postquantum".to_owned()]));

        let Ok(wrapped_pq) = pq
            .wrap_file_keys(vec![test_file_key(0x55)], &mut cbs)
            .expect("io ok")
        else {
            panic!("pq wrap_file_keys should succeed");
        };
        assert_eq!(wrapped_pq.len(), 1);
        assert_eq!(wrapped_pq[0].len(), 1);
        assert_eq!(wrapped_pq[0][0].tag, "mlkem768p256tagv2");

        let pq_recipient = PqRecipient::from_bytes(pq_public.to_bytes().as_slice()).unwrap();
        let pq_line = PqRecipientLine::from_stanza(&wrapped_pq[0][0]).unwrap();
        let unwrapped = pq_line
            .unwrap_file_key::<MlKem768P256>(&pq_recipient, &pq_secret)
            .unwrap();
        assert_eq!(unwrapped.expose_secret(), fk.expose_secret());
        assert_eq!(cbs.messages, Vec::<String>::new());
    }

    #[test]
    fn identity_as_recipient_resolves_via_ipc_and_forwards_status() {
        let (pq_secret, pq_public) = MlKem768P256::derive_keypair(&[0x77u8; 32]);
        let pq_recipient =
            TaggedRecipient::from_plugin_bytes("tagpq", &pq_public.to_bytes()).unwrap();
        let stub = Stub::new(
            NonZeroU32::new(87_654_321).unwrap(),
            0x82,
            StubBinding::for_recipient(&pq_recipient),
        )
        .unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let expected_stub = stub.to_bytes();
        let resolved_wire = ResolvedRecipient::from(&pq_recipient);
        let server_handle = thread::spawn(move || {
            let mut conn = ServerConn::accept(server_stream).unwrap();
            let req = conn.read_request().unwrap().unwrap();
            assert_eq!(
                req,
                Request::ResolveIdentity {
                    stub: expected_stub
                }
            );
            conn.send_stream(StreamItem::Unknown(9)).unwrap();
            conn.send_stream(StreamItem::Status(StatusItem {
                message: "Reading PIV certificate".to_owned(),
            }))
            .unwrap();
            conn.send_ok(Reply::ResolvedIdentity {
                recipient: resolved_wire,
            })
            .unwrap();
            assert!(conn.read_request().unwrap().is_none());
        });

        let mut opt_stream = Some(client_stream);
        let mut plugin = SmithRecipientPlugin::new(move || {
            let stream = opt_stream.take().expect("connected once");
            Client::connect(stream).map_err(|err| format_ipc_error(&err))
        });

        assert!(
            plugin
                .add_identity(0, PLUGIN_NAME, &stub.to_bytes())
                .is_ok()
        );
        // Typed PQ stub advertises postquantum label before wrap_file_keys / IPC.
        assert_eq!(plugin.labels(), HashSet::from(["postquantum".to_owned()]));

        let mut cbs = RecordingCallbacks::default();
        let fk = test_file_key(0xAB);
        let Ok(wrapped) = plugin
            .wrap_file_keys(vec![test_file_key(0xAB)], &mut cbs)
            .expect("io ok")
        else {
            panic!("wrap_file_keys should succeed");
        };
        drop(plugin);
        server_handle.join().unwrap();

        assert_eq!(cbs.messages, vec!["Reading PIV certificate"]);
        let pq_recip = PqRecipient::from_bytes(&pq_public.to_bytes()).unwrap();
        let line = PqRecipientLine::from_stanza(&wrapped[0][0]).unwrap();
        let unwrapped = line
            .unwrap_file_key::<MlKem768P256>(&pq_recip, &pq_secret)
            .unwrap();
        assert_eq!(unwrapped.expose_secret(), fk.expose_secret());
    }

    #[test]
    fn resolve_identity_rejects_mismatched_recipient_from_daemon() {
        let sk_expected = SecretKey::from_bytes(&[0x61u8; 32].into()).unwrap();
        let expected_recip = TaggedRecipient::from_p256_public_key(sk_expected.public_key());
        let stub = Stub::new(
            NonZeroU32::new(77_777).unwrap(),
            0x82,
            StubBinding::for_recipient(&expected_recip),
        )
        .unwrap();

        let sk_wrong = SecretKey::from_bytes(&[0x62u8; 32].into()).unwrap();
        let wrong_recip = TaggedRecipient::from_p256_public_key(sk_wrong.public_key());

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let wrong_wire = ResolvedRecipient::from(&wrong_recip);
        let server_handle = thread::spawn(move || {
            let mut conn = ServerConn::accept(server_stream).unwrap();
            let _req = conn.read_request().unwrap().unwrap();
            conn.send_ok(Reply::ResolvedIdentity {
                recipient: wrong_wire,
            })
            .unwrap();
        });

        let mut opt_stream = Some(client_stream);
        let mut plugin = SmithRecipientPlugin::new(move || {
            let stream = opt_stream.take().expect("connected once");
            Client::connect(stream).map_err(|err| format_ipc_error(&err))
        });
        assert!(
            plugin
                .add_identity(0, PLUGIN_NAME, &stub.to_bytes())
                .is_ok()
        );

        let mut cbs = RecordingCallbacks::default();
        let Err(errs) = plugin
            .wrap_file_keys(vec![test_file_key(0x13)], &mut cbs)
            .expect("io ok")
        else {
            panic!("mismatched recipient must fail");
        };
        drop(plugin);
        server_handle.join().unwrap();

        assert_eq!(errs.len(), 1);
        assert!(matches!(
            &errs[0],
            recipient::Error::Identity { index: 0, message }
                if message.contains("does not match identity stub")
        ));
    }

    #[test]
    fn mixed_pq_and_classical_rejected_without_contacting_daemon() {
        let (_pq_sk, pq_pk) = MlKem768P256::derive_keypair(&[0x22u8; 32]);
        let p256_sk = SecretKey::from_bytes(&[0x44u8; 32].into()).unwrap();
        let p256_recipient = TaggedRecipient::from_p256_public_key(p256_sk.public_key());
        let classical_stub = Stub::new(
            NonZeroU32::new(12_345_678).unwrap(),
            0x83,
            StubBinding::for_recipient(&p256_recipient),
        )
        .unwrap();

        let mut plugin = SmithRecipientPlugin::new(panic_connector);
        assert!(
            plugin
                .add_recipient(0, "tagpq", pq_pk.to_bytes().as_slice())
                .is_ok()
        );
        assert!(
            plugin
                .add_identity(1, PLUGIN_NAME, &classical_stub.to_bytes())
                .is_ok()
        );
        assert!(plugin.labels().is_empty());

        let mut cbs = RecordingCallbacks::default();
        let Err(errs) = plugin
            .wrap_file_keys(vec![test_file_key(0x11)], &mut cbs)
            .expect("io ok")
        else {
            panic!("mixed PQ and classical must be rejected");
        };
        assert_eq!(errs.len(), 1);
        assert!(matches!(errs[0], recipient::Error::Internal { .. }));
    }

    #[test]
    fn resolve_identity_remote_error_reports_identity_error() {
        let p256_sk = SecretKey::from_bytes(&[0x55u8; 32].into()).unwrap();
        let p256_recipient = TaggedRecipient::from_p256_public_key(p256_sk.public_key());
        let stub = Stub::new(
            NonZeroU32::new(99_999).unwrap(),
            0x84,
            StubBinding::for_recipient(&p256_recipient),
        )
        .unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let server_handle = thread::spawn(move || {
            let mut conn = ServerConn::accept(server_stream).unwrap();
            let _req = conn.read_request().unwrap().unwrap();
            conn.send_error(ErrorCode::NotFound, "smart card not present")
                .unwrap();
        });

        let mut opt_stream = Some(client_stream);
        let mut plugin = SmithRecipientPlugin::new(move || {
            let stream = opt_stream.take().expect("connected once");
            Client::connect(stream).map_err(|err| format_ipc_error(&err))
        });
        assert!(
            plugin
                .add_identity(0, PLUGIN_NAME, &stub.to_bytes())
                .is_ok()
        );
        assert!(plugin.labels().is_empty());

        let mut cbs = RecordingCallbacks::default();
        let Err(errs) = plugin
            .wrap_file_keys(vec![test_file_key(0x12)], &mut cbs)
            .expect("io ok")
        else {
            panic!("remote error should fail wrap_file_keys");
        };
        drop(plugin);
        server_handle.join().unwrap();

        assert_eq!(errs.len(), 1);
        assert!(matches!(
            &errs[0],
            recipient::Error::Identity { index: 0, message }
                if message.contains("not found") && message.contains("smart card not present")
        ));
    }
}
