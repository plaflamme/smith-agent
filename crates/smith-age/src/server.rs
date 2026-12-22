use std::{collections::HashMap, io, sync::Arc};

use age_core::format::{FileKey, Stanza};
use smith_age_ipc::{
    IpcError,
    ipc::{ErrorCode, IpcFileKey, Reply, Request, ResolvedRecipient, StreamItem},
    server::AsyncServerConn,
};
use smith_core::{
    BoxFuture, ProtocolAgent,
    card::{CardOperationOutcome, PivCard, Serial},
    idle::{ActivityListener, ActivityStream},
};
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{debug, warn};

use crate::{
    error::AgeError,
    piv::{
        AgePivBackend, ParsedPivCertificate,
        kem::{unwrap_hybrid_stanza, unwrap_p256_stanza},
    },
    query,
    stub::{Stub, StubBinding, stub_serial, stub_slot},
    tag::{TaggedRecipient, TaggedStanza},
};

/// Unix-socket `age` protocol frontend serving the versioned CBOR IPC protocol
/// (`smith-age-ipc`) asynchronously.
#[derive(Clone)]
pub struct AgeAgent {
    backend: Arc<dyn AgePivBackend>,
}

impl AgeAgent {
    /// Construct an [`AgeAgent`] backed by any [`AgePivBackend`].
    #[must_use]
    pub(crate) fn new(backend: Arc<dyn AgePivBackend>) -> Self {
        Self { backend }
    }

    /// Construct an [`AgeAgent`] backed by a [`PivCard`].
    #[must_use]
    pub fn from_piv(piv: PivCard) -> Self {
        Self::new(Arc::new(piv))
    }
}

impl ProtocolAgent for AgeAgent {
    fn serve(&self, listener: ActivityListener) -> BoxFuture<'static, Result<(), io::Error>> {
        let agent = self.clone();
        Box::pin(async move {
            loop {
                let (stream, _) = listener.accept().await?;
                let conn_agent = agent.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(conn_agent, stream).await {
                        warn!(error = %err, "age-agent connection failed");
                    }
                });
            }
        })
    }

    fn reset_on_idle(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.backend.disconnect().await;
        })
    }
}

#[derive(Clone)]
struct CachedCertError {
    code: ErrorCode,
    message: String,
}

type CertCache = HashMap<(Serial, u8), Result<ParsedPivCertificate, CachedCertError>>;

async fn handle_connection(agent: AgeAgent, stream: ActivityStream) -> Result<(), IpcError> {
    let mut conn = match AsyncServerConn::accept(stream.compat()).await {
        Ok(conn) => conn,
        Err(IpcError::UnexpectedEof) => return Ok(()),
        Err(IpcError::UnsupportedVersion {
            client_version,
            min_version,
            max_version,
            ..
        }) => {
            warn!(
                client_version,
                min_version, max_version, "rejected age-agent client with unsupported IPC version"
            );
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    debug!(
        protocol_version = conn.protocol_version(),
        "age-agent IPC session established"
    );

    let mut cert_cache: CertCache = HashMap::new();

    while let Some(request) = conn.read_request().await? {
        match request {
            Request::ListSlots { serial, slots } => {
                debug!(
                    has_serial_filter = serial.is_some(),
                    slot_count = slots.as_ref().map(Vec::len),
                    "age-agent ListSlots request"
                );
                match query::list_slots(&*agent.backend, serial, slots.as_deref()).await {
                    Ok(entries) => {
                        for entry in entries {
                            conn.send_stream(StreamItem::Slot(entry)).await?;
                        }
                        conn.send_ok(Reply::Done {}).await?;
                    }
                    Err(err) => {
                        conn.send_error(err.error_code(), err.to_string()).await?;
                    }
                }
            }
            Request::ResolveIdentity { stub } => {
                debug!("age-agent ResolveIdentity request");
                match handle_resolve_identity(&*agent.backend, &stub, &mut cert_cache).await {
                    Ok(recipient) => {
                        conn.send_ok(Reply::ResolvedIdentity {
                            recipient: ResolvedRecipient::from(&recipient),
                        })
                        .await?;
                    }
                    Err((code, message)) => {
                        conn.send_error(code, message).await?;
                    }
                }
            }
            Request::Unwrap {
                stub,
                stanza_tag,
                args,
                body,
            } => {
                debug!(stanza_tag = %stanza_tag, "age-agent Unwrap request");
                let stanza = Stanza {
                    tag: stanza_tag,
                    args,
                    body,
                };
                match handle_unwrap(&*agent.backend, &stub, &stanza, &mut cert_cache).await {
                    Ok(file_key) => {
                        conn.send_ok(Reply::Unwrapped {
                            file_key: IpcFileKey(file_key),
                        })
                        .await?;
                    }
                    Err((code, message)) => {
                        conn.send_error(code, message).await?;
                    }
                }
            }
        }
    }

    Ok(())
}

async fn resolve_stub_recipient(
    backend: &dyn AgePivBackend,
    stub: &Stub,
    cache: &mut CertCache,
) -> Result<(TaggedRecipient, ParsedPivCertificate), (ErrorCode, String)> {
    let serial = stub_serial(stub);
    let slot = stub_slot(stub);
    let key = (serial, stub.slot);

    let parsed = if let Some(cached) = cache.get(&key) {
        match cached {
            Ok(cert) => cert.clone(),
            Err(err) => return Err((err.code, err.message.clone())),
        }
    } else {
        match backend.read_certificate(serial, slot).await {
            Ok(CardOperationOutcome::Completed(cert_info)) => {
                match ParsedPivCertificate::try_from(&cert_info.cert) {
                    Ok(parsed) => {
                        cache.insert(key, Ok(parsed.clone()));
                        parsed
                    }
                    Err(err) => {
                        let err = AgeError::from(err);
                        let cached = CachedCertError {
                            code: err.error_code(),
                            message: err.to_string(),
                        };
                        cache.insert(key, Err(cached.clone()));
                        return Err((cached.code, cached.message));
                    }
                }
            }
            Ok(CardOperationOutcome::NotFound) => {
                let cached = CachedCertError {
                    code: ErrorCode::NotFound,
                    message: AgeError::NotFound.to_string(),
                };
                cache.insert(key, Err(cached.clone()));
                return Err((cached.code, cached.message));
            }
            Ok(CardOperationOutcome::UserCancelled) => {
                return Err((
                    ErrorCode::UserCancelled,
                    AgeError::UserCancelled.to_string(),
                ));
            }
            Err(err) => {
                return Err((ErrorCode::Card, AgeError::Card(err).to_string()));
            }
        }
    };

    let recipient = match (&stub.binding, &parsed.mlkem768_ek) {
        (StubBinding::Tag(_), _) => TaggedRecipient::from_p256_public_key(parsed.public_key),
        (StubBinding::TagPq(_), Some(ek_pq)) => {
            TaggedRecipient::from_hybrid_keys(ek_pq, &parsed.public_key)
        }
        (StubBinding::TagPq(_), None) => {
            return Err((
                ErrorCode::InvalidCertificate,
                "PIV slot certificate does not contain an ML-KEM-768 public key extension".into(),
            ));
        }
    };

    if stub.binding.matches_recipient(&recipient) {
        Ok((recipient, parsed))
    } else {
        Err((
            ErrorCode::IdentityMismatch,
            "PIV slot certificate public key does not match identity stub".into(),
        ))
    }
}

async fn handle_resolve_identity(
    backend: &dyn AgePivBackend,
    raw_stub: &[u8],
    cert_cache: &mut CertCache,
) -> Result<TaggedRecipient, (ErrorCode, String)> {
    let stub =
        Stub::from_bytes(raw_stub).map_err(|err| (ErrorCode::InvalidStub, err.to_string()))?;
    let (recipient, _parsed) = resolve_stub_recipient(backend, &stub, cert_cache).await?;
    Ok(recipient)
}

async fn handle_unwrap(
    backend: &dyn AgePivBackend,
    raw_stub: &[u8],
    stanza: &Stanza,
    cert_cache: &mut CertCache,
) -> Result<FileKey, (ErrorCode, String)> {
    let stub =
        Stub::from_bytes(raw_stub).map_err(|err| (ErrorCode::InvalidStub, err.to_string()))?;

    let tagged_stanza = match TaggedStanza::parse(stanza) {
        Some(Ok(parsed)) => parsed,
        Some(Err(err)) => return Err((ErrorCode::InvalidStanza, err.to_string())),
        None => {
            return Err((
                ErrorCode::InvalidStanza,
                format!("unsupported stanza tag '{}'", stanza.tag),
            ));
        }
    };

    // Enforce constant-time 4-byte tag check before performing any smart-card I/O.
    if !stub.binding.matches_stanza(&tagged_stanza) {
        return Err((ErrorCode::TagMismatch, AgeError::TagMismatch.to_string()));
    }

    let (recipient, parsed_cert) = resolve_stub_recipient(backend, &stub, cert_cache).await?;

    let result = match (&tagged_stanza, &recipient) {
        (TaggedStanza::P256V2(line), TaggedRecipient::P256(p256_recipient)) => {
            unwrap_p256_stanza(backend, &stub, p256_recipient, line).await
        }
        (TaggedStanza::MlKem768P256V2(line), TaggedRecipient::MlKem768P256(hybrid_recipient)) => {
            let Some(ek_pq) = parsed_cert.mlkem768_ek.as_ref() else {
                return Err((
                    ErrorCode::InvalidCertificate,
                    "PIV slot certificate does not contain an ML-KEM-768 public key extension"
                        .into(),
                ));
            };
            unwrap_hybrid_stanza(
                backend,
                &stub,
                hybrid_recipient,
                ek_pq,
                &parsed_cert.public_key,
                line,
            )
            .await
        }
        _ => Err(AgeError::InvalidStanza(
            "stanza scheme does not match recipient".into(),
        )),
    };

    result.map_err(|err| (err.error_code(), err.to_string()))
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::net::UnixStream as StdUnixStream,
        path::PathBuf,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use age_core::{
        format::{FILE_KEY_BYTES, FileKey, Stanza},
        secrecy::ExposeSecret,
    };
    use ml_kem::{DecapsulationKey768, Seed};
    use p256::{SecretKey, ecdh::diffie_hellman};
    use smith_age_ipc::{client::Client, ipc::SlotEntry};
    use smith_core::{
        card::{
            CardOperationOutcome, PivCertificateInfo, PivPinPolicy as PinPolicy, PivSlot as Slot,
            PivTouchPolicy as TouchPolicy, Serial,
        },
        idle::IdleTracker,
        secrecy::{SecretBox, SecretSlice},
    };
    use tempfile::TempDir;
    use tokio::net::UnixListener;
    use x509_cert::builder::Builder;
    use zeroize::Zeroizing;

    use smith_piv_data::{
        cert::build_self_signed_piv_cert,
        data::{
            PIV_HYBRID_ENTRY_NAME, PivDataBuilder, SEALING_KEY_OBJECT_TAG, SealingKey,
            encode_rfc9935_seed_der, slot_data_object_tag,
        },
    };

    use crate::{
        piv::HybridKeyAgreeOutput,
        stub::{Stub, StubBinding, stub_from_piv},
        tag::{mlkem768p256::Recipient as HybridRecipient, p256::Recipient},
    };

    use super::*;

    fn test_cert_metadata(
        cn: &str,
    ) -> (
        x509_cert::name::Name,
        x509_cert::serial_number::SerialNumber,
        x509_cert::time::Validity,
    ) {
        let subject: x509_cert::name::Name = format!("CN={cn},O=SomeOrg,C=CA")
            .parse()
            .expect("valid subject");
        let serial_number = x509_cert::serial_number::SerialNumber::new(&[0x01, 0x02, 0x03, 0x04])
            .expect("valid serial");
        let validity = x509_cert::time::Validity::<x509_cert::certificate::Rfc5280>::new(
            x509_cert::time::Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(
                    1_700_000_000,
                ))
                .expect("valid notBefore"),
            ),
            x509_cert::time::Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(
                    2_000_000_000,
                ))
                .expect("valid notAfter"),
            ),
        );
        (subject, serial_number, validity)
    }

    fn build_x509_cert(secret_key: &p256::SecretKey, cn: &str) -> x509_cert::Certificate {
        let public_key = secret_key.public_key();
        let (subject, serial_number, validity) = test_cert_metadata(cn);

        x509_cert::builder::CertificateBuilder::new(
            x509_cert::builder::profile::cabf::Root::new(false, subject).expect("valid root"),
            serial_number,
            validity,
            x509_cert::spki::SubjectPublicKeyInfo::from_key(&public_key).expect("valid spki"),
        )
        .expect("valid cert")
        .build::<p256::ecdsa::SigningKey, p256::ecdsa::DerSignature>(
            &p256::ecdsa::SigningKey::from(secret_key),
        )
        .expect("self signed")
    }

    struct MockSlot {
        serial: Serial,
        slot: Slot,
        secret_key: SecretKey,
        cert: x509_cert::Certificate,
        pin_policy: Option<PinPolicy>,
        piv_data: Option<Vec<u8>>,
        sealing_key_object: Option<Vec<u8>>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum MockCall {
        ReadCertificate {
            serial: Serial,
            slot: Slot,
        },
        ReadDataObject {
            serial: Serial,
            tag: [u8; 3],
        },
        HybridKeyAgree {
            serial: Serial,
            slot: Slot,
            sealing_key_object_tag: Option<[u8; 3]>,
        },
    }

    struct MockAgeBackend {
        slots: Vec<MockSlot>,
        read_cert_calls: AtomicUsize,
        key_agree_calls: AtomicUsize,
        read_data_calls: AtomicUsize,
        hybrid_key_agree_calls: AtomicUsize,
        call_log: Mutex<Vec<MockCall>>,
    }

    impl MockAgeBackend {
        fn new(slots: Vec<MockSlot>) -> Self {
            Self {
                slots,
                read_cert_calls: AtomicUsize::new(0),
                key_agree_calls: AtomicUsize::new(0),
                read_data_calls: AtomicUsize::new(0),
                hybrid_key_agree_calls: AtomicUsize::new(0),
                call_log: Mutex::new(Vec::new()),
            }
        }

        fn take_calls(&self) -> Vec<MockCall> {
            std::mem::take(&mut *self.call_log.lock().unwrap())
        }
    }

    impl AgePivBackend for MockAgeBackend {
        fn list_certificates<'a>(
            &'a self,
            slots: &'a [Slot],
        ) -> BoxFuture<'a, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
            let infos = self
                .slots
                .iter()
                .filter(|s| slots.contains(&s.slot))
                .map(|s| PivCertificateInfo {
                    slot: s.slot,
                    serial: s.serial,
                    cert: s.cert.clone(),
                    pin_policy: s.pin_policy,
                    touch_policy: Some(TouchPolicy::Never),
                })
                .collect();
            Box::pin(async move { Ok(infos) })
        }

        fn read_certificate(
            &self,
            serial: Serial,
            slot: Slot,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>>
        {
            self.read_cert_calls.fetch_add(1, Ordering::SeqCst);
            self.call_log
                .lock()
                .unwrap()
                .push(MockCall::ReadCertificate { serial, slot });
            let found = self
                .slots
                .iter()
                .find(|s| s.serial == serial && s.slot == slot)
                .map(|s| PivCertificateInfo {
                    slot: s.slot,
                    serial: s.serial,
                    cert: s.cert.clone(),
                    pin_policy: s.pin_policy,
                    touch_policy: Some(TouchPolicy::Never),
                });
            Box::pin(async move {
                Ok(match found {
                    Some(info) => CardOperationOutcome::Completed(info),
                    None => CardOperationOutcome::NotFound,
                })
            })
        }

        fn key_agree(
            &self,
            serial: Serial,
            slot: Slot,
            peer_public_key: &[u8],
        ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>>
        {
            self.key_agree_calls.fetch_add(1, Ordering::SeqCst);
            let peer_bytes = peer_public_key.to_vec();
            let secret = self
                .slots
                .iter()
                .find(|s| s.serial == serial && s.slot == slot)
                .map(|s| s.secret_key.clone());
            Box::pin(async move {
                let Some(secret) = secret else {
                    return Ok(CardOperationOutcome::NotFound);
                };
                let peer_pk = p256::PublicKey::from_sec1_bytes(&peer_bytes)
                    .map_err(|err| smith_core::Error::Card(format!("invalid peer point: {err}")))?;
                let shared = diffie_hellman(secret.to_nonzero_scalar(), peer_pk.as_affine());
                Ok(CardOperationOutcome::Completed(Zeroizing::new(
                    (*shared.raw_secret_bytes()).into(),
                )))
            })
        }

        fn read_data_object(
            &self,
            serial: Serial,
            tag: [u8; 3],
        ) -> BoxFuture<'_, Result<CardOperationOutcome<Option<SecretSlice<u8>>>, smith_core::Error>>
        {
            self.read_data_calls.fetch_add(1, Ordering::SeqCst);
            self.call_log
                .lock()
                .unwrap()
                .push(MockCall::ReadDataObject { serial, tag });
            let found = self
                .slots
                .iter()
                .find(|s| s.serial == serial && slot_data_object_tag(s.slot) == tag)
                .map(|s| s.piv_data.clone().map(SecretSlice::from));
            Box::pin(async move {
                Ok(match found {
                    Some(data) => CardOperationOutcome::Completed(data),
                    None => CardOperationOutcome::NotFound,
                })
            })
        }

        fn hybrid_key_agree(
            &self,
            serial: Serial,
            slot: Slot,
            peer_public_key: &[u8],
            sealing_key_object_tag: Option<[u8; 3]>,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>>
        {
            self.hybrid_key_agree_calls.fetch_add(1, Ordering::SeqCst);
            self.call_log
                .lock()
                .unwrap()
                .push(MockCall::HybridKeyAgree {
                    serial,
                    slot,
                    sealing_key_object_tag,
                });
            let peer_bytes = peer_public_key.to_vec();
            let found = self
                .slots
                .iter()
                .find(|s| s.serial == serial && s.slot == slot)
                .map(|s| {
                    (
                        s.secret_key.clone(),
                        if sealing_key_object_tag.is_some() {
                            s.sealing_key_object.clone().map(SecretSlice::from)
                        } else {
                            None
                        },
                        s.pin_policy,
                    )
                });
            Box::pin(async move {
                let Some((secret, sealing_key_object, pin_policy)) = found else {
                    return Ok(CardOperationOutcome::NotFound);
                };
                let peer_pk = p256::PublicKey::from_sec1_bytes(&peer_bytes)
                    .map_err(|err| smith_core::Error::Card(format!("invalid peer point: {err}")))?;
                let shared = diffie_hellman(secret.to_nonzero_scalar(), peer_pk.as_affine());
                let ss: [u8; 32] = (*shared.raw_secret_bytes()).into();
                Ok(CardOperationOutcome::Completed(HybridKeyAgreeOutput {
                    shared_secret: SecretBox::new(Box::new(ss)),
                    sealing_key_object,
                    pin_policy,
                }))
            })
        }
    }

    fn make_mock_slot(key_byte: u8, serial: u128, slot: Slot, cn: &str) -> MockSlot {
        let mut raw = [0u8; 32];
        raw[31] = key_byte;
        let secret_key = SecretKey::from_slice(&raw).unwrap();
        let cert = build_x509_cert(&secret_key, cn);
        MockSlot {
            serial: Serial::new(serial).unwrap(),
            slot,
            secret_key,
            cert,
            pin_policy: Some(PinPolicy::Once),
            piv_data: None,
            sealing_key_object: None,
        }
    }

    fn make_hybrid_mock_slot(
        key_byte: u8,
        seed_byte: u8,
        serial: u128,
        slot: Slot,
        cn: &str,
        sealed: bool,
        pin_policy: Option<PinPolicy>,
    ) -> (MockSlot, HybridRecipient, Stub) {
        let mut raw = [0u8; 32];
        raw[31] = key_byte;
        let secret_key = SecretKey::from_slice(&raw).unwrap();
        let public_key = secret_key.public_key();
        let seed_bytes = [seed_byte; 64];
        let ek_pq = DecapsulationKey768::from_seed(Seed::from(seed_bytes))
            .encapsulation_key()
            .clone();
        let signing_key = p256::ecdsa::SigningKey::from(&secret_key);
        let (subject, serial_number, validity) = test_cert_metadata(cn);
        let cert = build_self_signed_piv_cert(
            &public_key,
            Some(&ek_pq),
            subject,
            serial_number,
            validity,
            |digest| {
                p256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(&signing_key, digest)
                    .map_err(|e| smith_piv_data::PivDataError::Crypto(e.to_string()))
            },
        )
        .expect("build hybrid cert");
        let seed_der = encode_rfc9935_seed_der(&SecretBox::new(Box::new(seed_bytes))).unwrap();

        let (piv_data, sealing_key_object) = if sealed {
            let sealing_key =
                SealingKey::from_bytes(SecretBox::new(Box::new([seed_byte ^ 0x5A; 32])));
            (
                Some(
                    PivDataBuilder::new(slot, &public_key)
                        .add_sealed(PIV_HYBRID_ENTRY_NAME, &seed_der)
                        .encode(Some(&sealing_key))
                        .unwrap()
                        .to_vec(),
                ),
                Some(sealing_key.to_tlv().to_vec()),
            )
        } else {
            (
                Some(
                    PivDataBuilder::new(slot, &public_key)
                        .add_plaintext(PIV_HYBRID_ENTRY_NAME, &seed_der)
                        .encode(None)
                        .unwrap()
                        .to_vec(),
                ),
                None,
            )
        };

        let serial = Serial::new(serial).unwrap();
        let recipient = HybridRecipient::from_keys(&ek_pq, &public_key);
        let stub = stub_from_piv(serial, slot, StubBinding::TagPq(recipient.pk_sha256())).unwrap();

        let mock = MockSlot {
            serial,
            slot,
            secret_key,
            cert,
            pin_policy,
            piv_data,
            sealing_key_object,
        };
        (mock, recipient, stub)
    }

    fn spawn_test_agent(backend: Arc<MockAgeBackend>) -> (TempDir, PathBuf, IdleTracker) {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("age.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let tracker = IdleTracker::new();
        let activity_listener = ActivityListener::new(listener, tracker.clone());
        let agent = AgeAgent::new(backend);

        tokio::spawn(async move {
            let _ = agent.serve(activity_listener).await;
        });

        (dir, sock_path, tracker)
    }

    #[tokio::test]
    async fn e2e_p256_resolve_and_unwrap_round_trip_and_cert_caching() {
        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let slot2 = make_mock_slot(22, 1002, Slot::Retired(2), "bob-age");
        let recip1 = Recipient::from_public_key(slot1.secret_key.public_key());
        let recip2 = Recipient::from_public_key(slot2.secret_key.public_key());
        let stub1 = stub_from_piv(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(recip1.pk_sha256()),
        )
        .unwrap();
        let stub2 = stub_from_piv(
            slot2.serial,
            slot2.slot,
            StubBinding::Tag(recip2.pk_sha256()),
        )
        .unwrap();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1, slot2]));
        let (_dir, sock_path, tracker) = spawn_test_agent(Arc::clone(&backend));

        let mut activity_rx = tokio::spawn({
            let tracker = tracker.clone();
            async move {
                tracker.wait_for_activity().await;
            }
        });
        tokio::task::yield_now().await;

        let fk = FileKey::init_with_mut(|b| b.copy_from_slice(&[0x42u8; FILE_KEY_BYTES]));
        let stanza1: Stanza = recip1.wrap_file_key(&fk, &mut rand::rng()).into();
        let stanza1b: Stanza = recip1.wrap_file_key(&fk, &mut rand::rng()).into();

        let (resolved1, resolved2, unwrapped1, unwrapped1b) =
            tokio::task::spawn_blocking(move || {
                let stream = StdUnixStream::connect(&sock_path).unwrap();
                let mut client = Client::connect(stream).unwrap();

                let r1 = client.resolve_identity(&stub1, |_| {}).unwrap();
                let r2 = client.resolve_identity(&stub2, |_| {}).unwrap();
                let u1 = client.unwrap_stanza(&stub1, &stanza1, |_| {}).unwrap();
                let u1b = client.unwrap_stanza(&stub1, &stanza1b, |_| {}).unwrap();
                (r1, r2, u1, u1b)
            })
            .await
            .unwrap();

        assert_eq!(resolved1, TaggedRecipient::P256(recip1));
        assert_eq!(resolved2, TaggedRecipient::P256(recip2));
        assert_eq!(unwrapped1.expose_secret(), fk.expose_secret());
        assert_eq!(unwrapped1b.expose_secret(), fk.expose_secret());

        // Per-connection cert cache means stub1 cert is only read once across
        // ResolveIdentity + two Unwrap calls.
        assert_eq!(backend.read_cert_calls.load(Ordering::SeqCst), 2);
        assert_eq!(backend.key_agree_calls.load(Ordering::SeqCst), 2);

        tokio::time::timeout(std::time::Duration::from_secs(1), &mut activity_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn e2e_tag_mismatch_and_invalid_stanza_skip_hardware_calls() {
        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let other = make_mock_slot(99, 9999, Slot::Retired(3), "other-age");
        let recip1 = Recipient::from_public_key(slot1.secret_key.public_key());
        let recip_other = Recipient::from_public_key(other.secret_key.public_key());
        let stub1 = stub_from_piv(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(recip1.pk_sha256()),
        )
        .unwrap();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(Arc::clone(&backend));

        let fk = FileKey::init_with_mut(|b| b.copy_from_slice(&[0x77u8; FILE_KEY_BYTES]));
        let non_matching_stanza: Stanza = recip_other.wrap_file_key(&fk, &mut rand::rng()).into();
        let unknown_stanza = Stanza {
            tag: "X25519".into(),
            args: vec!["abc".into()],
            body: vec![1, 2, 3],
        };

        let (mismatch_err, unknown_err) = tokio::task::spawn_blocking(move || {
            let stream = StdUnixStream::connect(&sock_path).unwrap();
            let mut client = Client::connect(stream).unwrap();

            let e1 = client
                .unwrap_stanza(&stub1, &non_matching_stanza, |_| {})
                .err()
                .expect("expected tag mismatch");
            let e2 = client
                .unwrap_stanza(&stub1, &unknown_stanza, |_| {})
                .err()
                .expect("expected invalid stanza");
            (e1, e2)
        })
        .await
        .unwrap();

        assert!(matches!(
            mismatch_err,
            IpcError::Remote {
                code: ErrorCode::TagMismatch,
                ..
            }
        ));
        assert!(matches!(
            unknown_err,
            IpcError::Remote {
                code: ErrorCode::InvalidStanza,
                ..
            }
        ));
        assert_eq!(backend.read_cert_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.key_agree_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn e2e_identity_mismatch_rejected_before_key_agree() {
        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let other = make_mock_slot(99, 9999, Slot::Retired(1), "other-age");
        let recip_other = Recipient::from_public_key(other.secret_key.public_key());
        // Stub points to slot1's (serial, slot) but binds other's public key hash.
        let mismatched_stub = stub_from_piv(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(recip_other.pk_sha256()),
        )
        .unwrap();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(Arc::clone(&backend));

        let fk = FileKey::init_with_mut(|b| b.copy_from_slice(&[0x55u8; FILE_KEY_BYTES]));
        let stanza: Stanza = recip_other.wrap_file_key(&fk, &mut rand::rng()).into();

        let (resolve_err, unwrap_err) = tokio::task::spawn_blocking(move || {
            let stream = StdUnixStream::connect(&sock_path).unwrap();
            let mut client = Client::connect(stream).unwrap();

            let e1 = client
                .resolve_identity(&mismatched_stub, |_| {})
                .unwrap_err();
            let e2 = client
                .unwrap_stanza(&mismatched_stub, &stanza, |_| {})
                .err()
                .expect("expected identity mismatch");
            (e1, e2)
        })
        .await
        .unwrap();

        assert!(matches!(
            resolve_err,
            IpcError::Remote {
                code: ErrorCode::IdentityMismatch,
                ..
            }
        ));
        assert!(matches!(
            unwrap_err,
            IpcError::Remote {
                code: ErrorCode::IdentityMismatch,
                ..
            }
        ));
        assert_eq!(backend.read_cert_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.key_agree_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn e2e_list_slots_filters_and_validation() {
        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let slot2 = make_mock_slot(22, 1002, Slot::Retired(2), "bob-age");
        let slot_auth = make_mock_slot(33, 1001, Slot::Authentication, "alice-auth");
        let recip1 = TaggedRecipient::from_p256_public_key(slot1.secret_key.public_key());
        let recip2 = TaggedRecipient::from_p256_public_key(slot2.secret_key.public_key());

        let backend = Arc::new(MockAgeBackend::new(vec![slot1, slot2, slot_auth]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(backend);

        let (all, retired, by_serial, by_slot, by_both, bad_serial, empty_slots) =
            tokio::task::spawn_blocking(move || {
                let stream = StdUnixStream::connect(&sock_path).unwrap();
                let mut client = Client::connect(stream).unwrap();

                let mut collect = |serial, slots| -> Result<Vec<SlotEntry>, IpcError> {
                    let mut out = Vec::new();
                    client.list_slots(serial, slots, |e| out.push(e), |_| {})?;
                    Ok(out)
                };

                let all = collect(None, None).unwrap();
                let retired = collect(None, Some((0x82..=0x95).collect())).unwrap();
                let by_serial = collect(Some(1001), Some((0x82..=0x95).collect())).unwrap();
                let by_slot = collect(None, Some(vec![0x83])).unwrap();
                let by_both = collect(Some(1002), Some(vec![0x83])).unwrap();
                let bad_serial = collect(Some(0), None).unwrap_err();
                let empty_slots = collect(None, Some(Vec::new())).unwrap_err();
                (
                    all,
                    retired,
                    by_serial,
                    by_slot,
                    by_both,
                    bad_serial,
                    empty_slots,
                )
            })
            .await
            .unwrap();

        assert_eq!(all.len(), 3);
        assert_eq!(retired.len(), 2);
        assert_eq!(by_serial.len(), 1);
        assert_eq!(by_serial[0].serial, 1001);
        assert_eq!(by_serial[0].slot, 0x82);
        assert_eq!(
            TaggedRecipient::try_from(&by_serial[0].recipient).unwrap(),
            recip1
        );
        assert_eq!(by_serial[0].pin_policy.as_deref(), Some("Once"));
        assert_eq!(by_serial[0].touch_policy.as_deref(), Some("Never"));

        assert_eq!(by_slot.len(), 1);
        assert_eq!(by_slot[0].serial, 1002);
        assert_eq!(by_slot[0].slot, 0x83);
        assert_eq!(
            TaggedRecipient::try_from(&by_slot[0].recipient).unwrap(),
            recip2
        );

        assert_eq!(by_both.len(), 1);
        assert_eq!(by_both[0].serial, 1002);

        assert!(matches!(
            bad_serial,
            IpcError::Remote {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
        assert!(matches!(
            empty_slots,
            IpcError::Remote {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn e2e_hybrid_resolve_unwrap_tag_mismatch_and_pin_policy_enforcement() {
        let (slot_sealed, recip_sealed, stub_sealed) = make_hybrid_mock_slot(
            31,
            0x61,
            2001,
            Slot::Retired(1),
            "alice-pq",
            true,
            Some(PinPolicy::Once),
        );
        let (slot_plain, recip_plain, stub_plain) = make_hybrid_mock_slot(
            32,
            0x62,
            2002,
            Slot::Retired(2),
            "bob-pq",
            false,
            Some(PinPolicy::Never),
        );
        let (_other_slot, recip_other, _other_stub) = make_hybrid_mock_slot(
            42,
            0x72,
            3002,
            Slot::Retired(2),
            "other-pq",
            true,
            Some(PinPolicy::Once),
        );
        let (bad_slot, bad_recip, bad_stub) = make_hybrid_mock_slot(
            43,
            0x73,
            3003,
            Slot::Retired(3),
            "bad-policy-pq",
            false,
            Some(PinPolicy::Once),
        );

        let backend = Arc::new(MockAgeBackend::new(vec![slot_sealed, slot_plain, bad_slot]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(Arc::clone(&backend));

        let fk = FileKey::init_with_mut(|b| b.copy_from_slice(&[0x9Au8; FILE_KEY_BYTES]));
        let stanza_sealed: Stanza = recip_sealed.wrap_file_key(&fk, &mut rand::rng()).into();
        let stanza_plain: Stanza = recip_plain.wrap_file_key(&fk, &mut rand::rng()).into();
        let stanza_other: Stanza = recip_other.wrap_file_key(&fk, &mut rand::rng()).into();
        let stanza_bad: Stanza = bad_recip.wrap_file_key(&fk, &mut rand::rng()).into();

        // 1. Tag mismatch on hybrid stanza skips all hardware calls.
        let sock_mismatch = sock_path.clone();
        let mismatch_err = tokio::task::spawn_blocking(move || {
            let stream = StdUnixStream::connect(&sock_mismatch).unwrap();
            let mut client = Client::connect(stream).unwrap();
            client
                .unwrap_stanza(&stub_sealed, &stanza_other, |_| {})
                .err()
                .expect("expected tag mismatch")
        })
        .await
        .unwrap();
        assert!(matches!(
            mismatch_err,
            IpcError::Remote {
                code: ErrorCode::TagMismatch,
                ..
            }
        ));
        assert_eq!(backend.read_cert_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.read_data_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.hybrid_key_agree_calls.load(Ordering::SeqCst), 0);

        // 2. Sealed and plaintext hybrid round trips + PIN policy mismatch rejection.
        let (resolved_plain, unwrapped_sealed, unwrapped_plain, policy_err) =
            tokio::task::spawn_blocking(move || {
                let stream = StdUnixStream::connect(&sock_path).unwrap();
                let mut client = Client::connect(stream).unwrap();

                let rp = client.resolve_identity(&stub_plain, |_| {}).unwrap();
                let us = client
                    .unwrap_stanza(&stub_sealed, &stanza_sealed, |_| {})
                    .unwrap();
                let up = client
                    .unwrap_stanza(&stub_plain, &stanza_plain, |_| {})
                    .unwrap();
                let pe = client
                    .unwrap_stanza(&bad_stub, &stanza_bad, |_| {})
                    .err()
                    .expect("expected PIN policy error");
                (rp, us, up, pe)
            })
            .await
            .unwrap();

        assert_eq!(resolved_plain, TaggedRecipient::MlKem768P256(recip_plain));
        assert_eq!(unwrapped_sealed.expose_secret(), fk.expose_secret());
        assert_eq!(unwrapped_plain.expose_secret(), fk.expose_secret());
        assert!(matches!(
            policy_err,
            IpcError::Remote {
                code: ErrorCode::InvalidPivData,
                ref message,
            } if message.contains("inconsistent with slot PIN policy")
        ));
    }

    #[tokio::test]
    async fn e2e_hybrid_list_slots_warnings() {
        let (valid_slot, valid_recip, _valid_stub) = make_hybrid_mock_slot(
            51,
            0x81,
            4001,
            Slot::Retired(1),
            "valid-pq",
            true,
            Some(PinPolicy::Once),
        );
        let (mut missing_slot, missing_recip, _missing_stub) = make_hybrid_mock_slot(
            52,
            0x82,
            4002,
            Slot::Retired(2),
            "missing-data-pq",
            true,
            Some(PinPolicy::Once),
        );
        missing_slot.piv_data = None;

        let (mut unusable_slot, unusable_recip, _unusable_stub) = make_hybrid_mock_slot(
            53,
            0x83,
            4003,
            Slot::Retired(3),
            "unusable-data-pq",
            true,
            Some(PinPolicy::Once),
        );
        unusable_slot.piv_data = Some(b"c2sp.org/piv-data\x00\x01".to_vec());

        let backend = Arc::new(MockAgeBackend::new(vec![
            valid_slot,
            missing_slot,
            unusable_slot,
        ]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(backend);

        let entries = tokio::task::spawn_blocking(move || {
            let stream = StdUnixStream::connect(&sock_path).unwrap();
            let mut client = Client::connect(stream).unwrap();
            let mut entries = Vec::new();
            client
                .list_slots(
                    None,
                    Some((0x82..=0x95).collect()),
                    |e| entries.push(e),
                    |_| {},
                )
                .unwrap();
            entries
        })
        .await
        .unwrap();

        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].serial, 4001);
        assert_eq!(
            TaggedRecipient::try_from(&entries[0].recipient).unwrap(),
            TaggedRecipient::MlKem768P256(valid_recip)
        );
        assert_eq!(entries[0].warning, None);

        assert_eq!(entries[1].serial, 4002);
        assert_eq!(
            TaggedRecipient::try_from(&entries[1].recipient).unwrap(),
            TaggedRecipient::MlKem768P256(missing_recip)
        );
        assert!(
            entries[1]
                .warning
                .as_deref()
                .unwrap_or("")
                .contains("piv-data object is missing")
        );

        assert_eq!(entries[2].serial, 4003);
        assert_eq!(
            TaggedRecipient::try_from(&entries[2].recipient).unwrap(),
            TaggedRecipient::MlKem768P256(unusable_recip)
        );
        assert!(
            entries[2]
                .warning
                .as_deref()
                .unwrap_or("")
                .contains("piv-data object is malformed or unusable")
        );
    }

    async fn unwrap_once(
        sock_path: PathBuf,
        stub: Stub,
        stanza: Stanza,
    ) -> Result<FileKey, IpcError> {
        tokio::task::spawn_blocking(move || {
            let stream = StdUnixStream::connect(&sock_path).unwrap();
            let mut client = Client::connect(stream).unwrap();
            client.unwrap_stanza(&stub, &stanza, |_| {})
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn e2e_hybrid_pin_policies_and_call_order() {
        let (slot_never, recip_never, stub_never) = make_hybrid_mock_slot(
            61,
            0x91,
            5001,
            Slot::Retired(1),
            "never-pq",
            false,
            Some(PinPolicy::Never),
        );
        let (slot_once, recip_once, stub_once) = make_hybrid_mock_slot(
            62,
            0x92,
            5001,
            Slot::Retired(2),
            "once-pq",
            true,
            Some(PinPolicy::Once),
        );
        let (slot_always, recip_always, stub_always) = make_hybrid_mock_slot(
            63,
            0x93,
            5001,
            Slot::Retired(3),
            "always-pq",
            true,
            Some(PinPolicy::Always),
        );
        let (_other, recip_other, _other_stub) = make_hybrid_mock_slot(
            64,
            0x94,
            5002,
            Slot::Retired(1),
            "other-pq",
            true,
            Some(PinPolicy::Always),
        );

        let backend = Arc::new(MockAgeBackend::new(vec![
            slot_never,
            slot_once,
            slot_always,
        ]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(Arc::clone(&backend));

        let serial = Serial::new(5001).unwrap();
        let fk = FileKey::init_with_mut(|b| b.copy_from_slice(&[0xA5u8; FILE_KEY_BYTES]));
        let mut rng = rand::rng();
        let stanza_other: Stanza = recip_other.wrap_file_key(&fk, &mut rng).into();

        // 1. Tag mismatch must return TagMismatch with zero backend calls.
        let mismatch_err = unwrap_once(sock_path.clone(), stub_always, stanza_other)
            .await
            .err()
            .expect("expected tag mismatch");
        assert!(matches!(
            mismatch_err,
            IpcError::Remote {
                code: ErrorCode::TagMismatch,
                ..
            }
        ));
        assert_eq!(backend.take_calls(), []);

        // 2. PIN=never (no Iris tag), PIN=once (Iris tag), PIN=always (atomic Iris tag).
        let cases = [
            (
                Slot::Retired(1),
                stub_never,
                Stanza::from(recip_never.wrap_file_key(&fk, &mut rng)),
                None,
            ),
            (
                Slot::Retired(2),
                stub_once,
                Stanza::from(recip_once.wrap_file_key(&fk, &mut rng)),
                Some(SEALING_KEY_OBJECT_TAG),
            ),
            (
                Slot::Retired(3),
                stub_always,
                Stanza::from(recip_always.wrap_file_key(&fk, &mut rng)),
                Some(SEALING_KEY_OBJECT_TAG),
            ),
        ];

        for (slot, stub, stanza, expected_iris_tag) in cases {
            let unwrapped = unwrap_once(sock_path.clone(), stub, stanza).await.unwrap();
            assert_eq!(unwrapped.expose_secret(), fk.expose_secret());
            assert_eq!(
                backend.take_calls(),
                vec![
                    MockCall::ReadCertificate { serial, slot },
                    MockCall::ReadDataObject {
                        serial,
                        tag: slot_data_object_tag(slot),
                    },
                    MockCall::HybridKeyAgree {
                        serial,
                        slot,
                        sealing_key_object_tag: expected_iris_tag,
                    },
                ]
            );
        }
    }
}
