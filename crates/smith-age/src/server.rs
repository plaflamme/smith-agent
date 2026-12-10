use std::{io, sync::Arc};

use smith_core::{
    BoxFuture, ProtocolAgent,
    card::PivCard,
    idle::{ActivityListener, ActivityStream},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::Handle,
    task::spawn_blocking,
};
use tracing::{debug, warn};

use crate::{
    piv::{AgePivBackend, SyncAgePivBackend},
    plugin::{self, AgeIdentityPlugin, AgeRecipientPlugin},
    query,
};

const MAX_HEADER_LEN: usize = 1024;

/// Unix-socket `age` protocol frontend serving both the C2SP `age-plugin` protocol
/// (`recipient-v1`, `identity-v1`) and read-only CLI queries (`list`, `list all`, `identity`).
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

async fn read_header_line(stream: &mut ActivityStream) -> io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(64);
    loop {
        match stream.read_u8().await {
            Ok(b'\n') => break,
            Ok(byte) => {
                if buf.len() >= MAX_HEADER_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "command header exceeds maximum length",
                    ));
                }
                buf.push(byte);
            }
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && buf.is_empty() => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }
    }

    if buf.last() == Some(&b'\r') {
        buf.pop();
    }

    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "command header is not UTF-8"))
}

async fn write_response_and_shutdown(mut stream: ActivityStream, body: &str) -> io::Result<()> {
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

async fn handle_connection(agent: AgeAgent, mut stream: ActivityStream) -> io::Result<()> {
    let Some(header) = read_header_line(&mut stream).await? else {
        return Ok(());
    };

    debug!(command = %header.split_whitespace().next().unwrap_or(""), "age-agent request");

    match header.as_str() {
        "recipient-v1" => {
            let std_stream = stream.into_std()?;
            std_stream.set_nonblocking(false)?;
            let backend = SyncAgePivBackend::new(Arc::clone(&agent.backend), Handle::current());
            spawn_blocking(move || {
                let res = plugin::run_recipient_v1(
                    &std_stream,
                    &std_stream,
                    AgeRecipientPlugin::new(backend),
                );
                let _ = std_stream.shutdown(std::net::Shutdown::Both);
                res
            })
            .await
            .map_err(io::Error::other)??;
        }
        "identity-v1" => {
            let std_stream = stream.into_std()?;
            std_stream.set_nonblocking(false)?;
            let backend = SyncAgePivBackend::new(Arc::clone(&agent.backend), Handle::current());
            spawn_blocking(move || {
                let res = plugin::run_identity_v1(
                    &std_stream,
                    &std_stream,
                    AgeIdentityPlugin::new(backend),
                );
                let _ = std_stream.shutdown(std::net::Shutdown::Both);
                res
            })
            .await
            .map_err(io::Error::other)??;
        }
        "list" => {
            let output = query::list_recipients(&*agent.backend, false)
                .await
                .map_err(io::Error::other)?;
            write_response_and_shutdown(stream, &output).await?;
        }
        "list all" => {
            let output = query::list_recipients(&*agent.backend, true)
                .await
                .map_err(io::Error::other)?;
            write_response_and_shutdown(stream, &output).await?;
        }
        line if line == "identity" || line.starts_with("identity ") => {
            let args = line.strip_prefix("identity").unwrap_or("").trim();
            let (serial, slot) = query::parse_identity_query(args)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            let output = query::export_identities(&*agent.backend, serial, slot)
                .await
                .map_err(io::Error::other)?;
            write_response_and_shutdown(stream, &output).await?;
        }
        _ => {
            warn!("unknown age-agent command header");
            let _ = stream.shutdown().await;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UnixStream;

    use age_core::format::{FILE_KEY_BYTES, FileKey, Stanza};
    use age_core::secrecy::ExposeSecret;
    use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    use p256::{SecretKey, ecdh::diffie_hellman};
    use smith_core::{
        card::{
            CardOperationOutcome, PivCertificateInfo, PivPinPolicy as PinPolicy, PivSlot as Slot,
            PivTouchPolicy as TouchPolicy, Serial,
        },
        secrecy::{SecretBox, SecretSlice},
    };
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use x509_cert::builder::Builder;
    use zeroize::Zeroizing;

    use crate::{
        piv::{
            HybridKeyAgreeOutput,
            cert::build_hybrid_cert_for_test,
            data::{
                p256_spki_binding, slot_data_object_tag,
                test_helpers::{
                    build_iris_tlv, build_piv_data, build_rfc9935_seed_der, seal_for_test,
                },
            },
        },
        stub::{Stub, StubBinding},
        tag::{
            mlkem768p256::{Recipient as HybridRecipient, RecipientLine as HybridRecipientLine},
            p256::{Recipient, RecipientLine},
        },
    };
    use ml_kem::{DecapsulationKey768, Seed};

    use super::*;

    fn build_x509_cert(secret_key: &p256::SecretKey, cn: &str) -> x509_cert::Certificate {
        let public_key = secret_key.public_key();
        let subject: x509_cert::name::Name = format!("CN={cn},O=SomeOrg,C=CA")
            .parse()
            .expect("valid subject");
        let validity = x509_cert::time::Validity::<x509_cert::certificate::Rfc5280>::new(
            x509_cert::time::Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(
                    1_700_000_000,
                ))
                .unwrap(),
            ),
            x509_cert::time::Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_hours(
                    500_000,
                ))
                .unwrap(),
            ),
        );

        x509_cert::builder::CertificateBuilder::new(
            x509_cert::builder::profile::cabf::Root::new(false, subject).expect("valid root"),
            x509_cert::serial_number::SerialNumber::new(&[0x01, 0x02, 0x03, 0x04])
                .expect("valid serial"),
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

    struct MockAgeBackend {
        slots: Vec<MockSlot>,
        read_cert_calls: AtomicUsize,
        key_agree_calls: AtomicUsize,
        read_data_calls: AtomicUsize,
        hybrid_key_agree_calls: AtomicUsize,
    }

    impl MockAgeBackend {
        fn new(slots: Vec<MockSlot>) -> Self {
            Self {
                slots,
                read_cert_calls: AtomicUsize::new(0),
                key_agree_calls: AtomicUsize::new(0),
                read_data_calls: AtomicUsize::new(0),
                hybrid_key_agree_calls: AtomicUsize::new(0),
            }
        }
    }

    impl AgePivBackend for MockAgeBackend {
        fn list_certificates(
            &self,
        ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
            let infos = self
                .slots
                .iter()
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
            _prompt: &smith_core::pinentry::PromptContext,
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
                let peer_pk = p256::PublicKey::from_sec1_bytes(&peer_bytes).unwrap();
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
            let card_exists = self.slots.iter().any(|s| s.serial == serial);
            let data = self
                .slots
                .iter()
                .find(|s| s.serial == serial && slot_data_object_tag(s.slot) == tag)
                .and_then(|s| s.piv_data.clone())
                .map(SecretSlice::from);
            Box::pin(async move {
                if !card_exists {
                    return Ok(CardOperationOutcome::NotFound);
                }
                Ok(CardOperationOutcome::Completed(data))
            })
        }

        fn hybrid_key_agree(
            &self,
            serial: Serial,
            slot: Slot,
            peer_public_key: &[u8],
            sealing_key_object_tag: Option<[u8; 3]>,
            _prompt: &smith_core::pinentry::PromptContext,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<HybridKeyAgreeOutput>, smith_core::Error>>
        {
            self.hybrid_key_agree_calls.fetch_add(1, Ordering::SeqCst);
            let peer_bytes = peer_public_key.to_vec();
            let found = self
                .slots
                .iter()
                .find(|s| s.serial == serial && s.slot == slot)
                .map(|s| {
                    let sealing = sealing_key_object_tag
                        .and_then(|_| s.sealing_key_object.clone())
                        .map(SecretSlice::from);
                    (s.secret_key.clone(), sealing, s.pin_policy)
                });
            Box::pin(async move {
                let Some((secret, sealing_key_object, pin_policy)) = found else {
                    return Ok(CardOperationOutcome::NotFound);
                };
                let peer_pk = p256::PublicKey::from_sec1_bytes(&peer_bytes).unwrap();
                let shared = diffie_hellman(secret.to_nonzero_scalar(), peer_pk.as_affine());
                Ok(CardOperationOutcome::Completed(HybridKeyAgreeOutput {
                    shared_secret: SecretBox::new(Box::new((*shared.raw_secret_bytes()).into())),
                    sealing_key_object,
                    pin_policy,
                }))
            })
        }
    }

    fn spawn_test_agent(
        backend: Arc<MockAgeBackend>,
    ) -> (TempDir, std::path::PathBuf, smith_core::idle::IdleTracker) {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("age.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let tracker = smith_core::idle::IdleTracker::new();
        let listener = ActivityListener::new(listener, tracker.clone());
        let agent = AgeAgent::new(backend);
        tokio::spawn(async move {
            let _ = agent.serve(listener).await;
        });
        (dir, sock_path, tracker)
    }

    fn make_mock_slot(seed: u8, serial_num: u128, slot: Slot, cn: &str) -> MockSlot {
        let mut scalar = [0u8; 32];
        scalar[31] = seed;
        let secret_key = SecretKey::from_slice(&scalar).unwrap();
        let cert = build_x509_cert(&secret_key, cn);
        MockSlot {
            serial: Serial::new(serial_num).unwrap(),
            slot,
            secret_key,
            cert,
            pin_policy: Some(PinPolicy::Once),
            piv_data: None,
            sealing_key_object: None,
        }
    }

    fn make_hybrid_mock_slot(
        p256_seed: u8,
        mlkem_seed_byte: u8,
        serial_num: u128,
        slot: Slot,
        cn: &str,
        sealed: bool,
        pin_policy: Option<PinPolicy>,
    ) -> (MockSlot, HybridRecipient, Stub) {
        let mut scalar = [0u8; 32];
        scalar[31] = p256_seed;
        let secret_key = SecretKey::from_slice(&scalar).unwrap();
        let mlkem_seed = [mlkem_seed_byte; 64];
        let dk = DecapsulationKey768::from_seed(Seed::from(mlkem_seed));
        let ek_pq = dk.encapsulation_key().clone();
        let cert = build_hybrid_cert_for_test(&secret_key, &ek_pq, cn);
        let binding = p256_spki_binding(&secret_key.public_key());
        let seed_der = build_rfc9935_seed_der(&mlkem_seed);

        let (piv_data, sealing_key_object) = if sealed {
            let sealing_key = [0x5Au8; 32];
            let sealed_val = seal_for_test(
                slot_data_object_tag(slot),
                &binding,
                "c2sp.org/piv-hybrid",
                [0x24u8; 12],
                &seed_der,
                &sealing_key,
            );
            (
                Some(build_piv_data(
                    &binding,
                    &[(b"c2sp.org/piv-hybrid", 0x01, &sealed_val)],
                )),
                Some(build_iris_tlv(&sealing_key)),
            )
        } else {
            (
                Some(build_piv_data(
                    &binding,
                    &[(b"c2sp.org/piv-hybrid", 0x00, &seed_der)],
                )),
                None,
            )
        };

        let serial = Serial::new(serial_num).unwrap();
        let recipient = HybridRecipient::from_keys(&ek_pq, &secret_key.public_key());
        let stub = Stub::new(serial, slot, StubBinding::TagPq(recipient.pk_sha256())).unwrap();
        (
            MockSlot {
                serial,
                slot,
                secret_key,
                cert,
                pin_policy,
                piv_data,
                sealing_key_object,
            },
            recipient,
            stub,
        )
    }

    async fn read_plugin_stanza(reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>) -> Stanza {
        let mut header = String::new();
        let n = reader.read_line(&mut header).await.unwrap();
        assert!(n > 0, "unexpected EOF reading stanza header");
        let rest = header.trim_end_matches('\n').strip_prefix("-> ").unwrap();
        let mut parts = rest.split(' ');
        let tag = parts.next().unwrap().to_owned();
        let args: Vec<String> = parts.map(ToOwned::to_owned).collect();

        let mut body = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let b64 = line.trim_end_matches('\n');
            if b64.len() == 64 {
                body.extend_from_slice(&STANDARD_NO_PAD.decode(b64).unwrap());
            } else {
                if !b64.is_empty() {
                    body.extend_from_slice(&STANDARD_NO_PAD.decode(b64).unwrap());
                }
                break;
            }
        }
        Stanza { tag, args, body }
    }

    async fn write_plugin_stanza(
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        tag: &str,
        args: &[&str],
        body: &[u8],
    ) {
        let mut msg = format!("-> {tag}");
        for arg in args {
            msg.push(' ');
            msg.push_str(arg);
        }
        msg.push('\n');
        let b64 = STANDARD_NO_PAD.encode(body);
        for chunk in b64.as_bytes().chunks(64) {
            msg.push_str(std::str::from_utf8(chunk).unwrap());
            msg.push('\n');
        }
        if b64.len().is_multiple_of(64) {
            msg.push('\n');
        }
        writer.write_all(msg.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
    }

    #[tokio::test]
    async fn e2e_recipient_and_identity_v1_round_trip_over_unix_socket() {
        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let slot2 = make_mock_slot(22, 1002, Slot::Retired(2), "bob-age");
        let recip1 = Recipient::from_public_key(slot1.secret_key.public_key());
        let recip2 = Recipient::from_public_key(slot2.secret_key.public_key());
        let stub1 = Stub::new(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(recip1.pk_sha256()),
        )
        .unwrap();
        let stub2 = Stub::new(
            slot2.serial,
            slot2.slot,
            StubBinding::Tag(recip2.pk_sha256()),
        )
        .unwrap();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1, slot2]));
        let (_dir, sock_path, tracker) = spawn_test_agent(Arc::clone(&backend));

        let file_key_bytes = [0x42u8; FILE_KEY_BYTES];
        let mut activity_rx = tokio::spawn({
            let tracker = tracker.clone();
            async move {
                tracker.wait_for_activity().await;
            }
        });
        tokio::task::yield_now().await;

        // 1. Wrap via recipient-v1 using both age1tag1... recipient and AGE-PLUGIN-SMITH-AGENT-1... identity.
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"recipient-v1\n").await.unwrap();
        let recip1_str = recip1.to_string();
        let stub2_str = stub2.to_string();
        write_plugin_stanza(&mut tx, "add-recipient", &[&recip1_str], &[]).await;
        write_plugin_stanza(&mut tx, "add-identity", &[&stub2_str], &[]).await;
        write_plugin_stanza(&mut tx, "wrap-file-key", &[], &file_key_bytes).await;
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        // Expect `labels` command, reply `ok`.
        let labels_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(labels_cmd.tag, "labels");
        write_plugin_stanza(&mut tx, "ok", &[], &[]).await;

        // Expect two `recipient-stanza` commands, reply `ok` to each.
        let mut wrapped_stanzas = Vec::new();
        for _ in 0..2 {
            let cmd = read_plugin_stanza(&mut rx).await;
            assert_eq!(cmd.tag, "recipient-stanza");
            assert_eq!(cmd.args[0], "0");
            let inner = Stanza {
                tag: cmd.args[1].clone(),
                args: cmd.args[2..].to_vec(),
                body: cmd.body,
            };
            assert!(RecipientLine::from_stanza(&inner).is_ok());
            wrapped_stanzas.push(inner);
            write_plugin_stanza(&mut tx, "ok", &[], &[]).await;
        }
        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");

        // Verify IdleTracker observed activity.
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut activity_rx)
            .await
            .unwrap()
            .unwrap();

        // 2. Unwrap via identity-v1 using stub1 over Unix socket.
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"identity-v1\n").await.unwrap();
        let stub1_str = stub1.to_string();
        write_plugin_stanza(&mut tx, "add-identity", &[&stub1_str], &[]).await;
        for s in &wrapped_stanzas {
            let mut meta = vec!["0", s.tag.as_str()];
            for arg in &s.args {
                meta.push(arg.as_str());
            }
            write_plugin_stanza(&mut tx, "recipient-stanza", &meta, &s.body).await;
        }
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        let fk_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(fk_cmd.tag, "file-key");
        assert_eq!(fk_cmd.args, vec!["0"]);
        assert_eq!(fk_cmd.body, file_key_bytes);
        write_plugin_stanza(&mut tx, "ok", &[], &[]).await;

        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");
        assert_eq!(backend.key_agree_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn e2e_identity_v1_tag_mismatch_skips_hardware_calls() {
        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let other = make_mock_slot(99, 9999, Slot::Retired(3), "other-age");
        let recip1 = Recipient::from_public_key(slot1.secret_key.public_key());
        let recip_other = Recipient::from_public_key(other.secret_key.public_key());
        let stub1 = Stub::new(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(recip1.pk_sha256()),
        )
        .unwrap();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(Arc::clone(&backend));

        let fk = FileKey::init_with_mut(|b| b.copy_from_slice(&[0x77; FILE_KEY_BYTES]));
        let non_matching_stanza: Stanza = recip_other.wrap_file_key(&fk, &mut rand::rng()).into();
        assert_ne!(fk.expose_secret(), &[0u8; FILE_KEY_BYTES]);

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"identity-v1\n").await.unwrap();
        let stub1_str = stub1.to_string();
        write_plugin_stanza(&mut tx, "add-identity", &[&stub1_str], &[]).await;
        write_plugin_stanza(
            &mut tx,
            "recipient-stanza",
            &["0", "X25519", "abc"],
            &[1, 2, 3],
        )
        .await;
        let mut meta = vec!["0", non_matching_stanza.tag.as_str()];
        for arg in &non_matching_stanza.args {
            meta.push(arg.as_str());
        }
        write_plugin_stanza(
            &mut tx,
            "recipient-stanza",
            &meta,
            &non_matching_stanza.body,
        )
        .await;
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");
        assert_eq!(backend.read_cert_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.key_agree_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn e2e_list_and_identity_queries_over_unix_socket() {
        async fn query(sock_path: &std::path::Path, cmd: &str) -> String {
            let mut stream = UnixStream::connect(sock_path).await.unwrap();
            stream.write_all(cmd.as_bytes()).await.unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            out
        }

        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let slot2 = make_mock_slot(22, 1002, Slot::Retired(2), "bob-age");
        let recip1 = Recipient::from_public_key(slot1.secret_key.public_key()).to_string();
        let recip2 = Recipient::from_public_key(slot2.secret_key.public_key()).to_string();
        let stub1 = Stub::new(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(Recipient::from_public_key(slot1.secret_key.public_key()).pk_sha256()),
        )
        .unwrap()
        .to_string();
        let stub2 = Stub::new(
            slot2.serial,
            slot2.slot,
            StubBinding::Tag(Recipient::from_public_key(slot2.secret_key.public_key()).pk_sha256()),
        )
        .unwrap()
        .to_string();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1, slot2]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(backend);

        let listed = query(&sock_path, "list\n").await;
        assert!(listed.contains(&recip1));
        assert!(listed.contains(&recip2));
        assert!(listed.contains("Serial: 1001, Slot: 0x82"));

        let listed_all = query(&sock_path, "list all\n").await;
        assert_eq!(listed, listed_all);

        let all_ids = query(&sock_path, "identity\n").await;
        assert!(all_ids.contains(&stub1));
        assert!(all_ids.contains(&stub2));

        let filtered_serial = query(&sock_path, "identity serial=1001\n").await;
        assert!(filtered_serial.contains(&stub1));
        assert!(!filtered_serial.contains(&stub2));

        let filtered_slot = query(&sock_path, "identity slot=83\n").await;
        assert!(!filtered_slot.contains(&stub1));
        assert!(filtered_slot.contains(&stub2));

        let filtered_both = query(&sock_path, "identity serial=1002 slot=0x83\n").await;
        assert!(filtered_both.contains(&stub2));
        assert!(!filtered_both.contains(&stub1));

        let unknown = query(&sock_path, "bogus-cmd\n").await;
        assert_eq!(unknown, "");
    }

    #[tokio::test]
    async fn e2e_hybrid_recipient_and_identity_v1_round_trip_over_unix_socket() {
        let (slot_sealed, recip_sealed, stub_sealed) = make_hybrid_mock_slot(
            31,
            0x61,
            2001,
            Slot::Retired(1),
            "alice-pq",
            true,
            Some(PinPolicy::Once),
        );
        let (slot_plain, _recip_plain, stub_plain) = make_hybrid_mock_slot(
            32,
            0x62,
            2002,
            Slot::Retired(2),
            "bob-pq",
            false,
            Some(PinPolicy::Never),
        );

        let backend = Arc::new(MockAgeBackend::new(vec![slot_sealed, slot_plain]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(Arc::clone(&backend));

        let file_key_bytes = [0x9Au8; FILE_KEY_BYTES];

        // 1. Wrap via recipient-v1 using age1tagpq1... recipient and TagPq stub.
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"recipient-v1\n").await.unwrap();
        let recip_str = recip_sealed.to_string();
        let stub_plain_str = stub_plain.to_string();
        write_plugin_stanza(&mut tx, "extension-labels", &[], &[]).await;
        write_plugin_stanza(&mut tx, "add-recipient", &[&recip_str], &[]).await;
        write_plugin_stanza(&mut tx, "add-identity", &[&stub_plain_str], &[]).await;
        write_plugin_stanza(&mut tx, "wrap-file-key", &[], &file_key_bytes).await;
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        let labels_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(labels_cmd.tag, "labels");
        assert_eq!(labels_cmd.args, vec!["postquantum"]);
        write_plugin_stanza(&mut tx, "ok", &[], &[]).await;

        let mut wrapped_stanzas = Vec::new();
        for _ in 0..2 {
            let cmd = read_plugin_stanza(&mut rx).await;
            assert_eq!(cmd.tag, "recipient-stanza");
            assert_eq!(cmd.args[0], "0");
            assert_eq!(cmd.args[1], "mlkem768p256tagv2");
            let inner = Stanza {
                tag: cmd.args[1].clone(),
                args: cmd.args[2..].to_vec(),
                body: cmd.body,
            };
            assert!(HybridRecipientLine::from_stanza(&inner).is_ok());
            wrapped_stanzas.push(inner);
            write_plugin_stanza(&mut tx, "ok", &[], &[]).await;
        }
        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");

        // 2. Unwrap with sealed (PIN=once) stub AND with plaintext (PIN=never) stub.
        for stub in [stub_sealed, stub_plain] {
            let stream = UnixStream::connect(&sock_path).await.unwrap();
            let (rx, mut tx) = stream.into_split();
            let mut rx = BufReader::new(rx);

            tx.write_all(b"identity-v1\n").await.unwrap();
            let stub_str = stub.to_string();
            write_plugin_stanza(&mut tx, "add-identity", &[&stub_str], &[]).await;
            for s in &wrapped_stanzas {
                let mut meta = vec!["0", s.tag.as_str()];
                for arg in &s.args {
                    meta.push(arg.as_str());
                }
                write_plugin_stanza(&mut tx, "recipient-stanza", &meta, &s.body).await;
            }
            write_plugin_stanza(&mut tx, "done", &[], &[]).await;

            let fk_cmd = read_plugin_stanza(&mut rx).await;
            assert_eq!(fk_cmd.tag, "file-key");
            assert_eq!(fk_cmd.args, vec!["0"]);
            assert_eq!(fk_cmd.body, file_key_bytes);
            write_plugin_stanza(&mut tx, "ok", &[], &[]).await;

            let done_cmd = read_plugin_stanza(&mut rx).await;
            assert_eq!(done_cmd.tag, "done");
        }

        assert_eq!(backend.hybrid_key_agree_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn e2e_hybrid_identity_v1_tag_mismatch_and_pin_policy_mismatch() {
        // Tag mismatch short-circuits before any card I/O.
        let (slot1, _recip1, stub1) = make_hybrid_mock_slot(
            41,
            0x71,
            3001,
            Slot::Retired(1),
            "alice-pq",
            true,
            Some(PinPolicy::Once),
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

        let backend = Arc::new(MockAgeBackend::new(vec![slot1]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(Arc::clone(&backend));

        let fk = FileKey::init_with_mut(|b| b.copy_from_slice(&[0x33; FILE_KEY_BYTES]));
        let non_matching_stanza: Stanza = recip_other.wrap_file_key(&fk, &mut rand::rng()).into();

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"identity-v1\n").await.unwrap();
        let stub1_str = stub1.to_string();
        write_plugin_stanza(&mut tx, "add-identity", &[&stub1_str], &[]).await;
        let mut meta = vec!["0", non_matching_stanza.tag.as_str()];
        for arg in &non_matching_stanza.args {
            meta.push(arg.as_str());
        }
        write_plugin_stanza(
            &mut tx,
            "recipient-stanza",
            &meta,
            &non_matching_stanza.body,
        )
        .await;
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");
        assert_eq!(backend.read_cert_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.read_data_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.hybrid_key_agree_calls.load(Ordering::SeqCst), 0);

        // PIN policy mismatch: plaintext piv-data on a PIN=once slot must fail.
        let (bad_slot, bad_recip, bad_stub) = make_hybrid_mock_slot(
            43,
            0x73,
            3003,
            Slot::Retired(3),
            "bad-policy-pq",
            false,
            Some(PinPolicy::Once),
        );
        let bad_backend = Arc::new(MockAgeBackend::new(vec![bad_slot]));
        let (_dir2, sock_path2, _tracker2) = spawn_test_agent(Arc::clone(&bad_backend));

        let matching_stanza: Stanza = bad_recip.wrap_file_key(&fk, &mut rand::rng()).into();
        let stream = UnixStream::connect(&sock_path2).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"identity-v1\n").await.unwrap();
        let bad_stub_str = bad_stub.to_string();
        write_plugin_stanza(&mut tx, "add-identity", &[&bad_stub_str], &[]).await;
        let mut meta = vec!["0", matching_stanza.tag.as_str()];
        for arg in &matching_stanza.args {
            meta.push(arg.as_str());
        }
        write_plugin_stanza(&mut tx, "recipient-stanza", &meta, &matching_stanza.body).await;
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        let err_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(err_cmd.tag, "error");
        let err_msg = String::from_utf8(err_cmd.body).unwrap();
        assert!(
            err_msg.contains("inconsistent with slot PIN policy"),
            "unexpected error message: {err_msg}"
        );
        write_plugin_stanza(&mut tx, "ok", &[], &[]).await;

        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");
    }

    #[tokio::test]
    async fn e2e_hybrid_list_and_identity_queries_and_warnings() {
        async fn query(sock_path: &std::path::Path, cmd: &str) -> String {
            let mut stream = UnixStream::connect(sock_path).await.unwrap();
            stream.write_all(cmd.as_bytes()).await.unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            out
        }

        let (valid_slot, valid_recip, valid_stub) = make_hybrid_mock_slot(
            51,
            0x81,
            4001,
            Slot::Retired(1),
            "valid-pq",
            true,
            Some(PinPolicy::Once),
        );
        let (mut missing_slot, missing_recip, missing_stub) = make_hybrid_mock_slot(
            52,
            0x82,
            4002,
            Slot::Retired(2),
            "missing-data-pq",
            true,
            Some(PinPolicy::Once),
        );
        missing_slot.piv_data = None;

        let (mut unusable_slot, unusable_recip, unusable_stub) = make_hybrid_mock_slot(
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

        let listed = query(&sock_path, "list\n").await;
        assert!(listed.contains(&valid_recip.to_string()));
        assert!(listed.contains(&missing_recip.to_string()));
        assert!(listed.contains(&unusable_recip.to_string()));
        assert!(listed.contains("# Warning: piv-data object is missing"));
        assert!(listed.contains("# Warning: piv-data object is malformed or unusable"));

        // Valid slot alone must not emit any warning.
        let valid_only = query(&sock_path, "identity serial=4001 slot=0x82\n").await;
        assert!(valid_only.contains(&valid_recip.to_string()));
        assert!(valid_only.contains(&valid_stub.to_string()));
        assert!(!valid_only.contains("# Warning:"));

        // Missing piv-data slot emits warning alongside TagPq stub.
        let missing_only = query(&sock_path, "identity serial=4002 slot=0x83\n").await;
        assert!(missing_only.contains(&missing_stub.to_string()));
        assert!(missing_only.contains("# Warning: piv-data object is missing"));

        // Unusable piv-data slot emits warning alongside TagPq stub.
        let unusable_only = query(&sock_path, "identity serial=4003 slot=0x84\n").await;
        assert!(unusable_only.contains(&unusable_stub.to_string()));
        assert!(unusable_only.contains("# Warning: piv-data object is malformed or unusable"));
    }
}
