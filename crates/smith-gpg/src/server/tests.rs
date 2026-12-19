use super::*;
use crate::backend::{CachedGpgBackend, GpgBackend, GpgHashAlgo, GpgKeyInfo};
use crate::keygrip::compute_keygrip;
use crate::openpgp::OpenPgpCachedKey;
use crate::sexp::{Sexp, encode_decrypt_value, encode_ecdsa_sig, encode_eddsa_sig, encode_rsa_sig};
use crate::test_support::MockCard;
use keyroost_openpgp::{
    AlgorithmAttributes, Curve, EccKind, PublicKey, RsaAttributes, RsaImportFormat,
};
use keyroost_transport::TransportError;
use smith_core::Error;
use smith_core::assuan::{
    GPG_ERR_BAD_PIN, GPG_ERR_CANCELED, GPG_ERR_NO_SECKEY, GPG_ERR_NOT_IMPLEMENTED,
    GPG_ERR_SOURCE_GPGAGENT, MAX_LINE_LEN, gpg_err_make, percent_decode,
};
use smith_core::card::{CardOperationOutcome, OpenPgpKeyInfo, Serial};
use smith_core::pin_cache::MemoryCachedPinProvider;
use smith_core::pinentry::{Applet, DirectPinProvider, SystemPinentry};
use smith_core::secrecy::SecretBox;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn test_aid() -> Vec<u8> {
    vec![0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04]
}

fn rsa_key_info(slot: KeyCrt, serial: u128) -> (OpenPgpKeyInfo, Keygrip) {
    let attrs = AlgorithmAttributes::Rsa(RsaAttributes {
        n_bits: 2048,
        e_bits: 32,
        format: RsaImportFormat::Standard,
    });
    let mut modulus = vec![0xA5; 256];
    modulus[255] = 0x01;
    let public_key = PublicKey::Rsa {
        modulus,
        exponent: vec![0x01, 0x00, 0x01],
    };
    let kg = compute_keygrip(attrs, &public_key).unwrap();
    let info = OpenPgpKeyInfo {
        slot,
        attrs,
        public_key,
        fingerprint: [0x11; 20],
        aid: test_aid(),
        serial: Some(u32::try_from(serial).unwrap_or(0)),
        full_serial: Serial::new(serial).unwrap(),
    };
    (info, kg)
}

fn ecdsa_p256_key_info(slot: KeyCrt, serial: u128) -> (OpenPgpKeyInfo, Keygrip) {
    let attrs = AlgorithmAttributes::Ecc {
        kind: EccKind::Ecdsa,
        curve: Curve::NistP256,
        import_with_public_key: false,
    };
    let mut point = vec![0x04];
    point.extend_from_slice(&[0x33; 64]);
    let public_key = PublicKey::Ecc { point };
    let kg = compute_keygrip(attrs, &public_key).unwrap();
    let info = OpenPgpKeyInfo {
        slot,
        attrs,
        public_key,
        fingerprint: [0x22; 20],
        aid: test_aid(),
        serial: Some(u32::try_from(serial).unwrap_or(0)),
        full_serial: Serial::new(serial).unwrap(),
    };
    (info, kg)
}

fn ed25519_key_info(slot: KeyCrt, serial: u128) -> (OpenPgpKeyInfo, Keygrip) {
    let attrs = AlgorithmAttributes::Ecc {
        kind: EccKind::EdDsa,
        curve: Curve::Ed25519,
        import_with_public_key: false,
    };
    let public_key = PublicKey::Ecc {
        point: vec![0x44; 32],
    };
    let kg = compute_keygrip(attrs, &public_key).unwrap();
    let info = OpenPgpKeyInfo {
        slot,
        attrs,
        public_key,
        fingerprint: [0x33; 20],
        aid: test_aid(),
        serial: Some(u32::try_from(serial).unwrap_or(0)),
        full_serial: Serial::new(serial).unwrap(),
    };
    (info, kg)
}

fn x25519_key_info(slot: KeyCrt, serial: u128) -> (OpenPgpKeyInfo, Keygrip) {
    let attrs = AlgorithmAttributes::Ecc {
        kind: EccKind::Ecdh,
        curve: Curve::X25519,
        import_with_public_key: false,
    };
    let public_key = PublicKey::Ecc {
        point: vec![0x55; 32],
    };
    let kg = compute_keygrip(attrs, &public_key).unwrap();
    let info = OpenPgpKeyInfo {
        slot,
        attrs,
        public_key,
        fingerprint: [0x44; 20],
        aid: test_aid(),
        serial: Some(u32::try_from(serial).unwrap_or(0)),
        full_serial: Serial::new(serial).unwrap(),
    };
    (info, kg)
}

struct TestClient {
    reader: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

impl TestClient {
    async fn read_line(&mut self) -> String {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line).await.unwrap();
        assert!(n > 0, "unexpected EOF from server");
        line.trim_end_matches(['\r', '\n']).to_owned()
    }

    async fn send_line(&mut self, line: &str) {
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.write_all(b"\n").await.unwrap();
        self.writer.flush().await.unwrap();
    }

    /// Send a command and read lines until `OK...`, `ERR...`, or `INQUIRE...`.
    async fn command(&mut self, cmd: &str) -> (Vec<String>, Vec<u8>, String) {
        self.send_line(cmd).await;
        self.read_until_terminal().await
    }

    async fn read_until_terminal(&mut self) -> (Vec<String>, Vec<u8>, String) {
        let mut status_lines = Vec::new();
        let mut data = Vec::new();
        loop {
            let line = self.read_line().await;
            if let Some(payload) = line.strip_prefix("D ") {
                percent_decode(payload, &mut data).unwrap();
            } else if line.starts_with("S ") {
                status_lines.push(line);
            } else {
                return (status_lines, data, line);
            }
        }
    }
}

async fn spawn_server(
    card: MockCard,
    pin_provider: Option<Arc<dyn PinProvider>>,
    socket_name: Option<String>,
    version: String,
) -> (TestClient, tokio::task::JoinHandle<()>) {
    spawn_backends(
        vec![Arc::new(CachedGpgBackend::new(card))],
        pin_provider,
        socket_name,
        version,
    )
    .await
}

async fn spawn_backends(
    backends: Vec<Arc<dyn GpgBackend>>,
    pin_provider: Option<Arc<dyn PinProvider>>,
    socket_name: Option<String>,
    version: String,
) -> (TestClient, tokio::task::JoinHandle<()>) {
    let pin_provider =
        pin_provider.unwrap_or_else(|| Arc::new(DirectPinProvider::new(SystemPinentry::default())));
    let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);
    let handle = tokio::spawn(async move {
        let _ = serve_connection(server_stream, backends, pin_provider, socket_name, version).await;
    });
    let (r, w) = tokio::io::split(client_stream);
    let mut client = TestClient {
        reader: BufReader::new(r),
        writer: w,
    };
    let greeting = client.read_line().await;
    assert_eq!(greeting, "OK Pleased to meet you");
    (client, handle)
}

#[tokio::test]
async fn getinfo_version_reports_configured_version() {
    let (mut client, handle) =
        spawn_server(MockCard::new(vec![]), None, None, "2.5.1".to_owned()).await;

    let (_, data, term) = client.command("GETINFO version").await;
    assert_eq!(term, "OK");
    assert_eq!(data, b"2.5.1");

    let (_, _, term) = client.command("BYE").await;
    assert!(term.starts_with("OK"));
    handle.await.unwrap();
}

#[tokio::test]
async fn session_commands_getinfo_option_and_comments() {
    let (mut client, handle) = spawn_server(
        MockCard::new(vec![]),
        None,
        Some("/run/user/1000/S.gpg-agent".to_owned()),
        DEFAULT_AGENT_VERSION.to_owned(),
    )
    .await;

    // Comments and blank lines produce no response.
    client.send_line("# comment line").await;
    client.send_line("   ").await;

    let (_, _, term) = client.command("nop").await;
    assert_eq!(term, "OK");

    let (_, data, term) = client.command("GETINFO version").await;
    assert_eq!(term, "OK");
    assert_eq!(data, b"2.4.9");

    let (_, data, term) = client.command("GETINFO pid").await;
    assert_eq!(term, "OK");
    assert_eq!(
        String::from_utf8(data).unwrap(),
        std::process::id().to_string()
    );

    let (_, data, term) = client.command("GETINFO socket_name").await;
    assert_eq!(term, "OK");
    assert_eq!(data, b"/run/user/1000/S.gpg-agent");

    for supported in [
        "GETINFO cmd_has_option KEYINFO list",
        "GETINFO cmd_has_option KEYINFO data",
        "GETINFO cmd_has_option HAVEKEY list",
        "GETINFO cmd_has_option PKSIGN hash",
    ] {
        let (_, _, term) = client.command(supported).await;
        assert_eq!(term, "OK", "expected OK for {supported}");
    }

    let (_, _, term) = client.command("GETINFO cmd_has_option PKSIGN bogus").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_NOT_IMPLEMENTED)
    )));

    let (_, _, term) = client.command("UNKNOWNCMD").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_UNKNOWN_COMMAND)
    )));

    let (_, _, term) = client.command("BYE").await;
    assert_eq!(term, "OK closing connection");
    handle.await.unwrap();
}

#[tokio::test]
async fn learn_command_respects_sendinfo_and_force() {
    let (sig_info, _) = ed25519_key_info(KeyCrt::Sign, 42);
    let card = MockCard::new(vec![sig_info]);

    let (mut client, handle) =
        spawn_server(card.clone(), None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    let (status, _, term) = client.command("LEARN").await;
    assert_eq!(term, "OK");
    assert_eq!(status, Vec::<String>::new());

    let (status, _, term) = client.command("LEARN --sendinfo --force").await;
    assert_eq!(term, "OK");
    assert!(status.iter().any(|line| line.starts_with("S SERIALNO ")));
    assert!(status.iter().any(|line| line == "S APPTYPE OPENPGP"));
    assert!(status.iter().any(|line| line.starts_with("S KEYPAIRINFO ")));

    let (_, _, term) = client.command("LEARN unexpected").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_INV_DATA)
    )));

    let (_, _, term) = client.command("BYE").await;
    assert_eq!(term, "OK closing connection");
    handle.await.unwrap();
}

#[tokio::test]
async fn havekey_match_miss_and_list() {
    let (sig_info, sig_kg) = ed25519_key_info(KeyCrt::Sign, 42);
    let (dec_info, dec_kg) = x25519_key_info(KeyCrt::Decrypt, 42);
    let card = MockCard::new(vec![sig_info, dec_info]);

    let (mut client, handle) =
        spawn_server(card, None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    // --list returns concatenated raw 20-byte keygrips
    let (_, data, term) = client.command("HAVEKEY --list").await;
    assert_eq!(term, "OK");
    let mut expected = Vec::new();
    expected.extend_from_slice(sig_kg.as_bytes());
    expected.extend_from_slice(dec_kg.as_bytes());
    assert_eq!(data, expected);

    // --list=1 truncates to 1 keygrip
    let (_, data, term) = client.command("HAVEKEY --list=1").await;
    assert_eq!(term, "OK");
    assert_eq!(data, sig_kg.as_bytes());

    // Match existing keygrip
    let (_, _, term) = client.command(&format!("HAVEKEY {sig_kg}")).await;
    assert_eq!(term, "OK");

    // Match when at least one of multiple keygrips exists
    let missing = "00".repeat(20);
    let (_, _, term) = client.command(&format!("HAVEKEY {missing} {dec_kg}")).await;
    assert_eq!(term, "OK");

    // Miss returns GPG_ERR_NO_SECKEY (67108881)
    let (_, _, term) = client.command(&format!("HAVEKEY {missing}")).await;
    assert!(term.starts_with("ERR 67108881 "));

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn keyinfo_single_list_and_data_modes() {
    let (sig_info, sig_kg) = ed25519_key_info(KeyCrt::Sign, 42);
    let (dec_info, dec_kg) = x25519_key_info(KeyCrt::Decrypt, 42);
    let (auth_info, auth_kg) = ecdsa_p256_key_info(KeyCrt::Auth, 42);
    let card = MockCard::new(vec![sig_info, dec_info, auth_info]);

    let (mut client, handle) =
        spawn_server(card, None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    // --list emits S KEYINFO lines
    let (status, _, term) = client.command("KEYINFO --list").await;
    assert_eq!(term, "OK");
    assert_eq!(
        status,
        vec![
            format!("S KEYINFO {sig_kg} T D276000124010304 OPENPGP.1 - - - - -"),
            format!("S KEYINFO {dec_kg} T D276000124010304 OPENPGP.2 - - - - -"),
            format!("S KEYINFO {auth_kg} T D276000124010304 OPENPGP.3 - - - - -"),
        ]
    );

    // Single keygrip lookup
    let (status, _, term) = client.command(&format!("KEYINFO {dec_kg}")).await;
    assert_eq!(term, "OK");
    assert_eq!(
        status,
        vec![format!(
            "S KEYINFO {dec_kg} T D276000124010304 OPENPGP.2 - - - - -"
        )]
    );

    // --data emits D KEYINFO ...
    let (status, data, term) = client.command(&format!("KEYINFO --data {sig_kg}")).await;
    assert_eq!(term, "OK");
    assert_eq!(status, Vec::<String>::new());
    assert_eq!(
        String::from_utf8(data).unwrap(),
        format!("KEYINFO {sig_kg} T D276000124010304 OPENPGP.1 - - - - -")
    );

    // Missing keygrip returns NO_SECKEY
    let missing = "FF".repeat(20);
    let (_, _, term) = client.command(&format!("KEYINFO {missing}")).await;
    assert!(term.starts_with("ERR 67108881 "));

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn pksign_rsa_ecdsa_ed25519_and_inquire_data() {
    let (rsa_info, rsa_kg) = rsa_key_info(KeyCrt::Sign, 100);
    let (ecdsa_info, ecdsa_kg) = ecdsa_p256_key_info(KeyCrt::Auth, 100);
    let (ed_info, ed_kg) = ed25519_key_info(KeyCrt::Decrypt, 100);
    let card = MockCard::new(vec![rsa_info, ecdsa_info, ed_info]);

    card.push_sign(Ok(CardOperationOutcome::Completed(vec![0xAA; 256])));
    let mut ecdsa_raw = vec![0x11; 32];
    ecdsa_raw.extend_from_slice(&[0x22; 32]);
    card.push_sign(Ok(CardOperationOutcome::Completed(ecdsa_raw)));
    let mut ed_raw = vec![0x33; 32];
    ed_raw.extend_from_slice(&[0x44; 32]);
    card.push_sign(Ok(CardOperationOutcome::Completed(ed_raw)));

    let (mut client, handle) =
        spawn_server(card.clone(), None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    // Configure pinentry OPTIONs (accepted as no-op) and SETKEYDESC (+ as space and %2B as '+')
    assert_eq!(client.command("OPTION ttyname=/dev/pts/7").await.2, "OK");
    assert_eq!(
        client.command("OPTION display=attacker.example:0").await.2,
        "OK"
    );
    assert_eq!(
        client
            .command("SETKEYDESC Sign+commit%0A100%25+ok%2Bmore")
            .await
            .2,
        "OK"
    );

    // 1. RSA signing with SETHASH 8 (SHA-256)
    assert_eq!(client.command(&format!("SIGKEY {rsa_kg}")).await.2, "OK");
    let sha256_hex = "ab".repeat(32);
    assert_eq!(
        client.command(&format!("SETHASH 8 {sha256_hex}")).await.2,
        "OK"
    );
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_rsa_sig(&[0xAA; 256]));

    // 2. ECDSA signing with SETHASH --hash=sha256
    assert_eq!(client.command(&format!("SIGKEY {ecdsa_kg}")).await.2, "OK");
    let ecdsa_hex = "cd".repeat(32);
    assert_eq!(
        client
            .command(&format!("SETHASH --hash=sha256 {ecdsa_hex}"))
            .await
            .2,
        "OK"
    );
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_ecdsa_sig(&[0x11; 32], &[0x22; 32]));

    // 3. Ed25519 signing via INQUIRE DATA (no SETHASH)
    assert_eq!(client.command(&format!("SETKEY {ed_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKSIGN --hash=sha512").await;
    assert_eq!(term, "INQUIRE DATA");
    client.send_line("D hello%20world").await;
    client.send_line("END").await;
    let (_, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_eddsa_sig(&[0x33; 32], &[0x44; 32]));

    // Verify card received DigestInfo-prefixed RSA input, raw ECDSA digest, and raw Ed25519 data.
    let calls = card.sign_calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].slot, Some(KeyCrt::Sign));
    assert_eq!(calls[1].slot, Some(KeyCrt::Auth));
    assert_eq!(calls[2].slot, Some(KeyCrt::Decrypt));

    let expected_rsa_in = GpgHashAlgo::Sha256.digest_info(&[0xAB; 32]).unwrap();
    assert_eq!(calls[0].input, expected_rsa_in);

    assert_eq!(calls[1].input, vec![0xCD; 32]);
    assert_eq!(calls[2].input, b"hello world");

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn pkdecrypt_rsa_x25519_and_inquire_cancel() {
    let (rsa_info, rsa_kg) = rsa_key_info(KeyCrt::Decrypt, 7);
    let (x25519_info, x25519_kg) = x25519_key_info(KeyCrt::Auth, 7);
    let card = MockCard::new(vec![rsa_info, x25519_info]);

    card.push_rsa_decrypt(Ok(CardOperationOutcome::Completed(
        b"rsa-session-key".to_vec(),
    )));
    card.push_ecdh_decrypt(Ok(CardOperationOutcome::Completed(vec![0x77; 32])));

    let (mut client, handle) =
        spawn_server(card.clone(), None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    // 1. RSA decryption
    assert_eq!(client.command(&format!("SETKEY {rsa_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    client.send_line("D (7:enc-val(3:rsa(1:a4:ABCD)))").await;
    client.send_line("END").await;
    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    assert_eq!(data, *encode_decrypt_value(b"rsa-session-key"));

    // 2. X25519 ECDH decryption prepends 0x40 to 32-byte shared secret
    assert_eq!(client.command(&format!("SETKEY {x25519_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    client.send_line("D (7:enc-val(4:ecdh(1:e4:WXYZ)))").await;
    client.send_line("END").await;
    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    let mut expected_shared = vec![0x40];
    expected_shared.extend_from_slice(&[0x77; 32]);
    assert_eq!(data, *encode_decrypt_value(&expected_shared));

    // 3. Client sends CAN during INQUIRE CIPHERTEXT
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    client.send_line("CAN").await;
    let (_, _, term) = client.read_until_terminal().await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_CANCELED)
    )));

    let mut expected_rsa_input = vec![0u8; 256];
    expected_rsa_input[252..].copy_from_slice(b"ABCD");
    assert_eq!(card.rsa_decrypt_calls()[0].input, expected_rsa_input);
    assert_eq!(card.ecdh_decrypt_calls()[0].input, b"WXYZ");

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn pkdecrypt_handles_binary_inquire_and_strips_x25519_prefix() {
    let (x25519_info, x25519_kg) = x25519_key_info(KeyCrt::Decrypt, 7);
    let card = MockCard::new(vec![x25519_info]);
    card.push_ecdh_decrypt(Ok(CardOperationOutcome::Completed(vec![0xAB; 32])));

    let (mut client, handle) =
        spawn_server(card.clone(), None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    assert_eq!(client.command(&format!("SETKEY {x25519_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");

    // Build a 33-byte Cv25519 ephemeral point with 0x40 prefix and non-UTF-8 bytes.
    let mut raw_u = [0u8; 32];
    for (i, b) in raw_u.iter_mut().enumerate() {
        *b = 0x80u8.wrapping_add(u8::try_from(i).unwrap());
    }
    let mut line = Vec::from(&b"D (7:enc-val(4:ecdh(1:e33:\x40"[..]);
    line.extend_from_slice(&raw_u);
    line.extend_from_slice(b")))\n");
    client.writer.write_all(&line).await.unwrap();
    client.writer.flush().await.unwrap();
    client.send_line("END").await;

    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    let mut expected_shared = vec![0x40];
    expected_shared.extend_from_slice(&[0xAB; 32]);
    assert_eq!(data, *encode_decrypt_value(&expected_shared));

    // Card must receive the raw 32-byte coordinate without the 0x40 prefix.
    assert_eq!(card.ecdh_decrypt_calls()[0].input, raw_u);

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn pkdecrypt_normalizes_rsa_mpi_to_modulus_len() {
    let attrs = AlgorithmAttributes::Rsa(RsaAttributes {
        n_bits: 4096,
        e_bits: 17,
        format: RsaImportFormat::Standard,
    });
    let mut modulus = vec![0xB5; 512];
    modulus[511] = 0x01;
    let public_key = PublicKey::Rsa {
        modulus,
        exponent: vec![0x01, 0x00, 0x01],
    };
    let rsa_kg = compute_keygrip(attrs, &public_key).unwrap();
    let rsa_info = OpenPgpKeyInfo {
        slot: KeyCrt::Decrypt,
        attrs,
        public_key,
        fingerprint: [0x22; 20],
        aid: test_aid(),
        serial: Some(42),
        full_serial: Serial::new(42).unwrap(),
    };

    let card = MockCard::new(vec![rsa_info]);
    card.push_rsa_decrypt(Ok(CardOperationOutcome::Completed(
        b"rsa4096-session-1".to_vec(),
    )));
    card.push_rsa_decrypt(Ok(CardOperationOutcome::Completed(
        b"rsa4096-session-2".to_vec(),
    )));

    let (mut client, handle) =
        spawn_server(card.clone(), None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    assert_eq!(client.command(&format!("SETKEY {rsa_kg}")).await.2, "OK");

    let rsa_enc_val = |a: Vec<u8>| {
        Sexp::List(vec![
            Sexp::Atom(b"enc-val".to_vec()),
            Sexp::List(vec![
                Sexp::Atom(b"rsa".to_vec()),
                Sexp::List(vec![Sexp::Atom(b"a".to_vec()), Sexp::Atom(a)]),
            ]),
        ])
        .to_canonical()
    };

    // 1. 513-byte libgcrypt signed MPI (leading 0x00 because MSB >= 0x80):
    // card must receive the 512-byte big-endian cryptogram without the sign byte.
    let mut raw_512 = vec![0x42u8; 512];
    raw_512[0] = 0x9A;
    let mut mpi_513 = Vec::with_capacity(513);
    mpi_513.push(0x00);
    mpi_513.extend_from_slice(&raw_512);

    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    send_data_bytes(&mut client.writer, &rsa_enc_val(mpi_513))
        .await
        .unwrap();
    client.send_line("END").await;
    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    assert_eq!(data, *encode_decrypt_value(b"rsa4096-session-1"));

    // 2. Short 510-byte MPI (leading zero bytes stripped by libgcrypt):
    // card must receive a 512-byte cryptogram left-padded with two 0x00 bytes.
    let short_510 = vec![0x5Cu8; 510];
    let mut expected_padded = vec![0x00, 0x00];
    expected_padded.extend_from_slice(&short_510);

    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    send_data_bytes(&mut client.writer, &rsa_enc_val(short_510))
        .await
        .unwrap();
    client.send_line("END").await;
    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    assert_eq!(data, *encode_decrypt_value(b"rsa4096-session-2"));

    // 3. Oversized 513-byte ciphertext with non-zero leading byte must be rejected.
    let oversized = vec![0x80u8; 513];
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    send_data_bytes(&mut client.writer, &rsa_enc_val(oversized))
        .await
        .unwrap();
    client.send_line("END").await;
    let (_, _, term) = client.read_until_terminal().await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_INV_DATA)
    )));

    let calls = card.rsa_decrypt_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].input, raw_512);
    assert_eq!(calls[1].input, expected_padded);

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn clear_passphrase_and_reloadagent_clear_caches_and_disconnect() {
    let (sig_info, sig_kg) = ed25519_key_info(KeyCrt::Sign, 1);
    let card = MockCard::new(vec![sig_info]);
    let (pin_provider, _sweeper) =
        MemoryCachedPinProvider::new(SystemPinentry::default(), Duration::from_secs(60), None);
    let pin_provider = Arc::new(pin_provider);
    let backend = Arc::new(CachedGpgBackend::new(card.clone()));

    pin_provider.seed_pin(
        Applet::OpenPgp,
        Serial::new(1).unwrap(),
        SecretBox::from(Box::<str>::from("123456")),
    );

    let (mut client, handle) = spawn_backends(
        vec![Arc::clone(&backend) as Arc<dyn GpgBackend>],
        Some(Arc::clone(&pin_provider) as Arc<dyn PinProvider>),
        None,
        DEFAULT_AGENT_VERSION.to_owned(),
    )
    .await;

    // Populate the backend key cache via HAVEKEY
    assert_eq!(client.command(&format!("HAVEKEY {sig_kg}")).await.2, "OK");
    assert!(backend.cached_key(sig_kg).is_some());

    // CLEAR_PASSPHRASE clears caches & disconnects
    assert_eq!(
        client.command("CLEAR_PASSPHRASE --mode=normal foo").await.2,
        "OK"
    );
    assert!(
        pin_provider
            .cached_pin(Applet::OpenPgp, Serial::new(1).unwrap())
            .is_none()
    );
    assert!(backend.cached_key(sig_kg).is_none());
    assert_eq!(card.disconnect_calls(), 1);

    // Re-populate and test RELOADAGENT
    pin_provider.seed_pin(
        Applet::OpenPgp,
        Serial::new(1).unwrap(),
        SecretBox::from(Box::<str>::from("654321")),
    );
    assert_eq!(client.command(&format!("HAVEKEY {sig_kg}")).await.2, "OK");
    assert!(backend.cached_key(sig_kg).is_some());

    assert_eq!(client.command("RELOADAGENT").await.2, "OK");
    assert!(
        pin_provider
            .cached_pin(Applet::OpenPgp, Serial::new(1).unwrap())
            .is_none()
    );
    assert!(backend.cached_key(sig_kg).is_none());
    assert_eq!(card.disconnect_calls(), 2);

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn user_cancel_and_wrong_pin_map_to_gpg_error_codes() {
    let (ed_info, ed_kg) = ed25519_key_info(KeyCrt::Sign, 5);
    let card = MockCard::new(vec![ed_info]);
    card.push_sign(Ok(CardOperationOutcome::UserCancelled));
    card.push_sign(Err(Error::from(TransportError::OpenPgpPinRejected {
        tries_remaining: Some(2),
    })));

    let (mut client, handle) =
        spawn_server(card, None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    assert_eq!(client.command(&format!("SIGKEY {ed_kg}")).await.2, "OK");
    let digest = "11".repeat(32);

    // User cancel -> GPG_ERR_CANCELED
    assert_eq!(client.command(&format!("SETHASH 8 {digest}")).await.2, "OK");
    let (_, _, term) = client.command("PKSIGN").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_CANCELED)
    )));

    // Wrong PIN -> GPG_ERR_BAD_PIN
    assert_eq!(client.command(&format!("SETHASH 8 {digest}")).await.2, "OK");
    let (_, _, term) = client.command("PKSIGN").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_BAD_PIN)
    )));

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn cache_miss_and_stale_card_rescan_on_sign() {
    let (ed_info_old, ed_kg) = ed25519_key_info(KeyCrt::Sign, 10);
    let (ed_info_new, _) = ed25519_key_info(KeyCrt::Sign, 20);
    let card = MockCard::new(vec![ed_info_old]);
    let backend = Arc::new(CachedGpgBackend::new(card.clone()));

    // Pre-seed cache with serial 10
    backend.seed_cache(
        ed_kg,
        GpgKeyInfo {
            keygrip: ed_kg,
            card_id: "D276000124010304".to_owned(),
            idstr: "OPENPGP.1".to_owned(),
        },
        OpenPgpCachedKey {
            slot: KeyCrt::Sign,
            attrs: AlgorithmAttributes::Ecc {
                kind: EccKind::EdDsa,
                curve: Curve::Ed25519,
                import_with_public_key: false,
            },
            serial: Serial::new(10).unwrap(),
        },
    );

    // Card now holds serial 20; first sign returns NotFound, retry after rescan succeeds.
    card.set_keys(vec![ed_info_new]);
    card.push_sign(Ok(CardOperationOutcome::NotFound));
    card.push_sign(Ok(CardOperationOutcome::Completed(vec![0x99; 64])));

    let (mut client, handle) = spawn_backends(
        vec![Arc::clone(&backend) as Arc<dyn GpgBackend>],
        None,
        None,
        DEFAULT_AGENT_VERSION.to_owned(),
    )
    .await;

    assert_eq!(client.command(&format!("SIGKEY {ed_kg}")).await.2, "OK");
    let digest = "22".repeat(32);
    assert_eq!(client.command(&format!("SETHASH 8 {digest}")).await.2, "OK");
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_eddsa_sig(&[0x99; 32], &[0x99; 32]));

    // Exactly one rescan happened.
    assert_eq!(card.list_calls(), 1);

    let calls = card.sign_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].expected_serial, Serial::new(10).unwrap());
    assert_eq!(calls[1].expected_serial, Serial::new(20).unwrap());

    // The cache was refreshed to serial 20: a second sign hits the cache without
    // another scan and uses the fresh serial.
    card.push_sign(Ok(CardOperationOutcome::Completed(vec![0x88; 64])));
    assert_eq!(client.command(&format!("SIGKEY {ed_kg}")).await.2, "OK");
    assert_eq!(client.command(&format!("SETHASH 8 {digest}")).await.2, "OK");
    let (_, _, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");

    assert_eq!(card.list_calls(), 1);
    let calls = card.sign_calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].expected_serial, Serial::new(20).unwrap());

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn reset_clears_key_hash_desc_and_overlong_line_is_rejected() {
    let (ed_info, ed_kg) = ed25519_key_info(KeyCrt::Sign, 3);
    let card = MockCard::new(vec![ed_info]);
    card.push_sign(Ok(CardOperationOutcome::Completed(vec![0x55; 64])));

    let (mut client, handle) =
        spawn_server(card.clone(), None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    assert_eq!(client.command("OPTION ttyname=/dev/pts/9").await.2, "OK");
    assert_eq!(client.command(&format!("SIGKEY {ed_kg}")).await.2, "OK");
    assert_eq!(client.command("SETKEYDESC Old+desc").await.2, "OK");
    assert_eq!(
        client
            .command(&format!("SETHASH 8 {}", "aa".repeat(32)))
            .await
            .2,
        "OK"
    );

    // RESET clears key, hash, and key_desc
    assert_eq!(client.command("RESET").await.2, "OK");
    let (_, _, term) = client.command("PKSIGN").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_NO_SECKEY)
    )));

    // Re-select key and sign: prompt is always agent-controlled
    assert_eq!(client.command(&format!("SIGKEY {ed_kg}")).await.2, "OK");
    assert_eq!(
        client
            .command(&format!("SETHASH 8 {}", "bb".repeat(32)))
            .await
            .2,
        "OK"
    );
    assert_eq!(client.command("PKSIGN").await.2, "OK");
    let calls = card.sign_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].slot, Some(KeyCrt::Sign));

    // Line exceeding MAX_LINE_LEN returns INV_DATA without breaking the connection
    let overlong = format!("NOP {}", "x".repeat(MAX_LINE_LEN + 50));
    let (_, _, term) = client.command(&overlong).await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_INV_DATA)
    )));
    assert_eq!(client.command("NOP").await.2, "OK");

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn option_and_setkeydesc_are_noops_and_prompts_are_agent_controlled() {
    let (ed_info, ed_kg) = ed25519_key_info(KeyCrt::Sign, 15);
    let (rsa_info, rsa_kg) = rsa_key_info(KeyCrt::Decrypt, 15);
    let card = MockCard::new(vec![ed_info, rsa_info]);
    card.push_sign(Ok(CardOperationOutcome::Completed(vec![0x55; 64])));
    card.push_rsa_decrypt(Ok(CardOperationOutcome::Completed(b"plain".to_vec())));

    let (mut client, handle) =
        spawn_server(card.clone(), None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    // All OPTION variants return OK as a wire-compatible no-op; empty OPTION returns INV_DATA.
    for opt in [
        "OPTION display=attacker.example:0",
        "OPTION xauthority=/tmp/evil",
        "OPTION ttyname=/dev/pts/99",
        "OPTION ttytype=xterm-256color",
        "OPTION lc-ctype=C",
        "OPTION lc-messages=C",
        "OPTION allow-pinentry-notify",
    ] {
        assert_eq!(client.command(opt).await.2, "OK");
    }
    let (_, _, empty_opt_err) = client.command("OPTION").await;
    assert!(empty_opt_err.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_INV_DATA)
    )));

    // SETKEYDESC (including ANSI escapes or spoofed text) returns OK and is ignored.
    assert_eq!(
        client
            .command("SETKEYDESC %1B[2J%1B[H%1B]0;evil%07Spoofed+prompt")
            .await
            .2,
        "OK"
    );
    assert_eq!(client.command(&format!("SIGKEY {ed_kg}")).await.2, "OK");
    assert_eq!(
        client
            .command(&format!("SETHASH 8 {}", "aa".repeat(32)))
            .await
            .2,
        "OK"
    );
    assert_eq!(client.command("PKSIGN").await.2, "OK");

    // PKDECRYPT also uses an agent-controlled description with card serial and DEC slot.
    assert_eq!(client.command("SETKEYDESC Spoofed+decrypt").await.2, "OK");
    assert_eq!(client.command(&format!("SETKEY {rsa_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    client.send_line("D (7:enc-val(3:rsa(1:a4:ABCD)))").await;
    client.send_line("END").await;
    let (_, _, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");

    let sign_calls = card.sign_calls();
    assert_eq!(sign_calls.len(), 1);
    assert_eq!(sign_calls[0].slot, Some(KeyCrt::Sign));

    let decrypt_calls = card.rsa_decrypt_calls();
    assert_eq!(decrypt_calls.len(), 1);
    assert_eq!(decrypt_calls[0].expected_serial, Serial::new(15).unwrap());

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn inquire_data_enforces_max_payload_limit() {
    use super::io::{InquireOutcome, MAX_INQUIRE_BYTES, inquire_data};
    use tokio::io::BufReader;

    // 1. Payload of exactly MAX_INQUIRE_BYTES succeeds.
    let chunk_size = 512;
    let mut input = Vec::new();
    let mut remaining = MAX_INQUIRE_BYTES;
    while remaining > 0 {
        let len = remaining.min(chunk_size);
        input.extend_from_slice(b"D ");
        input.extend(std::iter::repeat_n(b'a', len));
        input.push(b'\n');
        remaining -= len;
    }
    input.extend_from_slice(b"END\n");

    let mut reader = BufReader::new(input.as_slice());
    let mut writer = Vec::new();
    match inquire_data(&mut reader, &mut writer, "DATA")
        .await
        .unwrap()
    {
        InquireOutcome::Data(data) => assert_eq!(data.len(), MAX_INQUIRE_BYTES),
        other => panic!(
            "expected Data of exact max size, got {:?}",
            std::mem::discriminant(&other)
        ),
    }

    // 2. Payload exceeding MAX_INQUIRE_BYTES by 1 byte returns GPG_ERR_INV_DATA immediately.
    let mut oversized = Vec::new();
    let mut remaining = MAX_INQUIRE_BYTES + 1;
    while remaining > 0 {
        let len = remaining.min(chunk_size);
        oversized.extend_from_slice(b"D ");
        oversized.extend(std::iter::repeat_n(b'b', len));
        oversized.push(b'\n');
        remaining -= len;
    }
    oversized.extend_from_slice(b"END\n");

    let mut reader = BufReader::new(oversized.as_slice());
    let mut writer = Vec::new();
    match inquire_data(&mut reader, &mut writer, "DATA")
        .await
        .unwrap()
    {
        InquireOutcome::Error(code, msg) => {
            assert_eq!(code, GPG_ERR_INV_DATA);
            assert_eq!(msg, "INQUIRE data too large");
        }
        other => panic!(
            "expected GPG_ERR_INV_DATA on oversized payload, got {:?}",
            std::mem::discriminant(&other)
        ),
    }
}

#[tokio::test]
async fn multi_backend_routes_key_operations_to_owning_backend() {
    // Backend A owns an Ed25519 signature key; backend B owns an X25519 decrypt key.
    let (a_info, a_kg) = ed25519_key_info(KeyCrt::Sign, 101);
    let (b_info, b_kg) = x25519_key_info(KeyCrt::Decrypt, 202);
    let card_a = MockCard::new(vec![a_info]);
    let card_b = MockCard::new(vec![b_info]);
    card_a.push_sign(Ok(CardOperationOutcome::Completed(vec![0x11; 64])));
    card_b.push_ecdh_decrypt(Ok(CardOperationOutcome::Completed(vec![0x22; 32])));

    let backend_a = Arc::new(CachedGpgBackend::new(card_a.clone()));
    let backend_b = Arc::new(CachedGpgBackend::new(card_b.clone()));
    let (mut client, handle) = spawn_backends(
        vec![
            Arc::clone(&backend_a) as Arc<dyn GpgBackend>,
            Arc::clone(&backend_b) as Arc<dyn GpgBackend>,
        ],
        None,
        None,
        DEFAULT_AGENT_VERSION.to_owned(),
    )
    .await;

    // HAVEKEY --list aggregates keygrips from all backends.
    let (_, data, term) = client.command("HAVEKEY --list").await;
    assert_eq!(term, "OK");
    let mut expected = Vec::new();
    expected.extend_from_slice(a_kg.as_bytes());
    expected.extend_from_slice(b_kg.as_bytes());
    assert_eq!(data, expected);

    // HAVEKEY lookups resolve across backends.
    assert_eq!(client.command(&format!("HAVEKEY {a_kg}")).await.2, "OK");
    assert_eq!(client.command(&format!("HAVEKEY {b_kg}")).await.2, "OK");

    // KEYINFO --list emits one line per backend key with the owning backend's idstr.
    let (status, _, term) = client.command("KEYINFO --list").await;
    assert_eq!(term, "OK");
    assert_eq!(
        status,
        vec![
            format!("S KEYINFO {a_kg} T D276000124010304 OPENPGP.1 - - - - -"),
            format!("S KEYINFO {b_kg} T D276000124010304 OPENPGP.2 - - - - -"),
        ]
    );

    // PKSIGN routes to backend A.
    assert_eq!(client.command(&format!("SIGKEY {a_kg}")).await.2, "OK");
    let digest = "33".repeat(32);
    assert_eq!(client.command(&format!("SETHASH 8 {digest}")).await.2, "OK");
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_eddsa_sig(&[0x11; 32], &[0x11; 32]));
    assert_eq!(card_a.sign_calls().len(), 1);
    assert!(card_b.sign_calls().is_empty());

    // PKDECRYPT routes to backend B.
    assert_eq!(client.command(&format!("SETKEY {b_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    client.send_line("D (7:enc-val(4:ecdh(1:e4:WXYZ)))").await;
    client.send_line("END").await;
    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    let mut expected_shared = vec![0x40];
    expected_shared.extend_from_slice(&[0x22; 32]);
    assert_eq!(data, *encode_decrypt_value(&expected_shared));
    assert_eq!(card_b.ecdh_decrypt_calls().len(), 1);
    assert!(card_a.ecdh_decrypt_calls().is_empty());

    // RELOADAGENT disconnects and clears caches on all backends.
    assert_eq!(client.command("RELOADAGENT").await.2, "OK");
    assert_eq!(card_a.disconnect_calls(), 1);
    assert_eq!(card_b.disconnect_calls(), 1);
    assert!(backend_a.cached_key(a_kg).is_none());
    assert!(backend_b.cached_key(b_kg).is_none());

    client.command("BYE").await;
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// PIV backend tests (mocked PIV card; no PC/SC hardware)
// ---------------------------------------------------------------------------

use crate::piv::{PivCachedKey, piv_key_pair};
use crate::test_support::{MockPivCard, piv_test_key};
use keyroost_piv::{KeyAlg, Slot};
use smith_core::card::PivKeyInfo;
use smith_core::rsa::{RsaDigestHash, emsa_pkcs1_v15_pad, encode_digest_info};

/// Build a PIV test key together with its expected libgcrypt keygrip.
fn piv_key(slot: Slot, alg: KeyAlg, serial: u128) -> (PivKeyInfo, Keygrip) {
    let info = piv_test_key(slot, alg, serial);
    let kg = piv_key_pair(&info)
        .expect("test key must be valid")
        .0
        .keygrip;
    (info, kg)
}

/// Minimal DER `SEQUENCE { INTEGER r, INTEGER s }` encoder for test signatures.
fn ecdsa_sig_der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn integer(value: &[u8]) -> Vec<u8> {
        let mut out = vec![0x02, u8::try_from(value.len()).expect("test length fits")];
        out.extend_from_slice(value);
        out
    }
    let body = [integer(r), integer(s)].concat();
    let mut der = vec![0x30, u8::try_from(body.len()).expect("test length fits")];
    der.extend_from_slice(&body);
    der
}

/// Build a PKCS#1 v1.5 type-2 padded RSA decryption block as returned by the
/// PIV card's raw `GENERAL AUTHENTICATE` decrypt.
fn pkcs1_padded_block(message: &[u8], modulus_len: usize) -> Vec<u8> {
    let mut block = vec![0x00, 0x02];
    block.extend(std::iter::repeat_n(0xFF, modulus_len - 3 - message.len()));
    block.push(0x00);
    block.extend_from_slice(message);
    block
}

fn piv_enc_val_ecdh(e: Vec<u8>) -> Vec<u8> {
    Sexp::List(vec![
        Sexp::Atom(b"enc-val".to_vec()),
        Sexp::List(vec![
            Sexp::Atom(b"ecdh".to_vec()),
            Sexp::List(vec![Sexp::Atom(b"e".to_vec()), Sexp::Atom(e)]),
        ]),
    ])
    .to_canonical()
}

async fn send_inquire(client: &mut TestClient, payload: Vec<u8>) {
    send_data_bytes(&mut client.writer, &payload).await.unwrap();
    client.send_line("END").await;
}

#[tokio::test]
async fn piv_havekey_and_keyinfo_report_piv_slots() {
    let (sig_info, sig_kg) = piv_key(Slot::Authentication, KeyAlg::Ed25519, 100);
    let (rsa_info, rsa_kg) = piv_key(Slot::Signature, KeyAlg::Rsa2048, 100);
    let (dec_info, dec_kg) = piv_key(Slot::KeyManagement, KeyAlg::EccP256, 100);
    let card = MockPivCard::new(vec![sig_info, rsa_info, dec_info]);

    let (mut client, handle) = spawn_server_mock_piv(card.clone()).await;

    // --list returns concatenated raw 20-byte keygrips in scan order.
    let (_, data, term) = client.command("HAVEKEY --list").await;
    assert_eq!(term, "OK");
    let mut expected = Vec::new();
    expected.extend_from_slice(sig_kg.as_bytes());
    expected.extend_from_slice(rsa_kg.as_bytes());
    expected.extend_from_slice(dec_kg.as_bytes());
    assert_eq!(data, expected);

    // Match existing keygrip; miss returns NO_SECKEY.
    assert_eq!(client.command(&format!("HAVEKEY {rsa_kg}")).await.2, "OK");
    let missing = "FF".repeat(20);
    let (_, _, term) = client.command(&format!("HAVEKEY {missing}")).await;
    assert!(term.starts_with("ERR 67108881 "));

    // KEYINFO lines carry the decimal PIV serial as card-id and PIV.<slot>.
    let (status, _, term) = client.command("KEYINFO --list").await;
    assert_eq!(term, "OK");
    assert_eq!(
        status,
        vec![
            format!("S KEYINFO {sig_kg} T 100 PIV.9A - - - - -"),
            format!("S KEYINFO {rsa_kg} T 100 PIV.9C - - - - -"),
            format!("S KEYINFO {dec_kg} T 100 PIV.9D - - - - -"),
        ]
    );

    // Single lookup and --data mode.
    let (status, _, term) = client.command(&format!("KEYINFO {dec_kg}")).await;
    assert_eq!(term, "OK");
    assert_eq!(
        status,
        vec![format!("S KEYINFO {dec_kg} T 100 PIV.9D - - - - -")]
    );
    let (_, data, term) = client.command(&format!("KEYINFO --data {sig_kg}")).await;
    assert_eq!(term, "OK");
    assert_eq!(
        String::from_utf8(data).unwrap(),
        format!("KEYINFO {sig_kg} T 100 PIV.9A - - - - -")
    );

    client.command("BYE").await;
    handle.await.unwrap();
}

async fn spawn_server_mock_piv(card: MockPivCard) -> (TestClient, tokio::task::JoinHandle<()>) {
    spawn_backends(
        vec![Arc::new(CachedGpgBackend::new(card))],
        None,
        None,
        DEFAULT_AGENT_VERSION.to_owned(),
    )
    .await
}

#[tokio::test]
async fn piv_pksign_rsa_ecdsa_ed25519_and_rejects_x25519() {
    let (rsa_info, rsa_kg) = piv_key(Slot::Signature, KeyAlg::Rsa2048, 100);
    let (p256_info, p256_kg) = piv_key(Slot::Authentication, KeyAlg::EccP256, 100);
    let (ed_info, ed_kg) = piv_key(Slot::KeyManagement, KeyAlg::Ed25519, 100);
    let (x_info, x_kg) = piv_key(Slot::CardAuthentication, KeyAlg::X25519, 100);
    let card = MockPivCard::new(vec![rsa_info, p256_info, ed_info, x_info]);

    // 1. RSA-2048 raw signature block.
    card.push_sign(Ok(CardOperationOutcome::Completed(vec![0xAA; 256])));
    // 2. ECDSA DER Ecdsa-Sig-Value.
    card.push_sign(Ok(CardOperationOutcome::Completed(ecdsa_sig_der(
        &[0x11; 32],
        &[0x22; 32],
    ))));
    // 3. Malformed ECDSA DER (rejected by the strict parser).
    card.push_sign(Ok(CardOperationOutcome::Completed(vec![
        0x30, 0x05, 0xFF, 0x00, 0x00,
    ])));
    // 4. Ed25519 raw 64-byte signature.
    let mut ed_raw = vec![0x33; 32];
    ed_raw.extend_from_slice(&[0x44; 32]);
    card.push_sign(Ok(CardOperationOutcome::Completed(ed_raw)));

    let (mut client, handle) = spawn_server_mock_piv(card.clone()).await;

    // RSA: SIGKEY + SETHASH 8 -> EMSA-PKCS1-v1.5 padded DigestInfo reaches the card.
    assert_eq!(client.command(&format!("SIGKEY {rsa_kg}")).await.2, "OK");
    let sha256_hex = "ab".repeat(32);
    assert_eq!(
        client.command(&format!("SETHASH 8 {sha256_hex}")).await.2,
        "OK"
    );
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_rsa_sig(&[0xAA; 256]));

    let expected_rsa_in = {
        let digest = [0xABu8; 32];
        let digest_info = encode_digest_info(RsaDigestHash::Sha256, &digest).unwrap();
        emsa_pkcs1_v15_pad(&digest_info, 256).unwrap()
    };
    let calls = card.sign_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].slot, Some(Slot::Signature));
    assert_eq!(calls[0].key_alg, Some(KeyAlg::Rsa2048));
    assert_eq!(calls[0].expected_serial, Serial::new(100).unwrap());
    assert_eq!(calls[0].input, expected_rsa_in);

    // ECDSA: raw digest reaches the card; DER -> (sig-val (ecdsa ...)).
    assert_eq!(client.command(&format!("SIGKEY {p256_kg}")).await.2, "OK");
    let ecdsa_hex = "cd".repeat(32);
    assert_eq!(
        client
            .command(&format!("SETHASH --hash=sha256 {ecdsa_hex}"))
            .await
            .2,
        "OK"
    );
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_ecdsa_sig(&[0x11; 32], &[0x22; 32]));

    // Malformed DER from the card maps to GPG_ERR_INV_DATA. SETHASH is
    // consumed by each PKSIGN, so re-arm it for the retry.
    let ecdsa_hex = "cd".repeat(32);
    assert_eq!(
        client
            .command(&format!("SETHASH --hash=sha256 {ecdsa_hex}"))
            .await
            .2,
        "OK"
    );
    let (_, _, term) = client.command("PKSIGN").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_INV_DATA)
    )));

    // Ed25519: 64-byte raw signature split into r || s.
    assert_eq!(client.command(&format!("SIGKEY {ed_kg}")).await.2, "OK");
    let ed_hex = "ef".repeat(32);
    assert_eq!(client.command(&format!("SETHASH 8 {ed_hex}")).await.2, "OK");
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_eddsa_sig(&[0x33; 32], &[0x44; 32]));

    // X25519 keys do not support signing.
    assert_eq!(client.command(&format!("SIGKEY {x_kg}")).await.2, "OK");
    let (_, _, term) = client.command(&format!("SETHASH 8 {sha256_hex}")).await;
    assert_eq!(term, "OK");
    let (_, _, term) = client.command("PKSIGN").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_INV_DATA)
    )));

    let calls = card.sign_calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[1].input, vec![0xCD; 32]);
    assert_eq!(calls[2].input, vec![0xCD; 32]);
    assert_eq!(calls[3].input, vec![0xEF; 32]);

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn piv_pkdecrypt_rsa_unpads_and_ecdh_formats_points() {
    let (rsa_info, rsa_kg) = piv_key(Slot::KeyManagement, KeyAlg::Rsa2048, 7);
    let (p256_info, p256_kg) = piv_key(Slot::Authentication, KeyAlg::EccP256, 7);
    let (x_info, x_kg) = piv_key(Slot::CardAuthentication, KeyAlg::X25519, 7);
    let card = MockPivCard::new(vec![rsa_info, p256_info, x_info]);

    // 1. RSA: card returns the raw padded block; the agent unpads it.
    card.push_decrypt(Ok(CardOperationOutcome::Completed(pkcs1_padded_block(
        b"piv-session-key",
        256,
    ))));
    // 2. P-256 ECDH: raw x-coordinate Z passes through unchanged.
    card.push_key_agree(Ok(CardOperationOutcome::Completed(vec![0x77; 32])));
    // 3. X25519: 0x40 prefix re-added to the 32-byte shared secret.
    card.push_key_agree(Ok(CardOperationOutcome::Completed(vec![0x99; 32])));

    let (mut client, handle) = spawn_server_mock_piv(card.clone()).await;

    // RSA decryption.
    assert_eq!(client.command(&format!("SETKEY {rsa_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    client.send_line("D (7:enc-val(3:rsa(1:a4:ABCD)))").await;
    client.send_line("END").await;
    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    assert_eq!(data, *encode_decrypt_value(b"piv-session-key"));

    // The card received the normalized 256-byte cryptogram.
    let mut expected_cryptogram = vec![0u8; 256];
    expected_cryptogram[252..].copy_from_slice(b"ABCD");
    let decrypt_calls = card.decrypt_calls();
    assert_eq!(decrypt_calls.len(), 1);
    assert_eq!(decrypt_calls[0].slot, Some(Slot::KeyManagement));
    assert_eq!(decrypt_calls[0].key_alg, Some(KeyAlg::Rsa2048));
    assert_eq!(decrypt_calls[0].input, expected_cryptogram);

    // P-256 ECDH: uncompressed 04||X||Y point reaches the card, Z passes through.
    assert_eq!(client.command(&format!("SETKEY {p256_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    let mut p256_point = vec![0x04];
    p256_point.extend_from_slice(&[0x66; 64]);
    send_inquire(&mut client, piv_enc_val_ecdh(p256_point.clone())).await;
    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    assert_eq!(data, *encode_decrypt_value(&[0x77; 32]));

    // X25519: 0x40 stripped from the ephemeral point, re-added to the secret.
    assert_eq!(client.command(&format!("SETKEY {x_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    let mut x_point = vec![0x40];
    x_point.extend_from_slice(&[0x88; 32]);
    send_inquire(&mut client, piv_enc_val_ecdh(x_point.clone())).await;
    let (status, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    assert_eq!(status, vec!["S PADDING 0"]);
    let mut expected_shared = vec![0x40];
    expected_shared.extend_from_slice(&[0x99; 32]);
    assert_eq!(data, *encode_decrypt_value(&expected_shared));

    let agree_calls = card.key_agree_calls();
    assert_eq!(agree_calls.len(), 2);
    assert_eq!(agree_calls[0].input, p256_point);
    assert_eq!(agree_calls[1].input, vec![0x88; 32]);

    // Ciphertext/key mismatch is rejected without touching the card.
    assert_eq!(client.command(&format!("SETKEY {rsa_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    client.send_line("D (7:enc-val(4:ecdh(1:e3:XYZ)))").await;
    client.send_line("END").await;
    let (_, _, term) = client.read_until_terminal().await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_INV_DATA)
    )));
    assert_eq!(card.decrypt_calls().len(), 1);
    assert_eq!(card.key_agree_calls().len(), 2);

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn piv_stale_cache_rescan_and_user_cancel() {
    let (old_info, kg) = piv_key(Slot::KeyManagement, KeyAlg::Ed25519, 10);
    let (new_info, _) = piv_key(Slot::KeyManagement, KeyAlg::Ed25519, 20);
    let card = MockPivCard::new(vec![old_info]);
    let backend = Arc::new(CachedGpgBackend::new(card.clone()));

    // Pre-seed the cache with the stale serial-10 key.
    backend.seed_cache(
        kg,
        GpgKeyInfo {
            keygrip: kg,
            card_id: "10".to_owned(),
            idstr: "PIV.9D".to_owned(),
        },
        PivCachedKey {
            slot: Slot::KeyManagement,
            key_alg: KeyAlg::Ed25519,
            serial: Serial::new(10).unwrap(),
        },
    );

    // Card now holds serial 20; first sign reports NotFound, rescan retries.
    card.set_keys(vec![new_info]);
    card.push_sign(Ok(CardOperationOutcome::NotFound));
    card.push_sign(Ok(CardOperationOutcome::Completed(vec![0x99; 64])));

    let (mut client, handle) = spawn_backends(
        vec![Arc::clone(&backend) as Arc<dyn GpgBackend>],
        None,
        None,
        DEFAULT_AGENT_VERSION.to_owned(),
    )
    .await;

    assert_eq!(client.command(&format!("SIGKEY {kg}")).await.2, "OK");
    let digest = "22".repeat(32);
    assert_eq!(client.command(&format!("SETHASH 8 {digest}")).await.2, "OK");
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_eddsa_sig(&[0x99; 32], &[0x99; 32]));

    // Exactly one rescan happened; both serials were tried in order.
    assert_eq!(card.list_calls(), 1);
    let calls = card.sign_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].expected_serial, Serial::new(10).unwrap());
    assert_eq!(calls[1].expected_serial, Serial::new(20).unwrap());

    // User cancellation maps to GPG_ERR_CANCELED without a rescan.
    card.push_sign(Ok(CardOperationOutcome::UserCancelled));
    assert_eq!(client.command(&format!("SETHASH 8 {digest}")).await.2, "OK");
    let (_, _, term) = client.command("PKSIGN").await;
    assert!(term.starts_with(&format!(
        "ERR {} ",
        gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, GPG_ERR_CANCELED)
    )));
    assert_eq!(card.list_calls(), 1);

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn dual_backend_openpgp_and_piv_route_independently() {
    // Backend A: mocked OpenPGP card. Backend B: mocked PIV card.
    let (a_sig_info, a_sig_kg) = ed25519_key_info(KeyCrt::Sign, 101);
    let (a_dec_info, a_dec_kg) = x25519_key_info(KeyCrt::Decrypt, 101);
    let (b_rsa_info, b_rsa_kg) = piv_key(Slot::Signature, KeyAlg::Rsa2048, 202);
    let card_a = MockCard::new(vec![a_sig_info, a_dec_info]);
    let card_b = MockPivCard::new(vec![b_rsa_info]);
    card_a.push_sign(Ok(CardOperationOutcome::Completed(vec![0x11; 64])));
    card_a.push_ecdh_decrypt(Ok(CardOperationOutcome::Completed(vec![0x22; 32])));
    card_b.push_sign(Ok(CardOperationOutcome::Completed(vec![0xBB; 256])));

    let backend_a = Arc::new(CachedGpgBackend::new(card_a.clone()));
    let backend_b = Arc::new(CachedGpgBackend::new(card_b.clone()));
    let (mut client, handle) = spawn_backends(
        vec![
            Arc::clone(&backend_a) as Arc<dyn GpgBackend>,
            Arc::clone(&backend_b) as Arc<dyn GpgBackend>,
        ],
        None,
        None,
        DEFAULT_AGENT_VERSION.to_owned(),
    )
    .await;

    // HAVEKEY --list aggregates keygrips from both backends.
    let (_, data, term) = client.command("HAVEKEY --list").await;
    assert_eq!(term, "OK");
    let mut expected = Vec::new();
    expected.extend_from_slice(a_sig_kg.as_bytes());
    expected.extend_from_slice(a_dec_kg.as_bytes());
    expected.extend_from_slice(b_rsa_kg.as_bytes());
    assert_eq!(data, expected);

    // KEYINFO --list shows both applets' idstr formats.
    let (status, _, term) = client.command("KEYINFO --list").await;
    assert_eq!(term, "OK");
    assert_eq!(
        status,
        vec![
            format!("S KEYINFO {a_sig_kg} T D276000124010304 OPENPGP.1 - - - - -"),
            format!("S KEYINFO {a_dec_kg} T D276000124010304 OPENPGP.2 - - - - -"),
            format!("S KEYINFO {b_rsa_kg} T 202 PIV.9C - - - - -"),
        ]
    );

    // PKSIGN routes to the PIV backend.
    assert_eq!(client.command(&format!("SIGKEY {b_rsa_kg}")).await.2, "OK");
    let digest = "33".repeat(32);
    assert_eq!(client.command(&format!("SETHASH 8 {digest}")).await.2, "OK");
    let (_, data, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    assert_eq!(data, encode_rsa_sig(&[0xBB; 256]));
    assert_eq!(card_b.sign_calls().len(), 1);
    assert!(card_a.sign_calls().is_empty());

    // PKDECRYPT routes to the OpenPGP backend.
    assert_eq!(client.command(&format!("SETKEY {a_dec_kg}")).await.2, "OK");
    let (_, _, term) = client.command("PKDECRYPT").await;
    assert_eq!(term, "INQUIRE CIPHERTEXT");
    client.send_line("D (7:enc-val(4:ecdh(1:e4:WXYZ)))").await;
    client.send_line("END").await;
    let (_, data, term) = client.read_until_terminal().await;
    assert_eq!(term, "OK");
    let mut expected_shared = vec![0x40];
    expected_shared.extend_from_slice(&[0x22; 32]);
    assert_eq!(data, *encode_decrypt_value(&expected_shared));
    assert_eq!(card_a.ecdh_decrypt_calls().len(), 1);
    assert!(card_b.key_agree_calls().is_empty());

    // RELOADAGENT disconnects and clears caches on all backends.
    assert_eq!(client.command("RELOADAGENT").await.2, "OK");
    assert_eq!(card_a.disconnect_calls(), 1);
    assert_eq!(card_b.disconnect_calls(), 1);
    assert!(backend_a.cached_key(a_sig_kg).is_none());
    assert!(backend_b.cached_key(b_rsa_kg).is_none());

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn readkey_serves_public_key_by_keygrip_and_keyref() {
    let (piv_info, piv_kg) = piv_key(Slot::Signature, KeyAlg::EccP256, 12_345);
    let card = MockPivCard::new(vec![piv_info]);
    let (mut client, handle) = spawn_server_mock_piv(card).await;

    // Top-level READKEY -- <keygrip> returns canonical libgcrypt public-key S-expression.
    let (_, data, term) = client.command(&format!("READKEY -- {piv_kg}")).await;
    assert_eq!(term, "OK");
    assert!(data.starts_with(b"(10:public-key(3:ecc(5:curve10:NIST P-256)"));

    // READKEY --card -- PIV.9C returns the same S-expression via keyref fallback.
    let (_, ref_data, term) = client.command("READKEY --card -- PIV.9C").await;
    assert_eq!(term, "OK");
    assert_eq!(ref_data, data);

    // Symbolic card keyref $SIGNKEYID resolves to the signature slot.
    let (_, sym_data, term) = client.command("READKEY --card $SIGNKEYID").await;
    assert_eq!(term, "OK");
    assert_eq!(sym_data, data);

    // --no-data suppresses D-lines (as sent by gpg 2.4+ for READKEY --card --no-data -- $SIGNKEYID).
    let (_, no_data, term) = client
        .command("READKEY --card --no-data -- $SIGNKEYID")
        .await;
    assert_eq!(term, "OK");
    assert_eq!(no_data, b"");

    // Unknown keygrip returns GPG_ERR_NO_SECKEY.
    let missing_kg = "00".repeat(20);
    let (_, _, term) = client.command(&format!("READKEY -- {missing_kg}")).await;
    assert!(
        term.starts_with("ERR 67108881 "),
        "expected GPG_ERR_NO_SECKEY, got: {term}"
    );

    // Missing, invalid, or extra arguments return GPG_ERR_INV_DATA.
    let (_, _, term) = client.command("READKEY").await;
    assert!(
        term.starts_with("ERR 67108943 "),
        "expected GPG_ERR_INV_DATA, got: {term}"
    );
    let (_, _, term) = client.command("READKEY -- PIV.9C").await;
    assert!(
        term.starts_with("ERR 67108943 "),
        "expected GPG_ERR_INV_DATA for keyref without --card, got: {term}"
    );
    let (_, _, term) = client.command(&format!("READKEY {piv_kg} extra")).await;
    assert!(
        term.starts_with("ERR 67108943 "),
        "expected GPG_ERR_INV_DATA, got: {term}"
    );

    client.command("BYE").await;
    handle.await.unwrap();
}

#[tokio::test]
async fn scd_serialno_invalidates_stale_keyinfo_cache_when_card_swapped_with_same_key() {
    let (mut key_a, kg) = ed25519_key_info(KeyCrt::Sign, 0x1111_2222);
    key_a.aid = vec![
        0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06, 0x11, 0x11, 0x22, 0x22, 0x00,
        0x00,
    ];

    let mut key_b = key_a.clone();
    key_b.serial = Some(0x3333_4444);
    key_b.full_serial = Serial::new(0x3333_4444).unwrap();
    key_b.aid = vec![
        0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06, 0x33, 0x33, 0x44, 0x44, 0x00,
        0x00,
    ];

    let card = MockCard::new(vec![key_a]);
    let (mut client, handle) =
        spawn_server(card.clone(), None, None, DEFAULT_AGENT_VERSION.to_owned()).await;

    // Prime the key cache with card A.
    let (status, _, term) = client.command(&format!("KEYINFO {kg}")).await;
    assert_eq!(term, "OK");
    assert_eq!(status.len(), 1);
    assert!(
        status[0].contains("111122220000"),
        "expected card A AID in KEYINFO, got: {}",
        status[0]
    );
    assert_eq!(card.list_calls(), 1);

    // Swap in card B carrying the exact same private key (same keygrip, different AID/serial).
    card.set_keys(vec![key_b]);

    // SCD SERIALNO observes card B and invalidates the stale key cache.
    let (status, _, term) = client.command("SCD SERIALNO").await;
    assert_eq!(term, "OK");
    assert!(
        status.iter().any(|l| l.contains("333344440000")),
        "expected card B AID in SCD SERIALNO, got: {status:?}"
    );

    // Subsequent KEYINFO refreshes from card B instead of serving card A's stale card_id.
    let (status, _, term) = client.command(&format!("KEYINFO {kg}")).await;
    assert_eq!(term, "OK");
    assert_eq!(status.len(), 1);
    assert!(
        status[0].contains("333344440000"),
        "expected card B AID in KEYINFO after swap, got: {}",
        status[0]
    );
    assert_eq!(card.list_calls(), 2);

    // PKSIGN immediately targets card B without a stale-serial retry.
    card.push_sign(Ok(CardOperationOutcome::Completed(vec![0x55; 64])));
    let (_, _, term) = client.command(&format!("SIGKEY {kg}")).await;
    assert_eq!(term, "OK");
    let (_, _, term) = client
        .command(&format!("SETHASH 8 {}", "AA".repeat(32)))
        .await;
    assert_eq!(term, "OK");
    let (_, _, term) = client.command("PKSIGN").await;
    assert_eq!(term, "OK");
    let calls = card.sign_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].expected_serial, Serial::new(0x3333_4444).unwrap());

    client.command("BYE").await;
    handle.await.unwrap();
}
