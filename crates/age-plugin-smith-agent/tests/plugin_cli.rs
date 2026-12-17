use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use hpke::{
    Serializable,
    kem::{Kem as KemTrait, MlKem768P256},
};
use smith_agent_age_ipc::tag::TaggedRecipient;

/// Read one age-plugin stanza (header line + body lines until a short line < 64 chars).
fn read_stanza_header(reader: &mut impl BufRead) -> String {
    let mut header = String::new();
    let n = reader.read_line(&mut header).unwrap();
    assert!(n > 0, "unexpected EOF reading plugin stanza header");

    let mut body_line = String::new();
    loop {
        body_line.clear();
        let n = reader.read_line(&mut body_line).unwrap();
        assert!(n > 0, "unexpected EOF reading plugin stanza body");
        if body_line.trim_end_matches('\n').len() < 64 {
            break;
        }
    }
    header.trim_end().to_owned()
}

#[test]
fn recipient_v1_binary_encrypts_public_pq_recipient_without_daemon() {
    let (_sk, pk) = MlKem768P256::derive_keypair(&[0x42u8; 32]);
    let recipient = TaggedRecipient::from_plugin_bytes("tagpq", &pk.to_bytes()).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_age-plugin-smith-agent"))
        .args(["--age-plugin", "recipient-v1"])
        .env_remove("SMITH_AGE_SOCK")
        .env_remove("XDG_RUNTIME_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn age-plugin-smith-agent");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // Phase 1: send add-recipient, extension-labels, wrap-file-key (16 bytes of 0x55), done
    writeln!(stdin, "-> add-recipient {recipient}").unwrap();
    writeln!(stdin).unwrap();
    writeln!(stdin, "-> extension-labels").unwrap();
    writeln!(stdin).unwrap();
    writeln!(stdin, "-> wrap-file-key").unwrap();
    writeln!(stdin, "VVVVVVVVVVVVVVVVVVVVVQ").unwrap();
    writeln!(stdin, "-> done").unwrap();
    writeln!(stdin).unwrap();
    stdin.flush().unwrap();

    // Phase 2: drive bidirectional commands, replying `unsupported` to grease commands.
    let mut saw_postquantum_label = false;
    let mut saw_pq_stanza = false;
    loop {
        let header = read_stanza_header(&mut reader);
        if header == "-> done" {
            break;
        } else if header == "-> labels postquantum" {
            saw_postquantum_label = true;
            writeln!(stdin, "-> ok\n").unwrap();
        } else if header.starts_with("-> recipient-stanza 0 mlkem768p256tagv2 ") {
            saw_pq_stanza = true;
            writeln!(stdin, "-> ok\n").unwrap();
        } else if header
            .strip_prefix("-> ")
            .and_then(|rest| rest.split_whitespace().next())
            .is_some_and(|cmd| cmd.ends_with("-grease"))
        {
            writeln!(stdin, "-> unsupported\n").unwrap();
        } else {
            panic!("unexpected plugin command: {header}");
        }
        stdin.flush().unwrap();
    }

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "plugin binary should exit cleanly");
    assert!(saw_postquantum_label, "expected postquantum label");
    assert!(saw_pq_stanza, "expected mlkem768p256tagv2 recipient stanza");
}
