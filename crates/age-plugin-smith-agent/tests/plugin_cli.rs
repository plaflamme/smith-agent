use std::path::Path;

use age_core::plugin::{Connection, RECIPIENT_V1};
use hpke::{
    Serializable,
    kem::{Kem as KemTrait, MlKem768P256},
};
use p256::SecretKey;
use smith_age_ipc::tag::TaggedRecipient;

fn run_recipient_v1(
    recipient: &TaggedRecipient,
) -> (Option<Vec<String>>, Vec<age_core::format::Stanza>) {
    let mut conn = Connection::open(
        Path::new(env!("CARGO_BIN_EXE_age-plugin-smith-agent")),
        RECIPIENT_V1,
    )
    .expect("open age-plugin-smith-agent");

    let recipient_str = recipient.to_string();
    conn.unidir_send(|mut phase| {
        phase.send("add-recipient", &[recipient_str.as_str()], &[])?;
        phase.send("extension-labels", &[], &[])?;
        phase.send("wrap-file-key", &[], &[0x55; 16])
    })
    .expect("send recipient-v1 phase 1");

    let mut labels = None;
    let mut stanzas = Vec::new();
    conn.bidir_receive(&["labels", "recipient-stanza"], |stanza, reply| {
        match stanza.tag.as_str() {
            "labels" => labels = Some(stanza.args),
            "recipient-stanza" => stanzas.push(stanza),
            _ => unreachable!(),
        }
        reply.ok(None)
    })
    .expect("receive recipient-v1 phase 2");

    (labels, stanzas)
}

#[test]
fn recipient_v1_binary_encrypts_public_pq_recipient_without_daemon() {
    let (_sk, pk) = MlKem768P256::derive_keypair(&[0x42u8; 32]);
    let recipient = TaggedRecipient::from_plugin_bytes("tagpq", &pk.to_bytes()).unwrap();

    let (labels, stanzas) = run_recipient_v1(&recipient);
    assert_eq!(labels, Some(vec!["postquantum".to_owned()]));
    assert_eq!(stanzas.len(), 1);
    assert_eq!(stanzas[0].args.first().map(String::as_str), Some("0"));
    assert_eq!(
        stanzas[0].args.get(1).map(String::as_str),
        Some("mlkem768p256tagv2")
    );
}

#[test]
fn recipient_v1_binary_encrypts_public_p256_recipient_without_daemon() {
    let sk = SecretKey::from_bytes(&[0x33u8; 32].into()).unwrap();
    let recipient = TaggedRecipient::from_p256_public_key(sk.public_key());

    let (labels, stanzas) = run_recipient_v1(&recipient);
    assert_eq!(labels, Some(Vec::new()));
    assert_eq!(stanzas.len(), 1);
    assert_eq!(stanzas[0].args.first().map(String::as_str), Some("0"));
    assert_eq!(
        stanzas[0].args.get(1).map(String::as_str),
        Some("p256tagv2")
    );
}

#[test]
fn recipient_v1_binary_rejects_mixed_pq_and_classical_recipients() {
    let (_pq_sk, pq_pk) = MlKem768P256::derive_keypair(&[0x42u8; 32]);
    let pq_recipient = TaggedRecipient::from_plugin_bytes("tagpq", &pq_pk.to_bytes())
        .unwrap()
        .to_string();
    let p256_sk = SecretKey::from_bytes(&[0x33u8; 32].into()).unwrap();
    let p256_recipient = TaggedRecipient::from_p256_public_key(p256_sk.public_key()).to_string();

    let mut conn = Connection::open(
        Path::new(env!("CARGO_BIN_EXE_age-plugin-smith-agent")),
        RECIPIENT_V1,
    )
    .expect("open age-plugin-smith-agent");

    conn.unidir_send(|mut phase| {
        phase.send("add-recipient", &[pq_recipient.as_str()], &[])?;
        phase.send("add-recipient", &[p256_recipient.as_str()], &[])?;
        phase.send("extension-labels", &[], &[])?;
        phase.send("wrap-file-key", &[], &[0x55; 16])
    })
    .expect("send recipient-v1 phase 1");

    let mut labels = None;
    let mut errors = Vec::new();
    conn.bidir_receive(&["labels", "error"], |stanza, reply| {
        match stanza.tag.as_str() {
            "labels" => labels = Some(stanza.args),
            "error" => errors.push(stanza),
            _ => unreachable!(),
        }
        reply.ok(None)
    })
    .expect("receive recipient-v1 phase 2");

    assert_eq!(labels, Some(Vec::new()));
    assert_eq!(errors.len(), 1);
    let body = std::str::from_utf8(&errors[0].body).unwrap_or("");
    assert!(
        body.contains("cannot mix post-quantum and classical"),
        "unexpected error body: {body:?}"
    );
}
