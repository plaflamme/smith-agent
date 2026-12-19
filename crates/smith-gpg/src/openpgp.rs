use std::fmt::Write as _;

use keyroost_openpgp::{AlgorithmAttributes, Curve, EccKind, KeyCrt, PublicKey};
use smith_core::{
    BoxFuture, Error,
    card::{CardOperationOutcome, OpenPgpCard, OpenPgpCardStatus, Serial},
};
use zeroize::Zeroizing;

use crate::{
    backend::{
        GpgApplet, GpgDecryptOutput, GpgHashAlgo, GpgKeyInfo, GpgOpError, normalize_rsa_cryptogram,
    },
    keygrip::{Keygrip, compute_keygrip},
    server::GPG_OPENPGP_SLOTS,
    sexp::{
        EncVal, encode_ecc_public_key, encode_ecdsa_sig, encode_eddsa_sig, encode_rsa_public_key,
        encode_rsa_sig, encode_std_mpi,
    },
};

/// `OpenPGP`-private cached key metadata. The slot type (`KeyCrt`) never escapes
/// this module, keeping applet slot representations isolated at compile time.
#[derive(Clone, Debug)]
pub struct OpenPgpCachedKey {
    pub(crate) slot: KeyCrt,
    pub(crate) attrs: AlgorithmAttributes,
    pub(crate) serial: Serial,
}

impl GpgApplet for OpenPgpCard {
    type Meta = OpenPgpCachedKey;

    fn name(&self) -> &'static str {
        "OpenPGP"
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(OpenPgpCard::disconnect(self))
    }

    fn list_keys(&self) -> BoxFuture<'_, Result<Vec<(GpgKeyInfo, Self::Meta)>, Error>> {
        Box::pin(async move {
            let keys = OpenPgpCard::list_keys(self, &GPG_OPENPGP_SLOTS).await?;
            let mut out = Vec::with_capacity(keys.len());
            for info in keys {
                let keygrip = match compute_keygrip(info.attrs, &info.public_key) {
                    Ok(kg) => kg,
                    Err(err) => {
                        tracing::warn!(slot = ?info.slot, "skipping OpenPGP slot with invalid keygrip: {err}");
                        continue;
                    }
                };
                let meta = OpenPgpCachedKey {
                    slot: info.slot,
                    attrs: info.attrs,
                    serial: info.full_serial,
                };
                out.push((openpgp_key_info(keygrip, &info.aid, info.slot), meta));
            }
            Ok(out)
        })
    }

    fn sign_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        hash_algo: Option<GpgHashAlgo>,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<CardOperationOutcome<Vec<u8>>, GpgOpError>> {
        Box::pin(async move {
            let prepared = prepare_sign_input(meta.attrs, hash_algo, digest)?;
            let raw_sig = OpenPgpCard::sign_raw(self, meta.slot, meta.serial, &prepared).await?;
            match raw_sig {
                CardOperationOutcome::Completed(raw_sig) => {
                    let sexp = encode_gpg_signature(meta.attrs, &raw_sig)
                        .map_err(|msg| GpgOpError::InvalidData(msg.to_owned()))?;
                    Ok(CardOperationOutcome::Completed(sexp))
                }
                CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
            }
        })
    }

    fn decrypt_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        enc_val: &'a EncVal,
    ) -> BoxFuture<'a, Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError>> {
        Box::pin(async move { run_decrypt_op(self, meta, enc_val).await })
    }

    fn openpgp_status(&self) -> BoxFuture<'_, Result<Option<OpenPgpCardStatus>, Error>> {
        Box::pin(async move { Ok(Some(OpenPgpCard::card_status(self).await?)) })
    }

    fn read_public_key_sexp<'a>(
        &'a self,
        keyref: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, GpgOpError>> {
        Box::pin(async move { read_openpgp_key_sexp(self, keyref).await })
    }
}

fn openpgp_key_info(keygrip: Keygrip, aid: &[u8], slot: KeyCrt) -> GpgKeyInfo {
    GpgKeyInfo {
        keygrip,
        card_id: encode_hex_upper(aid),
        idstr: slot_idstr(slot).to_owned(),
    }
}

pub(crate) fn encode_hex_upper(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_owned();
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02X}");
    }
    out
}

const fn slot_idstr(slot: KeyCrt) -> &'static str {
    match slot {
        KeyCrt::Sign => "OPENPGP.1",
        KeyCrt::Decrypt => "OPENPGP.2",
        KeyCrt::Auth => "OPENPGP.3",
    }
}

pub(crate) fn parse_openpgp_keyref(keyref: &str) -> Option<KeyCrt> {
    match keyref.to_ascii_uppercase().as_str() {
        "OPENPGP.1" | "$SIGNKEYID" => Some(KeyCrt::Sign),
        "OPENPGP.2" | "$ENCRKEYID" => Some(KeyCrt::Decrypt),
        "OPENPGP.3" | "$AUTHKEYID" => Some(KeyCrt::Auth),
        _ => None,
    }
}

async fn read_openpgp_key_sexp(
    card: &OpenPgpCard,
    keyref: &str,
) -> Result<Option<Vec<u8>>, GpgOpError> {
    let Some(slot) = parse_openpgp_keyref(keyref) else {
        return Ok(None);
    };

    let keys = card.list_keys(&[slot]).await.map_err(GpgOpError::Card)?;
    let key = keys
        .into_iter()
        .find(|k| k.slot == slot)
        .ok_or_else(|| GpgOpError::NoData("No key in requested slot".to_owned()))?;

    encode_openpgp_public_key_sexp(key.attrs, &key.public_key)
        .map(Some)
        .map_err(GpgOpError::InvalidData)
}

fn map_decrypt_output(
    outcome: CardOperationOutcome<Zeroizing<Vec<u8>>>,
    f: impl FnOnce(Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>>,
) -> CardOperationOutcome<GpgDecryptOutput> {
    match outcome {
        CardOperationOutcome::Completed(plaintext) => {
            CardOperationOutcome::Completed(GpgDecryptOutput {
                plaintext: f(plaintext),
                emit_padding_zero: true,
            })
        }
        CardOperationOutcome::UserCancelled => CardOperationOutcome::UserCancelled,
        CardOperationOutcome::NotFound => CardOperationOutcome::NotFound,
    }
}

/// Strip the GnuPG/Cv25519 `0x40` ephemeral-point prefix when present so the
/// card receives the raw 32-byte coordinate expected by PSO:DECIPHER.
pub(crate) fn ecdh_card_point(curve: Curve, e: &[u8]) -> &[u8] {
    if curve == Curve::X25519 && e.len() == 33 && e[0] == 0x40 {
        &e[1..]
    } else {
        e
    }
}

/// Re-add the `0x40` prefix to 32-byte X25519 shared secrets on output.
pub(crate) fn x25519_shared_secret_output(
    curve: Curve,
    plaintext: Zeroizing<Vec<u8>>,
) -> Zeroizing<Vec<u8>> {
    if curve == Curve::X25519 && plaintext.len() == 32 {
        let mut prefixed = Zeroizing::new(Vec::with_capacity(33));
        prefixed.push(0x40);
        prefixed.extend_from_slice(&plaintext);
        prefixed
    } else {
        plaintext
    }
}

pub(crate) fn prepare_sign_input(
    attrs: AlgorithmAttributes,
    hash_algo: Option<GpgHashAlgo>,
    digest: &[u8],
) -> Result<Vec<u8>, GpgOpError> {
    match attrs {
        AlgorithmAttributes::Rsa(_) => {
            let Some(algo) = hash_algo else {
                return Err(GpgOpError::InvalidData(
                    "Missing hash algorithm for RSA signing".to_owned(),
                ));
            };
            algo.digest_info(digest)
        }
        AlgorithmAttributes::Ecc {
            kind: EccKind::Ecdsa,
            ..
        }
        | AlgorithmAttributes::Ecc {
            kind: EccKind::EdDsa,
            curve: Curve::Ed25519,
            ..
        } => Ok(digest.to_vec()),
        AlgorithmAttributes::Ecc { .. } => Err(GpgOpError::InvalidData(
            "Key algorithm does not support signing".to_owned(),
        )),
    }
}

/// Encode a raw card signature into the canonical libgcrypt signature
/// S-expression expected by `gpg-agent` clients.
pub(crate) fn encode_gpg_signature(
    attrs: AlgorithmAttributes,
    raw_sig: &[u8],
) -> Result<Vec<u8>, &'static str> {
    match attrs {
        AlgorithmAttributes::Rsa(_) => Ok(encode_rsa_sig(raw_sig)),
        AlgorithmAttributes::Ecc {
            kind: EccKind::Ecdsa,
            ..
        } => {
            if raw_sig.len() < 2 || !raw_sig.len().is_multiple_of(2) {
                return Err("Invalid ECDSA signature length from card");
            }
            let (r, s) = raw_sig.split_at(raw_sig.len() / 2);
            Ok(encode_ecdsa_sig(r, s))
        }
        AlgorithmAttributes::Ecc {
            kind: EccKind::EdDsa,
            curve: Curve::Ed25519,
            ..
        } => {
            if raw_sig.len() != 64 {
                return Err("Invalid Ed25519 signature length from card");
            }
            let (r, s) = raw_sig.split_at(32);
            Ok(encode_eddsa_sig(r, s))
        }
        AlgorithmAttributes::Ecc { .. } => Err("Unsupported signature algorithm"),
    }
}

async fn run_decrypt_op(
    card: &OpenPgpCard,
    meta: &OpenPgpCachedKey,
    enc_val: &EncVal,
) -> Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError> {
    match (enc_val, meta.attrs) {
        (EncVal::Rsa { a }, AlgorithmAttributes::Rsa(rsa)) => {
            let cryptogram = normalize_rsa_cryptogram(a, rsa.n_bits)
                .map_err(|msg| GpgOpError::InvalidData(msg.to_owned()))?;
            tracing::trace!(
                expected_serial = %meta.serial,
                raw_len = a.len(),
                ciphertext_len = cryptogram.len(),
                "calling card decrypt_rsa"
            );
            let plaintext = OpenPgpCard::decrypt_rsa(card, meta.serial, &cryptogram).await?;
            Ok(map_decrypt_output(plaintext, |pt| pt))
        }
        (
            EncVal::Ecdh { e },
            AlgorithmAttributes::Ecc {
                kind: EccKind::Ecdh,
                curve,
                ..
            },
        ) => {
            // GnuPG encodes Curve25519 ephemeral points with a leading 0x40 prefix
            // (33 bytes); OpenPGP Card PSO:DECIPHER expects the raw 32-byte coordinate.
            let point = ecdh_card_point(curve, e);
            tracing::trace!(
                expected_serial = %meta.serial,
                ?curve,
                raw_len = e.len(),
                point_len = point.len(),
                "calling card decrypt_ecdh"
            );
            let plaintext = OpenPgpCard::decrypt_ecdh(card, meta.serial, point).await?;
            // Re-add the 0x40 prefix for X25519 shared secrets, matching the
            // Cv25519 S-expression encoding gpg expects on output.
            Ok(map_decrypt_output(plaintext, |pt| {
                x25519_shared_secret_output(curve, pt)
            }))
        }
        _ => {
            tracing::trace!(
                enc_val_is_rsa = matches!(enc_val, EncVal::Rsa { .. }),
                ?meta.attrs,
                "ciphertext algorithm does not match selected key"
            );
            Err(GpgOpError::InvalidData(
                "Ciphertext algorithm does not match selected key".to_owned(),
            ))
        }
    }
}

pub(crate) fn encode_openpgp_public_key_sexp(
    attrs: AlgorithmAttributes,
    pubkey: &PublicKey,
) -> Result<Vec<u8>, String> {
    match (attrs, pubkey) {
        (AlgorithmAttributes::Rsa(_), PublicKey::Rsa { modulus, exponent }) => {
            let n = encode_std_mpi(modulus)?;
            let e = encode_std_mpi(exponent)?;
            Ok(encode_rsa_public_key(&n, &e))
        }
        (AlgorithmAttributes::Ecc { curve, .. }, PublicKey::Ecc { point }) => {
            let curve_name = libgcrypt_curve_name(curve);
            match curve {
                Curve::Ed25519 => {
                    let q = normalize_25519_readkey_point(curve, point)?;
                    Ok(encode_ecc_public_key(curve_name, Some("eddsa"), &q))
                }
                Curve::X25519 => {
                    let q = normalize_25519_readkey_point(curve, point)?;
                    Ok(encode_ecc_public_key(curve_name, Some("djb-tweak"), &q))
                }
                _ => {
                    let expected_len = 1 + 2 * curve.field_len();
                    if point.len() != expected_len || point.first() != Some(&0x04) {
                        return Err(format!(
                            "invalid {} public point: expected {expected_len}-byte uncompressed point",
                            curve.label()
                        ));
                    }
                    Ok(encode_ecc_public_key(curve_name, None, point))
                }
            }
        }
        _ => Err("algorithm attributes do not match public key type".to_owned()),
    }
}

pub(crate) fn normalize_25519_readkey_point(curve: Curve, point: &[u8]) -> Result<Vec<u8>, String> {
    match point {
        [0x40, rest @ ..] if rest.len() == 32 => Ok(point.to_vec()),
        _ if point.len() == 32 => {
            let mut out = Vec::with_capacity(33);
            out.push(0x40);
            out.extend_from_slice(point);
            Ok(out)
        }
        _ => Err(format!(
            "invalid {} public point length: expected 32 bytes (or 33 with 0x40 prefix), got {}",
            curve.label(),
            point.len()
        )),
    }
}

pub(crate) const fn libgcrypt_curve_name(curve: Curve) -> &'static str {
    match curve {
        Curve::Ed25519 => "Ed25519",
        Curve::X25519 => "Curve25519",
        Curve::NistP256 => "NIST P-256",
        Curve::NistP384 => "NIST P-384",
        Curve::NistP521 => "NIST P-521",
        Curve::Secp256k1 => "secp256k1",
        Curve::BrainpoolP256r1 => "brainpoolP256r1",
        Curve::BrainpoolP384r1 => "brainpoolP384r1",
        Curve::BrainpoolP512r1 => "brainpoolP512r1",
    }
}

#[cfg(test)]
mod tests {
    use keyroost_openpgp::KeyCrt;

    use super::parse_openpgp_keyref;

    #[test]
    fn parse_openpgp_keyref_accepts_openpgp_and_symbolic_refs() {
        assert_eq!(parse_openpgp_keyref("OPENPGP.1"), Some(KeyCrt::Sign));
        assert_eq!(parse_openpgp_keyref("openpgp.2"), Some(KeyCrt::Decrypt));
        assert_eq!(parse_openpgp_keyref("OpenPGP.3"), Some(KeyCrt::Auth));
        assert_eq!(parse_openpgp_keyref("$SIGNKEYID"), Some(KeyCrt::Sign));
        assert_eq!(parse_openpgp_keyref("$encrkeyid"), Some(KeyCrt::Decrypt));
        assert_eq!(parse_openpgp_keyref("$AUTHKEYID"), Some(KeyCrt::Auth));
        assert_eq!(parse_openpgp_keyref("PIV.9C"), None);
        assert_eq!(parse_openpgp_keyref("OPENPGP.4"), None);
        assert_eq!(parse_openpgp_keyref(""), None);
    }
}
