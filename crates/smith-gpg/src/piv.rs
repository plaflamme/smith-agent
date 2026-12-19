//! `GpgApplet` implementation for the PIV applet (`keyroost_piv` keys on
//! `PivCard`), mirroring the `OpenPGP` applet support in [`crate::openpgp`].
//!
//! PIV keys are addressed by slot key reference (`PIV.9A`, `PIV.9C`, `PIV.9D`,
//! `PIV.9E`, or retired slots `PIV.82`..`PIV.95`). Key discovery uses
//! [`smith_core::card::default_piv_gpg_slots`], which includes
//! `Slot::KeyManagement` (9D) in addition to the SSH default slots.
//!
//! Decryption notes:
//!
//! - **RSA**: PIV `GENERAL AUTHENTICATE` decrypt returns the raw k-byte
//!   PKCS#1 v1.5 block (`0x00 || 0x02 || PS || 0x00 || M`) — unlike the
//!   `OpenPGP` applet, whose PSO:DECIPHER strips padding on-card. The padding
//!   is therefore removed here in constant time into a [`Zeroizing`] buffer
//!   and [`GpgDecryptOutput::emit_padding_zero`] is set, so the server emits
//!   `S PADDING 0` and the unpadded `(value ...)` exactly like the `OpenPGP`
//!   RSA path.
//! - **NIST ECDH**: the card returns the raw shared-secret Z (the
//!   x-coordinate), which passes through unchanged, matching the `OpenPGP`
//!   ECDH contract (the RFC 6637 KDF is the client's job).
//! - **X25519 ECDH**: `GnuPG`'s 33-byte `0x40`-prefixed ephemeral point is
//!   stripped before `key_agree`, and the `0x40` prefix is re-added to the
//!   32-byte shared secret on output.

use der::{Reader as _, SliceReader, asn1::UintRef};
use keyroost_openpgp::Curve;
use keyroost_piv::{KeyAlg, PublicKey as PivPublicKey, Slot};
use smith_core::{
    BoxFuture, Error,
    card::{
        CardOperationOutcome, PivCard, PivKeyInfo, Serial, default_piv_gpg_slots, parse_piv_slot,
    },
    pinentry::Applet,
    rsa::{eme_pkcs1_v15_unpad, emsa_pkcs1_v15_pad},
};
use zeroize::Zeroizing;

use crate::{
    backend::{
        GpgApplet, GpgDecryptOutput, GpgHashAlgo, GpgKeyInfo, GpgOpError, normalize_rsa_cryptogram,
    },
    keygrip::{Keygrip, ecc_keygrip, rsa_keygrip},
    openpgp::{libgcrypt_curve_name, normalize_25519_readkey_point},
    sexp::{
        EncVal, encode_ecc_public_key, encode_ecdsa_sig, encode_eddsa_sig, encode_rsa_public_key,
        encode_rsa_sig, encode_std_mpi,
    },
};

/// PIV-private cached key metadata. The slot type ([`Slot`]) is a
/// `keyroost_piv` type and never crosses into other applets' slot enums.
#[derive(Clone, Copy, Debug)]
pub struct PivCachedKey {
    pub(crate) slot: Slot,
    pub(crate) key_alg: KeyAlg,
    pub(crate) serial: Serial,
}

/// PIV GPG applet adapter wrapping a shared [`PivCard`] with a GPG-specific
/// slot allowlist.
///
/// When constructed with `slots: None`, discovery uses
/// [`default_piv_gpg_slots`] (including `Slot::KeyManagement` / `9D`). When an
/// explicit slot list is provided (e.g. via `--gpg-piv-slot`), both key
/// discovery and `SCD READKEY` are restricted to those slots.
pub struct PivGpgApplet {
    card: PivCard,
    slots: Vec<Slot>,
}

impl PivGpgApplet {
    /// Create a new PIV GPG applet backed by `card` and `slots` (defaulting to
    /// [`default_piv_gpg_slots`] when `None`).
    #[must_use]
    pub fn new(card: PivCard, slots: Option<Vec<Slot>>) -> Self {
        Self {
            card,
            slots: slots.unwrap_or_else(default_piv_gpg_slots),
        }
    }
}

impl GpgApplet for PivGpgApplet {
    type Meta = PivCachedKey;

    fn name(&self) -> &'static str {
        "PIV"
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(PivCard::disconnect(&self.card))
    }

    fn list_keys(&self) -> BoxFuture<'_, Result<Vec<(GpgKeyInfo, Self::Meta)>, Error>> {
        Box::pin(async move { list_piv_gpg_keys(&self.card, &self.slots).await })
    }

    fn sign_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        hash_algo: Option<GpgHashAlgo>,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<CardOperationOutcome<Vec<u8>>, GpgOpError>> {
        self.card.sign_with_meta(meta, hash_algo, digest)
    }

    fn decrypt_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        enc_val: &'a EncVal,
    ) -> BoxFuture<'a, Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError>> {
        self.card.decrypt_with_meta(meta, enc_val)
    }

    fn read_public_key_sexp<'a>(
        &'a self,
        keyref: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, GpgOpError>> {
        Box::pin(async move { read_piv_key_sexp(&self.card, keyref, Some(&self.slots)).await })
    }
}

impl GpgApplet for PivCard {
    type Meta = PivCachedKey;

    fn name(&self) -> &'static str {
        "PIV"
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(PivCard::disconnect(self))
    }

    fn list_keys(&self) -> BoxFuture<'_, Result<Vec<(GpgKeyInfo, Self::Meta)>, Error>> {
        Box::pin(async move { list_piv_gpg_keys(self, &default_piv_gpg_slots()).await })
    }

    fn sign_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        hash_algo: Option<GpgHashAlgo>,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<CardOperationOutcome<Vec<u8>>, GpgOpError>> {
        Box::pin(async move {
            let prepared = prepare_piv_sign_input(meta.key_alg, hash_algo, digest)?;
            match PivCard::sign_raw(self, meta.slot, meta.key_alg, meta.serial, &prepared).await? {
                CardOperationOutcome::Completed(raw_sig) => {
                    let sexp = encode_piv_signature(meta.key_alg, &raw_sig)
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
        Box::pin(async move { run_piv_decrypt_op(self, meta, enc_val).await })
    }

    // `openpgp_status` intentionally keeps the trait default (`Ok(None)`):
    // PIV cards do not expose an OpenPGP card status.

    fn read_public_key_sexp<'a>(
        &'a self,
        keyref: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, GpgOpError>> {
        Box::pin(async move { read_piv_key_sexp(self, keyref, None).await })
    }
}

async fn list_piv_gpg_keys(
    card: &PivCard,
    slots: &[Slot],
) -> Result<Vec<(GpgKeyInfo, PivCachedKey)>, Error> {
    let keys = PivCard::list_keys_for_slots(card, slots).await?;
    let mut out = Vec::with_capacity(keys.len());
    for info in keys {
        let slot = info.slot;
        match piv_key_pair(&info) {
            Ok(pair) => out.push(pair),
            Err(err) => {
                tracing::warn!(slot = ?slot, "skipping PIV slot with invalid keygrip: {err}");
            }
        }
    }
    Ok(out)
}

/// Map a discovered PIV key onto its backend-neutral [`GpgKeyInfo`] and
/// private [`PivCachedKey`].
///
/// # Errors
///
/// Returns an error when the key algorithm and public key do not agree or the
/// public key is malformed, so the caller can skip the slot.
pub(crate) fn piv_key_pair(info: &PivKeyInfo) -> Result<(GpgKeyInfo, PivCachedKey), Error> {
    let slot = info.slot;
    let keygrip = piv_keygrip(info.key_alg, &info.public_key)?;
    Ok((
        piv_key_info(keygrip, info.serial, slot),
        PivCachedKey {
            slot,
            key_alg: info.key_alg,
            serial: info.serial,
        },
    ))
}

/// Format the backend-neutral key description for a PIV key.
///
/// `card_id` is the decimal PIV card serial (matching [`Applet::Piv`]
/// formatting used by pinentry), and `idstr` is `PIV.<KEY-REF>` (e.g.
/// `PIV.9A`, `PIV.9C`, `PIV.9D`).
pub(crate) fn piv_key_info(keygrip: Keygrip, serial: Serial, slot: Slot) -> GpgKeyInfo {
    GpgKeyInfo {
        keygrip,
        card_id: Applet::Piv.format_serial(serial),
        idstr: format!("PIV.{:02X}", slot.key_ref()),
    }
}

/// RSA modulus width in bits for each PIV RSA key algorithm, or `None` for
/// non-RSA algorithms.
#[must_use]
pub(crate) const fn piv_rsa_n_bits(key_alg: KeyAlg) -> Option<u16> {
    match key_alg {
        KeyAlg::Rsa1024 => Some(1024),
        KeyAlg::Rsa2048 => Some(2048),
        KeyAlg::Rsa3072 => Some(3072),
        KeyAlg::Rsa4096 => Some(4096),
        KeyAlg::EccP256 | KeyAlg::EccP384 | KeyAlg::EccP521 | KeyAlg::Ed25519 | KeyAlg::X25519 => {
            None
        }
    }
}

/// libgcrypt [`Curve`] corresponding to a PIV key algorithm, or `None` for
/// RSA algorithms.
#[must_use]
pub(crate) const fn piv_curve(key_alg: KeyAlg) -> Option<Curve> {
    match key_alg {
        KeyAlg::EccP256 => Some(Curve::NistP256),
        KeyAlg::EccP384 => Some(Curve::NistP384),
        KeyAlg::EccP521 => Some(Curve::NistP521),
        KeyAlg::Ed25519 => Some(Curve::Ed25519),
        KeyAlg::X25519 => Some(Curve::X25519),
        KeyAlg::Rsa1024 | KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096 => None,
    }
}

/// Compute the libgcrypt keygrip of a PIV public key.
///
/// libgcrypt keygrips depend only on the curve and public point for ECC (they
/// are identical for ECDSA and ECDH uses of a NIST curve key), and only on the
/// RSA modulus for RSA keys.
///
/// # Errors
///
/// Returns an error when the algorithm and public key type disagree, the RSA
/// modulus width does not match the algorithm, or the ECC point is malformed.
pub(crate) fn piv_keygrip(key_alg: KeyAlg, public_key: &PivPublicKey) -> Result<Keygrip, Error> {
    match (key_alg, public_key) {
        (alg, PivPublicKey::Rsa { modulus, .. }) => {
            let n_bits = piv_rsa_n_bits(alg)
                .ok_or_else(|| Error::Card(format!("PIV algorithm {alg:?} is not RSA")))?;
            let stripped = strip_leading_zeros(modulus);
            if stripped.len() != usize::from(n_bits) / 8 {
                return Err(Error::Card(format!(
                    "RSA modulus width {} bytes does not match {alg:?} ({} bytes)",
                    stripped.len(),
                    usize::from(n_bits) / 8
                )));
            }
            rsa_keygrip(modulus)
        }
        (alg, PivPublicKey::Ecc { point }) => {
            let curve = piv_curve(alg)
                .ok_or_else(|| Error::Card(format!("PIV algorithm {alg:?} is not ECC")))?;
            ecc_keygrip(curve, point)
        }
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_non_zero..]
}

/// Build the input for a PIV `GENERAL AUTHENTICATE` operation.
///
/// - RSA: RFC 8017 §9.2 `DigestInfo` (requires a hash algorithm) padded with
///   EMSA-PKCS1-v1_5 to the modulus width.
/// - ECDSA (P-256/P-384/P-521): the digest normalized to the curve's field
///   byte length (left-truncated when longer, e.g. SHA-512 on P-256, or
///   left-padded with zeros when shorter, per FIPS 186-4 / NIST SP 800-73-4).
/// - Ed25519: the raw message/digest.
/// - X25519: rejected — PIV X25519 keys are ECDH-only.
///
/// # Errors
///
/// Returns [`GpgOpError::InvalidData`] when the hash algorithm is missing, the
/// modulus is too short for the `DigestInfo`, or the key algorithm does not
/// support signing.
pub(crate) fn prepare_piv_sign_input(
    key_alg: KeyAlg,
    hash_algo: Option<GpgHashAlgo>,
    digest: &[u8],
) -> Result<Vec<u8>, GpgOpError> {
    match key_alg {
        alg @ (KeyAlg::Rsa1024 | KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096) => {
            let Some(algo) = hash_algo else {
                return Err(GpgOpError::InvalidData(
                    "Missing hash algorithm for RSA signing".to_owned(),
                ));
            };
            let n_bits = piv_rsa_n_bits(alg)
                .ok_or_else(|| GpgOpError::InvalidData("Unsupported RSA algorithm".to_owned()))?;
            let digest_info = algo.digest_info(digest)?;
            let modulus_len = usize::from(n_bits) / 8;
            emsa_pkcs1_v15_pad(&digest_info, modulus_len)
                .map_err(|err| GpgOpError::InvalidData(err.to_string()))
        }
        KeyAlg::EccP256 | KeyAlg::EccP384 | KeyAlg::EccP521 => {
            let field_len = piv_curve(key_alg)
                .ok_or_else(|| GpgOpError::InvalidData("Unsupported ECDSA algorithm".to_owned()))?
                .field_len();
            Ok(normalize_ecdsa_digest(digest, field_len))
        }
        KeyAlg::Ed25519 => Ok(digest.to_vec()),
        KeyAlg::X25519 => Err(GpgOpError::InvalidData(
            "Key algorithm does not support signing".to_owned(),
        )),
    }
}

/// Normalize an ECDSA digest to the exact `field_len` bytes required by PIV
/// `GENERAL AUTHENTICATE` (leftmost `field_len` bytes when longer, left-padded
/// with `0x00` when shorter).
fn normalize_ecdsa_digest(digest: &[u8], field_len: usize) -> Vec<u8> {
    if digest.len() >= field_len {
        digest[..field_len].to_vec()
    } else {
        let mut padded = vec![0u8; field_len];
        padded[field_len - digest.len()..].copy_from_slice(digest);
        padded
    }
}

/// Encode a raw card signature into the canonical libgcrypt signature
/// S-expression expected by `gpg-agent` clients.
///
/// # Errors
///
/// Returns a description when the raw signature is malformed (bad ECDSA DER,
/// wrong Ed25519 length) or the algorithm does not support signing (X25519).
pub(crate) fn encode_piv_signature(
    key_alg: KeyAlg,
    raw_sig: &[u8],
) -> Result<Vec<u8>, &'static str> {
    match key_alg {
        KeyAlg::Rsa1024 | KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096 => {
            // GENERAL AUTHENTICATE returns the raw RSA signature block.
            Ok(encode_rsa_sig(raw_sig))
        }
        KeyAlg::EccP256 | KeyAlg::EccP384 | KeyAlg::EccP521 => {
            let (r, s) = parse_ecdsa_sig_der(raw_sig)?;
            Ok(encode_ecdsa_sig(&r, &s))
        }
        KeyAlg::Ed25519 => {
            if raw_sig.len() != 64 {
                return Err("Invalid Ed25519 signature length from card");
            }
            let (r, s) = raw_sig.split_at(32);
            Ok(encode_eddsa_sig(r, s))
        }
        KeyAlg::X25519 => Err("Unsupported signature algorithm"),
    }
}

/// Strictly parse an ASN.1 DER `Ecdsa-Sig-Value`
/// (`SEQUENCE { INTEGER r, INTEGER s }`, RFC 3279 §2.2.3) into normalized
/// unsigned `(r, s)` byte strings.
///
/// Rejects BER constructs and malformed encodings: indefinite lengths,
/// non-minimal length or INTEGER encodings, negative or zero integers, wrong
/// tags, truncated input, and trailing bytes.
///
/// # Errors
///
/// Returns a description of the malformed encoding.
pub(crate) fn parse_ecdsa_sig_der(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let mut reader = SliceReader::new(der).map_err(|_| "invalid DER Ecdsa-Sig-Value")?;
    let (r, s) = reader
        .sequence(|seq| {
            let r = seq.decode::<UintRef<'_>>()?;
            let s = seq.decode::<UintRef<'_>>()?;
            Ok((r.as_bytes().to_vec(), s.as_bytes().to_vec()))
        })
        .map_err(|_: der::Error| "malformed DER Ecdsa-Sig-Value")?;
    reader
        .finish()
        .map_err(|_| "trailing bytes after Ecdsa-Sig-Value SEQUENCE")?;
    if r == [0] || s == [0] {
        return Err("zero INTEGER in Ecdsa-Sig-Value");
    }
    Ok((r, s))
}

/// Strip the `GnuPG`/Cv25519 `0x40` ephemeral-point prefix when present so the
/// card receives the raw 32-byte coordinate expected by X25519 key agreement.
/// NIST curve points (`04 || X || Y`) are passed through unchanged.
pub(crate) fn piv_ecdh_card_point(key_alg: KeyAlg, e: &[u8]) -> &[u8] {
    if key_alg == KeyAlg::X25519 && e.len() == 33 && e[0] == 0x40 {
        &e[1..]
    } else {
        e
    }
}

/// Re-add the `0x40` prefix to 32-byte X25519 shared secrets on output.
/// NIST curve shared secrets (raw x-coordinate Z) pass through unchanged.
pub(crate) fn piv_shared_secret_output(
    key_alg: KeyAlg,
    secret: Zeroizing<Vec<u8>>,
) -> Zeroizing<Vec<u8>> {
    if key_alg == KeyAlg::X25519 && secret.len() == 32 {
        let mut prefixed = Zeroizing::new(Vec::with_capacity(33));
        prefixed.push(0x40);
        prefixed.extend_from_slice(&secret);
        prefixed
    } else {
        secret
    }
}

/// Map a PIV card outcome onto the agent decrypt output, applying `transform`
/// to completed secret material.
fn map_piv_decrypt_output(
    outcome: CardOperationOutcome<Zeroizing<Vec<u8>>>,
    transform: impl FnOnce(Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, GpgOpError>,
) -> Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError> {
    match outcome {
        CardOperationOutcome::Completed(value) => {
            Ok(CardOperationOutcome::Completed(GpgDecryptOutput {
                plaintext: transform(value)?,
                emit_padding_zero: true,
            }))
        }
        CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
        CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
    }
}

async fn run_piv_decrypt_op(
    card: &PivCard,
    meta: &PivCachedKey,
    enc_val: &EncVal,
) -> Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError> {
    match (enc_val, meta.key_alg) {
        (EncVal::Rsa { a }, alg) => {
            let Some(n_bits) = piv_rsa_n_bits(alg) else {
                return Err(mismatch_err(enc_val, alg));
            };
            let cryptogram = normalize_rsa_cryptogram(a, n_bits)
                .map_err(|msg| GpgOpError::InvalidData(msg.to_owned()))?;
            tracing::trace!(
                expected_serial = %meta.serial,
                raw_len = a.len(),
                ciphertext_len = cryptogram.len(),
                "calling PIV card decrypt"
            );
            let block = card
                .decrypt(meta.slot, alg, meta.serial, &cryptogram)
                .await?;
            // The card returns the full padded block; strip PKCS#1 v1.5 here.
            let modulus_len = usize::from(n_bits) / 8;
            map_piv_decrypt_output(block, |b| {
                eme_pkcs1_v15_unpad(&b, modulus_len)
                    .map_err(|err| GpgOpError::InvalidData(err.to_string()))
            })
        }
        (
            EncVal::Ecdh { e },
            KeyAlg::EccP256 | KeyAlg::EccP384 | KeyAlg::EccP521 | KeyAlg::X25519,
        ) => {
            // GnuPG encodes Curve25519 ephemeral points with a leading 0x40
            // prefix (33 bytes); PIV X25519 key agreement expects the raw
            // 32-byte coordinate. NIST points (04 || X || Y) pass through.
            let point = piv_ecdh_card_point(meta.key_alg, e);
            tracing::trace!(
                expected_serial = %meta.serial,
                key_alg = ?meta.key_alg,
                raw_len = e.len(),
                point_len = point.len(),
                "calling PIV card key_agree"
            );
            let secret = card
                .key_agree(meta.slot, meta.key_alg, meta.serial, point)
                .await?;
            // Re-add the 0x40 prefix for X25519 shared secrets, matching the
            // Cv25519 S-expression encoding gpg expects on output. NIST curves
            // return the raw x-coordinate Z, which is forwarded unchanged.
            map_piv_decrypt_output(secret, |s| Ok(piv_shared_secret_output(meta.key_alg, s)))
        }
        (enc_val, alg) => Err(mismatch_err(enc_val, alg)),
    }
}

fn mismatch_err(enc_val: &EncVal, key_alg: KeyAlg) -> GpgOpError {
    tracing::trace!(
        enc_val_is_rsa = matches!(enc_val, EncVal::Rsa { .. }),
        ?key_alg,
        "ciphertext algorithm does not match selected key"
    );
    GpgOpError::InvalidData("Ciphertext algorithm does not match selected key".to_owned())
}

/// Parse a PIV key reference (`PIV.<HEX>`, `PIV.<name>`, or `GnuPG` symbolic
/// `$SIGNKEYID` / `$ENCRKEYID` / `$AUTHKEYID`, case-insensitive) into a
/// [`Slot`], or `None` for references belonging to other applets (e.g.
/// `OPENPGP.1`) or malformed references.
pub(crate) fn parse_piv_keyref(keyref: &str) -> Option<Slot> {
    match keyref.to_ascii_uppercase().as_str() {
        "$SIGNKEYID" => return Some(Slot::Signature),
        "$ENCRKEYID" => return Some(Slot::KeyManagement),
        "$AUTHKEYID" => return Some(Slot::Authentication),
        _ => {}
    }
    let (prefix, rest) = keyref.split_once('.')?;
    if !prefix.eq_ignore_ascii_case("PIV") {
        return None;
    }
    parse_piv_slot(rest).ok()
}

async fn read_piv_key_sexp(
    card: &PivCard,
    keyref: &str,
    allowed_slots: Option<&[Slot]>,
) -> Result<Option<Vec<u8>>, GpgOpError> {
    let Some(slot) = parse_piv_keyref(keyref) else {
        return Ok(None);
    };
    if let Some(allowed) = allowed_slots
        && !allowed.contains(&slot)
    {
        return Err(GpgOpError::NoData("No key in requested slot".to_owned()));
    }

    let keys = card
        .list_keys_for_slots(&[slot])
        .await
        .map_err(GpgOpError::Card)?;
    let key = keys
        .into_iter()
        .find(|k| k.slot == slot)
        .ok_or_else(|| GpgOpError::NoData("No key in requested slot".to_owned()))?;

    encode_piv_public_key_sexp(key.key_alg, &key.public_key)
        .map(Some)
        .map_err(GpgOpError::InvalidData)
}

/// Encode a PIV public key as a canonical libgcrypt S-expression, matching the
/// `OpenPGP` READKEY encodings (`(public-key (rsa ...))` /
/// `(public-key (ecc (curve ...) [(flags ...)] (q ...)))`).
///
/// # Errors
///
/// Returns a description when the algorithm and public key disagree or the
/// point encoding is invalid.
pub(crate) fn encode_piv_public_key_sexp(
    key_alg: KeyAlg,
    pubkey: &PivPublicKey,
) -> Result<Vec<u8>, String> {
    match (key_alg, pubkey) {
        (alg, PivPublicKey::Rsa { modulus, exponent }) if piv_rsa_n_bits(alg).is_some() => {
            let n = encode_std_mpi(modulus)?;
            let e = encode_std_mpi(exponent)?;
            Ok(encode_rsa_public_key(&n, &e))
        }
        (KeyAlg::EccP256 | KeyAlg::EccP384 | KeyAlg::EccP521, PivPublicKey::Ecc { point }) => {
            let curve = piv_curve(key_alg).ok_or("key algorithm is not a NIST curve")?;
            let expected_len = 1 + 2 * curve.field_len();
            if point.len() != expected_len || point.first() != Some(&0x04) {
                return Err(format!(
                    "invalid {} public point: expected {expected_len}-byte uncompressed point",
                    curve.label()
                ));
            }
            Ok(encode_ecc_public_key(
                libgcrypt_curve_name(curve),
                None,
                point,
            ))
        }
        (KeyAlg::Ed25519 | KeyAlg::X25519, PivPublicKey::Ecc { point }) => {
            let curve = piv_curve(key_alg).ok_or("key algorithm is not Ed25519/Curve25519")?;
            let q = normalize_25519_readkey_point(curve, point)?;
            let flags = if key_alg == KeyAlg::Ed25519 {
                "eddsa"
            } else {
                "djb-tweak"
            };
            Ok(encode_ecc_public_key(
                libgcrypt_curve_name(curve),
                Some(flags),
                &q,
            ))
        }
        _ => Err("algorithm does not match public key type".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        encode_piv_public_key_sexp, encode_piv_signature, parse_ecdsa_sig_der, parse_piv_keyref,
        piv_curve, piv_ecdh_card_point, piv_key_info, piv_key_pair, piv_keygrip, piv_rsa_n_bits,
        piv_shared_secret_output, prepare_piv_sign_input,
    };
    use crate::{
        backend::{GpgHashAlgo, GpgOpError},
        keygrip::{Keygrip, rsa_keygrip},
        sexp::{Sexp, encode_ecdsa_sig, encode_eddsa_sig, encode_rsa_sig},
    };
    use keyroost_openpgp::Curve;
    use keyroost_piv::{KeyAlg, PublicKey as PivPublicKey, Slot};
    use smith_core::{
        card::{PivKeyInfo, Serial},
        rsa::{RsaDigestHash, emsa_pkcs1_v15_pad, encode_digest_info},
    };
    use zeroize::Zeroizing;

    fn serial(value: u128) -> Serial {
        Serial::new(value).expect("test serial must be non-zero")
    }

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let bytes: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    fn rsa_public_key(modulus: Vec<u8>) -> PivPublicKey {
        PivPublicKey::Rsa {
            modulus,
            exponent: vec![0x01, 0x00, 0x01],
        }
    }

    // Golden vectors: the RSA-2048, Ed25519, Curve25519, and NIST P-256/384/521
    // keygrips are the libgcrypt goldens asserted in `crate::keygrip::tests`.
    // The RSA-3072/4096 goldens are SHA-1 over the GCRYMPI_FMT_STD modulus
    // encoding (leading zeros stripped, single 0x00 sign byte when the MSB is
    // set), computed independently for the deterministic test moduli below.

    #[test]
    fn piv_keygrip_rsa_golden_vectors() {
        let modulus_2048 = hex_to_bytes(
            "DD387547CF986AF34B509FAF8D6DF33C41D522403B9E13CCA590F667F8B8CA6C\
             3708D76A1B9EBE0E91B7AF675CC7B0B38693D7BF969930C4A8B81F0F0BEB94DE\
             71EFF19DB9C9697BF2FF79BCA5235282DD97A945FB5418A2DFE69946F23A5363\
             CEFC5143DB2EE0BF988DD2E1C1BAF3A4398971A8AD86FA1AC784B6F79E029849\
             7C84D32B58F12609E7842F4B5A5809B10590C1691C76FF2BF6ABEA5B1AA50044\
             2A83E392ED37BA1FA0A771454A733D3ED1608A376C6B1C421FBC1348D93E613F\
             B7C459BC430C60F53F2F194E117AF1F8B0D39C8C12C499CF65181AF8CB4A617D\
             30C985C803889667B1F1CB91326613A59A170E280413B40522A3FF843172EC89",
        );
        assert_eq!(modulus_2048.len(), 256);
        let kg = piv_keygrip(KeyAlg::Rsa2048, &rsa_public_key(modulus_2048)).unwrap();
        assert_eq!(kg.to_string(), "4D896546DD116147366CE517F2B3EA6583CA85B6");

        let modulus_3072 = vec![0xA5; 383]
            .into_iter()
            .chain([0x01])
            .collect::<Vec<u8>>();
        let kg = piv_keygrip(KeyAlg::Rsa3072, &rsa_public_key(modulus_3072)).unwrap();
        assert_eq!(kg.to_string(), "3155D09213598FA87154728F24398CCEAB7BF5C7");

        let modulus_4096 = vec![0xB5; 511]
            .into_iter()
            .chain([0x01])
            .collect::<Vec<u8>>();
        let kg = piv_keygrip(KeyAlg::Rsa4096, &rsa_public_key(modulus_4096)).unwrap();
        assert_eq!(kg.to_string(), "B8B399C8248692D216A5086A3316BE85A3FF82CD");
    }

    #[test]
    fn piv_keygrip_ecc_golden_vectors() {
        // NIST keygrips depend only on curve + point, so ECDSA and ECDH uses
        // of the same NIST key produce the identical keygrip.
        let p256_point = hex_to_bytes(
            "042FEC6978D50471B202162AFE13BDE50B53020B71567A1CE1E6E8DABEE16D2C\
             AF6663B2A203D30F79F6B37C057F2E8ACF07646E763B47FF15F7D1AA2771D75AE9",
        );
        let kg = piv_keygrip(KeyAlg::EccP256, &PivPublicKey::Ecc { point: p256_point }).unwrap();
        assert_eq!(kg.to_string(), "AB8DD6A9605FF7AD6B0560B246B586697C1EA2E8");

        let p384_point = hex_to_bytes(
            "04787FBBB8B9AE938427CC1BD9E40C291EFBCCB8B580DE12F8ADF55BA4E9D251\
             E68A663519AC0709228900A63DD8B7EDD3534897E6ACFF5DA80107EBAF83C808\
             AC7A4BAB1BB9833D5584BA3928022AA1D4654FEC980EAC428320A9DBDF27243A3A",
        );
        let kg = piv_keygrip(KeyAlg::EccP384, &PivPublicKey::Ecc { point: p384_point }).unwrap();
        assert_eq!(kg.to_string(), "871089D8540F3631C6C5B41CDBB92860A1B14E9E");

        let p521_point = hex_to_bytes(
            "0401ECC9DB7959598F8A1C6500FDB696F69E59F23BA633C4F70A768511D6F9B7\
             C9759E9F0CECBE34550ED242FEBC5848A79B86F2F7C7C5196CF6B5BF89F8C07B\
             1EF2B6001423AB540052A562A5DE9EB516FA1C84E2BFDBDB140DF4F3EBB15A87\
             FE33B06DF4F0C767A31B5E1025CC5D87AE4F7613C7115651F24C3A95B13FD2F8\
             623DC6E7C9",
        );
        let kg = piv_keygrip(KeyAlg::EccP521, &PivPublicKey::Ecc { point: p521_point }).unwrap();
        assert_eq!(kg.to_string(), "84349DFAD63E5395F47882DC0DBCF490CEBCC83B");

        let ed_point =
            hex_to_bytes("A4224739B3D6512EE51CAA00CECFB9F012D865173F7F6E5001E6DE9DFED99C90");
        let kg = piv_keygrip(KeyAlg::Ed25519, &PivPublicKey::Ecc { point: ed_point }).unwrap();
        assert_eq!(kg.to_string(), "9DEDECFFD1EF5083AE55D90A5CF1BEEAC5432B93");

        let x_point =
            hex_to_bytes("8038A7ABD3C42068D72F3254D587EE23B1640148A262FDFC0B97D0F2CB709B26");
        let kg = piv_keygrip(KeyAlg::X25519, &PivPublicKey::Ecc { point: x_point }).unwrap();
        assert_eq!(kg.to_string(), "92BFFCA88CD8223A2448AF3DF797ECB6EEE15FAA");
    }

    #[test]
    fn piv_keygrip_matches_shared_helper_and_rejects_mismatches() {
        let mut modulus = vec![0x81; 255];
        modulus.push(0x01);
        let pubkey = rsa_public_key(modulus.clone());
        assert_eq!(
            piv_keygrip(KeyAlg::Rsa2048, &pubkey).unwrap(),
            rsa_keygrip(&modulus).unwrap()
        );

        // MSB-clear modulus needs no 0x00 sign byte (independent SHA-1 golden).
        let mut msb_clear = vec![0x7F; 256];
        msb_clear[255] = 0x01;
        let kg = piv_keygrip(KeyAlg::Rsa2048, &rsa_public_key(msb_clear.clone())).unwrap();
        assert_eq!(kg.to_string(), "0D155663C1C19702708B769ED35D22E2DF8799E5");
        assert_eq!(kg, rsa_keygrip(&msb_clear).unwrap());

        // Leading-zero-padded moduli normalize to the same keygrip.
        let mut padded = vec![0x00, 0x00];
        padded.extend_from_slice(&modulus);
        assert_eq!(
            piv_keygrip(KeyAlg::Rsa2048, &rsa_public_key(padded)).unwrap(),
            piv_keygrip(KeyAlg::Rsa2048, &pubkey).unwrap()
        );

        // Wrong modulus width for the declared algorithm.
        assert!(piv_keygrip(KeyAlg::Rsa2048, &rsa_public_key(vec![0x01; 255])).is_err());

        // Algorithm/key-type mismatches.
        assert!(
            piv_keygrip(
                KeyAlg::Rsa2048,
                &PivPublicKey::Ecc {
                    point: vec![0x04; 65]
                }
            )
            .is_err()
        );
        assert!(piv_keygrip(KeyAlg::EccP256, &rsa_public_key(vec![0x01; 256])).is_err());
        assert!(
            piv_keygrip(
                KeyAlg::Ed25519,
                &PivPublicKey::Ecc {
                    point: vec![0x04; 65]
                }
            )
            .is_err()
        );
        // Malformed NIST point for the declared curve.
        assert!(
            piv_keygrip(
                KeyAlg::EccP256,
                &PivPublicKey::Ecc {
                    point: vec![0x02; 65]
                }
            )
            .is_err()
        );
    }

    #[test]
    fn piv_key_info_formats_idstr_and_card_id() {
        let keygrip: Keygrip = "00".repeat(20).parse().unwrap();
        for (slot, expected) in [
            (Slot::Authentication, "PIV.9A"),
            (Slot::Signature, "PIV.9C"),
            (Slot::KeyManagement, "PIV.9D"),
            (Slot::CardAuthentication, "PIV.9E"),
            (Slot::Retired(1), "PIV.82"),
            (Slot::Retired(20), "PIV.95"),
        ] {
            let info = piv_key_info(keygrip, serial(87_654_321), slot);
            assert_eq!(info.idstr, expected);
            assert_eq!(info.card_id, "87654321");
            assert_eq!(info.keygrip, keygrip);
        }
    }

    #[test]
    fn piv_key_pair_maps_discovered_key() {
        let mut modulus = vec![0x81; 255];
        modulus.push(0x01);
        let public_key = rsa_public_key(modulus.clone());
        let info = PivKeyInfo {
            slot: Slot::KeyManagement,
            key_alg: KeyAlg::Rsa2048,
            public_key,
            serial: serial(7),
        };
        let (gpg_info, meta) = piv_key_pair(&info).unwrap();
        assert_eq!(gpg_info.idstr, "PIV.9D");
        assert_eq!(gpg_info.card_id, "7");
        assert_eq!(meta.slot, Slot::KeyManagement);
        assert_eq!(meta.key_alg, KeyAlg::Rsa2048);
        assert_eq!(meta.serial, serial(7));
        assert_eq!(
            gpg_info.keygrip,
            piv_keygrip(KeyAlg::Rsa2048, &rsa_public_key(modulus)).unwrap()
        );
    }

    #[test]
    fn parse_piv_keyref_accepts_piv_and_rejects_foreign_refs() {
        assert_eq!(parse_piv_keyref("PIV.9A"), Some(Slot::Authentication));
        assert_eq!(parse_piv_keyref("PIV.9c"), Some(Slot::Signature));
        assert_eq!(parse_piv_keyref("piv.9D"), Some(Slot::KeyManagement));
        assert_eq!(parse_piv_keyref("PIV.82"), Some(Slot::Retired(1)));
        // Symbolic GnuPG card keyrefs.
        assert_eq!(parse_piv_keyref("$SIGNKEYID"), Some(Slot::Signature));
        assert_eq!(parse_piv_keyref("$encrkeyid"), Some(Slot::KeyManagement));
        assert_eq!(parse_piv_keyref("$AUTHKEYID"), Some(Slot::Authentication));
        // Foreign or malformed references belong to other applets.
        assert_eq!(parse_piv_keyref("OPENPGP.1"), None);
        assert_eq!(parse_piv_keyref("PIV.9B"), None);
        assert_eq!(parse_piv_keyref("PIV"), None);
        assert_eq!(parse_piv_keyref(""), None);
    }

    #[test]
    fn prepare_piv_sign_input_rsa_pads_digest_info() {
        for (alg, n_bits) in [
            (KeyAlg::Rsa1024, 1024u16),
            (KeyAlg::Rsa2048, 2048),
            (KeyAlg::Rsa3072, 3072),
            (KeyAlg::Rsa4096, 4096),
        ] {
            let digest = vec![0xAB; GpgHashAlgo::Sha256.digest_len()];
            let prepared = prepare_piv_sign_input(alg, Some(GpgHashAlgo::Sha256), &digest).unwrap();
            let modulus_len = usize::from(n_bits) / 8;
            assert_eq!(prepared.len(), modulus_len);
            assert_eq!(&prepared[..2], &[0x00, 0x01]);
            let expected = {
                let di = encode_digest_info(RsaDigestHash::Sha256, &digest).unwrap();
                emsa_pkcs1_v15_pad(&di, modulus_len).unwrap()
            };
            assert_eq!(prepared, expected);
        }

        // Missing hash algorithm is rejected.
        assert!(matches!(
            prepare_piv_sign_input(KeyAlg::Rsa2048, None, &[0x01]),
            Err(GpgOpError::InvalidData(_))
        ));
    }

    #[test]
    fn prepare_piv_sign_input_ecc_normalizes_digest_and_x25519_rejects() {
        let sha256 = vec![0xCD; 32];
        let sha512: Vec<u8> = (0u8..64).collect();

        // P-256: exact 32-byte digest passes through; 64-byte SHA-512 is left-truncated to 32 bytes.
        assert_eq!(
            prepare_piv_sign_input(KeyAlg::EccP256, Some(GpgHashAlgo::Sha256), &sha256).unwrap(),
            sha256
        );
        assert_eq!(
            prepare_piv_sign_input(KeyAlg::EccP256, Some(GpgHashAlgo::Sha512), &sha512).unwrap(),
            &sha512[..32]
        );

        // P-384: 32-byte SHA-256 is left-padded to 48 bytes; 64-byte SHA-512 is truncated to 48 bytes.
        let p384_from_256 =
            prepare_piv_sign_input(KeyAlg::EccP384, Some(GpgHashAlgo::Sha256), &sha256).unwrap();
        assert_eq!(p384_from_256.len(), 48);
        assert!(p384_from_256[..16].iter().all(|&b| b == 0));
        assert_eq!(&p384_from_256[16..], sha256.as_slice());
        assert_eq!(
            prepare_piv_sign_input(KeyAlg::EccP384, Some(GpgHashAlgo::Sha512), &sha512).unwrap(),
            &sha512[..48]
        );

        // P-521: 64-byte SHA-512 is left-padded to 66 bytes.
        let p521_from_512 =
            prepare_piv_sign_input(KeyAlg::EccP521, Some(GpgHashAlgo::Sha512), &sha512).unwrap();
        assert_eq!(p521_from_512.len(), 66);
        assert_eq!(&p521_from_512[..2], &[0x00, 0x00]);
        assert_eq!(&p521_from_512[2..], sha512.as_slice());

        // Ed25519 passes the input through unchanged.
        assert_eq!(
            prepare_piv_sign_input(KeyAlg::Ed25519, Some(GpgHashAlgo::Sha512), &sha512).unwrap(),
            sha512
        );

        let err =
            prepare_piv_sign_input(KeyAlg::X25519, Some(GpgHashAlgo::Sha256), &sha256).unwrap_err();
        assert!(
            matches!(err, GpgOpError::InvalidData(msg) if msg.contains("does not support signing"))
        );
    }

    fn der_sequence(content: &[u8]) -> Vec<u8> {
        let mut out = vec![0x30];
        if content.len() < 0x80 {
            out.push(u8::try_from(content.len()).expect("test length fits"));
        } else {
            out.push(0x81);
            out.push(u8::try_from(content.len()).expect("test length fits"));
        }
        out.extend_from_slice(content);
        out
    }

    fn der_integer(value: &[u8]) -> Vec<u8> {
        let mut out = vec![0x02];
        if value.len() < 0x80 {
            out.push(u8::try_from(value.len()).expect("test length fits"));
        } else {
            out.push(0x81);
            out.push(u8::try_from(value.len()).expect("test length fits"));
        }
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn parse_ecdsa_sig_der_accepts_valid_signatures() {
        let r = vec![0x11; 32];
        let mut s = vec![0x22; 32];
        s[31] = 0x01;
        let der = der_sequence(&[der_integer(&r), der_integer(&s)].concat());
        let (pr, ps) = parse_ecdsa_sig_der(&der).unwrap();
        assert_eq!(pr, r);
        assert_eq!(ps, s);

        // High-bit integers carry a leading 0x00 sign byte that is stripped.
        let r_high = std::iter::once(0x00)
            .chain(std::iter::repeat_n(0x8F, 32))
            .collect::<Vec<u8>>();
        let der = der_sequence(&[der_integer(&r_high), der_integer(&s)].concat());
        let (pr, _) = parse_ecdsa_sig_der(&der).unwrap();
        assert_eq!(pr, vec![0x8F; 32]);
    }

    #[test]
    fn parse_ecdsa_sig_der_rejects_malformed_encodings() {
        let r = der_integer(&[0x11; 32]);
        let s = der_integer(&[0x22; 32]);
        let body = [r.as_slice(), s.as_slice()].concat();
        let valid = der_sequence(&body);

        let mut nonminimal_r = vec![0x00];
        nonminimal_r.extend(std::iter::repeat_n(0x11, 32));

        let cases: Vec<Vec<u8>> = vec![
            // Truncated / empty input.
            vec![],
            valid[..valid.len() - 1].to_vec(),
            // Wrong outer tag (PRINTABLE STRING).
            {
                let mut der = valid.clone();
                der[0] = 0x13;
                der
            },
            // Trailing bytes after the SEQUENCE.
            {
                let mut der = valid.clone();
                der.push(0x00);
                der
            },
            // Indefinite (BER) length.
            {
                let mut der = vec![0x30, 0x80];
                der.extend_from_slice(&body);
                der.push(0x00);
                der.push(0x00);
                der
            },
            // Non-minimal long-form length (0x81 0x42 for a 0x42-byte body).
            {
                let mut der = vec![
                    0x30,
                    0x81,
                    u8::try_from(body.len()).expect("test length fits"),
                ];
                der.extend_from_slice(&body);
                der
            },
            // r missing.
            der_sequence(&s),
            // s missing.
            der_sequence(&r),
            // r not an INTEGER (sequence tag).
            der_sequence(&[der_sequence(&[0x11; 32]), s.clone()].concat()),
            // Negative r (sign bit set).
            der_sequence(&[der_integer(&[0x81; 32]), s.clone()].concat()),
            // Non-minimal r (redundant leading zero).
            der_sequence(&[der_integer(&nonminimal_r), s.clone()].concat()),
            // Zero r.
            der_sequence(&[der_integer(&[0x00]), s.clone()].concat()),
            // Empty r.
            vec![0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x22],
        ];

        for der in &cases {
            assert!(
                parse_ecdsa_sig_der(der).is_err(),
                "expected rejection for {} bytes: {der:02x?}",
                der.len()
            );
        }
    }

    #[test]
    fn encode_piv_signature_covers_all_algorithms() {
        // RSA raw blocks pass through verbatim.
        let raw = vec![0xAA; 256];
        assert_eq!(
            encode_piv_signature(KeyAlg::Rsa2048, &raw).unwrap(),
            encode_rsa_sig(&raw)
        );

        // ECDSA: DER -> (sig-val (ecdsa (r ...)(s ...))).
        let r = vec![0x11; 32];
        let s = vec![0x22; 32];
        let der = der_sequence(&[der_integer(&r), der_integer(&s)].concat());
        assert_eq!(
            encode_piv_signature(KeyAlg::EccP256, &der).unwrap(),
            encode_ecdsa_sig(&r, &s)
        );

        // Malformed DER is rejected.
        assert!(encode_piv_signature(KeyAlg::EccP384, &[0x30, 0x00]).is_err());

        // Ed25519: 64-byte raw signature split into r || s.
        let mut ed = vec![0x33; 32];
        ed.extend_from_slice(&[0x44; 32]);
        assert_eq!(
            encode_piv_signature(KeyAlg::Ed25519, &ed).unwrap(),
            encode_eddsa_sig(&[0x33; 32], &[0x44; 32])
        );
        assert!(encode_piv_signature(KeyAlg::Ed25519, &[0x33; 63]).is_err());

        // X25519 does not sign.
        assert!(encode_piv_signature(KeyAlg::X25519, &[0x00; 64]).is_err());
    }

    #[test]
    fn ecdh_point_and_secret_helpers_handle_x25519_prefix() {
        // X25519: strip the 0x40 prefix on input, re-add on output.
        let point = [0x40u8].into_iter().chain([0x77; 32]).collect::<Vec<u8>>();
        assert_eq!(piv_ecdh_card_point(KeyAlg::X25519, &point), &[0x77; 32]);
        // A 33-byte point without the 0x40 prefix passes through unchanged.
        let weird = vec![0x41; 33];
        assert_eq!(
            piv_ecdh_card_point(KeyAlg::X25519, &weird),
            weird.as_slice()
        );

        // NIST points pass through unchanged.
        let nist = vec![0x04; 65];
        assert_eq!(piv_ecdh_card_point(KeyAlg::EccP256, &nist), nist.as_slice());

        let secret = Zeroizing::new(vec![0x5A; 32]);
        let prefixed = piv_shared_secret_output(KeyAlg::X25519, secret);
        assert_eq!(prefixed.len(), 33);
        assert_eq!(prefixed[0], 0x40);
        assert_eq!(&prefixed[1..], &[0x5A; 32]);

        // NIST secrets (raw Z) pass through unchanged.
        let z = Zeroizing::new(vec![0x5A; 32]);
        let out = piv_shared_secret_output(KeyAlg::EccP384, z.clone());
        assert_eq!(&*out, &*z);
    }

    #[test]
    fn curve_mapping_covers_all_key_algorithms() {
        assert_eq!(piv_curve(KeyAlg::EccP256), Some(Curve::NistP256));
        assert_eq!(piv_curve(KeyAlg::EccP384), Some(Curve::NistP384));
        assert_eq!(piv_curve(KeyAlg::EccP521), Some(Curve::NistP521));
        assert_eq!(piv_curve(KeyAlg::Ed25519), Some(Curve::Ed25519));
        assert_eq!(piv_curve(KeyAlg::X25519), Some(Curve::X25519));
        for alg in [
            KeyAlg::Rsa1024,
            KeyAlg::Rsa2048,
            KeyAlg::Rsa3072,
            KeyAlg::Rsa4096,
        ] {
            assert_eq!(piv_curve(alg), None);
            assert!(piv_rsa_n_bits(alg).is_some());
        }
        assert_eq!(piv_rsa_n_bits(KeyAlg::Rsa1024), Some(1024));
        assert_eq!(piv_rsa_n_bits(KeyAlg::Rsa4096), Some(4096));
        assert_eq!(piv_rsa_n_bits(KeyAlg::Ed25519), None);
    }

    #[test]
    fn encode_piv_public_key_sexp_matches_openpgp_encodings() {
        // RSA (MSB set gets a leading 0x00 in STD MPI form).
        let mut modulus = vec![0xA5; 256];
        modulus[255] = 0x01;
        let sexp = encode_piv_public_key_sexp(KeyAlg::Rsa2048, &rsa_public_key(modulus)).unwrap();
        let parsed = Sexp::parse(&sexp).unwrap();
        let mut expected_n = vec![0x00];
        expected_n.extend(std::iter::repeat_n(0xA5, 255));
        expected_n.push(0x01);
        assert_eq!(
            parsed,
            Sexp::List(vec![
                Sexp::Atom(b"public-key".to_vec()),
                Sexp::List(vec![
                    Sexp::Atom(b"rsa".to_vec()),
                    Sexp::List(vec![Sexp::Atom(b"n".to_vec()), Sexp::Atom(expected_n)]),
                    Sexp::List(vec![
                        Sexp::Atom(b"e".to_vec()),
                        Sexp::Atom(vec![0x01, 0x00, 0x01]),
                    ]),
                ]),
            ])
        );

        // NIST P-256 uncompressed point.
        let mut point = vec![0x04];
        point.extend_from_slice(&[0x33; 64]);
        let sexp =
            encode_piv_public_key_sexp(KeyAlg::EccP256, &PivPublicKey::Ecc { point }).unwrap();
        assert!(Sexp::parse(&sexp).is_ok());
        assert!(sexp.starts_with(b"(10:public-key(3:ecc(5:curve10:NIST P-256)"));

        // Ed25519 and X25519 get the 0x40-prefixed q and algorithm flags.
        let ed = encode_piv_public_key_sexp(
            KeyAlg::Ed25519,
            &PivPublicKey::Ecc {
                point: vec![0x44; 32],
            },
        )
        .unwrap();
        assert!(ed.starts_with(b"(10:public-key(3:ecc(5:curve7:Ed25519)(5:flags5:eddsa)"));
        let x = encode_piv_public_key_sexp(
            KeyAlg::X25519,
            &PivPublicKey::Ecc {
                point: vec![0x55; 32],
            },
        )
        .unwrap();
        // "Curve25519" is 10 characters.
        assert!(x.starts_with(b"(10:public-key(3:ecc(5:curve10:Curve25519)(5:flags9:djb-tweak)"));

        // Mismatches and malformed points.
        assert!(
            encode_piv_public_key_sexp(
                KeyAlg::Rsa2048,
                &PivPublicKey::Ecc {
                    point: vec![0x04; 65]
                }
            )
            .is_err()
        );
        assert!(
            encode_piv_public_key_sexp(
                KeyAlg::EccP256,
                &PivPublicKey::Ecc {
                    point: vec![0x02; 65]
                }
            )
            .is_err()
        );
        assert!(
            encode_piv_public_key_sexp(
                KeyAlg::Ed25519,
                &PivPublicKey::Ecc {
                    point: vec![0x44; 31]
                }
            )
            .is_err()
        );
    }
}
