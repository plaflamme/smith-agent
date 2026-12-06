use std::borrow::Cow;

use keyroost_openpgp::{AlgorithmAttributes, Curve, EccKind};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::{debug, trace};

use smith_core::{
    Error,
    assuan::{GPG_ERR_CANCELED, GPG_ERR_INV_DATA, GPG_ERR_NO_SECKEY},
    card::{CardOperationOutcome, Serial},
    pinentry::PinentryEnv,
};

use super::{
    ConnectionState, ServerContext,
    io::{InquireOutcome, inquire_data, map_card_error, send_data_bytes, send_err, write_line},
    keys::{lookup_or_scan_key, scan_keys},
};
use crate::{
    backend::{GpgCachedKey, GpgCardBackend},
    keygrip::Keygrip,
    sexp::{EncVal, Sexp, encode_decrypt_value, parse_enc_val},
};

pub(super) async fn handle_pkdecrypt<R, W, C>(
    ctx: &ServerContext<C>,
    state: &mut ConnectionState,
    reader: &mut BufReader<R>,
    writer: &mut W,
) -> Result<bool, std::io::Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    C: GpgCardBackend,
{
    let Some(keygrip) = state.selected_key else {
        trace!("PKDECRYPT called with no key selected");
        send_err(writer, GPG_ERR_NO_SECKEY, "No key selected").await?;
        return Ok(true);
    };

    trace!(keygrip = %keygrip, "starting PKDECRYPT");

    let raw_ciphertext = match inquire_data(reader, writer, "CIPHERTEXT").await? {
        InquireOutcome::Eof => return Ok(false),
        InquireOutcome::Canceled => {
            send_err(writer, GPG_ERR_CANCELED, "Operation cancelled").await?;
            return Ok(true);
        }
        InquireOutcome::Error(code, msg) => {
            send_err(writer, code, msg).await?;
            return Ok(true);
        }
        InquireOutcome::Data(data) => {
            trace!(
                ciphertext_len = data.len(),
                "received CIPHERTEXT s-expression for PKDECRYPT"
            );
            data
        }
    };

    let sexp = match Sexp::parse(&raw_ciphertext) {
        Ok(sexp) => sexp,
        Err(err) => {
            trace!("failed to parse PKDECRYPT CIPHERTEXT sexp: {err}");
            send_err(writer, GPG_ERR_INV_DATA, &err.to_string()).await?;
            return Ok(true);
        }
    };

    let enc_val = match parse_enc_val(&sexp) {
        Ok(val) => val,
        Err(err) => {
            trace!("failed to parse PKDECRYPT enc-val: {err}");
            send_err(writer, GPG_ERR_INV_DATA, &err.to_string()).await?;
            return Ok(true);
        }
    };

    match &enc_val {
        EncVal::Rsa { a } => trace!(a_len = a.len(), "parsed PKDECRYPT RSA enc-val"),
        EncVal::Ecdh { e } => trace!(e_len = e.len(), "parsed PKDECRYPT ECDH enc-val"),
    }

    let (cached, from_cache) = match lookup_or_scan_key(ctx, keygrip).await {
        Ok(Some(found)) => found,
        Ok(None) => {
            trace!(keygrip = %keygrip, "PKDECRYPT keygrip not found on card");
            send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await?;
            return Ok(true);
        }
        Err(err) => {
            let (code, msg) = map_card_error(&err);
            send_err(writer, code, &msg).await?;
            return Ok(true);
        }
    };

    trace!(
        keygrip = %keygrip,
        slot = ?cached.slot,
        from_cache,
        attrs = ?cached.attrs,
        "resolved key for PKDECRYPT"
    );

    let prompt_desc = state.key_desc.as_deref();
    let prompt_env = state.pinentry_env_opt();

    let (attrs, outcome) = match execute_decrypt(
        &ctx.card,
        ctx,
        keygrip,
        &cached,
        from_cache,
        &enc_val,
        prompt_desc,
        prompt_env,
    )
    .await
    {
        Ok(res) => res,
        Err((code, msg)) => {
            send_err(writer, code, &msg).await?;
            return Ok(true);
        }
    };

    respond_pkdecrypt_outcome(writer, &enc_val, attrs, outcome).await?;

    Ok(true)
}

async fn respond_pkdecrypt_outcome<W: AsyncWrite + Unpin>(
    writer: &mut W,
    enc_val: &EncVal,
    attrs: AlgorithmAttributes,
    outcome: CardOperationOutcome<Vec<u8>>,
) -> Result<(), std::io::Error> {
    match outcome {
        CardOperationOutcome::Completed(mut plaintext) => {
            trace!("PKDECRYPT card operation completed");
            if matches!(enc_val, EncVal::Ecdh { .. })
                && matches!(
                    attrs,
                    AlgorithmAttributes::Ecc {
                        curve: Curve::X25519,
                        ..
                    }
                )
                && plaintext.len() == 32
            {
                let mut prefixed = Vec::with_capacity(33);
                prefixed.push(0x40);
                prefixed.extend_from_slice(&plaintext);
                plaintext = prefixed;
            }
            write_line(writer, "S PADDING 0").await?;
            let encoded = encode_decrypt_value(&plaintext);
            trace!("sending PKDECRYPT result");
            send_data_bytes(writer, &encoded).await?;
            write_line(writer, "OK").await?;
        }
        CardOperationOutcome::UserCancelled => {
            trace!("PKDECRYPT cancelled by user");
            send_err(writer, GPG_ERR_CANCELED, "Operation cancelled").await?;
        }
        CardOperationOutcome::NotFound => {
            trace!("PKDECRYPT key/card not found");
            send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await?;
        }
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
async fn execute_decrypt<C: GpgCardBackend>(
    card: &C,
    ctx: &ServerContext<C>,
    keygrip: Keygrip,
    cached: &GpgCachedKey,
    from_cache: bool,
    enc_val: &EncVal,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<(AlgorithmAttributes, CardOperationOutcome<Vec<u8>>), (u32, String)> {
    let expected_serial = cached.serial;
    let first_attempt = run_decrypt_op(
        card,
        cached.attrs,
        expected_serial,
        enc_val,
        prompt_desc,
        prompt_env,
    )
    .await;

    let should_rescan = from_cache
        && (matches!(&first_attempt, Ok(CardOperationOutcome::NotFound))
            || first_attempt.as_ref().err().is_some_and(
                |err| matches!(err, DecryptOpError::Card(e) if e.is_transport_error()),
            ));

    if !should_rescan {
        let outcome = first_attempt.map_err(DecryptOpError::into_assuan)?;
        return Ok((cached.attrs, outcome));
    }

    debug!(slot = ?cached.slot, "cached GPG key decrypt reported stale card/slot; re-scanning");
    let keys = scan_keys(ctx).await.map_err(|err| map_card_error(&err))?;
    let Some((_, fresh)) = keys.into_iter().find(|(kg, _)| *kg == keygrip) else {
        return Ok((cached.attrs, CardOperationOutcome::NotFound));
    };

    let outcome = run_decrypt_op(
        card,
        fresh.attrs,
        fresh.serial,
        enc_val,
        prompt_desc,
        prompt_env,
    )
    .await
    .map_err(DecryptOpError::into_assuan)?;
    Ok((fresh.attrs, outcome))
}

enum DecryptOpError {
    InvalidData(&'static str),
    Card(Error),
}

impl DecryptOpError {
    fn into_assuan(self) -> (u32, String) {
        match self {
            Self::InvalidData(msg) => (GPG_ERR_INV_DATA, msg.to_owned()),
            Self::Card(err) => map_card_error(&err),
        }
    }
}

async fn run_decrypt_op<C: GpgCardBackend>(
    card: &C,
    attrs: AlgorithmAttributes,
    expected_serial: Serial,
    enc_val: &EncVal,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, DecryptOpError> {
    match (enc_val, attrs) {
        (EncVal::Rsa { a }, AlgorithmAttributes::Rsa(rsa)) => {
            let cryptogram =
                normalize_rsa_cryptogram(a, rsa.n_bits).map_err(DecryptOpError::InvalidData)?;
            trace!(
                expected_serial = %expected_serial,
                raw_len = a.len(),
                ciphertext_len = cryptogram.len(),
                "calling card decrypt_rsa"
            );
            card.decrypt_rsa(expected_serial, &cryptogram, prompt_desc, prompt_env)
                .await
                .map_err(DecryptOpError::Card)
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
            let point = if curve == Curve::X25519 && e.len() == 33 && e[0] == 0x40 {
                &e[1..]
            } else {
                e.as_slice()
            };
            trace!(
                expected_serial = %expected_serial,
                ?curve,
                raw_len = e.len(),
                point_len = point.len(),
                "calling card decrypt_ecdh"
            );
            card.decrypt_ecdh(expected_serial, point, prompt_desc, prompt_env)
                .await
                .map_err(DecryptOpError::Card)
        }
        _ => {
            trace!(
                enc_val_is_rsa = matches!(enc_val, EncVal::Rsa { .. }),
                ?attrs,
                "ciphertext algorithm does not match selected key"
            );
            Err(DecryptOpError::InvalidData(
                "Ciphertext algorithm does not match selected key",
            ))
        }
    }
}

fn normalize_rsa_cryptogram(raw: &[u8], n_bits: u16) -> Result<Cow<'_, [u8]>, &'static str> {
    let n_bits_usize = usize::from(n_bits);
    if n_bits_usize == 0 || !n_bits_usize.is_multiple_of(8) {
        return Err("Invalid RSA modulus length");
    }
    let modulus_len = n_bits_usize / 8;

    // GnuPG/libgcrypt encodes RSA ciphertext `a` as a signed big-endian MPI:
    // values with MSB >= 0x80 carry a leading 0x00 sign byte, while values
    // with leading zero bytes may be shorter than the modulus length.
    // OpenPGP Card PSO:DECIPHER expects an exact `modulus_len`-byte block.
    let first_nonzero = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let trimmed = &raw[first_nonzero..];
    if trimmed.len() > modulus_len {
        return Err("RSA ciphertext exceeds key modulus length");
    }

    match raw.len().cmp(&modulus_len) {
        std::cmp::Ordering::Equal => Ok(Cow::Borrowed(raw)),
        std::cmp::Ordering::Greater => Ok(Cow::Borrowed(&raw[raw.len() - modulus_len..])),
        std::cmp::Ordering::Less => {
            let mut padded = vec![0u8; modulus_len];
            padded[modulus_len - trimmed.len()..].copy_from_slice(trimmed);
            Ok(Cow::Owned(padded))
        }
    }
}
