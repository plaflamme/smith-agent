use keyroost_openpgp::{AlgorithmAttributes, Curve, EccKind};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::{debug, trace};

use smith_core::{
    Error,
    assuan::{GPG_ERR_CANCELED, GPG_ERR_INV_DATA, GPG_ERR_NO_SECKEY},
    card::CardOperationOutcome,
    pinentry::PinentryEnv,
};

use super::{
    ConnectionState, GpgHashAlgo, ServerContext,
    io::{InquireOutcome, inquire_data, map_card_error, send_data_bytes, send_err, write_line},
    keys::{lookup_or_scan_key, scan_keys},
};
use crate::{
    backend::{GpgCachedKey, GpgCardBackend},
    keygrip::Keygrip,
    sexp::{encode_ecdsa_sig, encode_eddsa_sig, encode_rsa_sig},
};

pub(super) async fn handle_pksign<R, W, C>(
    args: &str,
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
        trace!("PKSIGN called with no key selected");
        send_err(writer, GPG_ERR_NO_SECKEY, "No key selected").await?;
        return Ok(true);
    };

    let mut arg_hash: Option<GpgHashAlgo> = None;
    for token in args.split_whitespace() {
        if let Some(name) = token.strip_prefix("--hash=") {
            let Some(algo) = GpgHashAlgo::from_name(name) else {
                send_err(writer, GPG_ERR_INV_DATA, "Unsupported hash algorithm").await?;
                return Ok(true);
            };
            arg_hash = Some(algo);
        }
    }

    trace!(keygrip = %keygrip, arg_hash = ?arg_hash, "starting PKSIGN");

    let (hash_algo, digest) = if let Some((algo, digest)) = state.hash.take() {
        trace!(algo = ?algo, digest_len = digest.len(), "using SETHASH digest for PKSIGN");
        (Some(algo), digest)
    } else {
        match inquire_data(reader, writer, "DATA").await? {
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
                    arg_hash = ?arg_hash,
                    data_len = data.len(),
                    "received INQUIRE DATA for PKSIGN"
                );
                (arg_hash, data)
            }
        }
    };

    let (cached, from_cache) = match lookup_or_scan_key(ctx, keygrip).await {
        Ok(Some(found)) => found,
        Ok(None) => {
            trace!(keygrip = %keygrip, "PKSIGN keygrip not found on card");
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
        "resolved key for PKSIGN"
    );

    let prompt_desc = state.key_desc.as_deref();
    let prompt_env = state.pinentry_env_opt();

    let (attrs, outcome) = match execute_sign(
        &ctx.card,
        ctx,
        keygrip,
        &cached,
        from_cache,
        hash_algo,
        &digest,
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

    respond_pksign_outcome(writer, attrs, outcome).await?;

    Ok(true)
}

async fn respond_pksign_outcome<W: AsyncWrite + Unpin>(
    writer: &mut W,
    attrs: AlgorithmAttributes,
    outcome: CardOperationOutcome<Vec<u8>>,
) -> Result<(), std::io::Error> {
    match outcome {
        CardOperationOutcome::Completed(raw_sig) => {
            trace!(
                raw_sig_len = raw_sig.len(),
                "PKSIGN card operation completed"
            );
            match encode_gpg_signature(attrs, &raw_sig) {
                Ok(sexp_bytes) => {
                    trace!(sexp_len = sexp_bytes.len(), "sending PKSIGN signature");
                    send_data_bytes(writer, &sexp_bytes).await?;
                    write_line(writer, "OK").await?;
                }
                Err(msg) => {
                    send_err(writer, GPG_ERR_INV_DATA, msg).await?;
                }
            }
        }
        CardOperationOutcome::UserCancelled => {
            trace!("PKSIGN cancelled by user");
            send_err(writer, GPG_ERR_CANCELED, "Operation cancelled").await?;
        }
        CardOperationOutcome::NotFound => {
            trace!("PKSIGN key/card not found");
            send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await?;
        }
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
async fn execute_sign<C: GpgCardBackend>(
    card: &C,
    ctx: &ServerContext<C>,
    keygrip: Keygrip,
    cached: &GpgCachedKey,
    from_cache: bool,
    hash_algo: Option<GpgHashAlgo>,
    digest: &[u8],
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<(AlgorithmAttributes, CardOperationOutcome<Vec<u8>>), (u32, String)> {
    let prepared = prepare_sign_input(cached.attrs, hash_algo, digest)?;
    let expected_serial = cached.serial;

    let first_attempt = card
        .sign_raw(
            cached.slot,
            expected_serial,
            &prepared,
            prompt_desc,
            prompt_env,
        )
        .await;

    let should_rescan = from_cache
        && (matches!(&first_attempt, Ok(CardOperationOutcome::NotFound))
            || first_attempt
                .as_ref()
                .err()
                .is_some_and(Error::is_transport_error));

    if !should_rescan {
        let outcome = first_attempt.map_err(|err| map_card_error(&err))?;
        return Ok((cached.attrs, outcome));
    }

    debug!(slot = ?cached.slot, "cached GPG key sign reported stale card/slot; re-scanning");
    let keys = scan_keys(ctx).await.map_err(|err| map_card_error(&err))?;
    let Some((_, fresh)) = keys.into_iter().find(|(kg, _)| *kg == keygrip) else {
        return Ok((cached.attrs, CardOperationOutcome::NotFound));
    };

    let fresh_prepared = prepare_sign_input(fresh.attrs, hash_algo, digest)?;
    let outcome = card
        .sign_raw(
            fresh.slot,
            fresh.serial,
            &fresh_prepared,
            prompt_desc,
            prompt_env,
        )
        .await
        .map_err(|err| map_card_error(&err))?;
    Ok((fresh.attrs, outcome))
}

fn prepare_sign_input(
    attrs: AlgorithmAttributes,
    hash_algo: Option<GpgHashAlgo>,
    digest: &[u8],
) -> Result<Vec<u8>, (u32, String)> {
    match attrs {
        AlgorithmAttributes::Rsa(_) => {
            let Some(algo) = hash_algo else {
                return Err((
                    GPG_ERR_INV_DATA,
                    "Missing hash algorithm for RSA signing".to_owned(),
                ));
            };
            let prefix = algo.digest_info_prefix();
            let mut out = Vec::with_capacity(prefix.len() + digest.len());
            out.extend_from_slice(prefix);
            out.extend_from_slice(digest);
            Ok(out)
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
        AlgorithmAttributes::Ecc { .. } => Err((
            GPG_ERR_INV_DATA,
            "Key algorithm does not support signing".to_owned(),
        )),
    }
}

fn encode_gpg_signature(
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
