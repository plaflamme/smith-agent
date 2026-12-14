use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::trace;

use smith_core::{
    assuan::{GPG_ERR_CANCELED, GPG_ERR_INV_DATA, GPG_ERR_NO_SECKEY},
    card::CardOperationOutcome,
};

use super::{
    ConnectionState, GpgHashAlgo, ServerContext,
    io::{InquireOutcome, inquire_data, map_card_error, send_data_bytes, send_err, write_line},
    keys::resolve_key_backend,
};

pub(super) async fn handle_pksign<R, W>(
    args: &str,
    ctx: &ServerContext,
    state: &mut ConnectionState,
    reader: &mut BufReader<R>,
    writer: &mut W,
) -> Result<bool, std::io::Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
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

    let backend = match resolve_key_backend(ctx, keygrip).await {
        Ok(Some(backend)) => backend,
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

    trace!(keygrip = %keygrip, "resolved key for PKSIGN");

    match backend.sign(keygrip, hash_algo, &digest).await {
        Ok(CardOperationOutcome::Completed(sexp_bytes)) => {
            trace!(
                sexp_len = sexp_bytes.len(),
                "PKSIGN card operation completed"
            );
            send_data_bytes(writer, &sexp_bytes).await?;
            write_line(writer, "OK").await?;
        }
        Ok(CardOperationOutcome::UserCancelled) => {
            trace!("PKSIGN cancelled by user");
            send_err(writer, GPG_ERR_CANCELED, "Operation cancelled").await?;
        }
        Ok(CardOperationOutcome::NotFound) => {
            trace!("PKSIGN key/card not found");
            send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await?;
        }
        Err(err) => {
            let (code, msg) = err.into_assuan();
            send_err(writer, code, &msg).await?;
        }
    }

    Ok(true)
}
