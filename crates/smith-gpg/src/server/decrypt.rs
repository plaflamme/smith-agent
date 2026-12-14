use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::trace;

use smith_core::{
    assuan::{GPG_ERR_CANCELED, GPG_ERR_INV_DATA, GPG_ERR_NO_SECKEY},
    card::CardOperationOutcome,
};

use super::{
    ConnectionState, ServerContext,
    io::{InquireOutcome, inquire_data, map_card_error, send_data_bytes, send_err, write_line},
    keys::resolve_key_backend,
};
use crate::sexp::{EncVal, Sexp, encode_decrypt_value, parse_enc_val};

pub(super) async fn handle_pkdecrypt<R, W>(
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

    let backend = match resolve_key_backend(ctx, keygrip).await {
        Ok(Some(backend)) => backend,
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

    trace!(keygrip = %keygrip, "resolved key for PKDECRYPT");

    match backend.decrypt(keygrip, &enc_val).await {
        Ok(CardOperationOutcome::Completed(output)) => {
            trace!("PKDECRYPT card operation completed");
            if output.emit_padding_zero {
                write_line(writer, "S PADDING 0").await?;
            }
            let encoded = encode_decrypt_value(&output.plaintext);
            trace!("sending PKDECRYPT result");
            send_data_bytes(writer, &encoded).await?;
            write_line(writer, "OK").await?;
        }
        Ok(CardOperationOutcome::UserCancelled) => {
            trace!("PKDECRYPT cancelled by user");
            send_err(writer, GPG_ERR_CANCELED, "Operation cancelled").await?;
        }
        Ok(CardOperationOutcome::NotFound) => {
            trace!("PKDECRYPT key/card not found");
            send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await?;
        }
        Err(err) => {
            let (code, msg) = err.into_assuan();
            send_err(writer, code, &msg).await?;
        }
    }

    Ok(true)
}
