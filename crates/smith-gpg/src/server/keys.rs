use std::str::FromStr;
use std::sync::Arc;

use tokio::io::AsyncWrite;
use tracing::trace;

use smith_core::{
    Error,
    assuan::{GPG_ERR_INV_DATA, GPG_ERR_NO_SECKEY},
};

use super::{
    ServerContext,
    io::{map_card_error, send_data_bytes, send_err, write_line},
};
use crate::{backend::GpgBackend, keygrip::Keygrip, scd};

pub(super) async fn handle_learn<W: AsyncWrite + Unpin>(
    args: &str,
    ctx: &ServerContext,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    let mut send_info = false;
    let mut force = false;
    let mut only_keypairinfo = false;

    for token in args.split_whitespace() {
        match token {
            "--sendinfo" => send_info = true,
            "--force" => force = true,
            "--keypairinfo" => only_keypairinfo = true,
            t if t.starts_with("--") => {}
            _ => {
                return send_err(writer, GPG_ERR_INV_DATA, "Unexpected argument to LEARN").await;
            }
        }
    }

    if force {
        trace!("LEARN --force clearing GPG key caches");
        for backend in &ctx.backends {
            backend.clear_cache();
        }
    }

    trace!(
        send_info,
        force, only_keypairinfo, "handling GPG Assuan LEARN"
    );
    scd::emit_learn(ctx, writer, send_info, only_keypairinfo).await
}

pub(super) async fn handle_havekey<W: AsyncWrite + Unpin>(
    args: &str,
    ctx: &ServerContext,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    let mut list_mode = false;
    let mut list_limit: Option<usize> = None;
    let mut requested = Vec::new();

    for token in args.split_whitespace() {
        if token == "--list" {
            list_mode = true;
        } else if let Some(limit_str) = token.strip_prefix("--list=") {
            let Ok(limit) = limit_str.parse::<usize>() else {
                return send_err(writer, GPG_ERR_INV_DATA, "Invalid --list limit").await;
            };
            list_mode = true;
            list_limit = Some(limit);
        } else if token.starts_with("--") {
            // Ignore unknown options gracefully.
        } else {
            let Ok(kg) = Keygrip::from_str(token) else {
                return send_err(writer, GPG_ERR_INV_DATA, "Invalid keygrip").await;
            };
            requested.push(kg);
        }
    }

    if list_mode {
        trace!(limit = ?list_limit, "handling HAVEKEY --list");
        let keys = match scan_keys(ctx).await {
            Ok(keys) => keys,
            Err(err) => {
                let (code, msg) = map_card_error(&err);
                return send_err(writer, code, &msg).await;
            }
        };
        let count = list_limit.map_or(keys.len(), |n| n.min(keys.len()));
        trace!(
            total = keys.len(),
            returned = count,
            "HAVEKEY --list resolved keys"
        );
        let mut raw = Vec::with_capacity(count * 20);
        for info in keys.iter().take(count) {
            raw.extend_from_slice(info.keygrip.as_bytes());
        }
        if !raw.is_empty() {
            send_data_bytes(writer, &raw).await?;
        }
        return write_line(writer, "OK").await;
    }

    if requested.is_empty() {
        return send_err(writer, GPG_ERR_INV_DATA, "Missing keygrip").await;
    }

    trace!(count = requested.len(), "handling HAVEKEY lookup");
    if requested
        .iter()
        .any(|kg| ctx.backends.iter().any(|b| b.cached_key(*kg).is_some()))
    {
        trace!("HAVEKEY satisfied from key cache");
        return write_line(writer, "OK").await;
    }

    let keys = match scan_keys(ctx).await {
        Ok(keys) => keys,
        Err(err) => {
            let (code, msg) = map_card_error(&err);
            return send_err(writer, code, &msg).await;
        }
    };

    if requested
        .iter()
        .any(|req| keys.iter().any(|info| info.keygrip == *req))
    {
        trace!("HAVEKEY found key after card scan");
        write_line(writer, "OK").await
    } else {
        trace!("HAVEKEY did not find requested keygrip");
        send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await
    }
}

pub(super) async fn handle_keyinfo<W: AsyncWrite + Unpin>(
    args: &str,
    ctx: &ServerContext,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    let mut list_mode = false;
    let mut use_data = false;
    let mut target: Option<Keygrip> = None;

    for token in args.split_whitespace() {
        match token {
            "--list" => list_mode = true,
            "--data" => use_data = true,
            "--ssh-fpr" | "--with-ssh" | "--ssh-list" => {}
            t if t.starts_with("--") => {}
            other => {
                let Ok(kg) = Keygrip::from_str(other) else {
                    return send_err(writer, GPG_ERR_INV_DATA, "Invalid keygrip").await;
                };
                target = Some(kg);
            }
        }
    }

    if list_mode {
        trace!(use_data, "handling KEYINFO --list");
        let keys = match scan_keys(ctx).await {
            Ok(keys) => keys,
            Err(err) => {
                let (code, msg) = map_card_error(&err);
                return send_err(writer, code, &msg).await;
            }
        };
        for info in &keys {
            emit_keyinfo_line(writer, info, use_data).await?;
        }
        return write_line(writer, "OK").await;
    }

    let Some(kg) = target else {
        return send_err(writer, GPG_ERR_INV_DATA, "Missing keygrip or --list").await;
    };

    trace!(keygrip = %kg, use_data, "handling KEYINFO lookup");
    if let Some(cached) = ctx.backends.iter().find_map(|b| b.cached_key(kg)) {
        trace!(keygrip = %kg, "KEYINFO satisfied from cache");
        emit_keyinfo_line(writer, &cached, use_data).await?;
        return write_line(writer, "OK").await;
    }

    let keys = match scan_keys(ctx).await {
        Ok(keys) => keys,
        Err(err) => {
            let (code, msg) = map_card_error(&err);
            return send_err(writer, code, &msg).await;
        }
    };

    if let Some(info) = keys.into_iter().find(|info| info.keygrip == kg) {
        trace!(keygrip = %kg, "KEYINFO found key after scan");
        emit_keyinfo_line(writer, &info, use_data).await?;
        write_line(writer, "OK").await
    } else {
        trace!(keygrip = %kg, "KEYINFO keygrip not found");
        send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await
    }
}

/// Handle the top-level `READKEY` Assuan command.
///
/// `GnuPG` key generation bound to an existing agent key (batch parameter
/// file with `Keygrip:`) fetches the public key with `READKEY -- <keygrip>`;
/// the OpenPGP-card key generation flow uses `READKEY --card -- <keyref>`.
/// Unlike the stock `gpg-agent` (which resolves the keygrip against its local
/// key storage), this agent serves the public key of the card key carrying
/// that keygrip; key references fall back to the `SCD READKEY` semantics.
pub(super) async fn handle_readkey<W: AsyncWrite + Unpin>(
    args: &str,
    ctx: &ServerContext,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    let mut target: Option<&str> = None;
    for token in args.split_whitespace() {
        if token == "--card" || token == "--" || token.starts_with("--") {
            // Card mode and unknown options are accepted; the target below
            // is disambiguated as keygrip or key reference.
        } else if target.is_none() {
            target = Some(token);
        } else {
            return send_err(writer, GPG_ERR_INV_DATA, "Too many arguments to READKEY").await;
        }
    }

    let Some(target) = target else {
        return send_err(
            writer,
            GPG_ERR_INV_DATA,
            "Missing keygrip or keyref for READKEY",
        )
        .await;
    };

    trace!(target = %target, "handling READKEY");

    if let Ok(keygrip) = Keygrip::from_str(target) {
        return readkey_by_keygrip(keygrip, ctx, writer).await;
    }

    match scd::read_public_key_by_ref(ctx, target).await {
        Ok(Some(sexp)) => {
            send_data_bytes(writer, &sexp).await?;
            write_line(writer, "OK").await
        }
        Ok(None) => send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await,
        Err(err) => {
            let (code, msg) = err.into_assuan();
            send_err(writer, code, &msg).await
        }
    }
}

/// Serve the canonical public-key S-expression of the card key with the
/// given keygrip.
async fn readkey_by_keygrip<W: AsyncWrite + Unpin>(
    keygrip: Keygrip,
    ctx: &ServerContext,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    match resolve_key(ctx, keygrip).await {
        Ok(Some((backend, info))) => {
            trace!(keygrip = %keygrip, idstr = %info.idstr, "READKEY resolved key");
            match backend.read_public_key_sexp(&info.idstr).await {
                Ok(Some(sexp)) => {
                    send_data_bytes(writer, &sexp).await?;
                    write_line(writer, "OK").await
                }
                Ok(None) => send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await,
                Err(err) => {
                    let (code, msg) = err.into_assuan();
                    send_err(writer, code, &msg).await
                }
            }
        }
        Ok(None) => {
            trace!(keygrip = %keygrip, "READKEY keygrip not found on card");
            send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await
        }
        Err(err) => {
            let (code, msg) = map_card_error(&err);
            send_err(writer, code, &msg).await
        }
    }
}

async fn emit_keyinfo_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    info: &crate::backend::GpgKeyInfo,
    use_data: bool,
) -> Result<(), std::io::Error> {
    let prefix = if use_data { "D" } else { "S" };
    let line = format!(
        "{prefix} KEYINFO {} T {} {} - - - - -",
        info.keygrip, info.card_id, info.idstr
    );
    write_line(writer, &line).await
}

/// Find the backend owning `keygrip` together with its key metadata,
/// preferring already-cached keys.
pub(super) async fn resolve_key(
    ctx: &ServerContext,
    keygrip: Keygrip,
) -> Result<Option<(Arc<dyn GpgBackend>, crate::backend::GpgKeyInfo)>, Error> {
    for backend in &ctx.backends {
        if let Some(info) = backend.cached_key(keygrip) {
            trace!(keygrip = %keygrip, "GPG key cache hit");
            return Ok(Some((Arc::clone(backend), info)));
        }
    }

    trace!(keygrip = %keygrip, "GPG key cache miss; scanning backends");
    for backend in &ctx.backends {
        let keys = backend.list_keys().await?;
        if let Some(info) = keys.into_iter().find(|info| info.keygrip == keygrip) {
            return Ok(Some((Arc::clone(backend), info)));
        }
    }
    Ok(None)
}

/// Find the backend owning `keygrip`, preferring already-cached keys.
pub(super) async fn resolve_key_backend(
    ctx: &ServerContext,
    keygrip: Keygrip,
) -> Result<Option<Arc<dyn GpgBackend>>, Error> {
    Ok(resolve_key(ctx, keygrip).await?.map(|(backend, _)| backend))
}

pub(super) async fn scan_keys(
    ctx: &ServerContext,
) -> Result<Vec<crate::backend::GpgKeyInfo>, Error> {
    let mut keys = Vec::new();
    for backend in &ctx.backends {
        keys.extend(backend.list_keys().await?);
    }

    for info in &keys {
        trace!(keygrip = %info.keygrip, "discovered GPG key");
    }

    trace!(count = keys.len(), "completed GPG key scan");
    Ok(keys)
}
