use std::fmt::Write as _;
use std::str::FromStr;

use keyroost_openpgp::KeyCrt;
use tokio::io::AsyncWrite;
use tracing::{trace, warn};

use smith_core::{
    Error,
    assuan::{GPG_ERR_INV_DATA, GPG_ERR_NO_SECKEY},
};

use super::{
    GPG_OPENPGP_SLOTS, ServerContext,
    io::{map_card_error, send_data_bytes, send_err, write_line},
};
use crate::{
    backend::{GpgCachedKey, GpgCardBackend},
    keygrip::{Keygrip, compute_keygrip},
    scd,
};

pub(super) async fn handle_learn<W: AsyncWrite + Unpin, C: GpgCardBackend>(
    args: &str,
    ctx: &ServerContext<C>,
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
        trace!("LEARN --force clearing GPG key cache");
        ctx.key_cache.clear();
    }

    trace!(
        send_info,
        force, only_keypairinfo, "handling GPG Assuan LEARN"
    );
    scd::emit_learn(ctx, writer, send_info, only_keypairinfo).await
}

pub(super) async fn handle_havekey<W: AsyncWrite + Unpin, C: GpgCardBackend>(
    args: &str,
    ctx: &ServerContext<C>,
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
        for (kg, _) in keys.iter().take(count) {
            raw.extend_from_slice(kg.as_bytes());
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
    if requested.iter().any(|kg| ctx.key_cache.get(kg).is_some()) {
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
        .any(|req| keys.iter().any(|(kg, _)| kg == req))
    {
        trace!("HAVEKEY found key after card scan");
        write_line(writer, "OK").await
    } else {
        trace!("HAVEKEY did not find requested keygrip");
        send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await
    }
}

pub(super) async fn handle_keyinfo<W: AsyncWrite + Unpin, C: GpgCardBackend>(
    args: &str,
    ctx: &ServerContext<C>,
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
        for (kg, cached) in &keys {
            emit_keyinfo_line(writer, *kg, cached, use_data).await?;
        }
        return write_line(writer, "OK").await;
    }

    let Some(kg) = target else {
        return send_err(writer, GPG_ERR_INV_DATA, "Missing keygrip or --list").await;
    };

    trace!(keygrip = %kg, use_data, "handling KEYINFO lookup");
    if let Some(cached) = ctx.key_cache.get(&kg) {
        trace!(keygrip = %kg, slot = ?cached.slot, "KEYINFO satisfied from cache");
        emit_keyinfo_line(writer, kg, &cached, use_data).await?;
        return write_line(writer, "OK").await;
    }

    let keys = match scan_keys(ctx).await {
        Ok(keys) => keys,
        Err(err) => {
            let (code, msg) = map_card_error(&err);
            return send_err(writer, code, &msg).await;
        }
    };

    if let Some((_, cached)) = keys.into_iter().find(|(k, _)| *k == kg) {
        trace!(keygrip = %kg, slot = ?cached.slot, "KEYINFO found key after scan");
        emit_keyinfo_line(writer, kg, &cached, use_data).await?;
        write_line(writer, "OK").await
    } else {
        trace!(keygrip = %kg, "KEYINFO keygrip not found");
        send_err(writer, GPG_ERR_NO_SECKEY, "No secret key").await
    }
}

async fn emit_keyinfo_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    keygrip: Keygrip,
    cached: &GpgCachedKey,
    use_data: bool,
) -> Result<(), std::io::Error> {
    let aid_hex = if cached.aid.is_empty() {
        "-".to_owned()
    } else {
        let mut s = String::with_capacity(cached.aid.len() * 2);
        for b in &cached.aid {
            let _ = write!(s, "{b:02X}");
        }
        s
    };

    let idstr = match cached.slot {
        KeyCrt::Sign => "OPENPGP.1",
        KeyCrt::Decrypt => "OPENPGP.2",
        KeyCrt::Auth => "OPENPGP.3",
    };

    let prefix = if use_data { "D" } else { "S" };
    let line = format!("{prefix} KEYINFO {keygrip} T {aid_hex} {idstr} - - - - -");
    write_line(writer, &line).await
}

pub(super) async fn lookup_or_scan_key<C: GpgCardBackend>(
    ctx: &ServerContext<C>,
    keygrip: Keygrip,
) -> Result<Option<(GpgCachedKey, bool)>, Error> {
    if let Some(cached) = ctx.key_cache.get(&keygrip) {
        trace!(keygrip = %keygrip, slot = ?cached.slot, "GPG key cache hit");
        return Ok(Some((cached, true)));
    }

    trace!(keygrip = %keygrip, "GPG key cache miss; scanning card");
    let keys = scan_keys(ctx).await?;
    Ok(keys
        .into_iter()
        .find(|(kg, _)| *kg == keygrip)
        .map(|(_, cached)| (cached, false)))
}

pub(super) async fn scan_keys<C: GpgCardBackend>(
    ctx: &ServerContext<C>,
) -> Result<Vec<(Keygrip, GpgCachedKey)>, Error> {
    trace!(slots = ?GPG_OPENPGP_SLOTS, "scanning OpenPGP card keys");
    let raw_keys = ctx.card.list_keys(&GPG_OPENPGP_SLOTS).await?;
    let mut entries = Vec::with_capacity(raw_keys.len());
    for info in raw_keys {
        match compute_keygrip(info.attrs, &info.public_key) {
            Ok(kg) => {
                trace!(keygrip = %kg, slot = ?info.slot, attrs = ?info.attrs, "discovered OpenPGP key");
                entries.push((
                    kg,
                    GpgCachedKey {
                        slot: info.slot,
                        attrs: info.attrs,
                        aid: info.aid,
                        serial: info.full_serial,
                    },
                ));
            }
            Err(err) => {
                warn!(slot = ?info.slot, "skipping OpenPGP slot with invalid keygrip: {err}");
            }
        }
    }

    trace!(count = entries.len(), "completed OpenPGP key scan");
    ctx.key_cache.replace(entries.clone());
    Ok(entries)
}
