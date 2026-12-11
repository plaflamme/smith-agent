use std::str::FromStr;

use tokio::io::AsyncWrite;
use tracing::trace;

use smith_core::assuan::{GPG_ERR_INV_DATA, GPG_ERR_NO_DATA, GPG_ERR_NOT_IMPLEMENTED};

use super::{
    ConnectionState, GpgHashAlgo, ServerContext,
    io::{decode_hex, send_data_bytes, send_err, write_line},
};
use crate::keygrip::Keygrip;

pub(super) async fn handle_option<W: AsyncWrite + Unpin>(
    args: &str,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    let args = args.trim();
    if args.is_empty() {
        send_err(writer, GPG_ERR_INV_DATA, "Missing option name").await?;
        return Ok(());
    }

    let name = args
        .split_once('=')
        .or_else(|| args.split_once(char::is_whitespace))
        .map_or(args, |(n, _)| n.trim());

    trace!(option = %name, "ignoring GPG Assuan OPTION");
    write_line(writer, "OK").await
}

pub(super) async fn handle_getinfo<W: AsyncWrite + Unpin, C>(
    args: &str,
    ctx: &ServerContext<C>,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    let mut parts = args.split_whitespace();
    let Some(subcmd) = parts.next() else {
        send_err(writer, GPG_ERR_INV_DATA, "Missing GETINFO subcommand").await?;
        return Ok(());
    };

    trace!(subcmd = %subcmd, "handling GETINFO");
    match subcmd.to_ascii_lowercase().as_str() {
        "version" => {
            send_data_bytes(writer, ctx.version.as_bytes()).await?;
            write_line(writer, "OK").await
        }
        "pid" => {
            let pid = std::process::id().to_string();
            send_data_bytes(writer, pid.as_bytes()).await?;
            write_line(writer, "OK").await
        }
        "socket_name" => {
            if let Some(socket_name) = &ctx.socket_name {
                send_data_bytes(writer, socket_name.as_bytes()).await?;
                write_line(writer, "OK").await
            } else {
                send_err(writer, GPG_ERR_NO_DATA, "No socket name").await
            }
        }
        "cmd_has_option" => {
            let cmd = parts.next().map(str::to_ascii_uppercase);
            let opt = parts.next().map(str::to_ascii_lowercase);
            let supported = matches!(
                (cmd.as_deref(), opt.as_deref()),
                (Some("KEYINFO"), Some("list" | "data"))
                    | (Some("HAVEKEY"), Some("list"))
                    | (Some("PKSIGN"), Some("hash"))
            );
            if supported {
                write_line(writer, "OK").await
            } else {
                send_err(writer, GPG_ERR_NOT_IMPLEMENTED, "Option not supported").await
            }
        }
        _ => send_err(writer, GPG_ERR_INV_DATA, "Unknown GETINFO subcommand").await,
    }
}

pub(super) async fn handle_setkeydesc<W: AsyncWrite + Unpin>(
    writer: &mut W,
) -> Result<(), std::io::Error> {
    trace!("ignoring GPG Assuan SETKEYDESC");
    write_line(writer, "OK").await
}

pub(super) async fn handle_setkey<W: AsyncWrite + Unpin>(
    args: &str,
    state: &mut ConnectionState,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    let Some(token) = args.split_whitespace().next() else {
        return send_err(writer, GPG_ERR_INV_DATA, "Missing keygrip").await;
    };
    let Ok(kg) = Keygrip::from_str(token) else {
        return send_err(writer, GPG_ERR_INV_DATA, "Invalid keygrip").await;
    };
    state.selected_key = Some(kg);
    trace!(keygrip = %kg, "selected GPG key");
    write_line(writer, "OK").await
}

pub(super) async fn handle_sethash<W: AsyncWrite + Unpin>(
    args: &str,
    state: &mut ConnectionState,
    writer: &mut W,
) -> Result<(), std::io::Error> {
    let mut parts = args.split_whitespace();
    let Some(algo_tok) = parts.next() else {
        return send_err(writer, GPG_ERR_INV_DATA, "Missing hash algorithm").await;
    };
    let Some(hex_tok) = parts.next() else {
        return send_err(writer, GPG_ERR_INV_DATA, "Missing hash digest").await;
    };

    let algo = if let Some(name) = algo_tok.strip_prefix("--hash=") {
        GpgHashAlgo::from_name(name)
    } else if let Ok(id) = algo_tok.parse::<u32>() {
        GpgHashAlgo::from_id(id)
    } else {
        None
    };

    let Some(algo) = algo else {
        return send_err(writer, GPG_ERR_INV_DATA, "Unsupported hash algorithm").await;
    };

    let Ok(digest) = decode_hex(hex_tok) else {
        return send_err(writer, GPG_ERR_INV_DATA, "Invalid hex digest").await;
    };

    if digest.len() != algo.digest_len() {
        return send_err(writer, GPG_ERR_INV_DATA, "Digest length mismatch").await;
    }

    state.hash = Some((algo, digest));
    trace!(
        algo = ?algo,
        digest_len = state.hash.as_ref().map_or(0, |(_, d)| d.len()),
        "set GPG hash digest"
    );
    write_line(writer, "OK").await
}
