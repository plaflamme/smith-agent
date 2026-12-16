mod decrypt;
mod io;
mod keys;
mod session;
mod sign;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use keyroost_openpgp::KeyCrt;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::{debug, trace, warn};

use smith_core::{
    BoxFuture, ProtocolAgent,
    assuan::{GPG_ERR_INV_DATA, GPG_ERR_UNKNOWN_COMMAND},
    idle::ActivityListener,
    pinentry::PinProvider,
};

use crate::{backend::GpgBackend, keygrip::Keygrip, scd};

pub(crate) use crate::backend::GpgHashAlgo;
use io::{LineRead, read_assuan_line};
pub(crate) use io::{map_card_error, send_data_bytes, send_err, split_command, write_line};

/// Default reported `gpg-agent` version for `GETINFO version` (`GnuPG` parses `major.minor.micro`).
pub const DEFAULT_AGENT_VERSION: &str = "2.4.9";

/// `OpenPGP` key slots probed when scanning a card for GPG-manageable keys.
pub const GPG_OPENPGP_SLOTS: [KeyCrt; 3] = [KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth];

#[derive(Clone)]
pub struct GpgAgent {
    backends: Vec<Arc<dyn GpgBackend>>,
    pin_provider: Arc<dyn PinProvider>,
    socket_name: Option<String>,
    version: String,
}

impl GpgAgent {
    #[must_use]
    pub fn new(
        backends: Vec<Arc<dyn GpgBackend>>,
        pin_provider: Arc<dyn PinProvider>,
        socket_name: Option<String>,
        version: String,
    ) -> Self {
        Self {
            backends,
            pin_provider,
            socket_name,
            version,
        }
    }

    pub async fn disconnect(&self) {
        for backend in &self.backends {
            backend.disconnect().await;
        }
    }

    pub fn clear_key_cache(&self) {
        for backend in &self.backends {
            backend.clear_cache();
        }
    }
}

impl ProtocolAgent for GpgAgent {
    fn serve(&self, listener: ActivityListener) -> BoxFuture<'static, Result<(), std::io::Error>> {
        let agent = self.clone();
        Box::pin(serve(listener, agent))
    }

    fn reset_on_idle(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.disconnect().await;
            self.clear_key_cache();
        })
    }
}

async fn serve(listener: ActivityListener, agent: GpgAgent) -> Result<(), std::io::Error> {
    loop {
        let (stream, _addr) = listener.accept().await?;
        let conn_agent = agent.clone();
        tokio::spawn(async move {
            if let Err(err) = serve_connection(
                stream,
                conn_agent.backends,
                conn_agent.pin_provider,
                conn_agent.socket_name,
                conn_agent.version,
            )
            .await
            {
                match err.kind() {
                    std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof => {
                        debug!("GPG client disconnected: {err}");
                    }
                    _ => {
                        warn!("GPG connection error: {err}");
                    }
                }
            }
        });
    }
}

#[derive(Default)]
pub(super) struct ConnectionState {
    pub(super) selected_key: Option<Keygrip>,
    pub(super) hash: Option<(GpgHashAlgo, Vec<u8>)>,
}

impl ConnectionState {
    fn reset(&mut self) {
        self.selected_key = None;
        self.hash = None;
    }
}

pub(crate) struct ServerContext {
    pub(crate) backends: Vec<Arc<dyn GpgBackend>>,
    pub(crate) pin_provider: Arc<dyn PinProvider>,
    pub(crate) socket_name: Option<String>,
    pub(crate) version: String,
}

pub(crate) async fn serve_connection<S>(
    stream: S,
    backends: Vec<Arc<dyn GpgBackend>>,
    pin_provider: Arc<dyn PinProvider>,
    socket_name: Option<String>,
    version: String,
) -> Result<(), std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let ctx = ServerContext {
        backends,
        pin_provider,
        socket_name,
        version,
    };
    let mut state = ConnectionState::default();

    write_line(&mut writer, "OK Pleased to meet you").await?;
    trace!("GPG Assuan connection opened");

    loop {
        let raw_line = match read_assuan_line(&mut reader).await? {
            LineRead::Eof => {
                trace!("GPG Assuan client reached EOF");
                break;
            }
            LineRead::TooLong => {
                send_err(&mut writer, GPG_ERR_INV_DATA, "Line too long").await?;
                continue;
            }
            LineRead::Line(bytes) => bytes,
        };

        let Ok(line) = std::str::from_utf8(&raw_line) else {
            send_err(&mut writer, GPG_ERR_INV_DATA, "Invalid UTF-8 in command").await?;
            continue;
        };

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let (cmd_raw, args) = split_command(trimmed);
        let cmd = cmd_raw.to_ascii_uppercase();
        trace!(command = %cmd, "received GPG Assuan command");

        let keep_open =
            handle_command(&cmd, args, &ctx, &mut state, &mut reader, &mut writer).await?;
        if !keep_open {
            break;
        }
    }

    Ok(())
}

async fn handle_command<R, W>(
    cmd: &str,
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
    match cmd {
        "NOP" => {
            write_line(writer, "OK").await?;
        }
        "RESET" => {
            trace!("resetting GPG Assuan connection state");
            state.reset();
            write_line(writer, "OK").await?;
        }
        "BYE" => {
            trace!("closing GPG Assuan connection on BYE");
            write_line(writer, "OK closing connection").await?;
            return Ok(false);
        }
        "OPTION" => {
            session::handle_option(args, writer).await?;
        }
        "GETINFO" => {
            session::handle_getinfo(args, ctx, writer).await?;
        }
        "SETKEYDESC" => {
            session::handle_setkeydesc(writer).await?;
        }
        "CLEAR_PASSPHRASE" | "RELOADAGENT" => {
            debug!(command = %cmd, "clearing GPG agent caches and disconnecting cards");
            for backend in &ctx.backends {
                backend.disconnect().await;
                backend.clear_cache();
            }
            ctx.pin_provider.clear_cache();
            write_line(writer, "OK").await?;
        }
        "HAVEKEY" => {
            keys::handle_havekey(args, ctx, writer).await?;
        }
        "KEYINFO" => {
            keys::handle_keyinfo(args, ctx, writer).await?;
        }
        "READKEY" => {
            keys::handle_readkey(args, ctx, writer).await?;
        }
        "SIGKEY" | "SETKEY" => {
            session::handle_setkey(args, state, writer).await?;
        }
        "SETHASH" => {
            session::handle_sethash(args, state, writer).await?;
        }
        "PKSIGN" => {
            return sign::handle_pksign(args, ctx, state, reader, writer).await;
        }
        "PKDECRYPT" => {
            return decrypt::handle_pkdecrypt(ctx, state, reader, writer).await;
        }
        "SCD" => {
            scd::handle_scd(args, ctx, writer).await?;
        }
        "LEARN" => {
            keys::handle_learn(args, ctx, writer).await?;
        }
        _ => {
            trace!(command = %cmd, "unknown GPG Assuan command");
            send_err(writer, GPG_ERR_UNKNOWN_COMMAND, "Unknown command").await?;
        }
    }
    Ok(true)
}
