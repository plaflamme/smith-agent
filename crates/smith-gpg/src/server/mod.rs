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
    card::OpenPgpCard,
    idle::ActivityListener,
    pinentry::{PinProvider, PinentryEnv, PromptContext},
};

use crate::{
    backend::{GpgCardBackend, GpgKeyCache},
    keygrip::Keygrip,
    scd,
};

use io::{LineRead, read_assuan_line};
pub(crate) use io::{map_card_error, send_data_bytes, send_err, split_command, write_line};

#[derive(Clone)]
pub struct GpgAgent {
    openpgp: OpenPgpCard,
    pin_provider: Arc<dyn PinProvider>,
    key_cache: GpgKeyCache,
    socket_name: Option<String>,
    version: String,
}

impl GpgAgent {
    #[must_use]
    pub fn new(
        openpgp: OpenPgpCard,
        pin_provider: Arc<dyn PinProvider>,
        socket_name: Option<String>,
        version: String,
    ) -> Self {
        Self {
            openpgp,
            pin_provider,
            key_cache: GpgKeyCache::new(),
            socket_name,
            version,
        }
    }

    pub async fn disconnect(&self) {
        self.openpgp.disconnect().await;
    }

    pub fn clear_key_cache(&self) {
        self.key_cache.clear();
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
                conn_agent.openpgp,
                conn_agent.pin_provider,
                conn_agent.key_cache,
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

pub const GPG_OPENPGP_SLOTS: [KeyCrt; 3] = [KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth];

/// Default reported `gpg-agent` version for `GETINFO version` (`GnuPG` parses `major.minor.micro`).
pub const DEFAULT_AGENT_VERSION: &str = "2.4.9";

// RFC 8017 §9.2 DER-encoded DigestInfo prefixes (without the digest bytes).
const SHA1_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];
const RMD160_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24, 0x03, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14,
];
const SHA224_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05,
    0x00, 0x04, 0x1c,
];
const SHA256_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const SHA384_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const SHA512_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]

pub(super) enum GpgHashAlgo {
    Sha1,
    Rmd160,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl GpgHashAlgo {
    pub(super) fn from_id(id: u32) -> Option<Self> {
        match id {
            2 => Some(Self::Sha1),
            3 => Some(Self::Rmd160),
            8 => Some(Self::Sha256),
            9 => Some(Self::Sha384),
            10 => Some(Self::Sha512),
            11 => Some(Self::Sha224),
            _ => None,
        }
    }

    pub(super) fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sha1" => Some(Self::Sha1),
            "rmd160" | "ripemd160" => Some(Self::Rmd160),
            "sha224" => Some(Self::Sha224),
            "sha256" => Some(Self::Sha256),
            "sha384" => Some(Self::Sha384),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub(super) const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Rmd160 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub(super) const fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha1 => SHA1_DIGEST_INFO_PREFIX,
            Self::Rmd160 => RMD160_DIGEST_INFO_PREFIX,
            Self::Sha224 => SHA224_DIGEST_INFO_PREFIX,
            Self::Sha256 => SHA256_DIGEST_INFO_PREFIX,
            Self::Sha384 => SHA384_DIGEST_INFO_PREFIX,
            Self::Sha512 => SHA512_DIGEST_INFO_PREFIX,
        }
    }
}

#[derive(Default)]
pub(super) struct ConnectionState {
    pub(super) selected_key: Option<Keygrip>,
    pub(super) hash: Option<(GpgHashAlgo, Vec<u8>)>,
    pub(super) key_desc: Option<String>,
    pub(super) pinentry_env: PinentryEnv,
}

impl ConnectionState {
    fn reset(&mut self) {
        self.selected_key = None;
        self.hash = None;
        self.key_desc = None;
    }

    pub(super) fn prompt_context(&self) -> PromptContext {
        let env = &self.pinentry_env;
        let has_env = env.ttyname.is_some()
            || env.ttytype.is_some()
            || env.display.is_some()
            || env.xauthority.is_some()
            || env.lc_ctype.is_some()
            || env.lc_messages.is_some();
        PromptContext {
            description: self.key_desc.clone(),
            env: has_env.then(|| env.clone()),
        }
    }
}

pub(crate) struct ServerContext<C> {
    pub(crate) card: C,
    pub(crate) pin_provider: Arc<dyn PinProvider>,
    pub(crate) key_cache: GpgKeyCache,
    pub(crate) socket_name: Option<String>,
    pub(crate) version: String,
}

pub(crate) async fn serve_connection<S, C>(
    stream: S,
    card: C,
    pin_provider: Arc<dyn PinProvider>,
    key_cache: GpgKeyCache,
    socket_name: Option<String>,
    version: String,
) -> Result<(), std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: GpgCardBackend,
{
    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let ctx = ServerContext {
        card,
        pin_provider,
        key_cache,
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

async fn handle_command<R, W, C>(
    cmd: &str,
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
            session::handle_option(args, state, writer).await?;
        }
        "GETINFO" => {
            session::handle_getinfo(args, ctx, writer).await?;
        }
        "SETKEYDESC" => {
            session::handle_setkeydesc(args, state, writer).await?;
        }
        "CLEAR_PASSPHRASE" | "RELOADAGENT" => {
            debug!(command = %cmd, "clearing GPG agent caches and disconnecting card");
            ctx.card.disconnect().await;
            ctx.pin_provider.clear_cache();
            ctx.key_cache.clear();
            write_line(writer, "OK").await?;
        }
        "HAVEKEY" => {
            keys::handle_havekey(args, ctx, writer).await?;
        }
        "KEYINFO" => {
            keys::handle_keyinfo(args, ctx, writer).await?;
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
