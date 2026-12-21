use std::{
    fmt::Display,
    io::{BufRead, ErrorKind, Write},
    num::NonZeroUsize,
    process::{Command, Stdio},
};

use keyroost_openpgp::KeyCrt;
use keyroost_piv::Slot as PivSlot;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ZeroizingBufReader,
    assuan::{is_cancelled_err, percent_decode, percent_encode},
    card::Serial,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Applet {
    Piv,
    OpenPgp,
}

impl Applet {
    #[must_use]
    pub fn keyinfo_name(self) -> &'static str {
        match self {
            Self::Piv => "piv",
            Self::OpenPgp => "openpgp",
        }
    }

    #[must_use]
    pub fn format_serial(self, serial: Serial) -> String {
        match self {
            Self::Piv => serial.to_string(),
            Self::OpenPgp => format!("{serial:08X}"),
        }
    }
}

impl Display for Applet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Piv => f.write_str("PIV"),
            Self::OpenPgp => f.write_str("OpenPGP"),
        }
    }
}

/// Operation being authorized by a PIN prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PromptOperation {
    Sign,
    Decrypt,
}

impl Display for PromptOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sign => f.write_str("sign"),
            Self::Decrypt => f.write_str("decrypt"),
        }
    }
}

/// Smart-card key slot being unlocked by a PIN prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptSlot {
    Piv(PivSlot),
    OpenPgp(KeyCrt),
}

impl PromptSlot {
    #[must_use]
    pub const fn applet(self) -> Applet {
        match self {
            Self::Piv(_) => Applet::Piv,
            Self::OpenPgp(_) => Applet::OpenPgp,
        }
    }
}

impl Display for PromptSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Piv(slot) => write!(f, "slot {:02x}", slot.key_ref()),
            Self::OpenPgp(KeyCrt::Sign) => f.write_str("slot SIG"),
            Self::OpenPgp(KeyCrt::Decrypt) => f.write_str("slot DEC"),
            Self::OpenPgp(KeyCrt::Auth) => f.write_str("slot AUT"),
        }
    }
}

/// Classification of the SSH signing payload verified against session bindings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshSignKind {
    /// Standard RFC 4252 `publickey` `SSH_MSG_USERAUTH_REQUEST` for SSH login.
    Userauth,
    /// OpenSSH `publickey-hostbound-v00@openssh.com` `SSH_MSG_USERAUTH_REQUEST`,
    /// which binds the target server host key into the signed payload.
    HostboundUserauth,
    /// Non-userauth payload (e.g. `SSHSIG` for commit or file signing) or any
    /// payload that is not a well-formed `SSH_MSG_USERAUTH_REQUEST`.
    NonUserauth,
}

/// Forwarding metadata for a bound SSH agent connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshForwarding {
    /// Number of verified session bindings (hops) on this connection (always >= 1).
    pub hops: NonZeroUsize,
    /// True when the latest binding is itself forwarding (e.g. remote signing
    /// or a downstream client that did not bind its target host).
    pub last_hop_forwarding: bool,
}

/// Remote provenance for a PIN prompt.
///
/// Only agent-derived, server-verified metadata belongs here so untrusted
/// client text cannot be forwarded to `pinentry`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PromptOrigin {
    #[default]
    Unspecified,
    /// Cryptographically verified `session-bind@openssh.com` session provenance.
    SshSession {
        /// `<algorithm> <SHA256-fp>` of the most recently bound host key.
        host_key: String,
        /// Present when any binding in the connection chain is a forwarding binding.
        forwarding: Option<SshForwarding>,
        /// Faithful classification of the signing payload.
        sign_kind: SshSignKind,
    },
}

impl Display for PromptOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unspecified => Ok(()),
            Self::SshSession {
                host_key,
                forwarding: None,
                sign_kind: SshSignKind::Userauth | SshSignKind::HostboundUserauth,
            } => write!(f, "SSH login to {host_key}"),
            Self::SshSession {
                host_key,
                forwarding: None,
                sign_kind: SshSignKind::NonUserauth,
            } => write!(f, "SSH signing for {host_key}"),
            Self::SshSession {
                host_key,
                forwarding: Some(fwd),
                sign_kind,
            } => {
                let hops = fwd.hops.get();
                let hop_label = if hops == 1 { "hop" } else { "hops" };
                match (sign_kind, fwd.last_hop_forwarding) {
                    (SshSignKind::Userauth | SshSignKind::HostboundUserauth, false) => {
                        write!(f, "Forwarded SSH login ({hops} {hop_label}) to {host_key}")
                    }
                    (SshSignKind::Userauth | SshSignKind::HostboundUserauth, true) => {
                        write!(f, "Forwarded SSH login ({hops} {hop_label}) via {host_key}")
                    }
                    (SshSignKind::NonUserauth, _) => {
                        write!(f, "Forwarded signing ({hops} {hop_label}) from {host_key}")
                    }
                }
            }
        }
    }
}

/// Structured, agent-controlled context for PIN prompts.
///
/// Only typed card/operation metadata and verified provenance are carried here
/// so untrusted client text cannot be forwarded to `pinentry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptContext {
    pub operation: PromptOperation,
    pub slot: PromptSlot,
    pub origin: PromptOrigin,
}

impl PromptContext {
    #[must_use]
    pub const fn applet(&self) -> Applet {
        self.slot.applet()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinPromptOptions<'a> {
    pub allow_external_cache: bool,
    pub error: Option<&'a str>,
    pub context: PromptContext,
}

pub trait Pinentry {
    /// Prompt the user for a PIN for card `serial` using the slot and operation in `options.context`.
    ///
    /// # Errors
    ///
    /// Returns an error if spawning or communicating with `pinentry` fails.
    fn prompt_pin(
        &self,
        serial: Serial,
        options: PinPromptOptions<'_>,
    ) -> Result<Option<SecretBox<str>>, crate::Error>;
}

#[derive(Clone, Debug)]
pub struct PinRequest {
    pub serial: Serial,
    pub allow_cache: bool,
    pub context: PromptContext,
}

#[derive(Debug)]
pub enum PinVerifyResult {
    Accepted,
    Rejected(crate::Error),
}

pub trait PinProvider: Send + Sync {
    /// Obtain a PIN (from cache or by prompting) and verify it using `verify`.
    ///
    /// # Errors
    ///
    /// Returns an error if prompting fails, the PIN is rejected, or card verification fails.
    fn verify_pin(
        &self,
        request: PinRequest,
        verify: &mut dyn FnMut(&[u8]) -> Result<PinVerifyResult, crate::Error>,
    ) -> Result<bool, crate::Error>;

    fn clear_cache(&self) {}
}

pub struct DirectPinProvider<P> {
    pinentry: P,
}

impl<P> DirectPinProvider<P> {
    #[must_use]
    pub fn new(pinentry: P) -> Self {
        Self { pinentry }
    }

    #[cfg(test)]
    pub(crate) fn pinentry(&self) -> &P {
        &self.pinentry
    }
}

impl<P: Pinentry + Send + Sync> PinProvider for DirectPinProvider<P> {
    fn verify_pin(
        &self,
        request: PinRequest,
        verify: &mut dyn FnMut(&[u8]) -> Result<PinVerifyResult, crate::Error>,
    ) -> Result<bool, crate::Error> {
        let Some(pin) = self.pinentry.prompt_pin(
            request.serial,
            PinPromptOptions {
                allow_external_cache: false,
                error: None,
                context: request.context,
            },
        )?
        else {
            return Ok(false);
        };

        match verify(pin.expose_secret().as_bytes())? {
            PinVerifyResult::Accepted => Ok(true),
            PinVerifyResult::Rejected(err) => Err(err),
        }
    }
}

pub struct ExternalCachedPinProvider<P> {
    pinentry: P,
}

impl<P> ExternalCachedPinProvider<P> {
    #[must_use]
    pub fn new(pinentry: P) -> Self {
        Self { pinentry }
    }

    #[cfg(test)]
    pub(crate) fn pinentry(&self) -> &P {
        &self.pinentry
    }
}

impl<P: Pinentry + Send + Sync> PinProvider for ExternalCachedPinProvider<P> {
    fn verify_pin(
        &self,
        request: PinRequest,
        verify: &mut dyn FnMut(&[u8]) -> Result<PinVerifyResult, crate::Error>,
    ) -> Result<bool, crate::Error> {
        let use_external_cache = request.allow_cache;
        let applet = request.context.applet();
        let Some(fresh_pin) = self.pinentry.prompt_pin(
            request.serial,
            PinPromptOptions {
                allow_external_cache: use_external_cache,
                error: None,
                context: request.context.clone(),
            },
        )?
        else {
            return Ok(false);
        };

        match verify(fresh_pin.expose_secret().as_bytes())? {
            PinVerifyResult::Accepted => Ok(true),
            PinVerifyResult::Rejected(_) if use_external_cache => {
                tracing::debug!(
                    %applet,
                    serial = %request.serial,
                    "PIN from external-cache-enabled pinentry rejected by card, retrying once without external cache"
                );
                let Some(retry_pin) = self.pinentry.prompt_pin(
                    request.serial,
                    PinPromptOptions {
                        allow_external_cache: false,
                        error: Some("Incorrect PIN"),
                        context: request.context,
                    },
                )?
                else {
                    return Ok(false);
                };
                match verify(retry_pin.expose_secret().as_bytes())? {
                    PinVerifyResult::Accepted => Ok(true),
                    PinVerifyResult::Rejected(err) => Err(err),
                }
            }
            PinVerifyResult::Rejected(err) => Err(err),
        }
    }
}

#[derive(Clone, Default)]
pub struct SystemPinentry {
    binary: Option<String>,
}

impl SystemPinentry {
    #[must_use]
    pub fn new(binary: Option<String>) -> Self {
        Self { binary }
    }
}

impl Pinentry for SystemPinentry {
    fn prompt_pin(
        &self,
        serial: Serial,
        options: PinPromptOptions<'_>,
    ) -> Result<Option<SecretBox<str>>, crate::Error> {
        let binary = self.binary.as_deref().unwrap_or("pinentry");
        let mut child = match Command::new(binary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(crate::Error::Pinentry(format!(
                    "pinentry binary '{binary}' not found"
                )));
            }
            Err(err) => {
                return Err(crate::Error::Pinentry(format!(
                    "failed to spawn pinentry binary '{binary}': {err}"
                )));
            }
        };

        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.wait();
            return Err(crate::Error::Pinentry("pinentry stdin unavailable".into()));
        };
        let Some(stdout) = child.stdout.take() else {
            drop(stdin);
            let _ = child.wait();
            return Err(crate::Error::Pinentry("pinentry stdout unavailable".into()));
        };

        let mut reader = ZeroizingBufReader::new(stdout);
        let result = interact_assuan(&mut reader, &mut stdin, serial, &options);

        drop(stdin);
        drop(reader);
        let _ = child.wait();

        match result {
            Ok(pin) => Ok(pin),
            Err(other) => {
                tracing::warn!("pinentry failed: {other}");
                Ok(None)
            }
        }
    }
}

#[derive(Debug)]
enum AssuanError {
    Io(std::io::Error),
    Protocol(&'static str),
    Server(String),
}

impl Display for AssuanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error communicating with pinentry: {err}"),
            Self::Protocol(msg) => write!(f, "Assuan protocol error: {msg}"),
            Self::Server(msg) => write!(f, "pinentry returned error: {msg}"),
        }
    }
}

impl From<std::io::Error> for AssuanError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

enum AssuanResponse {
    Ok(Zeroizing<Vec<u8>>),
    Err { code: u32, message: String },
}

fn read_response(reader: &mut impl BufRead) -> Result<AssuanResponse, AssuanError> {
    let mut data = Zeroizing::new(Vec::new());
    let mut line = Zeroizing::new(String::new());

    loop {
        line.zeroize();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Err(AssuanError::Protocol("unexpected EOF from pinentry"));
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed == "S"
            || trimmed.starts_with("S ")
        {
            continue;
        }

        if let Some(payload) = trimmed.strip_prefix("D ") {
            percent_decode(payload, &mut data).map_err(AssuanError::Protocol)?;
        } else if trimmed == "OK" || trimmed.starts_with("OK ") {
            return Ok(AssuanResponse::Ok(data));
        } else if let Some(rest) = trimmed.strip_prefix("ERR ") {
            let code = rest
                .split_whitespace()
                .next()
                .and_then(|token| token.parse::<u32>().ok())
                .unwrap_or(0);
            return Ok(AssuanResponse::Err {
                code,
                message: rest.to_owned(),
            });
        } else if trimmed == "ERR" {
            return Ok(AssuanResponse::Err {
                code: 0,
                message: String::new(),
            });
        } else {
            return Err(AssuanError::Protocol(
                "unexpected response line from pinentry",
            ));
        }
    }
}

fn send_command(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    command: &str,
) -> Result<AssuanResponse, AssuanError> {
    writeln!(writer, "{command}")?;
    writer.flush()?;
    read_response(reader)
}

fn expect_ok(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    command: &str,
) -> Result<(), AssuanError> {
    match send_command(reader, writer, command)? {
        AssuanResponse::Ok(_) => Ok(()),
        AssuanResponse::Err { message, .. } => Err(AssuanError::Server(message)),
    }
}

fn interact_assuan(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    serial: Serial,
    options: &PinPromptOptions<'_>,
) -> Result<Option<SecretBox<str>>, AssuanError> {
    match read_response(reader)? {
        AssuanResponse::Ok(_) => {}
        AssuanResponse::Err { message, .. } => return Err(AssuanError::Server(message)),
    }

    let result = (|| {
        let applet = options.context.applet();
        let formatted_serial = applet.format_serial(serial);
        let mut description = format!(
            "Please unlock {applet} card {formatted_serial} to {} ({})",
            options.context.operation, options.context.slot
        );
        if !matches!(options.context.origin, PromptOrigin::Unspecified) {
            use std::fmt::Write;
            let _ = write!(description, "\n{}", options.context.origin);
        }
        expect_ok(
            reader,
            writer,
            &format!("SETDESC {}", percent_encode(&description)),
        )?;
        expect_ok(reader, writer, "SETPROMPT PIN")?;

        if let Some(err_msg) = options.error {
            expect_ok(
                reader,
                writer,
                &format!("SETERROR {}", percent_encode(err_msg)),
            )?;
        }

        if options.allow_external_cache {
            if let AssuanResponse::Err { message, .. } =
                send_command(reader, writer, "OPTION allow-external-password-cache")?
            {
                tracing::debug!("pinentry rejected allow-external-password-cache: {message}");
            }
            let keyinfo = format!("smithd-{}-{formatted_serial}", applet.keyinfo_name());
            if let AssuanResponse::Err { message, .. } = send_command(
                reader,
                writer,
                &format!("SETKEYINFO {}", percent_encode(&keyinfo)),
            )? {
                tracing::debug!("pinentry rejected SETKEYINFO: {message}");
            }
        }

        loop {
            match send_command(reader, writer, "GETPIN")? {
                AssuanResponse::Ok(data) => {
                    if data.is_empty() {
                        expect_ok(
                            reader,
                            writer,
                            &format!("SETERROR {}", percent_encode("PIN cannot be empty")),
                        )?;
                        continue;
                    }
                    let pin_str = std::str::from_utf8(&data)
                        .map_err(|_| AssuanError::Protocol("pinentry returned non-UTF-8 PIN"))?;
                    return Ok(Some(SecretBox::from(Box::<str>::from(pin_str))));
                }
                AssuanResponse::Err { code, .. } if is_cancelled_err(code) => {
                    return Ok(None);
                }
                AssuanResponse::Err { message, .. } => {
                    return Err(AssuanError::Server(message));
                }
            }
        }
    })();

    if writeln!(writer, "BYE").is_ok() && writer.flush().is_ok() {
        let _ = read_response(reader);
    }

    result
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use secrecy::ExposeSecret;

    use super::{
        Applet, KeyCrt, PinPromptOptions, PivSlot, PromptContext, PromptOperation, PromptOrigin,
        PromptSlot, interact_assuan,
    };

    fn piv_sign_ctx() -> PromptContext {
        PromptContext {
            operation: PromptOperation::Sign,
            slot: PromptSlot::Piv(PivSlot::Authentication),
            origin: PromptOrigin::Unspecified,
        }
    }

    fn openpgp_sign_ctx() -> PromptContext {
        PromptContext {
            operation: PromptOperation::Sign,
            slot: PromptSlot::OpenPgp(KeyCrt::Sign),
            origin: PromptOrigin::Unspecified,
        }
    }

    fn run_assuan_with_options(
        server_responses: &str,
        serial: u128,
        options: &PinPromptOptions<'_>,
    ) -> (Result<Option<String>, String>, Vec<String>) {
        let mut reader = Cursor::new(server_responses.as_bytes());
        let mut writer = Vec::new();
        let res = interact_assuan(
            &mut reader,
            &mut writer,
            crate::card::Serial::new(serial).unwrap(),
            options,
        )
        .map(|opt| opt.map(|pin| pin.expose_secret().to_owned()))
        .map_err(|err| err.to_string());
        let commands = String::from_utf8(writer)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        (res, commands)
    }

    fn run_assuan(
        server_responses: &str,
        context: PromptContext,
        serial: u128,
        use_external_cache: bool,
        error: Option<&str>,
    ) -> (Result<Option<String>, String>, Vec<String>) {
        run_assuan_with_options(
            server_responses,
            serial,
            &PinPromptOptions {
                allow_external_cache: use_external_cache,
                error,
                context,
            },
        )
    }

    #[test]
    fn basic_prompt_without_external_cache() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "# comment line ignored\n",
            "S PASSWORD_FROM_CACHE\n",
            "D 12%253456\n",
            "OK\n", // GETPIN
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan(responses, piv_sign_ctx(), 87_654_321, false, None);
        assert_eq!(res, Ok(Some("12%3456".to_owned())));
        assert_eq!(
            commands,
            vec![
                "SETDESC Please unlock PIV card 87654321 to sign (slot 9a)",
                "SETPROMPT PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn external_cache_emits_option_and_keyinfo() {
        for (context, expected_desc, expected_keyinfo) in [
            (
                piv_sign_ctx(),
                "SETDESC Please unlock PIV card 87654321 to sign (slot 9a)",
                "SETKEYINFO smithd-piv-87654321",
            ),
            (
                openpgp_sign_ctx(),
                "SETDESC Please unlock OpenPGP card 05397FB1 to sign (slot SIG)",
                "SETKEYINFO smithd-openpgp-05397FB1",
            ),
        ] {
            let responses = concat!(
                "OK Pleased to meet you\n",
                "OK\n", // SETDESC
                "OK\n", // SETPROMPT
                "OK\n", // OPTION allow-external-password-cache
                "OK\n", // SETKEYINFO
                "D 123456\n",
                "OK\n", // GETPIN
                "OK closing connection\n",
            );

            let (res, commands) = run_assuan(responses, context, 87_654_321, true, None);
            assert_eq!(res, Ok(Some("123456".to_owned())));
            assert_eq!(
                commands,
                vec![
                    expected_desc,
                    "SETPROMPT PIN",
                    "OPTION allow-external-password-cache",
                    expected_keyinfo,
                    "GETPIN",
                    "BYE",
                ]
            );
        }
    }

    #[test]
    fn seterror_emitted_when_error_provided() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "OK\n", // SETERROR
            "D 654321\n",
            "OK\n", // GETPIN
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan(
            responses,
            piv_sign_ctx(),
            87_654_321,
            false,
            Some("Incorrect PIN"),
        );
        assert_eq!(res, Ok(Some("654321".to_owned())));
        assert_eq!(
            commands,
            vec![
                "SETDESC Please unlock PIV card 87654321 to sign (slot 9a)",
                "SETPROMPT PIN",
                "SETERROR Incorrect PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn operation_cancelled_returns_none() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "ERR 83886179 Operation cancelled <Pinentry>\n",
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan(responses, openpgp_sign_ctx(), 42, false, None);
        assert_eq!(res, Ok(None));
        assert_eq!(
            commands,
            vec![
                "SETDESC Please unlock OpenPGP card 0000002A to sign (slot SIG)",
                "SETPROMPT PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn prompt_origin_summarizes_ssh_session_in_setdesc() {
        use std::num::NonZeroUsize;

        use super::{PromptOrigin, SshForwarding, SshSignKind};

        let fp = "ssh-ed25519 SHA256:abc123";
        for (origin, expected_line) in [
            (
                PromptOrigin::SshSession {
                    host_key: fp.to_owned(),
                    forwarding: None,
                    sign_kind: SshSignKind::Userauth,
                },
                "SSH login to ssh-ed25519 SHA256:abc123",
            ),
            (
                PromptOrigin::SshSession {
                    host_key: fp.to_owned(),
                    forwarding: None,
                    sign_kind: SshSignKind::HostboundUserauth,
                },
                "SSH login to ssh-ed25519 SHA256:abc123",
            ),
            (
                PromptOrigin::SshSession {
                    host_key: fp.to_owned(),
                    forwarding: Some(SshForwarding {
                        hops: NonZeroUsize::new(2).unwrap(),
                        last_hop_forwarding: false,
                    }),
                    sign_kind: SshSignKind::Userauth,
                },
                "Forwarded SSH login (2 hops) to ssh-ed25519 SHA256:abc123",
            ),
            (
                PromptOrigin::SshSession {
                    host_key: fp.to_owned(),
                    forwarding: Some(SshForwarding {
                        hops: NonZeroUsize::new(1).unwrap(),
                        last_hop_forwarding: true,
                    }),
                    sign_kind: SshSignKind::Userauth,
                },
                "Forwarded SSH login (1 hop) via ssh-ed25519 SHA256:abc123",
            ),
            (
                PromptOrigin::SshSession {
                    host_key: fp.to_owned(),
                    forwarding: Some(SshForwarding {
                        hops: NonZeroUsize::new(1).unwrap(),
                        last_hop_forwarding: true,
                    }),
                    sign_kind: SshSignKind::NonUserauth,
                },
                "Forwarded signing (1 hop) from ssh-ed25519 SHA256:abc123",
            ),
        ] {
            let responses = concat!(
                "OK Pleased to meet you\n",
                "OK\n", // SETDESC
                "OK\n", // SETPROMPT
                "D 123456\n",
                "OK\n", // GETPIN
                "OK closing connection\n",
            );
            let ctx = PromptContext {
                operation: PromptOperation::Sign,
                slot: PromptSlot::Piv(PivSlot::Authentication),
                origin,
            };
            let (res, commands) = run_assuan(responses, ctx, 87_654_321, false, None);
            assert_eq!(res, Ok(Some("123456".to_owned())));
            let expected_desc =
                format!("Please unlock PIV card 87654321 to sign (slot 9a)\n{expected_line}");
            assert_eq!(
                commands[0],
                format!("SETDESC {}", super::percent_encode(&expected_desc))
            );
        }
    }

    #[test]
    fn empty_pin_reprompts_with_seterror() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "OK\n", // first GETPIN (empty)
            "OK\n", // SETERROR PIN cannot be empty
            "D 123456\n",
            "OK\n", // second GETPIN
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan(responses, piv_sign_ctx(), 1, false, None);
        assert_eq!(res, Ok(Some("123456".to_owned())));
        assert_eq!(
            commands,
            vec![
                "SETDESC Please unlock PIV card 1 to sign (slot 9a)",
                "SETPROMPT PIN",
                "GETPIN",
                "SETERROR PIN cannot be empty",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn structured_prompt_context_formats_setdesc_for_piv_and_openpgp() {
        for (serial, context, expected_setdesc) in [
            (
                42,
                PromptContext {
                    operation: PromptOperation::Sign,
                    slot: PromptSlot::OpenPgp(KeyCrt::Sign),
                    origin: PromptOrigin::Unspecified,
                },
                "SETDESC Please unlock OpenPGP card 0000002A to sign (slot SIG)",
            ),
            (
                42,
                PromptContext {
                    operation: PromptOperation::Decrypt,
                    slot: PromptSlot::OpenPgp(KeyCrt::Decrypt),
                    origin: PromptOrigin::Unspecified,
                },
                "SETDESC Please unlock OpenPGP card 0000002A to decrypt (slot DEC)",
            ),
            (
                42,
                PromptContext {
                    operation: PromptOperation::Sign,
                    slot: PromptSlot::OpenPgp(KeyCrt::Auth),
                    origin: PromptOrigin::Unspecified,
                },
                "SETDESC Please unlock OpenPGP card 0000002A to sign (slot AUT)",
            ),
            (
                87_654_321,
                PromptContext {
                    operation: PromptOperation::Sign,
                    slot: PromptSlot::Piv(PivSlot::Signature),
                    origin: PromptOrigin::Unspecified,
                },
                "SETDESC Please unlock PIV card 87654321 to sign (slot 9c)",
            ),
            (
                87_654_321,
                PromptContext {
                    operation: PromptOperation::Decrypt,
                    slot: PromptSlot::Piv(PivSlot::retired(1).unwrap()),
                    origin: PromptOrigin::Unspecified,
                },
                "SETDESC Please unlock PIV card 87654321 to decrypt (slot 82)",
            ),
        ] {
            let responses = concat!(
                "OK Pleased to meet you\n",
                "OK\n", // SETDESC
                "OK\n", // SETPROMPT
                "D 123456\n",
                "OK\n", // GETPIN
                "OK closing connection\n",
            );

            let (res, commands) = run_assuan_with_options(
                responses,
                serial,
                &PinPromptOptions {
                    allow_external_cache: false,
                    error: None,
                    context,
                },
            );
            assert_eq!(res, Ok(Some("123456".to_owned())));
            assert_eq!(
                commands,
                vec![expected_setdesc, "SETPROMPT PIN", "GETPIN", "BYE"]
            );
            assert!(
                commands.iter().all(|c| !c.starts_with("OPTION ")),
                "must not forward client OPTION lines to pinentry: {commands:?}"
            );
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedPrompt {
        serial: crate::card::Serial,
        allow_external_cache: bool,
        error: Option<String>,
        context: PromptContext,
    }

    struct StubPinentry {
        responses: std::sync::Mutex<std::collections::VecDeque<Option<&'static str>>>,
        calls: std::sync::Mutex<Vec<RecordedPrompt>>,
    }

    impl StubPinentry {
        fn new(responses: impl IntoIterator<Item = Option<&'static str>>) -> Self {
            Self {
                responses: std::sync::Mutex::new(responses.into_iter().collect()),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<RecordedPrompt> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl super::Pinentry for StubPinentry {
        fn prompt_pin(
            &self,
            serial: crate::card::Serial,
            options: PinPromptOptions<'_>,
        ) -> Result<Option<super::SecretBox<str>>, crate::Error> {
            self.calls.lock().unwrap().push(RecordedPrompt {
                serial,
                allow_external_cache: options.allow_external_cache,
                error: options.error.map(ToOwned::to_owned),
                context: options.context,
            });
            let pin = self.responses.lock().unwrap().pop_front().flatten();
            Ok(pin.map(|value| super::SecretBox::from(Box::<str>::from(value))))
        }
    }

    #[test]
    fn direct_pin_provider_prompts_once_and_propagates_outcomes() {
        use super::{DirectPinProvider, PinProvider, PinRequest, PinVerifyResult};

        let provider =
            DirectPinProvider::new(StubPinentry::new([Some("123456"), Some("wrong"), None]));

        let ctx = piv_sign_ctx();
        let mut seen = Vec::new();
        let accepted = provider
            .verify_pin(
                PinRequest {
                    serial: crate::card::Serial::new(42).unwrap(),
                    allow_cache: true,
                    context: ctx.clone(),
                },
                &mut |pin| {
                    seen.push(pin.to_vec());
                    Ok(PinVerifyResult::Accepted)
                },
            )
            .unwrap();
        assert!(accepted);
        assert_eq!(seen, vec![b"123456".to_vec()]);
        assert_eq!(
            provider.pinentry().calls(),
            vec![RecordedPrompt {
                serial: crate::card::Serial::new(42).unwrap(),
                allow_external_cache: false,
                error: None,
                context: ctx,
            }]
        );

        // Rejected PIN propagates error without retrying.
        let err = provider
            .verify_pin(
                PinRequest {
                    serial: crate::card::Serial::new(99).unwrap(),
                    allow_cache: true,
                    context: openpgp_sign_ctx(),
                },
                &mut |_| {
                    Ok(PinVerifyResult::Rejected(crate::Error::Card(
                        "bad pin".into(),
                    )))
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("bad pin"));
        assert_eq!(provider.pinentry().calls().len(), 2);

        // Cancelled prompt returns Ok(false) without invoking verify.
        let mut verify_called = false;
        let cancelled = provider
            .verify_pin(
                PinRequest {
                    serial: crate::card::Serial::new(1).unwrap(),
                    allow_cache: false,
                    context: piv_sign_ctx(),
                },
                &mut |_| {
                    verify_called = true;
                    Ok(PinVerifyResult::Accepted)
                },
            )
            .unwrap();
        assert!(!cancelled);
        assert!(!verify_called);
    }

    #[test]
    fn external_cached_pin_provider_retries_once_on_rejected_when_cache_allowed() {
        use super::{ExternalCachedPinProvider, PinProvider, PinRequest, PinVerifyResult};

        let provider =
            ExternalCachedPinProvider::new(StubPinentry::new([Some("stale"), Some("123456")]));

        let mut verified = Vec::new();
        let ctx = PromptContext {
            operation: PromptOperation::Decrypt,
            slot: PromptSlot::Piv(PivSlot::retired(1).unwrap()),
            origin: PromptOrigin::Unspecified,
        };
        let ok = provider
            .verify_pin(
                PinRequest {
                    serial: crate::card::Serial::new(7).unwrap(),
                    allow_cache: true,
                    context: ctx.clone(),
                },
                &mut |pin| {
                    verified.push(pin.to_vec());
                    if pin == b"123456" {
                        Ok(PinVerifyResult::Accepted)
                    } else {
                        Ok(PinVerifyResult::Rejected(crate::Error::Card(
                            "wrong".into(),
                        )))
                    }
                },
            )
            .unwrap();

        assert!(ok);
        assert_eq!(verified, vec![b"stale".to_vec(), b"123456".to_vec()]);
        assert_eq!(
            provider.pinentry().calls(),
            vec![
                RecordedPrompt {
                    serial: crate::card::Serial::new(7).unwrap(),
                    allow_external_cache: true,
                    error: None,
                    context: ctx.clone(),
                },
                RecordedPrompt {
                    serial: crate::card::Serial::new(7).unwrap(),
                    allow_external_cache: false,
                    error: Some("Incorrect PIN".to_owned()),
                    context: ctx,
                },
            ]
        );
    }

    #[test]
    fn external_cached_pin_provider_handles_retry_cancel_and_no_cache_cases() {
        use super::{ExternalCachedPinProvider, PinProvider, PinRequest, PinVerifyResult};

        // Cancelled retry returns Ok(false).
        let cancel_retry = ExternalCachedPinProvider::new(StubPinentry::new([Some("stale"), None]));
        let res = cancel_retry
            .verify_pin(
                PinRequest {
                    serial: crate::card::Serial::new(11).unwrap(),
                    allow_cache: true,
                    context: openpgp_sign_ctx(),
                },
                &mut |_| {
                    Ok(PinVerifyResult::Rejected(crate::Error::Card(
                        "wrong".into(),
                    )))
                },
            )
            .unwrap();
        assert!(!res);
        assert_eq!(cancel_retry.pinentry().calls().len(), 2);

        // Fatal error does not retry.
        let fatal =
            ExternalCachedPinProvider::new(StubPinentry::new([Some("123456"), Some("999999")]));
        let err = fatal
            .verify_pin(
                PinRequest {
                    serial: crate::card::Serial::new(11).unwrap(),
                    allow_cache: true,
                    context: openpgp_sign_ctx(),
                },
                &mut |_| Err(crate::Error::Card("blocked".into())),
            )
            .unwrap_err();
        assert!(err.to_string().contains("blocked"));
        assert_eq!(fatal.pinentry().calls().len(), 1);

        // allow_cache=false disables external cache and never retries.
        let provider =
            ExternalCachedPinProvider::new(StubPinentry::new([Some("wrong"), Some("123456")]));
        let err = provider
            .verify_pin(
                PinRequest {
                    serial: crate::card::Serial::new(11).unwrap(),
                    allow_cache: false,
                    context: piv_sign_ctx(),
                },
                &mut |_| {
                    Ok(PinVerifyResult::Rejected(crate::Error::Card(
                        "wrong".into(),
                    )))
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("wrong"));
        assert_eq!(provider.pinentry().calls().len(), 1);
        assert!(!provider.pinentry().calls()[0].allow_external_cache);
    }

    #[test]
    fn format_serial_uses_decimal_for_piv_and_8_digit_hex_for_openpgp() {
        assert_eq!(
            Applet::Piv.format_serial(crate::card::Serial::new(126_059_362).unwrap()),
            "126059362"
        );
        assert_eq!(
            Applet::OpenPgp.format_serial(crate::card::Serial::new(0x0783_8362).unwrap()),
            "07838362"
        );
        assert_eq!(
            Applet::OpenPgp.format_serial(crate::card::Serial::new(0xDEAD_BEEF).unwrap()),
            "DEADBEEF"
        );
        assert_eq!(
            Applet::OpenPgp.format_serial(crate::card::Serial::new(42).unwrap()),
            "0000002A"
        );
    }
}
