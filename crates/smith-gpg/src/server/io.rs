use std::fmt::Write as _;

use keyroost_transport::TransportError;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::trace;
use zeroize::{Zeroize, Zeroizing};

use smith_core::{
    Error,
    assuan::{
        GPG_ERR_BAD_PIN, GPG_ERR_INV_DATA, GPG_ERR_SOURCE_GPGAGENT, MAX_LINE_LEN, gpg_err_make,
        hex_value, percent_decode_bytes,
    },
};

/// Maximum encoded bytes per `D ` line (`"D "` + payload + `"\n"` <= `MAX_LINE_LEN`).
const MAX_DATA_LINE_PAYLOAD: usize = MAX_LINE_LEN - 4;

/// Maximum total decoded bytes accepted during a single Assuan `INQUIRE` exchange.
pub(super) const MAX_INQUIRE_BYTES: usize = 64 * 1024;

pub(super) enum LineRead {
    Eof,
    TooLong,
    Line(Vec<u8>),
}

pub(super) enum InquireOutcome {
    Eof,
    Canceled,
    Data(Vec<u8>),
    Error(u32, &'static str),
}

pub(super) async fn inquire_data<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    keyword: &str,
) -> Result<InquireOutcome, std::io::Error> {
    trace!(keyword = %keyword, "sending Assuan INQUIRE");
    write_line(writer, &format!("INQUIRE {keyword}")).await?;

    let mut collected = Vec::new();
    loop {
        let raw_line = match read_assuan_line(reader).await? {
            LineRead::Eof => {
                trace!(keyword = %keyword, "Assuan INQUIRE reached EOF");
                return Ok(InquireOutcome::Eof);
            }
            LineRead::TooLong => {
                return Ok(InquireOutcome::Error(GPG_ERR_INV_DATA, "Line too long"));
            }
            LineRead::Line(bytes) => bytes,
        };

        if raw_line.is_empty() || raw_line.starts_with(b"#") {
            continue;
        }

        if raw_line.eq_ignore_ascii_case(b"END") {
            trace!(
                keyword = %keyword,
                total_bytes = collected.len(),
                "Assuan INQUIRE completed"
            );
            return Ok(InquireOutcome::Data(collected));
        }

        if raw_line.eq_ignore_ascii_case(b"CAN") {
            trace!(keyword = %keyword, "Assuan INQUIRE cancelled by client");
            return Ok(InquireOutcome::Canceled);
        }

        if let Some(payload) = raw_line
            .strip_prefix(b"D ")
            .or_else(|| raw_line.strip_prefix(b"d "))
        {
            if let Err(msg) = percent_decode_bytes(payload, &mut collected) {
                return Ok(InquireOutcome::Error(GPG_ERR_INV_DATA, msg));
            }
            if collected.len() > MAX_INQUIRE_BYTES {
                return Ok(InquireOutcome::Error(
                    GPG_ERR_INV_DATA,
                    "INQUIRE data too large",
                ));
            }
        } else {
            return Ok(InquireOutcome::Error(
                GPG_ERR_INV_DATA,
                "Unexpected line during INQUIRE",
            ));
        }
    }
}

pub(super) async fn read_assuan_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<LineRead, std::io::Error> {
    let mut buf = Vec::new();
    let max_read = (MAX_LINE_LEN + 1) as u64;
    let n = reader.take(max_read).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(LineRead::Eof);
    }

    let ended_with_lf = buf.last() == Some(&b'\n');
    if buf.len() > MAX_LINE_LEN || (buf.len() == MAX_LINE_LEN && !ended_with_lf) {
        if !ended_with_lf {
            drain_until_lf(reader).await?;
        }
        return Ok(LineRead::TooLong);
    }

    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }

    Ok(LineRead::Line(buf))
}

async fn drain_until_lf<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<(), std::io::Error> {
    let mut discard = Vec::new();
    loop {
        discard.clear();
        let n = reader.take(1024).read_until(b'\n', &mut discard).await?;
        if n == 0 || discard.last() == Some(&b'\n') {
            return Ok(());
        }
    }
}

pub(crate) fn split_command(line: &str) -> (&str, &str) {
    match line.find([' ', '\t']) {
        Some(idx) => (&line[..idx], line[idx..].trim_start_matches([' ', '\t'])),
        None => (line, ""),
    }
}

pub(super) fn decode_hex(s: &str) -> Result<Vec<u8>, ()> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_value(pair[0]).ok_or(())?;
        let lo = hex_value(pair[1]).ok_or(())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub(crate) async fn write_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    line: &str,
) -> Result<(), std::io::Error> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

pub(crate) async fn send_err<W: AsyncWrite + Unpin>(
    writer: &mut W,
    code: u32,
    description: &str,
) -> Result<(), std::io::Error> {
    let full_code = gpg_err_make(GPG_ERR_SOURCE_GPGAGENT, code);
    trace!(code, full_code, description = %description, "sending GPG Assuan ERR");
    let prefix = format!("ERR {full_code} ");
    let max_desc = MAX_LINE_LEN.saturating_sub(prefix.len() + 1);
    let mut clean = String::with_capacity(description.len().min(max_desc));
    for ch in description.chars() {
        let mapped = if ch == '\r' || ch == '\n' { ' ' } else { ch };
        if clean.len() + mapped.len_utf8() > max_desc {
            break;
        }
        clean.push(mapped);
    }
    write_line(writer, &format!("{prefix}{clean}")).await
}

pub(crate) async fn send_data_bytes<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Result<(), std::io::Error> {
    let mut line = Zeroizing::new(String::with_capacity(MAX_DATA_LINE_PAYLOAD + 3));
    line.push_str("D ");

    for &b in data {
        let needs_escape = b == b'%' || !(0x20..0x7F).contains(&b);
        let needed = if needs_escape { 3 } else { 1 };
        if (line.len() - 2) + needed > MAX_DATA_LINE_PAYLOAD {
            line.push('\n');
            writer.write_all(line.as_bytes()).await?;
            line.zeroize();
            line.push_str("D ");
        }

        if needs_escape {
            let _ = write!(&mut *line, "%{b:02X}");
        } else {
            line.push(char::from(b));
        }
    }

    if line.len() > 2 {
        line.push('\n');
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await?;
    }

    Ok(())
}

pub(crate) fn map_card_error(err: &Error) -> (u32, String) {
    if let Error::Transport(
        TransportError::OpenPgpPinRejected { .. }
        | TransportError::PivPinRejected { .. }
        | TransportError::PivBadPinLength
        | TransportError::PivSecurityNotSatisfied
        | TransportError::Apdu {
            sw1: 0x69,
            sw2: 0x82 | 0x83,
            ..
        },
    ) = err
    {
        return (GPG_ERR_BAD_PIN, err.to_string());
    }
    (GPG_ERR_INV_DATA, err.to_string())
}
