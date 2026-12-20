//! Versioned CBOR IPC protocol and bounded zeroizing framing between
//! `age-plugin-smith-agent` and `smithd`.
//!
//! Canonical wire schema (`ipc-v1.cddl`):
//!
//! ```cddl
#![doc = include_str!("../protocol/ipc-v1.cddl")]
//! ```

use std::{convert::Infallible, fmt, io};

use age_core::{
    format::{FILE_KEY_BYTES, FileKey},
    secrecy::ExposeSecret,
};
use minicbor::{Decode, Decoder, Encode, Encoder};
use zeroize::Zeroizing;

use crate::{
    error::{IpcError, TagError},
    stub::STUB_V1_LEN,
    tag::{TaggedRecipient, mlkem768p256, p256},
};

/// IPC protocol version 1.
pub const PROTOCOL_VERSION_V1: u16 = 1;

/// Minimum IPC protocol version supported by this crate.
pub const MIN_PROTOCOL_VERSION: u16 = PROTOCOL_VERSION_V1;

/// Maximum IPC protocol version supported by this crate.
pub const MAX_PROTOCOL_VERSION: u16 = PROTOCOL_VERSION_V1;

/// Maximum allowed CBOR frame payload length (64 KiB).
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// Byte length of the big-endian `u32` frame length prefix.
pub const FRAME_HEADER_LEN: usize = 4;

/// Client handshake message (frozen across protocol versions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Hello {
    /// Highest protocol version supported by the client (`>= 1`).
    #[n(0)]
    pub version: u16,
}

/// Server handshake response (frozen across protocol versions).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum HelloResponse {
    /// Handshake succeeded; both peers speak `version` for subsequent frames.
    #[n(0)]
    #[cbor(map)]
    Ok {
        /// Negotiated protocol version (`>= 1`).
        #[n(0)]
        version: u16,
    },
    /// Handshake failed; server closes the connection after sending this frame.
    #[n(1)]
    #[cbor(map)]
    Err {
        /// Minimum protocol version supported by the server.
        #[n(0)]
        min_version: u16,
        /// Maximum protocol version supported by the server.
        #[n(1)]
        max_version: u16,
        /// Human-readable error message.
        #[n(2)]
        message: String,
    },
}

/// IPC v1 request sent from `age-plugin-smith-agent` to `smithd`.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Request {
    /// Stream matching PIV slot entries across connected smart cards.
    #[n(0)]
    #[cbor(map)]
    ListSlots {
        /// Optional non-zero `u32` card serial filter (omit to scan all cards).
        #[n(0)]
        serial: Option<u32>,
        /// Optional non-empty list of PIV slot bytes to inspect (omit to scan all slots).
        #[n(1)]
        slots: Option<Vec<u8>>,
    },
    /// Resolve an identity stub to its verified recipient public key (`recipient-v1` `-e -i`).
    #[n(1)]
    #[cbor(map)]
    ResolveIdentity {
        /// 38-byte binary identity stub.
        #[cbor(n(0), with = "minicbor::bytes")]
        stub: [u8; STUB_V1_LEN],
    },
    /// Unwrap a tagged recipient stanza using a PIV-backed identity stub (`identity-v1`).
    #[n(2)]
    #[cbor(map)]
    Unwrap {
        /// 38-byte binary identity stub.
        #[cbor(n(0), with = "minicbor::bytes")]
        stub: [u8; STUB_V1_LEN],
        /// Age stanza tag (e.g. `"p256tagv2"` or `"mlkem768p256tagv2"`).
        #[n(1)]
        stanza_tag: String,
        /// Age stanza arguments.
        #[n(2)]
        args: Vec<String>,
        /// Raw age stanza body bytes.
        #[cbor(n(3), with = "minicbor::bytes")]
        body: Vec<u8>,
    },
}

/// Compressed 33-byte SEC-1 P-256 recipient payload for [`ResolvedRecipient::P256`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct P256Recipient {
    /// Compressed 33-byte SEC-1 P-256 point.
    #[cbor(n(0), with = "minicbor::bytes")]
    pub compressed_point: [u8; 33],
}

/// 1249-byte hybrid recipient payload for [`ResolvedRecipient::MlKem768P256`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MlKem768P256Recipient {
    /// 1249-byte `ek_pq (1184B) || uncompressed_p256 (65B)` encoding.
    #[cbor(n(0), with = "minicbor::bytes")]
    pub public_key: Vec<u8>,
}

/// Verified recipient public key returned by [`Request::ResolveIdentity`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedRecipient {
    /// C2SP `p256tagv2` compressed 33-byte SEC-1 P-256 public key.
    P256(P256Recipient),
    /// C2SP `mlkem768p256tagv2` 1249-byte hybrid public key (`ek_pq || uncompressed_p256`).
    MlKem768P256(MlKem768P256Recipient),
    /// Forward-compatibility fallback for a recipient variant unknown to this version.
    Unknown(u8),
}

impl<C> Encode<C> for ResolvedRecipient {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::P256(inner) => {
                e.array(2)?.u8(0)?.encode_with(inner, ctx)?;
            }
            Self::MlKem768P256(inner) => {
                e.array(2)?.u8(1)?.encode_with(inner, ctx)?;
            }
            Self::Unknown(tag) => {
                e.array(2)?.u8(*tag)?.map(0)?;
            }
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for ResolvedRecipient {
    fn decode(d: &mut Decoder<'b>, ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        if d.array()? != Some(2) {
            return Err(minicbor::decode::Error::message(
                "expected 2-element array for ResolvedRecipient",
            ));
        }
        match d.u8()? {
            0 => Ok(Self::P256(d.decode_with(ctx)?)),
            1 => Ok(Self::MlKem768P256(d.decode_with(ctx)?)),
            other => {
                d.skip()?;
                Ok(Self::Unknown(other))
            }
        }
    }
}

impl From<&TaggedRecipient> for ResolvedRecipient {
    fn from(recipient: &TaggedRecipient) -> Self {
        match recipient {
            TaggedRecipient::P256(r) => {
                let mut compressed_point = [0u8; 33];
                compressed_point.copy_from_slice(r.compressed_bytes());
                Self::P256(P256Recipient { compressed_point })
            }
            TaggedRecipient::MlKem768P256(r) => Self::MlKem768P256(MlKem768P256Recipient {
                public_key: r.to_bytes(),
            }),
        }
    }
}

impl TryFrom<&ResolvedRecipient> for TaggedRecipient {
    type Error = TagError;

    fn try_from(resolved: &ResolvedRecipient) -> Result<Self, Self::Error> {
        match resolved {
            ResolvedRecipient::P256(P256Recipient { compressed_point }) => {
                p256::Recipient::from_compressed_bytes(compressed_point).map(Self::P256)
            }
            ResolvedRecipient::MlKem768P256(MlKem768P256Recipient { public_key }) => {
                mlkem768p256::Recipient::from_bytes(public_key).map(Self::MlKem768P256)
            }
            ResolvedRecipient::Unknown(tag) => Err(TagError::InvalidRecipient(format!(
                "unsupported resolved recipient variant {tag}"
            ))),
        }
    }
}

/// Zeroizing CBOR wrapper around an age [`FileKey`].
///
/// Decodes zero-copy directly from the borrowed CBOR slice into [`FileKey`]
/// without allocating an intermediate unzeroized buffer, and redacts its
/// [`Debug`] output so key material is never logged.
pub struct IpcFileKey(pub FileKey);

impl fmt::Debug for IpcFileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IpcFileKey([REDACTED])")
    }
}

impl<C> Encode<C> for IpcFileKey {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.bytes(self.0.expose_secret())?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for IpcFileKey {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let bytes = d.bytes()?;
        if bytes.len() != FILE_KEY_BYTES {
            return Err(minicbor::decode::Error::message(
                "expected 16-byte age FileKey",
            ));
        }
        let file_key = FileKey::init_with_mut(|fk| {
            fk.copy_from_slice(bytes);
        });
        Ok(Self(file_key))
    }
}

/// Structured error codes returned in [`ServerFrame::Error`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// Incompatible IPC protocol version.
    UnsupportedVersion,
    /// Malformed or unexpected IPC request.
    InvalidRequest,
    /// Invalid or unsupported identity stub.
    InvalidStub,
    /// Malformed tagged recipient stanza.
    InvalidStanza,
    /// Invalid or unsupported PIV slot certificate.
    InvalidCertificate,
    /// Missing, stale, or malformed C2SP `piv-data` / sealing key object.
    InvalidPivData,
    /// Slot certificate public key does not match the identity stub binding.
    IdentityMismatch,
    /// Stanza 4-byte tag did not match the candidate identity.
    TagMismatch,
    /// Smart card or PIV slot was not found.
    NotFound,
    /// User cancelled the PIN prompt.
    UserCancelled,
    /// Cryptographic / HPKE failure.
    Crypto,
    /// Underlying smart-card / PC/SC error.
    Card,
    /// Unexpected internal daemon error.
    Internal,
    /// Forward-compatibility fallback for an error code unknown to this version.
    Unknown(u8),
}

impl ErrorCode {
    /// Numeric wire representation of this error code.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::UnsupportedVersion => 0,
            Self::InvalidRequest => 1,
            Self::InvalidStub => 2,
            Self::InvalidStanza => 3,
            Self::InvalidCertificate => 4,
            Self::InvalidPivData => 5,
            Self::IdentityMismatch => 6,
            Self::TagMismatch => 7,
            Self::NotFound => 8,
            Self::UserCancelled => 9,
            Self::Crypto => 10,
            Self::Card => 11,
            Self::Internal => 12,
            Self::Unknown(code) => code,
        }
    }

    /// Construct an [`ErrorCode`] from its numeric wire representation.
    #[must_use]
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0 => Self::UnsupportedVersion,
            1 => Self::InvalidRequest,
            2 => Self::InvalidStub,
            3 => Self::InvalidStanza,
            4 => Self::InvalidCertificate,
            5 => Self::InvalidPivData,
            6 => Self::IdentityMismatch,
            7 => Self::TagMismatch,
            8 => Self::NotFound,
            9 => Self::UserCancelled,
            10 => Self::Crypto,
            11 => Self::Card,
            12 => Self::Internal,
            other => Self::Unknown(other),
        }
    }
}

impl<C> Encode<C> for ErrorCode {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.u8(self.as_u8())?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for ErrorCode {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        Ok(Self::from_u8(d.u8()?))
    }
}

/// Structured PIV slot entry streamed in [`StreamItem::Slot`] for
/// [`Request::ListSlots`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SlotEntry {
    /// Non-zero `u32` PIV card serial number.
    #[n(0)]
    pub serial: u32,
    /// PIV slot byte (`0x82..=0x95` for retired slots, or standard slots such as
    /// `0x9a`/`0x9c`/`0x9d`/`0x9e`).
    #[n(1)]
    pub slot: u8,
    /// Verified recipient public key for this slot.
    #[n(2)]
    pub recipient: ResolvedRecipient,
    /// Optional X.509 certificate subject string.
    #[n(3)]
    pub subject: Option<String>,
    /// Optional X.509 certificate common name (used when `subject` is absent).
    #[n(4)]
    pub common_name: Option<String>,
    /// Optional slot PIN policy label (e.g. `"Never"`, `"Once"`, `"Always"`).
    #[n(5)]
    pub pin_policy: Option<String>,
    /// Optional slot touch policy label (e.g. `"Never"`, `"Always"`, `"Cached"`).
    #[n(6)]
    pub touch_policy: Option<String>,
    /// Optional warning message (e.g. missing or unusable hybrid `piv-data`).
    #[n(7)]
    pub warning: Option<String>,
}

/// Progress or touch notification payload for [`StreamItem::Status`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct StatusItem {
    /// Human-readable status message.
    #[n(0)]
    pub message: String,
}

/// Structured error payload for [`ServerFrame::Error`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ErrorPayload {
    /// Machine-readable error code.
    #[n(0)]
    pub code: ErrorCode,
    /// Human-readable error message.
    #[n(1)]
    pub message: String,
}

/// Non-terminal item streamed inside [`ServerFrame::Stream`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamItem {
    /// Progress or touch notification (may be emitted during any request).
    Status(StatusItem),
    /// Structured PIV slot entry streamed for [`Request::ListSlots`].
    Slot(SlotEntry),
    /// Forward-compatibility fallback for a non-terminal item unknown to this version
    /// (clients may safely ignore it and continue reading).
    Unknown(u8),
}

impl<C> Encode<C> for StreamItem {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Status(inner) => {
                e.array(2)?.u8(0)?.encode_with(inner, ctx)?;
            }
            Self::Slot(inner) => {
                e.array(2)?.u8(1)?.encode_with(inner, ctx)?;
            }
            Self::Unknown(tag) => {
                e.array(2)?.u8(*tag)?.map(0)?;
            }
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for StreamItem {
    fn decode(d: &mut Decoder<'b>, ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        if d.array()? != Some(2) {
            return Err(minicbor::decode::Error::message(
                "expected 2-element array for StreamItem",
            ));
        }
        match d.u8()? {
            0 => Ok(Self::Status(d.decode_with(ctx)?)),
            1 => Ok(Self::Slot(d.decode_with(ctx)?)),
            other => {
                d.skip()?;
                Ok(Self::Unknown(other))
            }
        }
    }
}

/// Terminal success payload carried inside [`ServerFrame::Ok`].
#[derive(Debug, Encode, Decode)]
pub enum Reply {
    /// End-of-stream marker for streaming requests ([`Request::ListSlots`]).
    #[n(0)]
    #[cbor(map)]
    Done {},
    /// Verified recipient public key for [`Request::ResolveIdentity`].
    #[n(1)]
    #[cbor(map)]
    ResolvedIdentity {
        /// Resolved recipient public key.
        #[n(0)]
        recipient: ResolvedRecipient,
    },
    /// Unwrapped 16-byte age file key for [`Request::Unwrap`].
    #[n(2)]
    #[cbor(map)]
    Unwrapped {
        /// Zeroizing wrapper around the 16-byte [`FileKey`].
        #[n(0)]
        file_key: IpcFileKey,
    },
}

/// IPC v1 frame sent from `smithd` to `age-plugin-smith-agent`.
///
/// Each [`Request`] produces zero or more [`ServerFrame::Stream`] frames
/// followed by one terminal [`ServerFrame::Ok`] or [`ServerFrame::Error`] frame.
#[derive(Debug)]
pub enum ServerFrame {
    /// Terminal success reply.
    Ok(Reply),
    /// Terminal structured error.
    Error(ErrorPayload),
    /// Non-terminal streamed item (status/callback or slot entry).
    Stream(StreamItem),
}

impl<C> Encode<C> for ServerFrame {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Ok(reply) => {
                e.array(2)?.u8(0)?.encode_with(reply, ctx)?;
            }
            Self::Error(err) => {
                e.array(2)?.u8(1)?.encode_with(err, ctx)?;
            }
            Self::Stream(item) => {
                e.array(2)?.u8(2)?.encode_with(item, ctx)?;
            }
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for ServerFrame {
    fn decode(d: &mut Decoder<'b>, ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        if d.array()? != Some(2) {
            return Err(minicbor::decode::Error::message(
                "expected 2-element array for ServerFrame",
            ));
        }
        match d.u8()? {
            0 => Ok(Self::Ok(d.decode_with(ctx)?)),
            1 => Ok(Self::Error(d.decode_with(ctx)?)),
            2 => Ok(Self::Stream(d.decode_with(ctx)?)),
            tag => Err(minicbor::decode::Error::unknown_variant(i64::from(tag))),
        }
    }
}

struct ZeroizingWriter(Zeroizing<Vec<u8>>);

impl minicbor::encode::Write for ZeroizingWriter {
    type Error = Infallible;

    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        self.0.extend_from_slice(buf);
        Ok(())
    }
}

/// Validate that a frame payload length is within `1..=MAX_FRAME_LEN`.
///
/// # Errors
///
/// Returns [`IpcError::EmptyFrame`] if `len == 0`, or [`IpcError::FrameTooLarge`]
/// if `len > MAX_FRAME_LEN`.
pub const fn validate_frame_len(len: usize) -> Result<(), IpcError> {
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    Ok(())
}

/// Encode a CBOR payload into a [`Zeroizing`] buffer, enforcing `1..=MAX_FRAME_LEN`.
///
/// # Errors
///
/// Returns [`IpcError::Encode`] on CBOR encoding failure or [`IpcError::FrameTooLarge`]
/// / [`IpcError::EmptyFrame`] if the encoded payload violates frame bounds.
pub fn encode_payload<T: Encode<()>>(msg: &T) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let mut writer = ZeroizingWriter(Zeroizing::new(Vec::with_capacity(256)));
    minicbor::encode(msg, &mut writer).map_err(|err| IpcError::Encode(err.to_string()))?;
    validate_frame_len(writer.0.len())?;
    Ok(writer.0)
}

/// Encode a length-prefixed CBOR frame (`[u32 BE len][CBOR payload]`) into a
/// [`Zeroizing`] buffer.
///
/// # Errors
///
/// Returns [`IpcError::Encode`] on CBOR encoding failure or [`IpcError::FrameTooLarge`]
/// / [`IpcError::EmptyFrame`] if the encoded payload violates frame bounds.
pub fn encode_frame<T: Encode<()>>(msg: &T) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let mut writer = ZeroizingWriter(Zeroizing::new(Vec::with_capacity(256)));
    writer.0.extend_from_slice(&[0u8; FRAME_HEADER_LEN]);
    minicbor::encode(msg, &mut writer).map_err(|err| IpcError::Encode(err.to_string()))?;

    let payload_len = writer.0.len() - FRAME_HEADER_LEN;
    validate_frame_len(payload_len)?;

    let len_u32 = u32::try_from(payload_len).map_err(|_| IpcError::FrameTooLarge {
        len: payload_len,
        max: MAX_FRAME_LEN,
    })?;
    writer.0[..FRAME_HEADER_LEN].copy_from_slice(&len_u32.to_be_bytes());
    Ok(writer.0)
}

/// Decode a single CBOR item from a bounded frame payload slice, rejecting empty
/// frames, oversized payloads, and trailing bytes.
///
/// # Errors
///
/// Returns [`IpcError::EmptyFrame`], [`IpcError::FrameTooLarge`], [`IpcError::Decode`],
/// or [`IpcError::TrailingBytes`].
pub fn decode_payload<T: for<'b> Decode<'b, ()>>(payload: &[u8]) -> Result<T, IpcError> {
    validate_frame_len(payload.len())?;
    let mut decoder = Decoder::new(payload);
    let value = decoder
        .decode()
        .map_err(|err| IpcError::Decode(err.to_string()))?;
    let remaining = payload.len().saturating_sub(decoder.position());
    if remaining != 0 {
        return Err(IpcError::TrailingBytes(remaining));
    }
    Ok(value)
}

/// Write a length-prefixed CBOR frame synchronously and flush `writer`.
///
/// # Errors
///
/// Returns [`IpcError`] on encoding, frame-bound, or I/O errors.
pub fn write_frame_sync<W: io::Write, T: Encode<()>>(
    writer: &mut W,
    msg: &T,
) -> Result<(), IpcError> {
    let frame = encode_frame(msg)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Read a length-prefixed CBOR frame synchronously into a [`Zeroizing`] buffer.
///
/// Returns `Ok(None)` on a clean EOF before any header byte is read, and
/// `Err(IpcError::UnexpectedEof)` if EOF occurs mid-header or mid-payload.
///
/// # Errors
///
/// Returns [`IpcError`] on frame-bound, CBOR decode, trailing-byte, or I/O errors.
pub fn read_frame_sync<R: io::Read, T: for<'b> Decode<'b, ()>>(
    reader: &mut R,
) -> Result<Option<T>, IpcError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut read = 0;
    while read < FRAME_HEADER_LEN {
        match reader.read(&mut header[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err(IpcError::UnexpectedEof),
            Ok(n) => read += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(IpcError::Io(err)),
        }
    }

    let len = u32::from_be_bytes(header) as usize;
    validate_frame_len(len)?;

    let mut payload = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut payload)?;
    decode_payload(&payload).map(Some)
}

/// Write a length-prefixed CBOR frame asynchronously using runtime-agnostic
/// [`futures_io::AsyncWrite`] and flush `writer`.
///
/// # Errors
///
/// Returns [`IpcError`] on encoding, frame-bound, or I/O errors.
#[cfg(feature = "async")]
pub async fn write_frame_async<W, T>(writer: &mut W, msg: &T) -> Result<(), IpcError>
where
    W: futures_io::AsyncWrite + Unpin,
    T: Encode<()>,
{
    use futures_util::AsyncWriteExt as _;

    let frame = encode_frame(msg)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a length-prefixed CBOR frame asynchronously into a [`Zeroizing`] buffer
/// using runtime-agnostic [`futures_io::AsyncRead`].
///
/// Returns `Ok(None)` on a clean EOF before any header byte is read, and
/// `Err(IpcError::UnexpectedEof)` if EOF occurs mid-header or mid-payload.
///
/// # Errors
///
/// Returns [`IpcError`] on frame-bound, CBOR decode, trailing-byte, or I/O errors.
#[cfg(feature = "async")]
pub async fn read_frame_async<R, T>(reader: &mut R) -> Result<Option<T>, IpcError>
where
    R: futures_io::AsyncRead + Unpin,
    T: for<'b> Decode<'b, ()>,
{
    use futures_util::AsyncReadExt as _;

    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut read = 0;
    while read < FRAME_HEADER_LEN {
        match reader.read(&mut header[read..]).await {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err(IpcError::UnexpectedEof),
            Ok(n) => read += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(IpcError::Io(err)),
        }
    }

    let len = u32::from_be_bytes(header) as usize;
    validate_frame_len(len)?;

    let mut payload = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut payload).await?;
    decode_payload(&payload).map(Some)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use ::p256::SecretKey;
    use hpke::{Serializable, kem::Kem as _};

    use super::*;

    const IPC_V1_CDDL: &str = include_str!("../protocol/ipc-v1.cddl");

    fn validate_cddl_rule(rule_name: &str, payload: &[u8]) {
        // cddl validates CBOR against the first rule in the schema, so prepend
        // a top-level alias pointing at the target rule under test.
        let schema = format!("_root = {rule_name}\n{IPC_V1_CDDL}");
        cddl::validate_cbor_from_slice(&schema, payload, None).unwrap_or_else(|err| {
            panic!("CDDL validation failed for rule '{rule_name}': {err}");
        });
    }

    fn sample_file_key() -> FileKey {
        FileKey::init_with_mut(|fk| {
            fk.copy_from_slice(&[
                0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA,
                0xDC, 0xFE,
            ]);
        })
    }

    #[test]
    fn hello_round_trip_and_cddl_conformance() {
        let hello = Hello {
            version: PROTOCOL_VERSION_V1,
        };
        let encoded = encode_payload(&hello).unwrap();
        validate_cddl_rule("hello", &encoded);
        assert_eq!(decode_payload::<Hello>(&encoded).unwrap(), hello);

        let ok = HelloResponse::Ok {
            version: PROTOCOL_VERSION_V1,
        };
        let ok_bytes = encode_payload(&ok).unwrap();
        validate_cddl_rule("hello-response", &ok_bytes);
        assert_eq!(decode_payload::<HelloResponse>(&ok_bytes).unwrap(), ok);

        let err = HelloResponse::Err {
            min_version: 1,
            max_version: 2,
            message: "unsupported version".into(),
        };
        let err_bytes = encode_payload(&err).unwrap();
        validate_cddl_rule("hello-response", &err_bytes);
        assert_eq!(decode_payload::<HelloResponse>(&err_bytes).unwrap(), err);
    }

    #[test]
    fn all_requests_round_trip_and_match_cddl() {
        let requests = vec![
            Request::ListSlots {
                serial: None,
                slots: None,
            },
            Request::ListSlots {
                serial: Some(12_345_678),
                slots: Some(vec![0x82]),
            },
            Request::ListSlots {
                serial: None,
                slots: Some((0x82..=0x95).collect()),
            },
            Request::ResolveIdentity {
                stub: [0x42; STUB_V1_LEN],
            },
            Request::Unwrap {
                stub: [0x24; STUB_V1_LEN],
                stanza_tag: "p256tagv2".into(),
                args: vec!["AAAA".into(), "BBBB".into()],
                body: vec![0x55; 32],
            },
        ];

        for req in requests {
            let payload = encode_payload(&req).unwrap();
            validate_cddl_rule("request", &payload);
            let decoded: Request = decode_payload(&payload).unwrap();
            assert_eq!(decoded, req);
        }
    }

    #[test]
    fn all_responses_round_trip_and_match_cddl() {
        let sk = SecretKey::from_bytes(&[0x11u8; 32].into()).unwrap();
        let p256_recip = TaggedRecipient::from_p256_public_key(sk.public_key());
        let p256_resolved = ResolvedRecipient::from(&p256_recip);
        assert_eq!(
            TaggedRecipient::try_from(&p256_resolved).unwrap(),
            p256_recip
        );

        let (_pq_sk, pq_pk) = hpke::kem::MlKem768P256::derive_keypair(&[0x22u8; 32]);
        let pq_recip =
            TaggedRecipient::from_plugin_bytes("tagpq", pq_pk.to_bytes().as_slice()).unwrap();
        let pq_resolved = ResolvedRecipient::from(&pq_recip);
        assert_eq!(TaggedRecipient::try_from(&pq_resolved).unwrap(), pq_recip);

        let slot_entry = SlotEntry {
            serial: 87_654_321,
            slot: 0x82,
            recipient: p256_resolved.clone(),
            subject: Some("CN=test-82".into()),
            common_name: Some("test-82".into()),
            pin_policy: Some("Once".into()),
            touch_policy: Some("Never".into()),
            warning: None,
        };
        let slot_frame = ServerFrame::Stream(StreamItem::Slot(slot_entry.clone()));
        let payload = encode_payload(&slot_frame).unwrap();
        validate_cddl_rule("server-frame", &payload);
        assert!(matches!(
            decode_payload::<ServerFrame>(&payload).unwrap(),
            ServerFrame::Stream(StreamItem::Slot(entry)) if entry == slot_entry
        ));

        let done_frame = ServerFrame::Ok(Reply::Done {});
        let payload = encode_payload(&done_frame).unwrap();
        validate_cddl_rule("server-frame", &payload);
        assert!(matches!(
            decode_payload::<ServerFrame>(&payload).unwrap(),
            ServerFrame::Ok(Reply::Done {})
        ));

        for resolved in [p256_resolved, pq_resolved] {
            let frame = ServerFrame::Ok(Reply::ResolvedIdentity {
                recipient: resolved.clone(),
            });
            let payload = encode_payload(&frame).unwrap();
            validate_cddl_rule("server-frame", &payload);
            assert!(matches!(
                decode_payload::<ServerFrame>(&payload).unwrap(),
                ServerFrame::Ok(Reply::ResolvedIdentity { recipient }) if recipient == resolved
            ));
        }

        let fk = sample_file_key();
        let unwrap_frame = ServerFrame::Ok(Reply::Unwrapped {
            file_key: IpcFileKey(sample_file_key()),
        });
        let payload = encode_payload(&unwrap_frame).unwrap();
        validate_cddl_rule("server-frame", &payload);
        let decoded = decode_payload::<ServerFrame>(&payload).unwrap();
        match decoded {
            ServerFrame::Ok(Reply::Unwrapped { file_key }) => {
                assert_eq!(file_key.0.expose_secret(), fk.expose_secret());
                assert_eq!(format!("{file_key:?}"), "IpcFileKey([REDACTED])");
            }
            other => panic!("expected Ok(Unwrapped), got {other:?}"),
        }

        let status_frame = ServerFrame::Stream(StreamItem::Status(StatusItem {
            message: "Touch your security key...".into(),
        }));
        let payload = encode_payload(&status_frame).unwrap();
        validate_cddl_rule("server-frame", &payload);
        assert!(matches!(
            decode_payload::<ServerFrame>(&payload).unwrap(),
            ServerFrame::Stream(StreamItem::Status(StatusItem { message }))
                if message == "Touch your security key..."
        ));
    }

    #[test]
    fn all_error_codes_round_trip_and_match_cddl() {
        let all_codes = [
            ErrorCode::UnsupportedVersion,
            ErrorCode::InvalidRequest,
            ErrorCode::InvalidStub,
            ErrorCode::InvalidStanza,
            ErrorCode::InvalidCertificate,
            ErrorCode::InvalidPivData,
            ErrorCode::IdentityMismatch,
            ErrorCode::TagMismatch,
            ErrorCode::NotFound,
            ErrorCode::UserCancelled,
            ErrorCode::Crypto,
            ErrorCode::Card,
            ErrorCode::Internal,
        ];
        for code in all_codes {
            let err_frame = ServerFrame::Error(ErrorPayload {
                code,
                message: format!("error {code:?}"),
            });
            let payload = encode_payload(&err_frame).unwrap();
            validate_cddl_rule("server-frame", &payload);
            assert!(matches!(
                decode_payload::<ServerFrame>(&payload).unwrap(),
                ServerFrame::Error(ErrorPayload { code: c, .. }) if c == code
            ));
        }
    }

    #[test]
    fn frame_bounds_trailing_bytes_and_legacy_text_rejection() {
        // Empty frame rejected
        let mut empty_stream = Cursor::new(0u32.to_be_bytes().to_vec());
        assert!(matches!(
            read_frame_sync::<_, Request>(&mut empty_stream),
            Err(IpcError::EmptyFrame)
        ));

        // Oversized frame rejected before allocating
        let too_big = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
        let mut oversized_stream = Cursor::new(too_big.to_vec());
        assert!(matches!(
            read_frame_sync::<_, Request>(&mut oversized_stream),
            Err(IpcError::FrameTooLarge { len, max }) if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
        ));

        // Legacy text header ("list\n") is rejected as oversized frame length (0x6c697374)
        let mut legacy_stream = Cursor::new(b"list\n".to_vec());
        assert!(matches!(
            read_frame_sync::<_, Hello>(&mut legacy_stream),
            Err(IpcError::FrameTooLarge { .. })
        ));

        // Trailing bytes after valid CBOR item rejected
        let mut payload = encode_payload(&Hello { version: 1 }).unwrap().to_vec();
        payload.push(0x00);
        assert!(matches!(
            decode_payload::<Hello>(&payload),
            Err(IpcError::TrailingBytes(1))
        ));

        // Clean EOF returns Ok(None); truncated header returns UnexpectedEof
        let mut eof_stream = Cursor::new(Vec::new());
        assert!(
            read_frame_sync::<_, Request>(&mut eof_stream)
                .unwrap()
                .is_none()
        );

        let mut short_header = Cursor::new(vec![0x00, 0x01]);
        assert!(matches!(
            read_frame_sync::<_, Request>(&mut short_header),
            Err(IpcError::UnexpectedEof)
        ));
    }

    #[test]
    fn ipc_file_key_rejects_invalid_lengths() {
        for bad_len in [0usize, 15, 17, 32] {
            let mut buf = Vec::new();
            minicbor::encode(
                minicbor::bytes::ByteVec::from(vec![0xAA; bad_len]),
                &mut buf,
            )
            .unwrap();
            assert!(matches!(
                decode_payload::<IpcFileKey>(&buf),
                Err(IpcError::Decode(_))
            ));
        }
    }

    #[test]
    fn negotiate_version_and_sync_handshake() {
        use crate::{
            client::handshake as client_handshake,
            server::{handshake_sync as server_handshake, negotiate_version},
        };

        assert_eq!(
            negotiate_version(1),
            HelloResponse::Ok {
                version: PROTOCOL_VERSION_V1
            }
        );
        // Future client proposing v2 negotiates down to v1 on a v1 server.
        assert_eq!(
            negotiate_version(2),
            HelloResponse::Ok {
                version: PROTOCOL_VERSION_V1
            }
        );
        // Version 0 is rejected.
        assert!(matches!(
            negotiate_version(0),
            HelloResponse::Err {
                min_version: 1,
                max_version: 1,
                ..
            }
        ));

        // Full sync handshake over an in-memory UnixStream pair.
        let (mut client, mut server) = std::os::unix::net::UnixStream::pair().unwrap();
        let server_thread = std::thread::spawn(move || server_handshake(&mut server));
        let client_ver = client_handshake(&mut client).unwrap();
        let server_ver = server_thread.join().unwrap().unwrap();
        assert_eq!(client_ver, PROTOCOL_VERSION_V1);
        assert_eq!(server_ver, PROTOCOL_VERSION_V1);

        // Incompatible server response surfaces UnsupportedVersion on client.
        let (mut client, mut server) = std::os::unix::net::UnixStream::pair().unwrap();
        let server_thread = std::thread::spawn(move || {
            let _hello: Hello = read_frame_sync(&mut server).unwrap().unwrap();
            write_frame_sync(
                &mut server,
                &HelloResponse::Err {
                    min_version: 2,
                    max_version: 3,
                    message: "upgrade plugin".into(),
                },
            )
            .unwrap();
        });
        let err = client_handshake(&mut client).unwrap_err();
        server_thread.join().unwrap();
        assert!(matches!(
            err,
            IpcError::UnsupportedVersion {
                client_version: 1,
                min_version: 2,
                max_version: 3,
                ..
            }
        ));
    }

    #[test]
    fn cddl_rejects_non_conforming_payloads() {
        // Empty `slots` array violates `[+ 0..255]` in `list-slots-request`.
        let empty_slots_req = Request::ListSlots {
            serial: None,
            slots: Some(Vec::new()),
        };
        let payload = encode_payload(&empty_slots_req).unwrap();
        let schema = format!("_root = request\n{IPC_V1_CDDL}");
        assert!(cddl::validate_cbor_from_slice(&schema, &payload, None).is_err());

        // Wrong-length hybrid public key violates `bstr .size 1249` in `resolved-recipient`.
        let bad_recip_frame = ServerFrame::Ok(Reply::ResolvedIdentity {
            recipient: ResolvedRecipient::MlKem768P256(MlKem768P256Recipient {
                public_key: vec![0xAA; 16],
            }),
        });
        let payload = encode_payload(&bad_recip_frame).unwrap();
        let schema = format!("_root = server-frame\n{IPC_V1_CDDL}");
        assert!(cddl::validate_cbor_from_slice(&schema, &payload, None).is_err());
    }

    #[test]
    fn forward_compatible_unknown_variants_decode_and_match_cddl() {
        // Unknown ErrorCode (e.g. 99) decodes to ErrorCode::Unknown(99) and preserves message.
        let future_err = ServerFrame::Error(ErrorPayload {
            code: ErrorCode::Unknown(99),
            message: "future daemon error".into(),
        });
        let payload = encode_payload(&future_err).unwrap();
        validate_cddl_rule("server-frame", &payload);
        assert!(matches!(
            decode_payload::<ServerFrame>(&payload).unwrap(),
            ServerFrame::Error(ErrorPayload {
                code: ErrorCode::Unknown(99),
                message,
            }) if message == "future daemon error"
        ));

        // Unknown StreamItem (e.g. tag 7 with arbitrary map payload) skips its payload
        // cleanly and decodes to StreamItem::Unknown(7).
        let mut stream_buf = Vec::new();
        {
            let mut enc = Encoder::new(&mut stream_buf);
            // ServerFrame::Stream = [2, [7, { 0: "future-callback" }]]
            enc.array(2)
                .unwrap()
                .u8(2)
                .unwrap()
                .array(2)
                .unwrap()
                .u8(7)
                .unwrap()
                .map(1)
                .unwrap()
                .u8(0)
                .unwrap()
                .str("future-callback")
                .unwrap();
        }
        validate_cddl_rule("server-frame", &stream_buf);
        assert!(matches!(
            decode_payload::<ServerFrame>(&stream_buf).unwrap(),
            ServerFrame::Stream(StreamItem::Unknown(7))
        ));

        // Unknown ResolvedRecipient variant (e.g. tag 42 with arbitrary map payload)
        // skips its payload cleanly and decodes to ResolvedRecipient::Unknown(42).
        let mut buf = Vec::new();
        {
            let mut enc = Encoder::new(&mut buf);
            // ServerFrame::Ok(Reply::ResolvedIdentity) = [0, [1, { 0: [42, { 0: h'deadbeef', 1: "extra" }] }]]
            enc.array(2)
                .unwrap()
                .u8(0)
                .unwrap()
                .array(2)
                .unwrap()
                .u8(1)
                .unwrap()
                .map(1)
                .unwrap()
                .u8(0)
                .unwrap()
                .array(2)
                .unwrap()
                .u8(42)
                .unwrap()
                .map(2)
                .unwrap()
                .u8(0)
                .unwrap()
                .bytes(&[0xDE, 0xAD, 0xBE, 0xEF])
                .unwrap()
                .u8(1)
                .unwrap()
                .str("extra")
                .unwrap();
        }
        validate_cddl_rule("server-frame", &buf);
        let decoded: ServerFrame = decode_payload(&buf).unwrap();
        match decoded {
            ServerFrame::Ok(Reply::ResolvedIdentity { recipient }) => {
                assert_eq!(recipient, ResolvedRecipient::Unknown(42));
                assert!(matches!(
                    TaggedRecipient::try_from(&recipient),
                    Err(TagError::InvalidRecipient(_))
                ));
            }
            other => panic!("expected Ok(ResolvedIdentity), got {other:?}"),
        }
    }
}
