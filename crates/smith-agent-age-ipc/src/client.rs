//! Synchronous IPC client helpers for `age-plugin-smith-agent`.

use std::io;

use age_core::format::{FileKey, Stanza};

use crate::{
    error::IpcError,
    ipc::{
        ErrorCode, ErrorPayload, Hello, HelloResponse, IpcFileKey, MAX_PROTOCOL_VERSION,
        MIN_PROTOCOL_VERSION, Reply, Request, ServerFrame, SlotEntry, StatusItem, StreamItem,
        read_frame_sync, write_frame_sync,
    },
    stub::Stub,
    tag::TaggedRecipient,
};

/// Perform the client side of the CBOR `Hello` version handshake synchronously.
///
/// # Errors
///
/// Returns [`IpcError::UnsupportedVersion`] if the server rejects the proposed
/// version or negotiates a version outside `MIN_PROTOCOL_VERSION..=MAX_PROTOCOL_VERSION`.
pub fn handshake<S: io::Read + io::Write>(stream: &mut S) -> Result<u16, IpcError> {
    write_frame_sync(
        stream,
        &Hello {
            version: MAX_PROTOCOL_VERSION,
        },
    )?;

    let response: HelloResponse = read_frame_sync(stream)?.ok_or(IpcError::UnexpectedEof)?;

    match response {
        HelloResponse::Ok { version }
            if (MIN_PROTOCOL_VERSION..=MAX_PROTOCOL_VERSION).contains(&version) =>
        {
            Ok(version)
        }
        HelloResponse::Ok { version } => Err(IpcError::UnsupportedVersion {
            client_version: version,
            min_version: MIN_PROTOCOL_VERSION,
            max_version: MAX_PROTOCOL_VERSION,
            message: format!(
                "server selected unsupported IPC version {version} (client supports {MIN_PROTOCOL_VERSION}..={MAX_PROTOCOL_VERSION})"
            ),
        }),
        HelloResponse::Err {
            min_version,
            max_version,
            message,
        } => Err(IpcError::UnsupportedVersion {
            client_version: MAX_PROTOCOL_VERSION,
            min_version,
            max_version,
            message,
        }),
    }
}

/// Synchronous IPC client speaking the versioned CBOR protocol over `S`.
pub struct Client<S> {
    stream: S,
    version: u16,
}

impl<S: io::Read + io::Write> Client<S> {
    /// Perform the `Hello` handshake on `stream` and return a connected [`Client`].
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on handshake, version-mismatch, or I/O failures.
    pub fn connect(mut stream: S) -> Result<Self, IpcError> {
        let version = handshake(&mut stream)?;
        Ok(Self { stream, version })
    }

    /// Returns the negotiated IPC protocol version.
    #[must_use]
    pub const fn protocol_version(&self) -> u16 {
        self.version
    }

    /// Consume the client and return the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Send `request` and read frames until a terminal [`ServerFrame::Ok`] or
    /// [`ServerFrame::Error`], invoking `on_stream` for each non-terminal
    /// [`ServerFrame::Stream`] item.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Remote`] on [`ServerFrame::Error`], or an I/O / framing
    /// / decode [`IpcError`] if the connection fails.
    pub fn call<F>(&mut self, request: &Request, mut on_stream: F) -> Result<Reply, IpcError>
    where
        F: FnMut(StreamItem),
    {
        write_frame_sync(&mut self.stream, request)?;
        loop {
            match read_frame_sync::<_, ServerFrame>(&mut self.stream)? {
                Some(ServerFrame::Stream(item)) => on_stream(item),
                Some(ServerFrame::Ok(reply)) => return Ok(reply),
                Some(ServerFrame::Error(ErrorPayload { code, message })) => {
                    return Err(IpcError::Remote { code, message });
                }
                None => return Err(IpcError::UnexpectedEof),
            }
        }
    }

    /// Query matching PIV slots, invoking `on_slot` for each streamed [`SlotEntry`]
    /// and `on_status` for any intermediate [`StatusItem`].
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on transport, protocol, or remote errors.
    pub fn list_slots<FS, FT>(
        &mut self,
        serial: Option<u32>,
        slots: Option<Vec<u8>>,
        mut on_slot: FS,
        mut on_status: FT,
    ) -> Result<(), IpcError>
    where
        FS: FnMut(SlotEntry),
        FT: FnMut(StatusItem),
    {
        let req = Request::ListSlots { serial, slots };
        let reply = self.call(&req, |item| match item {
            StreamItem::Slot(entry) => on_slot(entry),
            StreamItem::Status(status) => on_status(status),
            StreamItem::Unknown(_) => {}
        })?;
        match reply {
            Reply::Done {} => Ok(()),
            other => Err(IpcError::Decode(format!(
                "unexpected reply to ListSlots: {other:?}"
            ))),
        }
    }

    /// Resolve an identity [`Stub`] to its verified [`TaggedRecipient`].
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on transport, protocol, recipient-validation, or remote errors.
    pub fn resolve_identity<FT>(
        &mut self,
        stub: &Stub,
        mut on_status: FT,
    ) -> Result<TaggedRecipient, IpcError>
    where
        FT: FnMut(StatusItem),
    {
        let req = Request::ResolveIdentity {
            stub: stub.to_bytes(),
        };
        let reply = self.call(&req, |item| {
            if let StreamItem::Status(status) = item {
                on_status(status);
            }
        })?;
        match reply {
            Reply::ResolvedIdentity { recipient } => {
                TaggedRecipient::try_from(&recipient).map_err(|err| IpcError::Remote {
                    code: ErrorCode::InvalidCertificate,
                    message: err.to_string(),
                })
            }
            other => Err(IpcError::Decode(format!(
                "unexpected reply to ResolveIdentity: {other:?}"
            ))),
        }
    }

    /// Unwrap a tagged [`Stanza`] using a PIV-backed identity [`Stub`], returning
    /// the 16-byte [`FileKey`].
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on transport, protocol, or remote errors.
    pub fn unwrap_stanza<FT>(
        &mut self,
        stub: &Stub,
        stanza: &Stanza,
        mut on_status: FT,
    ) -> Result<FileKey, IpcError>
    where
        FT: FnMut(StatusItem),
    {
        let req = Request::Unwrap {
            stub: stub.to_bytes(),
            stanza_tag: stanza.tag.clone(),
            args: stanza.args.clone(),
            body: stanza.body.clone(),
        };
        let reply = self.call(&req, |item| {
            if let StreamItem::Status(status) = item {
                on_status(status);
            }
        })?;
        match reply {
            Reply::Unwrapped {
                file_key: IpcFileKey(file_key),
            } => Ok(file_key),
            other => Err(IpcError::Decode(format!(
                "unexpected reply to Unwrap: {other:?}"
            ))),
        }
    }
}
