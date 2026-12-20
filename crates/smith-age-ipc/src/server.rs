//! IPC server handshake and synchronous connection helpers.

use std::io;

use crate::{
    error::IpcError,
    ipc::{
        ErrorCode, ErrorPayload, Hello, HelloResponse, MAX_PROTOCOL_VERSION, MIN_PROTOCOL_VERSION,
        Reply, Request, ServerFrame, StreamItem, read_frame_sync, write_frame_sync,
    },
};

/// Negotiate the protocol version for a client proposing `client_version`.
///
/// Usable from both synchronous and asynchronous server implementations.
#[must_use]
pub fn negotiate_version(client_version: u16) -> HelloResponse {
    if client_version < MIN_PROTOCOL_VERSION {
        HelloResponse::Err {
            min_version: MIN_PROTOCOL_VERSION,
            max_version: MAX_PROTOCOL_VERSION,
            message: format!(
                "unsupported IPC protocol version {client_version}; server supports {MIN_PROTOCOL_VERSION}..={MAX_PROTOCOL_VERSION}"
            ),
        }
    } else {
        HelloResponse::Ok {
            version: client_version.min(MAX_PROTOCOL_VERSION),
        }
    }
}

/// Perform the server side of the CBOR `Hello` version handshake synchronously.
///
/// # Errors
///
/// Returns [`IpcError::UnsupportedVersion`] after sending [`HelloResponse::Err`]
/// when the client version is incompatible.
pub fn handshake_sync<S: io::Read + io::Write>(stream: &mut S) -> Result<u16, IpcError> {
    let hello: Hello = read_frame_sync(stream)?.ok_or(IpcError::UnexpectedEof)?;
    let response = negotiate_version(hello.version);
    write_frame_sync(stream, &response)?;

    match response {
        HelloResponse::Ok { version } => Ok(version),
        HelloResponse::Err {
            min_version,
            max_version,
            message,
        } => Err(IpcError::UnsupportedVersion {
            client_version: hello.version,
            min_version,
            max_version,
            message,
        }),
    }
}

/// Synchronous IPC server connection speaking the versioned CBOR protocol over `S`.
pub struct ServerConn<S> {
    stream: S,
    version: u16,
}

impl<S: io::Read + io::Write> ServerConn<S> {
    /// Perform the server `Hello` handshake on `stream` and return a [`ServerConn`].
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on handshake, version-mismatch, or I/O failures.
    pub fn accept(mut stream: S) -> Result<Self, IpcError> {
        let version = handshake_sync(&mut stream)?;
        Ok(Self { stream, version })
    }

    /// Returns the negotiated IPC protocol version.
    #[must_use]
    pub const fn protocol_version(&self) -> u16 {
        self.version
    }

    /// Consume the connection and return the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Read the next [`Request`], returning `Ok(None)` on a clean client EOF.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on framing, decode, or I/O errors.
    pub fn read_request(&mut self) -> Result<Option<Request>, IpcError> {
        read_frame_sync(&mut self.stream)
    }

    /// Send a raw [`ServerFrame`].
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on encode or I/O errors.
    pub fn send_frame(&mut self, frame: &ServerFrame) -> Result<(), IpcError> {
        write_frame_sync(&mut self.stream, frame)
    }

    /// Send a non-terminal [`ServerFrame::Stream`] item.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on encode or I/O errors.
    pub fn send_stream(&mut self, item: StreamItem) -> Result<(), IpcError> {
        self.send_frame(&ServerFrame::Stream(item))
    }

    /// Send a terminal [`ServerFrame::Ok`] reply.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on encode or I/O errors.
    pub fn send_ok(&mut self, reply: Reply) -> Result<(), IpcError> {
        self.send_frame(&ServerFrame::Ok(reply))
    }

    /// Send a terminal [`ServerFrame::Error`] response.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on encode or I/O errors.
    pub fn send_error(
        &mut self,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Result<(), IpcError> {
        self.send_frame(&ServerFrame::Error(ErrorPayload {
            code,
            message: message.into(),
        }))
    }
}

/// Perform the server side of the CBOR `Hello` version handshake asynchronously
/// over any runtime-agnostic [`futures_io::AsyncRead`] + [`futures_io::AsyncWrite`].
///
/// # Errors
///
/// Returns [`IpcError::UnsupportedVersion`] after sending [`HelloResponse::Err`]
/// when the client version is incompatible.
#[cfg(feature = "async")]
pub async fn handshake_async<S>(stream: &mut S) -> Result<u16, IpcError>
where
    S: futures_io::AsyncRead + futures_io::AsyncWrite + Unpin,
{
    use crate::ipc::{read_frame_async, write_frame_async};

    let hello: Hello = read_frame_async(stream)
        .await?
        .ok_or(IpcError::UnexpectedEof)?;
    let response = negotiate_version(hello.version);
    write_frame_async(stream, &response).await?;

    match response {
        HelloResponse::Ok { version } => Ok(version),
        HelloResponse::Err {
            min_version,
            max_version,
            message,
        } => Err(IpcError::UnsupportedVersion {
            client_version: hello.version,
            min_version,
            max_version,
            message,
        }),
    }
}

/// Runtime-agnostic async IPC server connection speaking the versioned CBOR
/// protocol over any [`futures_io::AsyncRead`] + [`futures_io::AsyncWrite`] stream.
#[cfg(feature = "async")]
pub struct AsyncServerConn<S> {
    stream: S,
    version: u16,
}

#[cfg(feature = "async")]
impl<S> AsyncServerConn<S>
where
    S: futures_io::AsyncRead + futures_io::AsyncWrite + Unpin,
{
    /// Perform the server `Hello` handshake on `stream` and return an [`AsyncServerConn`].
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on handshake, version-mismatch, or I/O failures.
    pub async fn accept(mut stream: S) -> Result<Self, IpcError> {
        let version = handshake_async(&mut stream).await?;
        Ok(Self { stream, version })
    }

    /// Returns the negotiated IPC protocol version.
    #[must_use]
    pub const fn protocol_version(&self) -> u16 {
        self.version
    }

    /// Consume the connection and return the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Read the next [`Request`], returning `Ok(None)` on a clean client EOF.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on framing, decode, or I/O errors.
    pub async fn read_request(&mut self) -> Result<Option<Request>, IpcError> {
        crate::ipc::read_frame_async(&mut self.stream).await
    }

    /// Send a raw [`ServerFrame`].
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on encode or I/O errors.
    pub async fn send_frame(&mut self, frame: &ServerFrame) -> Result<(), IpcError> {
        crate::ipc::write_frame_async(&mut self.stream, frame).await
    }

    /// Send a non-terminal [`ServerFrame::Stream`] item.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on encode or I/O errors.
    pub async fn send_stream(&mut self, item: StreamItem) -> Result<(), IpcError> {
        self.send_frame(&ServerFrame::Stream(item)).await
    }

    /// Send a terminal [`ServerFrame::Ok`] reply.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on encode or I/O errors.
    pub async fn send_ok(&mut self, reply: Reply) -> Result<(), IpcError> {
        self.send_frame(&ServerFrame::Ok(reply)).await
    }

    /// Send a terminal [`ServerFrame::Error`] response.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on encode or I/O errors.
    pub async fn send_error(
        &mut self,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Result<(), IpcError> {
        self.send_frame(&ServerFrame::Error(ErrorPayload {
            code,
            message: message.into(),
        }))
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use age_core::{
        format::{FILE_KEY_BYTES, FileKey},
        secrecy::ExposeSecret,
    };
    use p256::SecretKey;

    use super::*;
    use crate::{
        client::Client,
        ipc::{IpcFileKey, PROTOCOL_VERSION_V1, ResolvedRecipient, SlotEntry, StatusItem},
        stub::{Stub, StubBinding},
        tag::TaggedRecipient,
    };

    #[test]
    fn client_and_server_conn_end_to_end_session() {
        let sk = SecretKey::from_bytes(&[0x33u8; 32].into()).unwrap();
        let recipient = TaggedRecipient::from_p256_public_key(sk.public_key());
        let stub = Stub::new(
            NonZeroU32::new(87_654_321).unwrap(),
            0x82,
            StubBinding::for_recipient(&recipient),
        )
        .unwrap();
        let expected_fk =
            FileKey::init_with_mut(|fk| fk.copy_from_slice(&[0x5Au8; FILE_KEY_BYTES]));
        let stanza = recipient.wrap_file_key(&expected_fk, &mut rand::rng());

        let server_recip = recipient.clone();
        let (client_stream, server_stream) = std::os::unix::net::UnixStream::pair().unwrap();

        let server_thread = std::thread::spawn(move || {
            let mut conn = ServerConn::accept(server_stream).unwrap();
            assert_eq!(conn.protocol_version(), PROTOCOL_VERSION_V1);

            // 1. ListSlots streams a status, a slot, and terminates with Done.
            let req = conn.read_request().unwrap().unwrap();
            assert!(matches!(req, Request::ListSlots { .. }));
            conn.send_stream(StreamItem::Status(StatusItem {
                message: "Scanning...".into(),
            }))
            .unwrap();
            conn.send_stream(StreamItem::Slot(SlotEntry {
                serial: 87_654_321,
                slot: 0x82,
                recipient: ResolvedRecipient::from(&server_recip),
                subject: Some("CN=test-82".into()),
                common_name: None,
                pin_policy: Some("Once".into()),
                touch_policy: Some("Never".into()),
                warning: None,
            }))
            .unwrap();
            conn.send_ok(Reply::Done {}).unwrap();

            // 2. ResolveIdentity returns the verified recipient.
            let req = conn.read_request().unwrap().unwrap();
            assert!(matches!(req, Request::ResolveIdentity { .. }));
            conn.send_ok(Reply::ResolvedIdentity {
                recipient: ResolvedRecipient::from(&server_recip),
            })
            .unwrap();

            // 3. Unwrap streams a touch status and returns the FileKey.
            let req = conn.read_request().unwrap().unwrap();
            assert!(matches!(req, Request::Unwrap { .. }));
            conn.send_stream(StreamItem::Status(StatusItem {
                message: "Touch your key".into(),
            }))
            .unwrap();
            conn.send_ok(Reply::Unwrapped {
                file_key: IpcFileKey(FileKey::init_with_mut(|fk| {
                    fk.copy_from_slice(&[0x5Au8; FILE_KEY_BYTES]);
                })),
            })
            .unwrap();

            // 4. Error response surfaces as IpcError::Remote.
            let _req = conn.read_request().unwrap().unwrap();
            conn.send_error(ErrorCode::UserCancelled, "cancelled")
                .unwrap();

            // 5. Clean EOF after client drops connection.
            assert!(conn.read_request().unwrap().is_none());
        });

        let mut client = Client::connect(client_stream).unwrap();
        assert_eq!(client.protocol_version(), PROTOCOL_VERSION_V1);

        let mut slots = Vec::new();
        let mut statuses = Vec::new();
        client
            .list_slots(
                None,
                Some((0x82..=0x95).collect()),
                |entry| slots.push(entry),
                |status| statuses.push(status.message),
            )
            .unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].serial, 87_654_321);
        assert_eq!(statuses, vec!["Scanning..."]);

        let resolved = client.resolve_identity(&stub, |_| {}).unwrap();
        assert_eq!(resolved, recipient);

        let mut unwrap_statuses = Vec::new();
        let unwrapped = client
            .unwrap_stanza(&stub, &stanza, |s| unwrap_statuses.push(s.message))
            .unwrap();
        assert_eq!(unwrapped.expose_secret(), expected_fk.expose_secret());
        assert_eq!(unwrap_statuses, vec!["Touch your key"]);

        let err = client.resolve_identity(&stub, |_| {}).unwrap_err();
        assert!(matches!(
            err,
            IpcError::Remote {
                code: ErrorCode::UserCancelled,
                ..
            }
        ));

        drop(client);
        server_thread.join().unwrap();
    }

    #[cfg(feature = "async")]
    #[test]
    fn async_server_conn_works_without_any_runtime() {
        use std::{
            io::Cursor,
            pin::Pin,
            task::{Context, Poll, Waker},
        };

        use crate::ipc::{encode_frame, read_frame_sync};

        struct MemStream {
            rx: Cursor<Vec<u8>>,
            tx: Vec<u8>,
        }

        impl futures_io::AsyncRead for MemStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(io::Read::read(&mut self.rx, buf))
            }
        }

        impl futures_io::AsyncWrite for MemStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.tx.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        fn block_on_ready<F: Future>(fut: F) -> F::Output {
            let mut fut = std::pin::pin!(fut);
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => out,
                Poll::Pending => panic!("in-memory future unexpectedly returned Pending"),
            }
        }

        let mut inbound = Vec::new();
        inbound.extend_from_slice(
            &encode_frame(&Hello {
                version: PROTOCOL_VERSION_V1,
            })
            .unwrap(),
        );
        inbound.extend_from_slice(
            &encode_frame(&Request::ListSlots {
                serial: None,
                slots: None,
            })
            .unwrap(),
        );

        let stream = MemStream {
            rx: Cursor::new(inbound),
            tx: Vec::new(),
        };

        let tx_bytes = block_on_ready(async move {
            let mut conn = AsyncServerConn::accept(stream).await.unwrap();
            assert_eq!(conn.protocol_version(), PROTOCOL_VERSION_V1);

            let req = conn.read_request().await.unwrap().unwrap();
            assert!(matches!(req, Request::ListSlots { .. }));

            conn.send_stream(StreamItem::Status(StatusItem {
                message: "Working".into(),
            }))
            .await
            .unwrap();
            conn.send_ok(Reply::Done {}).await.unwrap();
            assert!(conn.read_request().await.unwrap().is_none());

            conn.into_inner().tx
        });

        let mut out = Cursor::new(tx_bytes);
        let hello_resp: HelloResponse = read_frame_sync(&mut out).unwrap().unwrap();
        assert_eq!(
            hello_resp,
            HelloResponse::Ok {
                version: PROTOCOL_VERSION_V1
            }
        );
        let status: ServerFrame = read_frame_sync(&mut out).unwrap().unwrap();
        assert!(matches!(
            status,
            ServerFrame::Stream(StreamItem::Status(StatusItem { message })) if message == "Working"
        ));
        let done: ServerFrame = read_frame_sync(&mut out).unwrap().unwrap();
        assert!(matches!(done, ServerFrame::Ok(Reply::Done {})));
        assert!(
            read_frame_sync::<_, ServerFrame>(&mut out)
                .unwrap()
                .is_none()
        );
    }
}
