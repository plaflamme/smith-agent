use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream, unix::SocketAddr};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info};

/// Default maximum number of concurrent client connections accepted by a single
/// [`ActivityListener`].
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

#[derive(Clone, Debug, Default)]
pub struct IdleTracker {
    activity: Arc<Notify>,
}

impl IdleTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            activity: Arc::new(Notify::new()),
        }
    }

    pub fn record_activity(&self) {
        self.activity.notify_one();
    }

    pub async fn wait_for_activity(&self) {
        self.activity.notified().await;
    }
}

/// A [`UnixListener`] wrapper that records activity on an [`IdleTracker`] whenever a
/// connection is accepted or non-empty data is read from or written to it, and bounds
/// the number of concurrently active connections.
#[derive(Debug)]
pub struct ActivityListener {
    listener: UnixListener,
    tracker: IdleTracker,
    conn_limit: Arc<Semaphore>,
}

impl ActivityListener {
    /// Wrap `listener` so accepted connections report I/O activity to `tracker`,
    /// capped at [`DEFAULT_MAX_CONNECTIONS`] concurrent active connections.
    #[must_use]
    pub fn new(listener: UnixListener, tracker: IdleTracker) -> Self {
        Self::with_max_connections(listener, tracker, DEFAULT_MAX_CONNECTIONS)
    }

    /// Wrap `listener` with a custom maximum number of concurrent active connections
    /// (clamped to at least 1).
    #[must_use]
    pub fn with_max_connections(
        listener: UnixListener,
        tracker: IdleTracker,
        max_connections: usize,
    ) -> Self {
        Self {
            listener,
            tracker,
            conn_limit: Arc::new(Semaphore::new(max_connections.max(1))),
        }
    }

    /// Accept a new Unix-domain connection and record activity, waiting if the
    /// concurrent connection limit has been reached until an existing stream drops.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised by [`UnixListener::accept`].
    pub async fn accept(&self) -> io::Result<(ActivityStream, SocketAddr)> {
        let permit = Arc::clone(&self.conn_limit)
            .acquire_owned()
            .await
            .map_err(|_| io::Error::other("connection limiter closed"))?;
        let (stream, addr) = self.listener.accept().await?;
        self.tracker.record_activity();
        Ok((
            ActivityStream {
                stream,
                tracker: self.tracker.clone(),
                permit: Some(permit),
            },
            addr,
        ))
    }
}

/// A [`UnixStream`] wrapper that records activity on an [`IdleTracker`] on non-empty reads and writes.
#[derive(Debug)]
pub struct ActivityStream {
    stream: UnixStream,
    tracker: IdleTracker,
    permit: Option<OwnedSemaphorePermit>,
}

impl ActivityStream {
    /// Wrap `stream` so non-empty reads and writes report activity to `tracker`.
    #[must_use]
    pub const fn new(stream: UnixStream, tracker: IdleTracker) -> Self {
        Self {
            stream,
            tracker,
            permit: None,
        }
    }

    /// Convert into a blocking [`StdActivityStream`] that continues recording activity.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised by [`UnixStream::into_std`].
    pub fn into_std(self) -> io::Result<StdActivityStream> {
        Ok(StdActivityStream {
            stream: self.stream.into_std()?,
            tracker: self.tracker,
            _permit: self.permit,
        })
    }
}

/// Blocking [`std::os::unix::net::UnixStream`] wrapper produced by [`ActivityStream::into_std`]
/// that records activity on an [`IdleTracker`] on non-empty reads and writes.
#[derive(Debug)]
pub struct StdActivityStream {
    stream: std::os::unix::net::UnixStream,
    tracker: IdleTracker,
    _permit: Option<OwnedSemaphorePermit>,
}

impl StdActivityStream {
    /// Moves this stream into or out of nonblocking mode.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised by [`std::os::unix::net::UnixStream::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.stream.set_nonblocking(nonblocking)
    }

    /// Shuts down the read, write, or both halves of this connection.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised by [`std::os::unix::net::UnixStream::shutdown`].
    pub fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        self.stream.shutdown(how)
    }
}

impl io::Read for &StdActivityStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (&self.stream).read(buf)?;
        if n > 0 {
            self.tracker.record_activity();
        }
        Ok(n)
    }
}

impl io::Write for &StdActivityStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = (&self.stream).write(buf)?;
        if n > 0 {
            self.tracker.record_activity();
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&self.stream).flush()
    }
}

impl AsyncRead for ActivityStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.stream).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.tracker.record_activity();
        }
        poll
    }
}

impl AsyncWrite for ActivityStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            this.tracker.record_activity();
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

pub struct AbortOnDrop(pub tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn wait_for_idle(tracker: &IdleTracker, timeout: Duration) {
    loop {
        tokio::select! {
            biased;
            () = tracker.wait_for_activity() => {}
            () = tokio::time::sleep(timeout) => return,
        }
    }
}

/// Run `server` until it finishes or `timeout` elapses without activity.
///
/// # Errors
///
/// Returns any I/O error raised by `server`.
pub async fn run_with_idle_once<Fut>(
    server: Fut,
    tracker: &IdleTracker,
    timeout: Duration,
) -> io::Result<()>
where
    Fut: Future<Output = io::Result<()>>,
{
    tokio::select! {
        result = server => result,
        () = wait_for_idle(tracker, timeout) => {
            info!(?timeout, "idle timeout elapsed; returning");
            Ok(())
        }
    }
}

/// Run `server` until it finishes, invoking `on_idle` each time `timeout` elapses after activity
/// (and once when `server` finishes).
///
/// # Errors
///
/// Returns any I/O error raised by `server`.
pub async fn run_with_idle<Fut, F, IdleFut>(
    server: Fut,
    tracker: &IdleTracker,
    timeout: Duration,
    mut on_idle: F,
) -> io::Result<()>
where
    Fut: Future<Output = io::Result<()>>,
    F: FnMut() -> IdleFut,
    IdleFut: Future<Output = ()>,
{
    tokio::pin!(server);
    loop {
        tokio::select! {
            result = &mut server => {
                on_idle().await;
                return result;
            }
            () = tracker.wait_for_activity() => {}
        }

        tokio::select! {
            result = &mut server => {
                on_idle().await;
                return result;
            }
            () = wait_for_idle(tracker, timeout) => {
                debug!(?timeout, "idle timeout elapsed; disconnecting persistent session");
                on_idle().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AbortOnDrop, IdleTracker, run_with_idle, run_with_idle_once};
    use std::io;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn run_with_idle_disconnects_once_and_rearms_after_activity() {
        let tracker = IdleTracker::new();
        let disconnects = Arc::new(AtomicUsize::new(0));
        let disconnects_clone = Arc::clone(&disconnects);
        let task_tracker = tracker.clone();

        let _guard = AbortOnDrop(tokio::spawn(async move {
            let _ = run_with_idle(
                std::future::pending::<io::Result<()>>(),
                &task_tracker,
                Duration::from_millis(60),
                move || {
                    let disconnects_clone = Arc::clone(&disconnects_clone);
                    async move {
                        disconnects_clone.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .await;
        }));

        // No activity yet: idle disconnect must not fire.
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert_eq!(disconnects.load(Ordering::SeqCst), 0);

        // Activity arms the timer; further activity before expiry resets it.
        tracker.record_activity();
        tokio::time::sleep(Duration::from_millis(35)).await;
        tracker.record_activity();
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert_eq!(disconnects.load(Ordering::SeqCst), 0);

        // After full timeout of inactivity, disconnect fires once.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(disconnects.load(Ordering::SeqCst), 1);

        // Staying idle must not busy-loop or re-fire disconnect.
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(disconnects.load(Ordering::SeqCst), 1);

        // Subsequent activity re-arms the timer and triggers another disconnect.
        tracker.record_activity();
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert_eq!(disconnects.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn run_with_idle_once_returns_after_timeout_reset_by_activity() {
        let tracker = IdleTracker::new();

        let activity_tracker = tracker.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            activity_tracker.record_activity();
        });

        let start = Instant::now();
        let result = run_with_idle_once(
            std::future::pending::<io::Result<()>>(),
            &tracker,
            Duration::from_millis(70),
        )
        .await;

        assert!(result.is_ok());
        assert!(
            start.elapsed() >= Duration::from_millis(90),
            "expected activity at 35ms to extend idle deadline, elapsed: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn activity_stream_records_non_empty_reads_and_writes_but_not_eof() {
        use super::ActivityStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let tracker = IdleTracker::new();
        let (a, mut b) = UnixStream::pair().unwrap();
        let mut stream = ActivityStream::new(a, tracker.clone());

        // Write from tracked stream records activity.
        let waiter = tracker.wait_for_activity();
        tokio::pin!(waiter);
        stream.write_all(b"hi").await.unwrap();
        let mut peer_buf = [0_u8; 2];
        b.read_exact(&mut peer_buf).await.unwrap();
        assert_eq!(&peer_buf, b"hi");
        tokio::time::timeout(Duration::from_millis(50), &mut waiter)
            .await
            .expect("write should record activity");

        // Non-empty read on tracked stream records activity.
        b.write_all(b"ok").await.unwrap();
        let mut buf = [0_u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        tokio::time::timeout(Duration::from_millis(50), tracker.wait_for_activity())
            .await
            .expect("non-empty read should record activity");

        // EOF (0-byte read) does not record activity.
        drop(b);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), tracker.wait_for_activity())
                .await
                .is_err(),
            "EOF should not record activity"
        );
    }

    #[tokio::test]
    async fn activity_listener_caps_concurrent_connections_until_drop() {
        use super::ActivityListener;
        use tokio::net::{UnixListener, UnixStream};

        let sock_path = std::env::temp_dir().join(format!(
            "smith-core-conn-cap-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sock_path);

        let raw_listener = UnixListener::bind(&sock_path).unwrap();
        let listener = ActivityListener::with_max_connections(raw_listener, IdleTracker::new(), 2);

        let _c1 = UnixStream::connect(&sock_path).await.unwrap();
        let (s1, _) = listener.accept().await.unwrap();

        let _c2 = UnixStream::connect(&sock_path).await.unwrap();
        let (s2, _) = listener.accept().await.unwrap();
        // Converting to StdActivityStream must retain the connection permit.
        let s2_std = s2.into_std().unwrap();

        let _c3 = UnixStream::connect(&sock_path).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), listener.accept())
                .await
                .is_err(),
            "accept must block while max_connections permits are held"
        );

        // Dropping an active stream frees a permit so the queued connection is accepted.
        drop(s2_std);
        let (s3, _) = tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .expect("accept should unblock after a connection drops")
            .unwrap();

        drop(s1);
        drop(s3);
        let _ = std::fs::remove_file(&sock_path);
    }
}
