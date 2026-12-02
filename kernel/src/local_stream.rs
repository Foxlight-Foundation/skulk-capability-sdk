//! Platform-native private local IPC stream (`UnixStream` on POSIX, private named pipe on Windows).

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(unix)]
mod imp {
    use super::*;
    use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{UnixListener, UnixStream};

    pub type LocalReadHalf = OwnedReadHalf;
    pub type LocalWriteHalf = OwnedWriteHalf;

    pub struct LocalStream(UnixStream);

    impl From<UnixStream> for LocalStream {
        fn from(stream: UnixStream) -> Self {
            Self(stream)
        }
    }

    impl LocalStream {
        pub async fn connect(endpoint: &str) -> io::Result<Self> {
            UnixStream::connect(endpoint).await.map(Self)
        }

        pub fn into_split(self) -> (LocalReadHalf, LocalWriteHalf) {
            self.0.into_split()
        }

        pub async fn pair() -> io::Result<(Self, Self)> {
            let (left, right) = UnixStream::pair()?;
            Ok((Self(left), Self(right)))
        }
    }

    impl AsyncRead for LocalStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for LocalStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    pub struct LocalListener(UnixListener);

    impl LocalListener {
        pub fn bind(endpoint: impl AsRef<Path>) -> io::Result<Self> {
            UnixListener::bind(endpoint).map(Self)
        }

        pub async fn accept(&self) -> io::Result<LocalStream> {
            let (stream, _) = self.0.accept().await?;
            Ok(LocalStream(stream))
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::io::{ReadHalf, WriteHalf};
    use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};
    use tokio::sync::Mutex as AsyncMutex;

    use crate::windows_os;

    // `mio`'s Windows `NamedPipe::write` copies the entire slice into a heap
    // buffer and reports `Ready(Ok(buf.len()))` as soon as `WriteFile` returns
    // `ERROR_IO_PENDING`. Capping each `poll_write` quantum bounds buffered
    // memory per stream and ensures large `write_all` frames observe real OS
    // backpressure (`Poll::Pending`) instead of appearing prematurely flushed.
    const MAX_PIPE_WRITE_BYTES: usize = 16_384;

    pub enum PipeStream {
        Client(NamedPipeClient),
        Server(NamedPipeServer),
        Closed,
    }

    impl AsyncRead for PipeStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match &mut *self {
                Self::Client(inner) => Pin::new(inner).poll_read(cx, buf),
                Self::Server(inner) => Pin::new(inner).poll_read(cx, buf),
                Self::Closed => Poll::Ready(Ok(())),
            }
        }
    }

    impl AsyncWrite for PipeStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let chunk = &buf[..buf.len().min(MAX_PIPE_WRITE_BYTES)];
            match &mut *self {
                Self::Client(inner) => Pin::new(inner).poll_write(cx, chunk),
                Self::Server(inner) => Pin::new(inner).poll_write(cx, chunk),
                Self::Closed => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match &mut *self {
                Self::Client(inner) => Pin::new(inner).poll_flush(cx),
                Self::Server(inner) => Pin::new(inner).poll_flush(cx),
                Self::Closed => Poll::Ready(Ok(())),
            }
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            // Windows named pipes have no half-close (`tokio`'s `poll_shutdown`
            // is a no-op), and `mio`'s `NamedPipe::drop` cancels reads/connects
            // but leaves an in-flight `Pending` write retaining the pipe handle.
            // Cancel overlapped I/O first so backpressured closes release the
            // handle and signal EOF immediately.
            match &*self {
                Self::Client(inner) => windows_os::cancel_pipe_io(inner.as_raw_handle(), false),
                Self::Server(inner) => windows_os::cancel_pipe_io(inner.as_raw_handle(), true),
                Self::Closed => {}
            }
            *self = Self::Closed;
            Poll::Ready(Ok(()))
        }
    }

    pub type LocalReadHalf = ReadHalf<PipeStream>;
    pub type LocalWriteHalf = WriteHalf<PipeStream>;

    pub struct LocalStream(PipeStream);

    impl LocalStream {
        pub async fn connect(endpoint: &str) -> io::Result<Self> {
            let pipe_path = windows_os::pipe_name(Path::new(endpoint))?;
            let mut delay = Duration::from_millis(1);
            loop {
                match windows_os::open_private_pipe_client_once(&pipe_path)? {
                    Some(owned) => {
                        let client = windows_os::pipe_client_from_handle(owned)?;
                        return Ok(Self(PipeStream::Client(client)));
                    }
                    None => {
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_millis(50));
                    }
                }
            }
        }

        pub fn into_split(self) -> (LocalReadHalf, LocalWriteHalf) {
            tokio::io::split(self.0)
        }

        pub async fn pair() -> io::Result<(Self, Self)> {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let fake_path = std::env::temp_dir()
                .join(format!("skulk-pair-{pid}-{id}"))
                .join("pair.sock");
            let endpoint = fake_path.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 temp directory")
            })?;
            let listener = LocalListener::bind(&fake_path)?;
            let (accepted, connected) =
                tokio::try_join!(listener.accept(), Self::connect(endpoint))?;
            Ok((accepted, connected))
        }
    }

    impl AsyncRead for LocalStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for LocalStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    pub struct LocalListener {
        pipe_path: String,
        pending: AsyncMutex<Option<NamedPipeServer>>,
    }

    impl LocalListener {
        pub fn bind(endpoint: impl AsRef<Path>) -> io::Result<Self> {
            let pipe_path = windows_os::pipe_name(endpoint.as_ref())?;
            let first = windows_os::create_private_pipe_instance(&pipe_path, true)?;
            let server = windows_os::pipe_server_from_handle(first)?;
            Ok(Self {
                pipe_path,
                pending: AsyncMutex::new(Some(server)),
            })
        }

        pub async fn accept(&self) -> io::Result<LocalStream> {
            let mut guard = self.pending.lock().await;
            let current = match guard.take() {
                Some(server) => server,
                None => {
                    let handle = windows_os::create_private_pipe_instance(&self.pipe_path, false)?;
                    windows_os::pipe_server_from_handle(handle)?
                }
            };
            let next_handle = windows_os::create_private_pipe_instance(&self.pipe_path, false)?;
            let next_server = windows_os::pipe_server_from_handle(next_handle)?;
            *guard = Some(next_server);
            drop(guard);
            current.connect().await?;
            Ok(LocalStream(PipeStream::Server(current)))
        }
    }
}

pub use imp::{LocalListener, LocalReadHalf, LocalStream, LocalWriteHalf};
