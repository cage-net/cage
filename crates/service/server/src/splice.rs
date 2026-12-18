//! Linux in-kernel TCP forwarding. TLS endpoints move application data via the kernel record layer while keeping control records in userspace.

use crate::connection::{Side, Tagged, tag};
use outbound::{
    BoxStream,
    rate_limit::{RelayRate, relay_inner, relay_inner_mut},
    relay::{HALF_CLOSE_IDLE, Progress, RelayOutcome, finish_half_closed},
};
use session::{Connection, SessionManager};
use socket2::SockRef;
use std::{
    any::Any,
    future::{Future, poll_fn},
    io,
    net::Shutdown,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::io::{Interest, ReadBuf};
use tokio::net::TcpStream;
use transport::ktls::{self, Spliced};

const CHUNK: usize = 64 * 1024;
const POOL_CAPACITY: usize = 32;
static PIPE_POOL: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
    requested_size: usize,
    capacity: usize,
}

impl Pipe {
    fn take(requested_size: usize) -> io::Result<Self> {
        {
            let mut pool = PIPE_POOL.lock().unwrap();
            if let Some(index) = pool
                .iter()
                .position(|pipe| pipe.requested_size == requested_size)
            {
                return Ok(pool.swap_remove(index));
            }
        }
        let mut fds = [0; 2];
        // SAFETY: pipe2 writes two new descriptors into fds on success.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptors were just opened and are exclusively owned here.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        if requested_size != 0 {
            // SAFETY: F_SETPIPE_SZ takes an integer size and a valid pipe descriptor.
            // On restricted hosts the pipe keeps the default capacity.
            unsafe {
                libc::fcntl(
                    write.as_raw_fd(),
                    libc::F_SETPIPE_SZ,
                    requested_size as libc::c_int,
                )
            };
        }
        // SAFETY: F_GETPIPE_SZ queries the capacity of the open pipe.
        let capacity = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETPIPE_SZ) };
        if capacity <= 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            read,
            write,
            requested_size,
            capacity: capacity as usize,
        })
    }

    fn recycle(self) {
        let mut pool = PIPE_POOL.lock().unwrap();
        if pool.len() < POOL_CAPACITY {
            pool.push(self);
        }
    }
}

pub struct Pipes {
    upload: Pipe,
    download: Pipe,
}

impl Pipes {
    pub fn new() -> io::Result<Self> {
        Self::with_size(0)
    }

    fn with_size(size: usize) -> io::Result<Self> {
        Ok(Self {
            upload: Pipe::take(size)?,
            download: Pipe::take(size)?,
        })
    }
}

#[derive(Clone, Copy)]
enum Endpoint<'a> {
    Tcp(&'a TcpStream),
    Tls(&'a ktls::Stream),
}

struct RelayEndpoint<'a> {
    socket: Endpoint<'a>,
    download: RelayRate,
    upload: RelayRate,
}

impl<'a> RelayEndpoint<'a> {
    fn from_stream(stream: &'a dyn outbound::Stream) -> Option<Self> {
        let socket = Endpoint::from_stream(relay_inner(stream))?;
        let (download, upload) = RelayRate::for_stream(stream);
        Some(Self {
            socket,
            download,
            upload,
        })
    }

    fn plain(tcp: &'a TcpStream) -> Self {
        Self {
            socket: Endpoint::Tcp(tcp),
            download: RelayRate::default(),
            upload: RelayRate::default(),
        }
    }
}

impl<'a> Endpoint<'a> {
    fn from_stream(stream: &'a dyn outbound::Stream) -> Option<Self> {
        if let Some(tls) = (stream as &dyn Any).downcast_ref::<ktls::Stream>() {
            return Some(Self::Tls(tls));
        }
        ktls::tcp_ref(stream).map(Self::Tcp)
    }

    fn pipe_size(self) -> usize {
        match self {
            Self::Tcp(_) => 0,
            Self::Tls(tls) => tls.pipe_size(),
        }
    }

    async fn read(self, rate: &mut RelayRate, bytes: &mut [u8]) -> io::Result<usize> {
        poll_fn(|cx| {
            rate.poll(
                cx,
                bytes.len(),
                |cx, limit| {
                    let bytes = &mut bytes[..limit];
                    match self {
                        Self::Tcp(tcp) => {
                            poll_tcp(cx, tcp, Interest::READABLE, || tcp.try_read(bytes))
                        }
                        Self::Tls(tls) => {
                            let mut buf = ReadBuf::new(bytes);
                            ready!(tls.poll_read_plain(cx, &mut buf))?;
                            Poll::Ready(Ok(buf.filled().len()))
                        }
                    }
                },
                |n| *n,
            )
        })
        .await
    }

    async fn write_all(self, rate: &mut RelayRate, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let n = poll_fn(|cx| {
                rate.poll(
                    cx,
                    bytes.len(),
                    |cx, limit| {
                        let bytes = &bytes[..limit];
                        match self {
                            Self::Tcp(tcp) => {
                                poll_tcp(cx, tcp, Interest::WRITABLE, || tcp.try_write(bytes))
                            }
                            Self::Tls(tls) => tls.poll_write_plain(cx, bytes),
                        }
                    },
                    |n| *n,
                )
            })
            .await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[n..];
        }
        Ok(())
    }

    async fn fill(
        self,
        rate: &mut RelayRate,
        pipe: &Pipe,
        buffer: &mut Vec<u8>,
    ) -> io::Result<Spliced> {
        let write = pipe.write.as_raw_fd();
        poll_fn(|cx| {
            rate.poll(
                cx,
                CHUNK.min(pipe.capacity),
                |cx, limit| match self {
                    Self::Tcp(tcp) => poll_tcp(cx, tcp, Interest::READABLE, || {
                        tcp.try_io(Interest::READABLE, || splice(tcp.as_raw_fd(), write, limit))
                            .map(Spliced::Pipe)
                    }),
                    Self::Tls(tls) => tls.poll_splice_read(cx, write, limit, buffer),
                },
                Spliced::bytes,
            )
        })
        .await
    }

    async fn drain(self, rate: &mut RelayRate, pipe: &Pipe, count: usize) -> io::Result<usize> {
        let read = pipe.read.as_raw_fd();
        poll_fn(|cx| {
            rate.poll(
                cx,
                count,
                |cx, limit| match self {
                    Self::Tcp(tcp) => poll_tcp(cx, tcp, Interest::WRITABLE, || {
                        tcp.try_io(Interest::WRITABLE, || splice(read, tcp.as_raw_fd(), limit))
                    }),
                    Self::Tls(tls) => tls.poll_splice_write(cx, read, limit),
                },
                |n| *n,
            )
        })
        .await
    }

    async fn shutdown(self) -> io::Result<()> {
        match self {
            Self::Tcp(tcp) => match SockRef::from(tcp).shutdown(Shutdown::Write) {
                Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(()),
                result => result,
            },
            Self::Tls(tls) => poll_fn(|cx| tls.poll_shutdown_write(cx)).await,
        }
    }
}

fn poll_tcp<T>(
    cx: &mut Context<'_>,
    tcp: &TcpStream,
    interest: Interest,
    mut operation: impl FnMut() -> io::Result<T>,
) -> Poll<io::Result<T>> {
    loop {
        if interest == Interest::READABLE {
            ready!(tcp.poll_read_ready(cx))?;
        } else {
            ready!(tcp.poll_write_ready(cx))?;
        }
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            result => return Poll::Ready(result),
        }
    }
}

/// Return None before consuming any data when a stream or pipe cannot use the fast path.
pub fn relay_tls<'a>(
    client: &'a dyn outbound::Stream,
    upstream: &'a dyn outbound::Stream,
    prefix: &'a [u8],
    active: &'a Connection,
    manager: &'a SessionManager,
) -> Option<impl Future<Output = io::Result<(u64, u64)>> + Send + 'a> {
    let client = RelayEndpoint::from_stream(client)?;
    let upstream = RelayEndpoint::from_stream(upstream)?;
    let pipe_size = client.socket.pipe_size().max(upstream.socket.pipe_size());
    if pipe_size == 0 {
        return None;
    }
    let pipes = match Pipes::with_size(pipe_size) {
        Ok(pipes) => pipes,
        Err(error) => {
            tracing::debug!(%error, "Failed to create kTLS splice pipes; falling back to userspace copy");
            return None;
        }
    };
    Some(relay_endpoints(
        client,
        upstream,
        prefix,
        pipes,
        active,
        manager,
        HALF_CLOSE_IDLE,
    ))
}

pub async fn relay_shaped(
    client: &mut BoxStream,
    upstream: &mut BoxStream,
    active: &Arc<Connection>,
    manager: &SessionManager,
    buffer: Option<usize>,
) -> io::Result<bool> {
    while can_offload_shaped(&**client) || can_offload_shaped(&**upstream) {
        let result = {
            let mut client = Tagged::new(
                session::TrackedStream::new(&mut *client, active.clone(), manager),
                Side::Client,
            );
            let mut upstream = Tagged::new(&mut *upstream, Side::Outbound);
            let buffer = buffer.unwrap_or(session::relay::RELAY_BUFFER);
            outbound::relay::copy_bidirectional_until(
                &mut client,
                &mut upstream,
                buffer,
                buffer,
                HALF_CLOSE_IDLE,
                |client, upstream| {
                    ready_to_offload(relay_inner(&***client.inner().inner()))
                        || ready_to_offload(relay_inner(&***upstream.inner()))
                },
            )
            .await?
        };
        if matches!(result, RelayOutcome::Complete(_) | RelayOutcome::HalfCloseTimeout(_)) {
            return Ok(matches!(result, RelayOutcome::Complete(_)));
        }
        offload_shaped_or_v2(relay_inner_mut(client))
            .await
            .map_err(|e| tag(e, Side::Client))?;
        offload_shaped_or_v2(relay_inner_mut(upstream))
            .await
            .map_err(|e| tag(e, Side::Outbound))?;
    }
    if let Some(relay) = relay_tls(&**client, &**upstream, &[], active, manager) {
        relay.await?;
        return Ok(false);
    }
    let mut client = Tagged::new(
        session::TrackedStream::new(client, active.clone(), manager),
        Side::Client,
    );
    let mut upstream = Tagged::new(upstream, Side::Outbound);
    session::relay::relay_tcp_with_buffer_size(&mut client, &mut upstream, buffer).await?;
    Ok(false)
}

fn ready_to_offload(stream:&dyn outbound::Stream)->bool {cage_wire::ready_to_offload(stream)}
async fn offload_shaped_or_v2(stream:&mut BoxStream)->io::Result<()> {
    cage_wire::offload(stream).await
}

pub fn can_offload_shaped(stream: &dyn outbound::Stream) -> bool {
    cage_wire::can_offload(relay_inner(stream))
}

pub async fn relay(
    client: &TcpStream,
    upstream: &TcpStream,
    prefix: &[u8],
    pipes: Pipes,
    active: &Connection,
    manager: &SessionManager,
) -> io::Result<(u64, u64)> {
    relay_endpoints(
        RelayEndpoint::plain(client),
        RelayEndpoint::plain(upstream),
        prefix,
        pipes,
        active,
        manager,
        HALF_CLOSE_IDLE,
    )
    .await
}

async fn relay_endpoints(
    mut client: RelayEndpoint<'_>,
    mut upstream: RelayEndpoint<'_>,
    prefix: &[u8],
    pipes: Pipes,
    active: &Connection,
    manager: &SessionManager,
    half_close_idle: Duration,
) -> io::Result<(u64, u64)> {
    upstream
        .socket
        .write_all(&mut upstream.upload, prefix)
        .await
        .map_err(|e| tag(e, Side::Outbound))?;
    active.record_upload(prefix, manager);

    let upload_progress = Progress::new();
    let download_progress = Progress::new();
    let upload = async {
        let (observed, finished) = observe(
            client.socket,
            &mut client.download,
            upstream.socket,
            &mut upstream.upload,
            active,
            manager,
            &upload_progress,
        )
        .await?;
        if finished {
            pipes.upload.recycle();
            return Ok(observed);
        }
        let spliced = forward(
            client.socket,
            &mut client.download,
            upstream.socket,
            &mut upstream.upload,
            pipes.upload,
            (Side::Client, Side::Outbound),
            |bytes| {
                active.record_upload_bytes(bytes, manager);
                upload_progress.record(bytes);
            },
        )
        .await?;
        Ok(observed + spliced)
    };
    let download = forward(
        upstream.socket,
        &mut upstream.download,
        client.socket,
        &mut client.upload,
        pipes.download,
        (Side::Outbound, Side::Client),
        |bytes| {
            active.record_download(bytes, manager);
            download_progress.record(bytes);
        },
    );
    tokio::pin!(upload, download);
    let (up, down) = tokio::select! {
        result = &mut upload => {
            let up = result?;
            let down = finish_half_closed(&mut download, &download_progress, half_close_idle).await?;
            (up, down)
        }
        result = &mut download => {
            let down = result?;
            let up = finish_half_closed(&mut upload, &upload_progress, half_close_idle).await?;
            (up, down)
        }
    };
    Ok((prefix.len() as u64 + up, down))
}

async fn observe(
    client: Endpoint<'_>,
    download: &mut RelayRate,
    upstream: Endpoint<'_>,
    upload: &mut RelayRate,
    active: &Connection,
    manager: &SessionManager,
    progress: &Progress,
) -> io::Result<(u64, bool)> {
    if !active.is_observing() {
        return Ok((0, false));
    }
    let mut buffer = vec![0; session::relay::RELAY_BUFFER];
    let mut total = 0;
    while active.is_observing() {
        let count = client
            .read(download, &mut buffer)
            .await
            .map_err(|e| tag(e, Side::Client))?;
        if count == 0 {
            upstream
                .shutdown()
                .await
                .map_err(|e| tag(e, Side::Outbound))?;
            return Ok((total, true));
        }
        active.record_upload(&buffer[..count], manager);
        upstream
            .write_all(upload, &buffer[..count])
            .await
            .map_err(|e| tag(e, Side::Outbound))?;
        progress.record(count);
        total += count as u64;
    }
    Ok((total, false))
}

async fn forward(
    from: Endpoint<'_>,
    download: &mut RelayRate,
    to: Endpoint<'_>,
    upload: &mut RelayRate,
    pipe: Pipe,
    (from_side, to_side): (Side, Side),
    record: impl Fn(usize),
) -> io::Result<u64> {
    let mut total = 0;
    let mut buffer = Vec::new();
    loop {
        let received = from
            .fill(download, &pipe, &mut buffer)
            .await
            .map_err(|e| tag(e, from_side))?;
        let count = match received {
            Spliced::Pipe(0) | Spliced::Buffered(0) => break,
            Spliced::Pipe(count) => {
                let mut pending = count;
                while pending > 0 {
                    let n = to
                        .drain(upload, &pipe, pending)
                        .await
                        .map_err(|e| tag(e, to_side))?;
                    if n == 0 {
                        return Err(tag(io::ErrorKind::WriteZero.into(), to_side));
                    }
                    pending -= n;
                }
                count
            }
            Spliced::Buffered(count) => {
                to.write_all(upload, &buffer[..count])
                    .await
                    .map_err(|e| tag(e, to_side))?;
                count
            }
        };
        total += count as u64;
        record(count);
    }
    to.shutdown().await.map_err(|e| tag(e, to_side))?;
    // Successful EOF implies every pipe batch was fully drained.
    pipe.recycle();
    Ok(total)
}

fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
    loop {
        // SAFETY: both descriptors are live and neither socket/pipe accepts offsets.
        let moved = unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if moved >= 0 {
            return Ok(moved as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use session::ConnectionMeta;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (connected, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (connected.unwrap(), accepted.unwrap().0)
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
    }

    /// Uplink (userspace during observation, splice afterward) and spliced downlink must be lossless with accurate byte counts under both half-close orders.
    #[tokio::test]
    async fn relays_through_observation_and_splice_with_half_close() {
        for client_first in [true, false] {
            let manager = Arc::new(SessionManager::default());
            // Sessions start passive observation when the protocol is unknown.
            let active = manager.create_active(
                flow::Transport::Tcp,
                ConnectionMeta::default(),
                "DIRECT",
                false,
            );
            assert!(active.is_observing());
            let (mut app, client) = pair().await;
            let (upstream, mut target) = pair().await;
            let relay = {
                let (manager, active) = (manager.clone(), active.clone());
                tokio::spawn(async move {
                    relay(&client, &upstream, b"pre", Pipes::new()?, &active, &manager).await
                })
            };
            let upload = pattern(3 << 20, 1);
            let download = pattern(5 << 20, 2);
            let (sent, received) = (upload.clone(), download.clone());
            let target_side = tokio::spawn(async move {
                let mut data = vec![0; 3 + sent.len()];
                if !client_first {
                    target.write_all(&received).await.unwrap();
                    target.shutdown().await.unwrap();
                }
                target.read_exact(&mut data).await.unwrap();
                assert!(data[..3] == *b"pre" && data[3..] == sent);
                assert_eq!(
                    target.read(&mut [0; 1]).await.unwrap(),
                    0,
                    "uplink EOF must propagate to target"
                );
                if client_first {
                    target.write_all(&received).await.unwrap();
                    target.shutdown().await.unwrap();
                }
            });
            tokio::time::timeout(Duration::from_secs(10), async {
                let (mut app_read, mut app_write) = app.split();
                let write = async {
                    app_write.write_all(&upload).await.unwrap();
                    app_write.shutdown().await.unwrap();
                };
                let mut data = Vec::new();
                let read = app_read.read_to_end(&mut data);
                let (_, read) = tokio::join!(write, read);
                read.unwrap();
                assert!(data == download);
                target_side.await.unwrap();
                let counts = relay.await.unwrap().unwrap();
                assert_eq!(counts, (3 + upload.len() as u64, download.len() as u64));
            })
            .await
            .unwrap();
            assert!(!active.is_observing(), "observation must complete during relay");
            assert_eq!(active.upload_bytes(), 3 + upload.len() as u64);
            assert_eq!(active.download_bytes(), download.len() as u64);
        }
    }

    #[tokio::test]
    async fn stalled_half_close_terminates_after_idle_timeout() {
        let (mut app, client) = pair().await;
        let (upstream, mut target) = pair().await;
        let manager = SessionManager::default();
        let active = manager.create_active(
            flow::Transport::Tcp,
            ConnectionMeta::default(),
            "DIRECT",
            false,
        );

        let relay = tokio::spawn({
            let active = active.clone();
            async move {
                let pipes = Pipes::new().unwrap();
                relay_endpoints(
                    RelayEndpoint::plain(&client),
                    RelayEndpoint::plain(&upstream),
                    b"",
                    pipes,
                    &active,
                    &manager,
                    Duration::from_millis(50),
                )
                .await
            }
        });

        app.write_all(b"hi").await.unwrap();
        app.shutdown().await.unwrap();
        let target_task = tokio::spawn(async move {
            let mut buf = [0u8; 2];
            target.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hi");
            assert_eq!(target.read(&mut [0u8; 8]).await.unwrap(), 0);
            // Target peer neither closes nor replies, remaining stalled until the test ends.
            std::future::pending::<()>().await;
        });

        let counts = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("idle connection after half-close must time out and be reaped")
            .unwrap()
            .unwrap();
        assert_eq!(counts, (2, 0));
        target_task.abort();
    }
}
