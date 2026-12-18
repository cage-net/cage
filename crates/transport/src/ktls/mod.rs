//! Linux TLS 1.3 record-layer handoff, preserving the connection's Rustls key schedule.
mod socket;

use outbound::BoxStream;
use socket::{ALERT, APPLICATION, Cipher, HANDSHAKE, RX, RxSplice, TX};
use socket2::SockRef;
use std::{
    any::Any,
    io::{self, Read},
    net::Shutdown,
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, Interest, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::OnceCell,
};
use tokio_rustls::{
    client,
    rustls::{
        self, ConnectionTrafficSecrets, ProtocolVersion, client::ClientConnectionData,
        kernel::KernelConnection, server::ServerConnectionData,
    },
    server,
};

const MAX_RECORD: usize = 16 * 1024;
const MAX_HANDSHAKE: usize = 64 * 1024 + 1024;
const CHECK_INTERVAL: usize = 1024 * 1024;
const KEY_UPDATE: [u8; 5] = [24, 0, 0, 1, 0];

type Client = client::TlsStream<BoxStream>;
type Server = server::TlsStream<BoxStream>;
type ServerRecords = server::TlsStream<crate::vision::Records>;

enum Kernel {
    Client(KernelConnection<ClientConnectionData>),
    Server(KernelConnection<ServerConnectionData>),
}

impl Kernel {
    fn update(&mut self, direction: libc::c_int) -> io::Result<(u64, ConnectionTrafficSecrets)> {
        match (self, direction) {
            (Self::Client(conn), RX) => conn.update_rx_secret(),
            (Self::Client(conn), _) => conn.update_tx_secret(),
            (Self::Server(conn), RX) => conn.update_rx_secret(),
            (Self::Server(conn), _) => conn.update_tx_secret(),
        }
        .map_err(io::Error::other)
    }
}

/// Returns the socket through the observation wrappers used by the TCP listeners and dialers.
pub fn tcp_ref(stream: &dyn outbound::Stream) -> Option<&TcpStream> {
    let stream = stream as &dyn Any;
    stream
        .downcast_ref::<TcpStream>()
        .or_else(|| {
            stream
                .downcast_ref::<outbound::ObservedTcpStream>()
                .map(|io| io.tcp())
        })
        .or_else(|| {
            stream
                .downcast_ref::<crate::diagnostics::ObservedTcp<TcpStream>>()
                .map(|io| io.inner())
        })
}

enum Socket {
    Plain(TcpStream),
    Observed(outbound::ObservedTcpStream),
    Fingerprint(crate::diagnostics::ObservedTcp<TcpStream>),
}

impl Socket {
    fn from_stream(io: BoxStream) -> Self {
        let io: Box<dyn Any + Send> = io;
        let io = match io.downcast::<TcpStream>() {
            Ok(tcp) => return Self::Plain(*tcp),
            Err(io) => io,
        };
        let io = match io.downcast::<outbound::ObservedTcpStream>() {
            Ok(tcp) => return Self::Observed(*tcp),
            Err(io) => io,
        };
        Self::Fingerprint(*io.downcast().expect("validated fingerprint socket"))
    }

    fn tcp(&self) -> &TcpStream {
        match self {
            Self::Plain(tcp) => tcp,
            Self::Observed(tcp) => tcp.tcp(),
            Self::Fingerprint(tcp) => tcp.inner(),
        }
    }
}

#[derive(Clone, Copy)]
struct Capabilities {
    rekey: bool,
    splice_rx: RxSplice,
}

async fn probe(cipher: Cipher) -> Option<Capabilities> {
    static AES128: OnceCell<Option<Capabilities>> = OnceCell::const_new();
    static AES256: OnceCell<Option<Capabilities>> = OnceCell::const_new();
    static CHACHA: OnceCell<Option<Capabilities>> = OnceCell::const_new();
    let slot = match cipher {
        Cipher::Aes128 => &AES128,
        Cipher::Aes256 => &AES256,
        Cipher::ChaCha20 => &CHACHA,
    };
    *slot
        .get_or_init(|| async {
            let result: io::Result<Capabilities> = async {
                let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
                let tcp = TcpStream::connect(listener.local_addr()?).await?;
                let (peer, _) = listener.accept().await?;
                let rekey = cipher.probe(&tcp)?;
                let splice_rx = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    cipher.probe_rx_splice(&tcp, &peer),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(RxSplice::Unavailable);
                if splice_rx == RxSplice::Unavailable {
                    tracing::debug!(
                        "Linux kTLS RX splice unavailable, using buffered kernel TLS reads"
                    );
                }
                Ok(Capabilities { rekey, splice_rx })
            }
            .await;
            if let Err(error) = &result {
                tracing::debug!(%error, "Linux kTLS unavailable");
            }
            result.ok()
        })
        .await
}

/// Called after the last userspace protocol write has been flushed. A connection
/// that cannot be offloaded is left intact, including any buffered plaintext.
pub async fn offload(stream: &mut BoxStream, pipe_size: usize) -> io::Result<()> {
    offload_with_tcp_lowat(stream, pipe_size, outbound::tcp_tuning::current()).await
}

pub async fn offload_with_tcp_lowat(stream: &mut BoxStream, pipe_size: usize, lowat: Option<u32>) -> io::Result<()> {
    let any = &mut **stream as &mut dyn Any;
    let snapshot = if any.is::<Client>() {
        let (io, conn) = any.downcast_mut::<Client>().unwrap().get_mut();
        snapshot(io, conn)?
    } else if any.is::<Server>() {
        let (io, conn) = any.downcast_mut::<Server>().unwrap().get_mut();
        snapshot(io, conn)?
    } else if let Some(tls) = any.downcast_mut::<ServerRecords>() {
        let (io, conn) = tls.get_mut();
        snapshot(io.inner(), conn)?
    } else {
        return Ok(());
    };
    let Some((tcp, record_limit, secrets)) = snapshot else {
        return Ok(());
    };
    let Some(cipher) = Cipher::of(&secrets.tx.1) else {
        return Ok(());
    };
    let Some(capabilities) = probe(cipher).await else {
        return Ok(());
    };
    let limit = record_limit.saturating_sub(2048);
    if secrets.tx.0 >= limit || secrets.rx.0 >= limit {
        return Ok(());
    }
    if lowat.is_some() {
        outbound::configure_tcp_relay_with_override(tcp, lowat)?;
    } else {
        let _ = outbound::configure_tcp_relay_with_override(tcp, lowat);
    }
    // Probe both directions on a separate socket first. On this socket, neither attaching
    // the ULP nor failing to install the first direction changes the record layer.
    if let Err(error) = socket::attach(tcp).and_then(|()| cipher.install(tcp, RX, secrets.rx)) {
        tracing::debug!(%error, "Linux kTLS receive setup unavailable for this connection");
        return Ok(());
    }
    // The kernel cannot detach a direction after installation. An unexpected failure
    // after RX commits is fatal to this socket.
    cipher.install(tcp, TX, secrets.tx)?;

    let tls = std::mem::replace(stream, Box::new(tokio::io::empty()));
    let tls: Box<dyn Any + Send> = tls;
    let (io, kernel, pending) = if tls.is::<Client>() {
        let (io, mut conn) = tls.downcast::<Client>().unwrap().into_inner();
        let pending = drain(conn.reader())?;
        let kernel = conn
            .dangerous_into_buffered_kernel_connection()
            .map_err(io::Error::other)?;
        (io, Kernel::Client(kernel), pending)
    } else {
        let (io, mut conn) = match tls.downcast::<Server>() {
            Ok(tls) => tls.into_inner(),
            Err(tls) => {
                let (io, conn) = tls.downcast::<ServerRecords>().unwrap().into_inner();
                (io.into_inner(), conn)
            }
        };
        let pending = drain(conn.reader())?;
        let kernel = conn
            .dangerous_into_buffered_kernel_connection()
            .map_err(io::Error::other)?;
        (io, Kernel::Server(kernel), pending)
    };
    *stream = Box::new(Stream {
        io: Socket::from_stream(io),
        pipe_size,
        cipher,
        capabilities,
        limit,
        state: Mutex::new(State {
            kernel,
            pending,
            pending_offset: 0,
            control: Vec::new(),
            read_closed: false,
            write_closed: false,
            update_requested: false,
            tx_budget: 0,
            rx_calls: 0,
            rx_updates: 0,
            rx_error: None,
        }),
    });
    Ok(())
}

fn snapshot<'a, D>(
    io: &'a BoxStream,
    conn: &mut rustls::ConnectionCommon<D>,
) -> io::Result<Option<(&'a TcpStream, u64, rustls::ExtractedSecrets)>> {
    let Some(tcp) = tcp_ref(&**io) else {
        return Ok(None);
    };
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Ok(None);
    }
    let Some(suite) = conn
        .negotiated_cipher_suite()
        .and_then(|suite| suite.tls13())
    else {
        return Ok(None);
    };
    // Complete only the buffered record, without reading a new TLS record ahead.
    // If its tail is still in flight, keep the original Rustls stream.
    struct Remainder<'a> {
        tcp: &'a TcpStream,
        remaining: usize,
    }
    impl Read for Remainder<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = self.remaining.min(buf.len());
            if len == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = self.tcp.try_read(&mut buf[..len])?;
            self.remaining -= n;
            Ok(n)
        }
    }
    while let Some(remaining) = conn.buffered_tls_record_remaining() {
        match conn.read_tls(&mut Remainder { tcp, remaining }) {
            Ok(0) => return Ok(None),
            Ok(_) => {
                conn.process_new_packets().map_err(io::Error::other)?;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(conn
        .dangerous_buffered_kernel_secrets()
        .ok()
        .flatten()
        .map(|secrets| (tcp, suite.common.confidentiality_limit, secrets)))
}

fn drain(mut reader: rustls::Reader<'_>) -> io::Result<Vec<u8>> {
    let mut buffered = Vec::new();
    match reader.read_to_end(&mut buffered) {
        Ok(_) => Ok(buffered),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(buffered),
        Err(error) => Err(error),
    }
}

pub struct Stream {
    io: Socket,
    state: Mutex<State>,
    cipher: Cipher,
    capabilities: Capabilities,
    limit: u64,
    pipe_size: usize,
}

pub fn with_read_prefix(mut stream: BoxStream, mut prefix: Vec<u8>) -> BoxStream {
    if !prefix.is_empty() {
        if let Some(tls) = (&mut *stream as &mut dyn Any).downcast_mut::<Stream>() {
            let state = tls.state.get_mut().unwrap();
            prefix.extend_from_slice(&state.pending[state.pending_offset..]);
            state.pending = prefix;
            state.pending_offset = 0;
            return stream;
        }
    }
    outbound::with_read_prefix(stream, prefix)
}

struct State {
    kernel: Kernel,
    pending: Vec<u8>,
    pending_offset: usize,
    control: Vec<u8>,
    read_closed: bool,
    write_closed: bool,
    update_requested: bool,
    tx_budget: usize,
    rx_calls: usize,
    rx_updates: u8,
    rx_error: Option<io::Error>,
}

impl State {
    fn take_pending(&mut self, bytes: &mut [u8]) -> usize {
        let data = &self.pending[self.pending_offset..];
        let n = data.len().min(bytes.len());
        bytes[..n].copy_from_slice(&data[..n]);
        self.pending_offset += n;
        if self.pending_offset == self.pending.len() && n > 0 {
            self.pending = Vec::new();
            self.pending_offset = 0;
        }
        n
    }
}

impl Stream {
    pub fn tcp(&self) -> &TcpStream {
        self.io.tcp()
    }

    pub fn pipe_size(&self) -> usize {
        self.pipe_size
    }

    fn handle(
        &self,
        state: &mut State,
        record: socket::Record,
        bytes: &[u8],
    ) -> io::Result<Option<usize>> {
        match record.ty {
            APPLICATION if state.control.is_empty() => {
                if record.len != 0 {
                    state.rx_updates = 0;
                }
                Ok((record.len != 0).then_some(record.len))
            }
            0 if record.len == 0 && state.control.is_empty() => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "kTLS stream closed without close_notify",
            )),
            ALERT if state.control.is_empty() => {
                if record.end && bytes.len() == 2 && bytes[1] == 0 {
                    state.read_closed = true;
                    Ok(Some(0))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kTLS peer sent a TLS alert",
                    ))
                }
            }
            HANDSHAKE => {
                state.control.extend_from_slice(bytes);
                self.handle_handshake(state, record.end)?;
                Ok(None)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid kTLS record",
            )),
        }
    }

    fn handle_handshake(&self, state: &mut State, record_end: bool) -> io::Result<()> {
        let mut remaining = state.control.as_slice();
        while let [ty, a, b, c, tail @ ..] = remaining {
            let len = u32::from_be_bytes([0, *a, *b, *c]) as usize;
            if len > MAX_HANDSHAKE {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if tail.len() < len {
                break;
            }
            let (payload, rest) = tail.split_at(len);
            match (ty, payload) {
                (4, _) => match &mut state.kernel {
                    Kernel::Client(conn) => conn
                        .handle_new_session_ticket(payload)
                        .map_err(io::Error::other)?,
                    Kernel::Server(_) => return Err(io::ErrorKind::InvalidData.into()),
                },
                (24, [request @ (0 | 1)]) if rest.is_empty() && record_end => {
                    if state.rx_updates == 32 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many consecutive TLS key updates",
                        ));
                    }
                    state.rx_updates += 1;
                    if !self.capabilities.rekey {
                        // This peer's next application record cannot be decrypted on this kernel.
                        state.read_closed = true;
                        state.update_requested = true;
                        remaining = rest;
                        break;
                    }
                    self.cipher
                        .install(self.tcp(), RX, state.kernel.update(RX)?)?;
                    state.rx_calls = 0;
                    state.update_requested |= *request == 1;
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
            remaining = rest;
        }
        let consumed = state.control.len() - remaining.len();
        state.control.drain(..consumed);
        Ok(())
    }

    fn close_write(&self, state: &mut State) -> io::Result<()> {
        if !state.write_closed {
            socket::send_control(self.tcp(), ALERT, &[1, 0])?;
            state.write_closed = true;
            match SockRef::from(self.tcp()).shutdown(Shutdown::Write) {
                Err(error) if error.kind() != io::ErrorKind::NotConnected => return Err(error),
                _ => {}
            }
        }
        Ok(())
    }

    fn manage_tx(&self, state: &mut State) -> io::Result<()> {
        let refresh = if state.tx_budget == 0 && !state.write_closed {
            state.tx_budget = CHECK_INTERVAL;
            self.cipher.sequence(self.tcp(), TX)?
                >= self.limit.saturating_sub(CHECK_INTERVAL as u64)
        } else {
            false
        };
        if !refresh && !state.update_requested {
            return Ok(());
        }
        if !state.write_closed {
            if !self.capabilities.rekey {
                self.close_write(state)?;
            } else {
                socket::send_control(self.tcp(), HANDSHAKE, &KEY_UPDATE)?;
                self.cipher
                    .install(self.tcp(), TX, state.kernel.update(TX)?)?;
                state.tx_budget = CHECK_INTERVAL;
            }
        }
        state.update_requested = false;
        Ok(())
    }

    fn poll_receive<T>(
        &self,
        cx: &mut Context<'_>,
        mut receive: impl FnMut(&mut State) -> io::Result<Option<T>>,
        eof: T,
    ) -> Poll<io::Result<T>> {
        loop {
            let tcp = self.tcp();
            let requested = {
                let mut state = self.state.lock().unwrap();
                if let Some(error) = state.rx_error.take() {
                    return Poll::Ready(Err(error));
                }
                state.update_requested
            };
            if requested {
                ready!(self.poll_send(cx, |state| self.manage_tx(state)))?;
            }
            if self.state.lock().unwrap().read_closed {
                return Poll::Ready(Ok(eof));
            }
            ready!(tcp.poll_read_ready(cx))?;
            let result = tcp.try_io(Interest::READABLE, || {
                let mut state = self.state.lock().unwrap();
                if state.rx_calls == 0 {
                    if self.cipher.sequence(tcp, RX)? >= self.limit {
                        return Err(io::Error::other("kTLS receive record limit reached"));
                    }
                    state.rx_calls = 1024;
                }
                state.rx_calls -= 1;
                receive(&mut state)
            });
            match result {
                Ok(Some(value)) => return Poll::Ready(Ok(value)),
                Ok(None) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    fn poll_send<T>(
        &self,
        cx: &mut Context<'_>,
        mut send: impl FnMut(&mut State) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        let tcp = self.tcp();
        loop {
            ready!(tcp.poll_write_ready(cx))?;
            match tcp.try_io(Interest::WRITABLE, || send(&mut self.state.lock().unwrap())) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return Poll::Ready(result),
            }
        }
    }

    fn recv_plain(&self, state: &mut State, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        let mut short = [0; 2];
        let target = if bytes.len() >= 2 {
            &mut *bytes
        } else {
            &mut short
        };
        let record = socket::recv(self.tcp(), target)?;
        let len = record.len;
        let result = self.handle(state, record, &target[..len])?;
        if bytes.len() < 2
            && let Some(n) = result.filter(|n| *n > 0)
        {
            bytes[0] = short[0];
            state.pending.extend_from_slice(&short[1..n]);
            return Ok(Some(1));
        }
        Ok(result)
    }

    pub fn poll_shutdown_write(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state.lock().unwrap().write_closed {
            return Poll::Ready(Ok(()));
        }
        self.poll_send(cx, |state| self.close_write(state))
    }

    /// Read into a pipe while application records are at the head of the socket.
    /// A control record may require recvmsg, whose application bytes are returned separately.
    pub fn poll_splice_read(
        &self,
        cx: &mut Context<'_>,
        pipe: RawFd,
        count: usize,
        buffer: &mut Vec<u8>,
    ) -> Poll<io::Result<Spliced>> {
        let record_count = count.min(MAX_RECORD);
        {
            let mut state = self.state.lock().unwrap();
            if !state.pending.is_empty() {
                let n = (state.pending.len() - state.pending_offset).min(count);
                buffer.resize(n, 0);
                state.take_pending(buffer);
                return Poll::Ready(Ok(Spliced::Buffered(n)));
            }
        }
        self.poll_receive(
            cx,
            |state| {
                if self.capabilities.splice_rx != RxSplice::Unavailable {
                    match socket::splice(self.tcp().as_raw_fd(), pipe, record_count) {
                        Ok(n) if n > 0 && state.control.is_empty() => {
                            state.rx_updates = 0;
                            let n = if n == MAX_RECORD
                                && self.capabilities.splice_rx == RxSplice::Batch
                            {
                                self.extend_splice(state, pipe, n, count.min(4 * MAX_RECORD))
                            } else {
                                n
                            };
                            return Ok(Some(Spliced::Pipe(n)));
                        }
                        Ok(n) if n > 0 => return Err(io::ErrorKind::InvalidData.into()),
                        Ok(_) => {} // Verify EOF with recvmsg, as splice may consume an empty TLS record.
                        Err(error)
                            if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EIO)) => {}
                        Err(error) => return Err(error),
                    }
                }
                buffer.resize(record_count, 0);
                self.recv_plain(state, buffer)
                    .map(|n| n.map(Spliced::Buffered))
            },
            Spliced::Buffered(0),
        )
    }

    // Never wait on a partly filled pipe. A control record or WouldBlock will be
    // processed on the next read, once these application bytes have been forwarded.
    fn extend_splice(
        &self,
        state: &mut State,
        pipe: RawFd,
        mut total: usize,
        limit: usize,
    ) -> usize {
        while total < limit && state.rx_calls != 0 {
            let requested = (limit - total).min(MAX_RECORD);
            state.rx_calls -= 1;
            match socket::splice(self.tcp().as_raw_fd(), pipe, requested) {
                Ok(count) => {
                    total += count;
                    if count < requested {
                        break;
                    }
                }
                Err(error) => {
                    if error.kind() != io::ErrorKind::WouldBlock
                        && !matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EIO))
                    {
                        state.rx_error = Some(error);
                    }
                    break;
                }
            }
        }
        total
    }

    pub fn poll_splice_write(
        &self,
        cx: &mut Context<'_>,
        pipe: RawFd,
        count: usize,
    ) -> Poll<io::Result<usize>> {
        self.poll_payload(cx, |n| {
            socket::splice(pipe, self.tcp().as_raw_fd(), n.min(count))
        })
    }

    fn poll_payload(
        &self,
        cx: &mut Context<'_>,
        mut send: impl FnMut(usize) -> io::Result<usize>,
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, |state| {
            self.manage_tx(state)?;
            if state.write_closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let n = send(state.tx_budget)?;
            state.tx_budget -= n;
            Ok(n)
        })
    }
}

pub enum Spliced {
    Pipe(usize),
    Buffered(usize),
}

impl Spliced {
    pub fn bytes(&self) -> usize {
        match *self {
            Self::Pipe(n) | Self::Buffered(n) => n,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read_plain(cx, buf)
    }
}

impl Stream {
    pub fn poll_read_plain(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let bytes = buf.initialize_unfilled();
        let pending = self.state.lock().unwrap().take_pending(bytes);
        let n = if pending > 0 {
            pending
        } else {
            ready!(self.poll_receive(cx, |state| self.recv_plain(state, bytes), 0))?
        };
        buf.advance(n);
        Poll::Ready(Ok(()))
    }

    pub fn poll_write_plain(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.poll_payload(cx, |n| socket::send(self.tcp(), &buf[..buf.len().min(n)]))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_plain(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_shutdown_write(cx)
    }
}

#[cfg(test)]
mod tests;
