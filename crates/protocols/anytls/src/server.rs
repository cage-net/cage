//! AnyTLS TLS listener. Each logical stream is handed to the common inbound router.
use crate::{
    padding::{DEFAULT, Scheme},
    session::{
        ALERT, FIN, FRAME_PAYLOAD, HEART_REQUEST, HEART_RESPONSE, PADDING, PSH, Reader,
        SERVER_SETTINGS, SETTINGS, SYN, SYN_ACK, WASTE, packet,
    },
    udp::{SERVICE, Udp},
};
use bytes::{Buf, Bytes};
use inbound::{
    Accepted, Completion, DatagramAcceptor, DatagramContext, DatagramIngress, Kind, Outcome,
    Request, Responder,
};
use outbound::{BoxStream, Datagrams, Io, Target};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time,
};
use tokio_rustls::rustls;
use tokio_util::sync::PollSender;

const STREAM_LIMIT: usize = 128;
const WRITE_BATCH: usize = 4;
const UPLOAD_BUFFER: usize = 1024 * 1024;
type Password = [u8; 32];
type Streams = Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<UploadChunk>>>>;

struct UploadChunk {
    data: Bytes,
    _permit: OwnedSemaphorePermit,
}

fn password_hash(password: &str) -> Password {
    Sha256::digest(password.as_bytes()).into()
}

pub struct Listener {
    transport: transport::server::Listener,
    users: inbound::users::UserSource<Vec<Password>>,
}

/// Listener-less AnyTLS handler reused by `ingress`.
pub struct Handler {
    users: inbound::users::UserSource<Vec<Password>>,
    padding: Arc<str>,
}

impl Handler {
    pub fn new(passwords: Vec<String>) -> io::Result<Self> {
        if passwords.iter().any(String::is_empty) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS user password is empty",
            ));
        }
        Ok(Self {
            users: inbound::users::UserSource::new(
                passwords
                    .iter()
                    .map(|password| password_hash(password))
                    .collect(),
            ),
            padding: Arc::from(Scheme::default().digest),
        })
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.users = self.users.with_registry(registry, |snapshot| {
            snapshot
                .by_id
                .values()
                .map(|user| password_hash(&user.password))
                .collect()
        });
        self
    }

    pub async fn serve_stream(
        &self,
        mut stream: BoxStream,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let (users, auth) = self.users.connection();
        let accepted = auth.sender(accepted);
        let padding = self.padding.clone();
        let deadline = time::Instant::now() + Duration::from_secs(10);
        auth.run(async move {
            if !matches!(
                time::timeout_at(deadline, authenticate(&mut stream, &users)).await,
                Ok(Ok(()))
            ) {
                return;
            }
            let _ = serve_session(stream, peer, local, accepted, padding).await;
        })
        .await;
    }
}

impl Listener {
    pub fn new(
        socket: TcpListener,
        passwords: Vec<String>,
        tls: Arc<rustls::ServerConfig>,
    ) -> io::Result<Self> {
        Self::new_with_tls(
            socket,
            passwords,
            transport::server::TlsAcceptor::from_rustls(tls),
        )
    }

    pub fn new_with_tls(
        socket: TcpListener,
        passwords: Vec<String>,
        tls: transport::server::TlsAcceptor,
    ) -> io::Result<Self> {
        if passwords.iter().any(String::is_empty) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS user password is empty",
            ));
        }
        Ok(Self {
            transport: transport::server::Listener::with_tls(
                socket,
                Some(tls),
                transport::Transport::Tcp,
            )?,
            users: inbound::users::UserSource::new(
                passwords
                    .iter()
                    .map(|password| password_hash(password))
                    .collect(),
            ),
        })
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.users = self.users.with_registry(registry, |snapshot| {
            snapshot
                .by_id
                .values()
                .map(|user| password_hash(&user.password))
                .collect()
        });
        self
    }
}

impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.transport.local_addr()
    }

    fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let (tx, mut rx) = mpsc::channel::<transport::server::Accepted>(1);
            let serve = self.transport.serve(tx);
            tokio::pin!(serve);
            let mut tasks = JoinSet::new();
            let padding: Arc<str> = Arc::from(Scheme::default().digest);
            loop {
                tokio::select! {
                    biased;
                    _ = accepted.closed() => return Ok(()),
                    result = &mut serve => return result,
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                    connection = rx.recv() => {
                        let Some(mut connection) = connection else { return Ok(()) };
                        let (users, auth) = self.users.connection();
                        let accepted = auth.sender(accepted.clone());
                        let padding = padding.clone();
                        tasks.spawn(async move {
                            auth.run(async move {
                                if !matches!(time::timeout_at(connection.deadline,
                                    authenticate(&mut connection.stream, &users)).await, Ok(Ok(())))
                                {
                                    return;
                                }
                                // The transport handshake permit is released before serving streams.
                                let (stream, peer, local) = connection.into_stream();
                                let _ = serve_session(stream, peer, local, accepted, padding).await;
                            }).await;
                        });
                    }
                }
            }
        })
    }
}

async fn authenticate(stream: &mut BoxStream, users: &[Password]) -> io::Result<()> {
    let mut digest = [0u8; 32];
    stream.read_exact(&mut digest).await?;
    let matched = users.iter().fold(subtle::Choice::from(0), |matched, hash| {
        matched | hash.ct_eq(&digest)
    });
    if !bool::from(matched) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    inbound::users::authorize_password_matching(|password| {
        bool::from(password_hash(password).ct_eq(&digest))
    })?;
    let mut remaining = usize::from(stream.read_u16().await?);
    let mut padding = [0; 1024];
    while remaining > 0 {
        let read = remaining.min(padding.len());
        stream.read_exact(&mut padding[..read]).await?;
        remaining -= read;
    }
    Ok(())
}

async fn send(tx: &mpsc::Sender<Vec<u8>>, command: u8, id: u32, data: &[u8]) -> io::Result<()> {
    tx.send(packet(command, id, data))
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

async fn write_frames(
    wire: &mut (impl AsyncWrite + Unpin),
    rx: &mut mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let mut frames = Vec::with_capacity(WRITE_BATCH);
    while rx.recv_many(&mut frames, WRITE_BATCH).await > 0 {
        if frames.len() == 1 {
            wire.write_all(&frames[0]).await?;
        } else {
            let mut slices = [IoSlice::new(&[]); WRITE_BATCH];
            for (slice, frame) in slices.iter_mut().zip(&frames) {
                *slice = IoSlice::new(frame);
            }
            let mut pending = &mut slices[..frames.len()];
            while !pending.is_empty() {
                let written = wire.write_vectored(pending).await?;
                if written == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                IoSlice::advance_slices(&mut pending, written);
            }
        }
        wire.flush().await?;
        frames.clear();
    }
    Ok(())
}

async fn serve_session(
    stream: BoxStream,
    peer: SocketAddr,
    local: SocketAddr,
    accepted: mpsc::Sender<Accepted>,
    padding: Arc<str>,
) -> io::Result<()> {
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = Reader::new(read);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
    let streams = Streams::default();
    let upload_buffer = Arc::new(Semaphore::new(UPLOAD_BUFFER));
    let writing = write_frames(&mut write, &mut rx);
    let reading = async {
        let mut version = None;
        let mut latest = 0;
        let mut tasks = JoinSet::new();
        loop {
            let received = tokio::select! {
                result = tasks.join_next(), if !tasks.is_empty() => {
                    let _ = result;
                    continue;
                }
                frame = async {
                    if streams.lock().unwrap().is_empty() {
                        time::timeout(Duration::from_secs(120), reader.next()).await?
                    } else {
                        reader.next().await
                    }
                } => frame?,
            };
            match received.command {
                SETTINGS if version.is_none() => {
                    let settings = std::str::from_utf8(&received.data)
                        .map_err(|_| io::ErrorKind::InvalidData)?;
                    let entries = settings.lines().filter_map(|line| line.split_once('='));
                    let mut peer_version = 1u8;
                    let mut matches_padding = false;
                    for (key, value) in entries {
                        match key {
                            "v" => peer_version = value.parse().unwrap_or(1),
                            "padding-md5" => matches_padding = value == &*padding,
                            _ => {}
                        }
                    }
                    version = Some(peer_version);
                    if !matches_padding {
                        send(&tx, PADDING, 0, DEFAULT.as_bytes()).await?;
                    }
                    if peer_version >= 2 {
                        send(&tx, SERVER_SETTINGS, 0, b"v=2").await?;
                    }
                }
                SYN => {
                    let Some(version) = version else {
                        return Err(io::ErrorKind::InvalidData.into());
                    };
                    let id = received.id;
                    if id <= latest || !received.data.is_empty() {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    latest = id;
                    let (sender, receiver) = mpsc::unbounded_channel();
                    {
                        let mut active = streams.lock().unwrap();
                        if active.len() >= STREAM_LIMIT {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        active.insert(id, sender);
                    }
                    let stream = ServerStream::new(id, receiver, tx.clone(), streams.clone());
                    let response = Response {
                        id,
                        v2: version >= 2,
                        tx: tx.clone(),
                    };
                    let accepted = accepted.clone();
                    tasks.spawn(async move {
                        let _ = prepare_stream(stream, response, accepted, peer, local).await;
                    });
                }
                PSH if !received.data.is_empty() => {
                    let stream = streams.lock().unwrap().get(&received.id).cloned();
                    if let Some(stream) = stream {
                        // Share a bounded upload backlog across streams. A minimum charge
                        // also bounds queue entries when the peer sends tiny frames.
                        let charge = received.data.len().max(4096) as u32;
                        let permit = match upload_buffer.clone().try_acquire_many_owned(charge) {
                            Ok(permit) => permit,
                            Err(_) => tokio::select! {
                                _ = stream.closed() => continue,
                                permit = upload_buffer.clone().acquire_many_owned(charge) =>
                                    permit.expect("upload buffer stays open"),
                            },
                        };
                        let _ = stream.send(UploadChunk {
                            data: received.data,
                            _permit: permit,
                        });
                    }
                }
                FIN => {
                    streams.lock().unwrap().remove(&received.id);
                }
                HEART_REQUEST => send(&tx, HEART_RESPONSE, received.id, &[]).await?,
                ALERT => return Ok(()),
                WASTE | HEART_RESPONSE => {}
                _ => {}
            }
        }
    };
    let result = tokio::select! { result = reading => result, result = writing => result };
    streams.lock().unwrap().clear();
    result
}

struct ServerStream {
    id: u32,
    rx: mpsc::UnboundedReceiver<UploadChunk>,
    peek: Option<UploadChunk>,
    tx: PollSender<Vec<u8>>,
    streams: Streams,
    closed: bool,
}

impl ServerStream {
    fn new(
        id: u32,
        rx: mpsc::UnboundedReceiver<UploadChunk>,
        tx: mpsc::Sender<Vec<u8>>,
        streams: Streams,
    ) -> Self {
        Self {
            id,
            rx,
            peek: None,
            tx: PollSender::new(tx),
            streams,
            closed: false,
        }
    }

    fn close(&mut self) -> bool {
        self.closed = true;
        self.streams.lock().unwrap().remove(&self.id).is_some()
    }
}

impl Drop for ServerStream {
    fn drop(&mut self) {
        if !self.close() {
            return;
        }
        if let Some(tx) = self.tx.get_ref() {
            if let Err(mpsc::error::TrySendError::Full(frame)) =
                tx.try_send(packet(FIN, self.id, &[]))
            {
                let tx = tx.clone();
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    runtime.spawn(async move {
                        let _ = tx.send(frame).await;
                    });
                }
            }
        }
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut chunk = match &mut self.peek {
            Some(chunk) => chunk,
            None => {
                let Some(chunk) = ready!(self.rx.poll_recv(cx)) else {
                    return Poll::Ready(Ok(()));
                };
                self.peek.insert(chunk)
            }
        };
        loop {
            let count = buf.remaining().min(chunk.data.len());
            buf.put_slice(&chunk.data[..count]);
            chunk.data.advance(count);
            if !chunk.data.is_empty() {
                break;
            }
            self.peek = None;
            if buf.remaining() == 0 {
                break;
            }
            let Ok(next) = self.rx.try_recv() else { break };
            chunk = self.peek.insert(next);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.closed || self.rx.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.tx.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let count = buf.len().min(FRAME_PAYLOAD);
        let data = packet(PSH, self.id, &buf[..count]);
        self.tx
            .send_item(data)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            ready!(self.tx.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
            if self.close() {
                let data = packet(FIN, self.id, &[]);
                self.tx
                    .send_item(data)
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            } else {
                self.tx.abort_send();
            }
        }
        Poll::Ready(Ok(()))
    }
}

async fn read_address(stream: &mut ServerStream) -> io::Result<Option<Target>> {
    let mut data = [0u8; 259];
    data[0] = stream.read_u8().await?;
    let (start, address_len) = match data[0] {
        0xff => return Ok(None),
        1 => (1, 4),
        4 => (1, 16),
        3 => {
            data[1] = stream.read_u8().await?;
            (2, usize::from(data[1]))
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let end = start + address_len + 2;
    stream.read_exact(&mut data[start..end]).await?;
    let (bound, _) = socks5::parse_address(&data[..end]).ok_or(io::ErrorKind::InvalidData)?;
    Ok(Some(Target {
        host: bound.host,
        port: bound.port,
    }))
}

async fn prepare_stream(
    mut stream: ServerStream,
    response: Response,
    accepted: mpsc::Sender<Accepted>,
    peer: SocketAddr,
    local: SocketAddr,
) -> io::Result<()> {
    let request = time::timeout(Duration::from_secs(10), async {
        let target = read_address(&mut stream)
            .await?
            .ok_or(io::ErrorKind::InvalidData)?;
        let kind = if target.host == SERVICE && target.port == 0 {
            let connect = stream.read_u8().await? != 0;
            let destination = read_address(&mut stream).await?;
            let destination = if connect {
                Some(
                    destination
                        .filter(|t| !t.host.is_empty() && t.port != 0)
                        .ok_or(io::ErrorKind::InvalidData)?,
                )
            } else {
                None
            };
            Kind::Datagrams(Box::new(UdpAcceptor {
                destination,
                response: response.clone(),
            }))
        } else {
            if target.host.is_empty() || target.port == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Kind::Tcp {
                initial_upload: Vec::new(),
                completion: Completion::Response,
            }
        };
        Ok::<_, io::Error>((target, kind))
    })
    .await;
    let (target, kind) = match request {
        Ok(Ok(request)) => request,
        _ => {
            response.respond(&mut stream, Outcome::Failed).await?;
            return Ok(());
        }
    };
    accepted
        .send(Accepted {
            timing: None,
            peer,
            local,
            stream: Box::new(stream),
            request: Request {
                authorization: None,
                user_id: None,
                target,
                kind,
                protocol: inbound::InboundProtocol::AnyTls,
                responder: Box::new(response),
            },
        })
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

#[derive(Clone)]
struct Response {
    id: u32,
    v2: bool,
    tx: mpsc::Sender<Vec<u8>>,
}

impl Responder for Response {
    fn download_buffer_size(&self) -> Option<usize> {
        Some(FRAME_PAYLOAD)
    }

    fn respond<'a>(&'a self, stream: &'a mut dyn outbound::Stream, outcome: Outcome) -> Io<'a, ()> {
        Box::pin(async move {
            let message: &[u8] = match outcome {
                Outcome::Connected => &[],
                Outcome::Rejected => "target rejected by rule".as_bytes(),
                Outcome::Failed => "failed to connect to target".as_bytes(),
            };
            if self.v2 {
                send(&self.tx, SYN_ACK, self.id, message).await?;
            }
            if !matches!(outcome, Outcome::Connected) {
                stream.shutdown().await?;
            }
            Ok(())
        })
    }
}

struct UdpAcceptor {
    destination: Option<Target>,
    response: Response,
}
impl DatagramAcceptor for UdpAcceptor {
    fn open(
        self: Box<Self>,
        mut control: BoxStream,
        context: DatagramContext,
    ) -> Io<'static, Arc<dyn DatagramIngress>> {
        Box::pin(async move {
            self.response
                .respond(&mut control, Outcome::Connected)
                .await?;
            Ok(Arc::new(UdpIngress {
                udp: Udp::with_destination(control, self.destination),
                peer: context.peer,
                local: context.local,
            }) as Arc<dyn DatagramIngress>)
        })
    }
}

struct UdpIngress {
    udp: Udp,
    peer: SocketAddr,
    local: SocketAddr,
}
impl DatagramIngress for UdpIngress {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn source_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
}
impl Datagrams for UdpIngress {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        self.udp.send_to(target, payload)
    }
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        self.udp.recv_from()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_queued_frames_together_and_releases_only_consumed_permits() {
        let (upload, rx) = mpsc::unbounded_channel();
        let streams = Streams::default();
        let budget = Arc::new(Semaphore::new(2));
        for data in [&b"abc"[..], b"def"] {
            upload
                .send(UploadChunk {
                    data: Bytes::from_static(data),
                    _permit: budget.clone().try_acquire_owned().unwrap(),
                })
                .unwrap();
        }
        streams.lock().unwrap().insert(1, upload);
        let (tx, _wire) = mpsc::channel(1);
        let mut stream = ServerStream::new(1, rx, tx, streams.clone());
        let mut read = [0; 4];
        assert_eq!(stream.read(&mut read).await.unwrap(), 4);
        assert_eq!(&read, b"abcd");
        assert_eq!(budget.available_permits(), 1);
        streams.lock().unwrap().remove(&1);
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(stream.read(&mut read).await.unwrap(), 2);
        assert_eq!(&read[..2], b"ef");
        assert_eq!(stream.read(&mut read).await.unwrap(), 0);
        assert_eq!(budget.available_permits(), 2);
    }

    #[tokio::test]
    async fn batched_writes_preserve_frame_order_when_the_transport_writes_partially() {
        let frames = [
            packet(SYN_ACK, 1, &[]),
            packet(PSH, 1, &[7; 128]),
            packet(HEART_RESPONSE, 0, &[]),
            packet(FIN, 1, &[]),
        ];
        let (tx, mut rx) = mpsc::channel(frames.len());
        let expected = frames.concat();
        for frame in frames {
            tx.send(frame).await.unwrap();
        }
        drop(tx);
        let (mut write, mut read) = tokio::io::duplex(9);
        let writing = async {
            write_frames(&mut write, &mut rx).await.unwrap();
            write.shutdown().await.unwrap();
        };
        let reading = async {
            let mut received = Vec::new();
            read.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
        };
        time::timeout(Duration::from_secs(3), async {
            tokio::join!(writing, reading);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_backlogged_stream_leaves_room_for_another_stream_and_control_frames() {
        time::timeout(Duration::from_secs(3), async {
            let (client, server) = tokio::io::duplex(16 * 1024);
            let (read, mut write) = tokio::io::split(Box::new(client) as BoxStream);
            let mut reader = Reader::new(read);
            let (tx, mut rx) = mpsc::channel(2);
            let addr = SocketAddr::from(([127, 0, 0, 1], 1234));
            let server = tokio::spawn(serve_session(
                Box::new(server),
                addr,
                addr,
                tx,
                Arc::from(Scheme::default().digest),
            ));
            let address = socks5::encode_address("127.0.0.1", 80).unwrap();
            write.write_all(&packet(SETTINGS, 0, b"v=2")).await.unwrap();
            write.write_all(&packet(SYN, 1, &[])).await.unwrap();
            write.write_all(&packet(PSH, 1, &address)).await.unwrap();
            let mut first = rx.recv().await.unwrap().stream;

            for index in 0..8 {
                write
                    .write_all(&packet(PSH, 1, &[index; 8192]))
                    .await
                    .unwrap();
            }
            write
                .write_all(&packet(HEART_REQUEST, 0, &[]))
                .await
                .unwrap();
            write.write_all(&packet(SYN, 2, &[])).await.unwrap();
            write.write_all(&packet(PSH, 2, &address)).await.unwrap();
            write.write_all(&packet(PSH, 2, b"sibling")).await.unwrap();
            let mut second = rx.recv().await.unwrap().stream;
            let mut sibling = [0; 7];
            second.read_exact(&mut sibling).await.unwrap();
            assert_eq!(&sibling, b"sibling");
            loop {
                if reader.next().await.unwrap().command == HEART_RESPONSE {
                    break;
                }
            }
            let mut payload = [0; 8192];
            for index in 0..8 {
                first.read_exact(&mut payload).await.unwrap();
                assert_eq!(payload, [index; 8192]);
            }

            server.abort();
        })
        .await
        .unwrap();
    }
}
