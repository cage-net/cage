//! TUIC v5 inbound. The protocol only delivers sessions; target dialing and routing are handled by the host.
use crate::codec::{self, Command, Reassembler};
use crate::stream::StopWatch;
use bytes::Bytes;
use inbound::{
    Accepted, Completion, DatagramAcceptor, DatagramContext, DatagramIngress, Kind, Outcome,
    Request, Responder,
};
use outbound::{BoxStream, Datagrams, Io, Target};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU16, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
};
const TIMEOUT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(120);
const MAX_CONNECTIONS: usize = 128;
const MAX_TASKS: usize = 256;
const MAX_ASSOC: usize = 256;
const MAX_PACKET: usize = 128 * 1024;

#[derive(Clone)]
pub struct User {
    pub uuid: [u8; 16],
    pub password: String,
}
/// Protocol handler that does not own a listening socket, used by a shared QUIC entrypoint to hand off handshaked connections.
pub struct Handler {
    users: inbound::users::UserSource<HashMap<[u8; 16], String>>,
    active: tokio::sync::Semaphore,
}

impl Handler {
    pub fn new(users: Vec<User>) -> io::Result<Self> {
        let mut map = HashMap::new();
        for user in users {
            if map.insert(user.uuid, user.password).is_some() {
                return Err(invalid("duplicate TUIC user"));
            }
        }
        Ok(Self {
            users: inbound::users::UserSource::new(map),
            active: tokio::sync::Semaphore::new(MAX_CONNECTIONS),
        })
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.users = self.users.with_registry(registry, |s| {
            s.by_id
                .values()
                .map(|u| (u.uuid, u.password.to_string()))
                .collect()
        });
        self
    }

    pub async fn serve_quic_session(
        &self,
        connection: Connection,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let Ok(_permit) = self.active.try_acquire() else {
            return;
        };
        let (users, auth) = self.users.connection();
        let accepted = auth.sender(accepted);
        auth.run(async move {
            serve_session(connection, users, accepted, local).await;
        })
        .await;
    }
}

pub struct Listener {
    endpoint: Endpoint,
    handler: Handler,
}

impl Listener {
    pub fn new(endpoint: Endpoint, users: Vec<User>) -> io::Result<Self> {
        Ok(Self {
            endpoint,
            handler: Handler::new(users)?,
        })
    }

    /// Subsequent handshakes use the shared user registry; revoking or rotating credentials closes that user's connections.
    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.handler = self.handler.with_user_registry(registry);
        self
    }
}
/// TUIC-specific server transport tuning: caps PTO backoff to match the client.
pub fn tune_transport(transport: &mut quinn::TransportConfig) {
    transport.max_pto_backoff(Some(crate::MAX_PTO_BACKOFF));
}

/// Creates a server UDP socket; see `enlarge_buffers` for buffer sizing.
pub fn socket(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    crate::enlarge_buffers(&socket);
    socket.bind(&address.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn ended() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "TUIC session closed")
}
struct Close(Connection);
impl Drop for Close {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"closed");
    }
}
impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }
    fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let local = self.endpoint.local_addr()?;
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    incoming = self.endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        if tasks.len() >= MAX_CONNECTIONS {
                            incoming.refuse();
                            continue;
                        }
                        let (users, auth) = self.handler.users.connection(); let accepted = auth.sender(accepted.clone());
                        inbound::users::spawn(&mut tasks, async move { auth.run(async move {
                            if let Ok(Ok(connection)) = tokio::time::timeout(TIMEOUT, incoming).await {
                                serve_session(connection, users, accepted, local).await;
                            }
                         }).await; });
                    },
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                }
            }
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            Ok(())
        })
    }
}
async fn serve_session(
    connection: Connection,
    users: Arc<HashMap<[u8; 16], String>>,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
) {
    let _guard = Close(connection.clone());
    let closing = connection.clone();
    inbound::users::on_revoke(move || closing.close(0u32.into(), b"authorization ended"));
    let _ = serve_connection(connection, users, accepted, local).await;
}

struct Association {
    sender: mpsc::Sender<(Target, Vec<u8>)>,
    fragments: Reassembler,
    closed: watch::Sender<bool>,
    last: Instant,
    mode: Mode,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Native,
    Quic,
}
struct State {
    connection: Connection,
    associations: Mutex<HashMap<u16, Association>>,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
    authenticated: watch::Sender<bool>,
    principal: Mutex<Option<[u8; 16]>>,
    sends: Semaphore,
}
impl Drop for State {
    fn drop(&mut self) {
        for (_, a) in self.associations.get_mut().unwrap().drain() {
            let _ = a.closed.send(true);
        }
    }
}
async fn authorized(state: &State) -> io::Result<()> {
    let mut ready = state.authenticated.subscribe();
    tokio::time::timeout(TIMEOUT, async {
        loop {
            if *ready.borrow() {
                return Ok(());
            }
            tokio::select! {
                _ = state.connection.closed() => return Err(ended()),
                changed = ready.changed() => changed.map_err(|_| ended())?,
            }
        }
    })
    .await
    .map_err(|_| ended())?
}

pub fn authenticate(
    connection: &Connection,
    users: &HashMap<[u8; 16], String>,
    data: &[u8],
) -> io::Result<[u8; 16]> {
    if data.len() != 50 || data.get(..2) != Some([5, 0].as_slice()) {
        return Err(invalid("invalid authentication length"));
    }
    let uuid: [u8; 16] = data[2..18].try_into().unwrap();
    let password = users.get(&uuid).ok_or_else(|| invalid("authentication failed"))?;
    let mut token = [0; 32];
    connection
        .export_keying_material(&mut token, &uuid, password.as_bytes())
        .map_err(|_| invalid("authentication failed"))?;
    let difference = token
        .iter()
        .zip(&data[18..])
        .fold(0u8, |acc, (a, b)| acc | (*a ^ *b));
    if difference != 0 {
        return Err(invalid("authentication failed"));
    }
    inbound::users::authorize_uuid(&uuid)?;
    Ok(uuid)
}

pub async fn serve_authenticated(
    connection: Connection,
    uuid: [u8; 16],
    users: Arc<HashMap<[u8; 16], String>>,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
    initial_bi: Vec<BoxStream>,
) -> io::Result<()> {
    serve_connection_inner(
        connection,
        users,
        accepted,
        local,
        Some(uuid),
        initial_bi,
    )
    .await
}

async fn serve_connection(
    connection: Connection,
    users: Arc<HashMap<[u8; 16], String>>,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
) -> io::Result<()> {
    serve_connection_inner(connection, users, accepted, local, None, Vec::new()).await
}

async fn serve_connection_inner(
    connection: Connection,
    users: Arc<HashMap<[u8; 16], String>>,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
    initial_principal: Option<[u8; 16]>,
    initial_bi: Vec<BoxStream>,
) -> io::Result<()> {
    let (authenticated, _) = watch::channel(initial_principal.is_some());
    let state = Arc::new(State {
        connection,
        associations: Mutex::new(HashMap::new()),
        accepted,
        local,
        authenticated,
        principal: Mutex::new(initial_principal),
        sends: Semaphore::new(64),
    });
    let mut tasks = JoinSet::new();
    for stream in initial_bi {
        if tasks.len() < MAX_TASKS {
            let state = state.clone();
            inbound::users::spawn(&mut tasks, async move { let _ = tcp_stream(state, stream).await; });
        }
    }
    let deadline = tokio::time::sleep(TIMEOUT);
    tokio::pin!(deadline);
    let mut idle = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = &mut deadline, if !*state.authenticated.borrow() => return Err(ended()),
            _ = state.connection.closed() => break,
            stream = state.connection.accept_bi() => {
                let Ok((send, recv)) = stream else { break };
                if tasks.len() < MAX_TASKS {
                    let state = state.clone();
                    inbound::users::spawn(&mut tasks, async move { let _ = tcp(state, send, recv).await; });
                }
            },
            stream = state.connection.accept_uni() => {
                let Ok(recv) = stream else { break };
                if tasks.len() < MAX_TASKS {
                    let state = state.clone();
                    let users = users.clone();
                    inbound::users::spawn(&mut tasks, async move {
                        if uni(state.clone(), users, recv).await.is_err() {
                            state.connection.close(1u32.into(), b"invalid command");
                        }
                    });
                }
            },
            packet = state.connection.read_datagram() => {
                let Ok(packet) = packet else { break };
                if *state.authenticated.borrow() {
                    dispatch(&state, &packet, Mode::Native).await?;
                } else if tasks.len() < MAX_TASKS {
                    let state = state.clone();
                    inbound::users::spawn(&mut tasks, async move {
                        if authorized(&state).await.is_ok() {
                            let _ = dispatch(&state, &packet, Mode::Native).await;
                        }
                    });
                }
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            _ = idle.tick() => {
                state.associations.lock().unwrap().retain(|_, association| {
                    let keep = !association.sender.is_closed() && association.last.elapsed() < IDLE;
                    if !keep { let _ = association.closed.send(true); }
                    keep
                });
            },
        }
    }
    for (_, a) in state.associations.lock().unwrap().drain() {
        let _ = a.closed.send(true);
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
async fn uni(
    state: Arc<State>,
    users: Arc<HashMap<[u8; 16], String>>,
    mut recv: RecvStream,
) -> io::Result<()> {
    let data = tokio::time::timeout(TIMEOUT, async {
        let mut header = [0; 2];
        recv.read_exact(&mut header)
            .await
            .map_err(io::Error::other)?;
        if header == [5, 0] {
            let mut data = vec![0; 50];
            data[..2].copy_from_slice(&header);
            recv.read_exact(&mut data[2..])
                .await
                .map_err(io::Error::other)?;
            recv.read_to_end(0).await.map_err(io::Error::other)?;
            Ok::<_, io::Error>(data)
        } else {
            // Do not read or queue unauthenticated datagram bodies.
            authorized(&state).await?;
            let rest = recv
                .read_to_end(MAX_PACKET - 2)
                .await
                .map_err(io::Error::other)?;
            let mut data = Vec::with_capacity(rest.len() + 2);
            data.extend_from_slice(&header);
            data.extend_from_slice(&rest);
            Ok(data)
        }
    })
    .await
    .map_err(|_| ended())??;
    match data.get(..2) {
        Some([5, 0]) => {
            let uuid = authenticate(&state.connection, &users, &data)?;
            {
                let mut principal = state.principal.lock().unwrap();
                if principal.is_some_and(|previous| previous != uuid) {
                    return Err(invalid("connection identity cannot be changed"));
                }
                *principal = Some(uuid);
            }
            state.authenticated.send_replace(true);
            Ok(())
        }
        Some([5, 3]) => {
            authorized(&state).await?;
            if data.len() != 4 {
                return Err(invalid("invalid dissociate length"));
            }
            let id = u16::from_be_bytes([data[2], data[3]]);
            if let Some(a) = state.associations.lock().unwrap().remove(&id) {
                let _ = a.closed.send(true);
            }
            Ok(())
        }
        Some([5, 2]) => {
            authorized(&state).await?;
            dispatch(&state, &data, Mode::Quic).await
        }
        Some([5, 4]) if data.len() == 2 => {
            authorized(&state).await?;
            Ok(())
        }
        _ => Err(invalid("invalid command")),
    }
}
async fn tcp(state: Arc<State>, send: SendStream, recv: RecvStream) -> io::Result<()> {
    let stream: BoxStream = Box::new(QuicStream {
        send,
        recv,
        finished: false,
        stop: StopWatch::default(),
    });
    tcp_stream(state, stream).await
}
async fn tcp_stream(state: Arc<State>, mut stream: BoxStream) -> io::Result<()> {
    let timing = outbound::timing::Trace::default();
    let target = tokio::time::timeout(TIMEOUT, timing.scope(outbound::timing::measure("inbound-handshake", async {
        let mut prefix = [0; 3];
        stream.read_exact(&mut prefix)
            .await
            .map_err(io::Error::other)?;
        if prefix[..2] != [5, 1] {
            return Err(invalid("invalid TCP command"));
        }
        let mut address = vec![prefix[2]];
        let length = match prefix[2] {
            0 => {
                let n = stream.read_u8().await?;
                address.push(n);
                usize::from(n)
            }
            1 => 4,
            2 => 16,
            _ => return Err(invalid("invalid target address")),
        };
        let start = address.len();
        address.resize(start + length + 2, 0);
        stream.read_exact(&mut address[start..])
            .await
            .map_err(io::Error::other)?;
        let target = codec::parse_address(&address)
            .and_then(|(a, _)| a)
            .ok_or_else(|| invalid("invalid target address"))?;
        if target.host.is_empty() || target.port == 0 {
            return Err(invalid("invalid target address"));
        }
        Ok::<_, io::Error>(target)
    })))
    .await
    .map_err(|_| ended())??;
    authorized(&state).await?;
    let item = Accepted {
        timing: Some(timing),
        stream,
        request: Request {
            authorization: None,
            user_id: None,
            target,
            protocol: inbound::InboundProtocol::Tuic,
            kind: Kind::Tcp {
                initial_upload: vec![],
                completion: Completion::Bidirectional,
            },
            responder: Box::new(Reply),
        },
        peer: state.connection.remote_address(),
        local: state.local,
    };
    tokio::time::timeout(TIMEOUT, state.accepted.send(item))
        .await
        .map_err(|_| ended())?
        .map_err(|_| ended())
}
struct Reply;
impl Responder for Reply {
    fn respond<'a>(&'a self, stream: &'a mut dyn outbound::Stream, outcome: Outcome) -> Io<'a, ()> {
        Box::pin(async move {
            match outcome {
                Outcome::Connected => Ok(()),
                _ => stream.shutdown().await,
            }
        })
    }
}
struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    finished: bool,
    stop: StopWatch,
}
impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}
impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let result = AsyncWrite::poll_write(Pin::new(&mut this.send), cx, buf);
        if result.is_pending()
            && let Poll::Ready(error) = this.stop.poll(cx, &this.send)
        {
            return Poll::Ready(Err(error));
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.finished = true;
        }
        result
    }
}
impl Drop for QuicStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
        if !self.finished {
            let _ = self.send.reset(0u32.into());
        }
    }
}
async fn dispatch(state: &Arc<State>, bytes: &[u8], mode: Mode) -> io::Result<()> {
    let Some((Command::Packet(header), used)) = codec::parse(bytes) else {
        return Ok(());
    };
    if bytes.len() - used != usize::from(header.size) {
        return Ok(());
    };
    let id = header.assoc_id;
    let mut created = None;
    {
        let mut map = state.associations.lock().unwrap();
        if !map.contains_key(&id) {
            if map.len() >= MAX_ASSOC {
                return Ok(());
            }
            let (sender, receiver) = mpsc::channel(64);
            let (closed, closed_rx) = watch::channel(false);
            map.insert(
                id,
                Association {
                    sender,
                    fragments: Reassembler::default(),
                    closed,
                    last: Instant::now(),
                    mode,
                },
            );
            created = Some(Factory {
                state: Arc::downgrade(state),
                id,
                receiver: Some(receiver),
                closed: closed_rx,
            });
        }
        let a = map.get_mut(&id).unwrap();
        a.last = Instant::now();
        if a.mode != mode {
            return Ok(());
        }
        if let Some((target, payload)) =
            a.fragments
                .push(header, bytes[used..].to_vec(), Instant::now())
        {
            if !target.host.is_empty() && target.port != 0 {
                let _ = a.sender.try_send((target, payload));
            }
        }
    }
    if let Some(factory) = created {
        let item = Accepted {
            timing: None,
            stream: Box::new(tokio::io::empty()),
            request: Request {
                authorization: None,
                user_id: None,
                target: Target {
                    host: "0.0.0.0".into(),
                    port: 0,
                },
                protocol: inbound::InboundProtocol::Tuic,
                kind: Kind::Datagrams(Box::new(factory)),
                responder: Box::new(Reply),
            },
            peer: state.connection.remote_address(),
            local: state.local,
        };
        let _ = state.accepted.try_send(item);
    }
    Ok(())
}
struct Factory {
    state: Weak<State>,
    id: u16,
    receiver: Option<mpsc::Receiver<(Target, Vec<u8>)>>,
    closed: watch::Receiver<bool>,
}
fn remove(state: &Weak<State>, id: u16, closed: &watch::Receiver<bool>) {
    if let Some(state) = state.upgrade() {
        let mut map = state.associations.lock().unwrap();
        if map
            .get(&id)
            .is_some_and(|a| a.closed.subscribe().same_channel(closed))
        {
            if let Some(a) = map.remove(&id) {
                let _ = a.closed.send(true);
            }
        }
    }
}
impl Drop for Factory {
    fn drop(&mut self) {
        if self.receiver.is_some() {
            remove(&self.state, self.id, &self.closed);
        }
    }
}
impl DatagramAcceptor for Factory {
    fn open(
        mut self: Box<Self>,
        _control: BoxStream,
        _context: DatagramContext,
    ) -> Io<'static, Arc<dyn DatagramIngress>> {
        // Transfer into a Drop-guarded object before returning the future so dropping or cancelling open still releases the association.
        let result = self.state.upgrade().ok_or_else(ended).and_then(|state| {
            if *self.closed.borrow() {
                return Err(ended());
            }
            Ok(Arc::new(Udp {
                state,
                id: self.id,
                receiver: tokio::sync::Mutex::new(self.receiver.take().unwrap()),
                closed: self.closed.clone(),
                next: AtomicU16::new(0),
            }) as Arc<dyn DatagramIngress>)
        });
        Box::pin(async move { result })
    }
}

struct Udp {
    state: Arc<State>,
    id: u16,
    receiver: tokio::sync::Mutex<mpsc::Receiver<(Target, Vec<u8>)>>,
    closed: watch::Receiver<bool>,
    next: AtomicU16,
}
impl Drop for Udp {
    fn drop(&mut self) {
        remove(&Arc::downgrade(&self.state), self.id, &self.closed);
    }
}
impl DatagramIngress for Udp {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.state.local)
    }
    fn source_addr(&self) -> Option<SocketAddr> {
        Some(self.state.connection.remote_address())
    }
}
impl Datagrams for Udp {
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut closed = self.closed.clone();
            let mut receiver = self.receiver.lock().await;
            if *closed.borrow() {
                return Err(ended());
            }
            tokio::select! {biased;_=self.state.connection.closed()=>Err(ended()),_=closed.changed()=>Err(ended()),item=receiver.recv()=>item.ok_or_else(ended)}
        })
    }
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if *self.closed.borrow() {
                return Err(ended());
            }
            let address =
                codec::address(&target.host, target.port).map_err(|_| invalid("invalid target address"))?;
            let mode = self
                .state
                .associations
                .lock()
                .unwrap()
                .get_mut(&self.id)
                .map(|a| {
                    a.last = Instant::now();
                    a.mode
                })
                .ok_or_else(ended)?;
            let packet_id = self.next.fetch_add(1, Ordering::Relaxed);
            match mode {
                Mode::Native => {
                    let max = self
                        .state
                        .connection
                        .max_datagram_size()
                        .ok_or_else(ended)?;
                    let parts = codec::split(payload.len(), max, address.len())
                        .ok_or_else(|| invalid("datagram too large"))?;
                    let total = parts.len() as u8;
                    for (id, range) in parts.into_iter().enumerate() {
                        let mut packet = codec::packet(
                            self.id,
                            packet_id,
                            total,
                            id as u8,
                            range.len() as u16,
                            (id == 0).then_some(&address),
                        );
                        packet.extend_from_slice(&payload[range]);
                        self.state
                            .connection
                            .send_datagram(Bytes::from(packet))
                            .map_err(io::Error::other)?;
                    }
                }
                Mode::Quic => {
                    let size = u16::try_from(payload.len()).map_err(|_| invalid("datagram too large"))?;
                    let _permit =
                        self.state.sends.try_acquire().map_err(|_| {
                            io::Error::new(io::ErrorKind::WouldBlock, "send queue full")
                        })?;
                    tokio::time::timeout(TIMEOUT, async {
                        let mut send = self
                            .state
                            .connection
                            .open_uni()
                            .await
                            .map_err(io::Error::other)?;
                        let mut packet =
                            codec::packet(self.id, packet_id, 1, 0, size, Some(&address));
                        packet.extend_from_slice(payload);
                        send.write_all(&packet).await.map_err(io::Error::other)?;
                        send.finish().map_err(io::Error::other)
                    })
                    .await
                    .map_err(|_| ended())??;
                }
            }
            Ok(())
        })
    }
}
