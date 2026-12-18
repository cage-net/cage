//! VLESS inbound adapter; hands off to the shared handler after parsing and authentication.
use crate::Transport;
use inbound::{
    Accepted, Completion, DatagramAcceptor, DatagramContext, DatagramIngress, Kind, Outcome,
    Request, Responder,
};
use outbound::{BoxStream, Datagrams, Io, Stream, Target};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    net::TcpListener,
    sync::{Mutex, mpsc},
    task::JoinSet,
};
use tokio_rustls::rustls;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct User {
    pub uuid: [u8; 16],
    /// TCP requests for this user must use XTLS Vision; UDP requests carry no flow control.
    pub vision: bool,
}

impl From<[u8; 16]> for User {
    fn from(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            vision: false,
        }
    }
}

pub struct Listener {
    listener: transport::server::Listener,
    users: inbound::users::UserSource<Vec<User>>,
}

/// Listener-less VLESS handler shared with `ingress` (accepts streams after TLS/WS/gRPC transport termination).
pub struct Handler {
    users: inbound::users::UserSource<Vec<User>>,
    transport: Transport,
    vision: bool,
}

impl Handler {
    pub fn new(
        users: impl IntoIterator<Item = impl Into<User>>,
        transport: Transport,
    ) -> io::Result<Self> {
        transport
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let users: Vec<User> = users.into_iter().map(Into::into).collect();
        let vision = users.iter().any(|user| user.vision);
        if vision && !matches!(transport, Transport::Tcp) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vision requires TCP + TLS",
            ));
        }
        Ok(Self {
            users: inbound::users::UserSource::new(users),
            transport,
            vision,
        })
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.vision = true;
        self.users = self.users.with_registry(registry, |s| {
            s.by_id
                .values()
                .map(|u| User {
                    uuid: u.uuid,
                    vision: u.vless_vision,
                })
                .collect()
        });
        self
    }

    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    pub fn wants_vision(&self) -> bool {
        self.vision && matches!(self.transport, Transport::Tcp)
    }

    /// Serve a logical stream whose underlying transport (TCP/WS/gRPC) is already established.
    pub async fn serve_logical_stream(
        &self,
        mut stream: BoxStream,
        vision: Option<transport::vision::Control>,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let (users, auth) = self.users.connection();
        let accepted = auth.sender(accepted);
        let vision = if self.wants_vision() { vision } else { None };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        auth.run(async move {
            let _ = tokio::time::timeout_at(deadline, async {
                let timing = outbound::timing::Trace::default();
                let (request, vision_uuid) = timing
                    .scope(outbound::timing::measure(
                        "inbound-handshake",
                        accept(&mut stream, &users, vision.is_some()),
                    ))
                    .await?;
                if let (Some(uuid), Some(control)) = (vision_uuid, vision) {
                    control.gate_records();
                    stream = Box::new(crate::vision::Vision::server(
                        stream,
                        uuid,
                        control,
                        vec![0, 0],
                    ));
                }
                accepted
                    .send(Accepted {
                        timing: Some(timing),
                        stream,
                        request,
                        peer,
                        local,
                    })
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                Ok::<_, io::Error>(())
            })
            .await;
        })
        .await;
    }

    /// Connection-level handoff: continue TCP/WS/gRPC transport and VLESS handling on an established TLS session.
    pub async fn serve_tls_session(
        &self,
        session: transport::server::TlsSession,
        vision: Option<transport::vision::Control>,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        match &self.transport {
            Transport::Tcp => {
                self.serve_logical_stream(session.into_stream(), vision, peer, local, accepted)
                    .await;
            }
            Transport::WebSocket { path, host } => {
                let Ok(Ok(upgraded)) = tokio::time::timeout_at(
                    deadline,
                    transport::ws::accept(session.into_stream(), path, host.as_deref()),
                )
                .await
                else {
                    return;
                };
                self.serve_logical_stream(Box::new(upgraded), None, peer, local, accepted)
                    .await;
            }
            Transport::Grpc { service_name } => {
                if session.alpn() != Some(b"h2") {
                    return;
                }
                let server_name = session.server_name().map(str::to_owned);
                let ech_accepted = session.ech_accepted();
                let (tx, mut rx) = mpsc::channel::<transport::server::Accepted>(16);
                let slots = Arc::new(tokio::sync::Semaphore::new(128));
                let serve = transport::server::serve_grpc_stream(
                    session.into_stream(),
                    service_name.clone(),
                    peer,
                    local,
                    server_name,
                    ech_accepted,
                    tx,
                    slots,
                );
                tokio::pin!(serve);
                let mut tasks = JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = accepted.closed() => break,
                        _ = &mut serve => break,
                        _ = tasks.join_next(), if !tasks.is_empty() => {}
                        next = rx.recv(), if tasks.len() < 128 => {
                            let Some(conn) = next else { break };
                            let (users, auth) = self.users.connection();
                            let accepted = auth.sender(accepted.clone());
                            inbound::users::spawn(&mut tasks, async move {
                                auth.run(async move {
                                    let mut conn = conn;
                                    let _ = tokio::time::timeout_at(conn.deadline, async {
                                        let timing = outbound::timing::Trace::default();
                                        let (request, _) = timing.scope(outbound::timing::measure("inbound-handshake", accept(&mut conn.stream, &users, false))).await?;
                                        accepted.send(Accepted { timing: Some(timing), stream: conn.stream, request, peer: conn.peer, local: conn.local }).await
                                            .map_err(|_| io::ErrorKind::BrokenPipe)?;
                                        Ok::<_, io::Error>(())
                                    }).await;
                                }).await;
                            });
                        }
                    }
                }
            }
        }
    }
}

impl Listener {
    /// Use a shared user registry for future handshakes; closes active connections on revocation or credential rotation.
    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.listener = self.listener.with_vision(true);
        self.users = self.users.with_registry(registry, |s| s.by_id.values().map(|u| User { uuid: u.uuid, vision: u.vless_vision }).collect());
        self
    }

    pub fn new(
        listener: TcpListener,
        users: impl IntoIterator<Item = impl Into<User>>,
        tls: Option<Arc<rustls::ServerConfig>>,
        transport: Transport,
    ) -> io::Result<Self> {
        let users: Vec<User> = users.into_iter().map(Into::into).collect();
        let vision = users.iter().any(|user| user.vision);
        if vision && (tls.is_none() || !matches!(transport, Transport::Tcp)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vision requires TCP + TLS",
            ));
        }
        Ok(Self {
            listener: transport::server::Listener::new(listener, tls, transport)?
                .with_vision(vision),
            users: inbound::users::UserSource::new(users),
        })
    }

    pub fn new_with_tls(
        listener: TcpListener,
        users: impl IntoIterator<Item = impl Into<User>>,
        tls: Option<transport::server::TlsAcceptor>,
        transport: Transport,
    ) -> io::Result<Self> {
        let users: Vec<User> = users.into_iter().map(Into::into).collect();
        let vision = users.iter().any(|user| user.vision);
        if vision {
            if tls.is_none() || !matches!(transport, Transport::Tcp) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Vision requires TCP + TLS",
                ));
            }
            if tls.as_ref().is_some_and(transport::server::TlsAcceptor::is_ech) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VLESS Vision does not support ECH",
                ));
            }
        }
        Ok(Self {
            listener: transport::server::Listener::with_tls(listener, tls, transport)?
                .with_vision(vision),
            users: inbound::users::UserSource::new(users),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }
    fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let (tx, mut rx) = mpsc::channel::<transport::server::Accepted>(1);
            let serve = self.listener.serve(tx);
            tokio::pin!(serve);
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = accepted.closed() => return Ok(()),
                    result = &mut serve => return result,
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                    connection = rx.recv(), if tasks.len() < 128 => {
                        let Some(connection) = connection else { return Ok(()) };
                        let (users, auth) = self.users.connection();
                        let accepted = auth.sender(accepted.clone());
                        inbound::users::spawn(&mut tasks, async move { auth.run(async move {
                            // Move the whole connection into the task so the transport handshake permit stays held until protocol parsing completes.
                            let mut connection = connection;
                            let _ = tokio::time::timeout_at(connection.deadline, async {
                                let timing = outbound::timing::Trace::default();
                                let (request, vision) = timing.scope(outbound::timing::measure("inbound-handshake", accept(&mut connection.stream, &users, connection.vision.is_some()))).await?;
                                if let (Some(uuid), Some(control)) = (vision, connection.vision) {
                                    control.gate_records();
                                    connection.stream = Box::new(crate::vision::Vision::server(connection.stream, uuid, control, vec![0, 0]));
                                }
                                accepted.send(Accepted { timing: Some(timing), stream: connection.stream, request, peer: connection.peer, local: connection.local }).await
                                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                                Ok::<_, io::Error>(())
                            }).await;
                         }).await; });
                    }
                }
            }
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Read an unsigned protobuf varint.
fn varint(bytes: &mut &[u8]) -> io::Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first().ok_or_else(|| invalid("invalid VLESS addons"))?;
        *bytes = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(invalid("invalid VLESS addons"))
}

/// Extract `flow` (field 1) from protobuf-encoded Addons; ignores `seed` (field 2) and other fields like Xray.
fn flow(mut addons: &[u8]) -> io::Result<&[u8]> {
    let mut flow: &[u8] = &[];
    while !addons.is_empty() {
        let key = varint(&mut addons)?;
        match key & 7 {
            0 => {
                varint(&mut addons)?;
            }
            2 => {
                let length = usize::try_from(varint(&mut addons)?)
                    .ok()
                    .filter(|&length| length <= addons.len())
                    .ok_or_else(|| invalid("invalid VLESS addons"))?;
                let (value, rest) = addons.split_at(length);
                if key >> 3 == 1 {
                    flow = value;
                }
                addons = rest;
            }
            _ => return Err(invalid("invalid VLESS addons")),
        }
    }
    Ok(flow)
}

/// Parse and authenticate a request header. `vision_available` indicates outer TLS 1.3 with direct-copy support.
/// The second tuple element is the user UUID when Vision is active, which the caller uses to wrap the stream.
/// Flow rules match Xray: Vision users must use Vision for TCP (avoiding TLS-in-TLS signatures), and Vision does not carry UDP.
pub async fn accept(
    stream: &mut dyn Stream,
    users: &[User],
    vision_available: bool,
) -> io::Result<(Request, Option<[u8; 16]>)> {
    let mut head = [0; 18];
    stream.read_exact(&mut head).await?;
    // Compare every user without stopping at the first matching byte.
    let matched = users.iter().fold(None, |matched, user| {
        let difference = user
            .uuid
            .iter()
            .zip(&head[1..17])
            .fold(0u8, |diff, (a, b)| diff | (a ^ b));
        if difference == 0 { Some(*user) } else { matched }
    });
    let Some(user) = matched.filter(|_| head[0] == 0) else {
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    inbound::users::authorize_uuid(&user.uuid)?;
    let mut addons = vec![0; usize::from(head[17])];
    stream.read_exact(&mut addons).await?;
    let vision = match flow(&addons)? {
        b"" => false,
        flow if flow == crate::VISION.as_bytes() => true,
        _ => return Err(invalid("unsupported VLESS flow")),
    };
    let (command, target) = crate::codec::read_destination(stream).await?;
    let tcp = command == 1;
    if user.vision != vision && (tcp || vision) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VLESS flow does not match user configuration",
        ));
    }
    if vision && !tcp {
        return Err(invalid("Vision does not carry UDP"));
    }
    if vision && !vision_available {
        return Err(invalid("Vision requires TLS 1.3"));
    }
    let kind = if tcp {
        Kind::Tcp {
            initial_upload: Vec::new(),
            completion: Completion::Bidirectional,
        }
    } else {
        Kind::Datagrams(Box::new(UdpAcceptor(target.clone())))
    };
    let request = Request {
        authorization: None,
        user_id: None,
        target,
        protocol: inbound::InboundProtocol::Vless,
        kind,
        responder: Box::new(Response { vision }),
    };
    Ok((request, vision.then_some(user.uuid)))
}

/// With Vision enabled, the framing wrapper writes the response header unframed before the first frame, so only flush here.
struct Response {
    vision: bool,
}
impl Responder for Response {
    fn respond<'a>(&'a self, stream: &'a mut dyn Stream, outcome: Outcome) -> Io<'a, ()> {
        Box::pin(async move {
            match outcome {
                Outcome::Connected => {
                    if !self.vision {
                        stream.write_all(&[0, 0]).await?;
                    }
                    stream.flush().await
                }
                Outcome::Rejected | Outcome::Failed => stream.shutdown().await,
            }
        })
    }
}

struct UdpAcceptor(Target);
impl DatagramAcceptor for UdpAcceptor {
    fn open(
        self: Box<Self>,
        mut control: BoxStream,
        context: DatagramContext,
    ) -> Io<'static, Arc<dyn DatagramIngress>> {
        Box::pin(async move {
            control.write_all(&[0, 0]).await?;
            control.flush().await?;
            let (read, write) = tokio::io::split(control);
            Ok(Arc::new(UdpIngress {
                target: self.0,
                peer: context.peer,
                local: context.local,
                read: Mutex::new(UdpRead {
                    stream: read,
                    pending: Vec::new(),
                }),
                write: Mutex::new(UdpWrite {
                    stream: write,
                    pending: Vec::new(),
                    offset: 0,
                }),
            }) as Arc<dyn DatagramIngress>)
        })
    }
}
struct UdpRead {
    stream: ReadHalf<BoxStream>,
    pending: Vec<u8>,
}
struct UdpWrite {
    stream: WriteHalf<BoxStream>,
    pending: Vec<u8>,
    offset: usize,
}
impl UdpWrite {
    async fn drain(&mut self) -> io::Result<()> {
        while self.offset < self.pending.len() {
            let n = self.stream.write(&self.pending[self.offset..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.offset += n;
        }
        self.stream.flush().await?;
        self.pending.clear();
        self.offset = 0;
        Ok(())
    }
}
struct UdpIngress {
    target: Target,
    peer: SocketAddr,
    local: SocketAddr,
    read: Mutex<UdpRead>,
    write: Mutex<UdpWrite>,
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
        Box::pin(async move {
            // This is the reply source, not a new destination. A domain target is
            // resolved by the outbound and replies carry its actual IP address.
            if target.port != self.target.port
                || (target.host != self.target.host
                    && self.target.host.parse::<IpAddr>().is_ok_and(|expected| {
                        target.host.parse::<IpAddr>() != Ok(expected)
                    }))
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let length = u16::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
            let mut write = self.write.lock().await;
            if !write.pending.is_empty() {
                write.drain().await?;
            }
            crate::udp::encode_frame(&mut write.pending, length, payload);
            write.drain().await
        })
    }
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut read = self.read.lock().await;
            loop {
                if read.pending.len() >= 2 {
                    let length =
                        usize::from(u16::from_be_bytes([read.pending[0], read.pending[1]]));
                    if read.pending.len() >= length + 2 {
                        let payload = read.pending[2..length + 2].to_vec();
                        read.pending.drain(..length + 2);
                        return Ok((self.target.clone(), payload));
                    }
                }
                let mut chunk = [0; 4096];
                let count = read.stream.read(&mut chunk).await?;
                if count == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                read.pending.extend_from_slice(&chunk[..count]);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Tls, Vless};
    use outbound::{Exit, Outbound};
    use std::time::Duration;
    use tokio::net::UdpSocket;
    const USER: [u8; 16] = [42; 16];

    fn certified() -> (
        Arc<rustls::ServerConfig>,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
        (Arc::new(config), cert.cert.der().clone())
    }

    fn tls_config() -> Arc<rustls::ServerConfig> {
        certified().0
    }

    /// Inner TLS client trusting only `certificate`.
    fn inner_client(
        certificate: rustls::pki_types::CertificateDer<'static>,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> tokio_rustls::TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
    }

    const VISION_USER: User = User {
        uuid: USER,
        vision: true,
    };

    #[tokio::test]
    async fn ungated_tls_reads_two_ready_records_together() {
        let (config, certificate) = certified();
        let server = transport::server::TlsAcceptor::from(config);
        let client = inner_client(certificate, &rustls::version::TLS13);
        let (left, right) = tokio::io::duplex(64 * 1024);
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let (client, server) = tokio::join!(
            client.connect(name, left),
            server.accept_with_vision(Box::new(right)),
        );
        let mut client = client.unwrap();
        let (session, _control) = server.unwrap();
        client.write_all(&[1; 16 * 1024]).await.unwrap();
        client.write_all(&[2; 16 * 1024]).await.unwrap();
        client.flush().await.unwrap();
        let mut received = vec![0; 32 * 1024];
        let n = session.into_stream().read(&mut received).await.unwrap();
        assert_eq!(n, received.len());
        assert_eq!(received[..16 * 1024], [1; 16 * 1024]);
        assert_eq!(received[16 * 1024..], [2; 16 * 1024]);
    }

    async fn proxy(tls: bool, websocket: bool) -> (Vless, tokio::task::JoinHandle<()>) {
        proxy_with(tls, websocket, USER.into(), None).await
    }

    async fn proxy_with(
        tls: bool,
        websocket: bool,
        user: User,
        flow: Option<&str>,
    ) -> (Vless, tokio::task::JoinHandle<()>) {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let transport = if websocket {
            Transport::WebSocket {
                path: "/proxy".into(),
                host: None,
            }
        } else {
            Transport::Tcp
        };
        let listener =
            Listener::new(socket, [user], tls.then(tls_config), transport.clone()).unwrap();
        let (tx, mut rx) = mpsc::channel::<Accepted>(16);
        let task = tokio::spawn(async move {
            let mut workers = JoinSet::new();
            let serve = inbound::Listener::serve(&listener, tx);
            tokio::pin!(serve);
            loop {
                tokio::select! {
                    _ = &mut serve => break,
                    _ = workers.join_next(), if !workers.is_empty() => {},
                    request = rx.recv() => {
                        let Some(mut accepted) = request else { break };
                        workers.spawn(async move {
                            let target = accepted.request.target.clone();
                            match accepted.request.kind {
                                Kind::Bind => unreachable!("unexpected VLESS request"),
                                Kind::Tcp { .. } => {
                                    let mut remote = tokio::net::TcpStream::connect((target.host.as_str(), target.port)).await.unwrap();
                                    accepted.request.responder.respond(&mut *accepted.stream, Outcome::Connected).await.unwrap();
                                    tokio::io::copy_bidirectional(&mut accepted.stream, &mut remote).await.unwrap();
                                }
                                Kind::Datagrams(factory) => {
                                    let ingress = factory.open(accepted.stream, DatagramContext { listen: accepted.local, local: accepted.local, peer: accepted.peer }).await.unwrap();
                                    let outbound = outbound::Direct.udp_session(Exit::default()).await.unwrap();
                                    loop {
                                        tokio::select! {
                                            received = ingress.recv_from() => {
                                                let Ok((destination,payload)) = received else { break };
                                                outbound.send_to(&destination,&payload).await.unwrap();
                                            }
                                            received = outbound.recv_from() => {
                                                let (source,payload) = received.unwrap();
                                                ingress.send_to(&source,&payload).await.unwrap();
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
        (
            Vless::new(Config {
                server: Target {
                    host: "127.0.0.1".into(),
                    port,
                },
                uuid: USER,
                flow: flow.map(str::to_owned),
                tls: tls.then(|| Tls {
                    client_fingerprint: None,
                    server_name: Some("localhost".into()),
                    verify_name: None,
                    skip_cert_verify: true,
                    alpn: vec![],
                    ech: None,
                }),
                transport,
            })
            .unwrap(),
            task,
        )
    }

    #[tokio::test]
    async fn real_tcp_udp_over_all_transports() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_target = Target { host: "127.0.0.1".into(), port: tcp.local_addr().unwrap().port() };
            let tcp_task = tokio::spawn(async move {
                let mut tasks = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = tasks.join_next(), if !tasks.is_empty() => {},
                        connection = tcp.accept() => {
                            let (stream,_) = connection.unwrap();
                            inbound::users::spawn(&mut tasks, async move { let (mut read,mut write) = tokio::io::split(stream); tokio::io::copy(&mut read,&mut write).await.unwrap(); write.shutdown().await.unwrap(); });
                        }
                    }
                }
            });
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let udp_target = Target { host: "127.0.0.1".into(), port: udp.local_addr().unwrap().port() };
            let udp_task = tokio::spawn(async move { let mut buffer = [0;65535]; loop { let (n,peer) = udp.recv_from(&mut buffer).await.unwrap(); udp.send_to(&buffer[..n],peer).await.unwrap(); } });
            for (tls, websocket) in [(false,false),(true,false),(false,true),(true,true)] {
                let (client, task) = proxy(tls,websocket).await;
                let stream = client.connect_tcp(&tcp_target, Exit::default()).await.unwrap();
                let (mut read,mut write) = tokio::io::split(stream);
                let payload = vec![73;40000];
                let upload = payload.clone();
                let writer = tokio::spawn(async move { write.write_all(&upload).await.unwrap(); write });
                let mut echoed = vec![0;payload.len()]; read.read_exact(&mut echoed).await.unwrap(); assert_eq!(echoed,payload);
                let mut write = writer.await.unwrap(); write.shutdown().await.unwrap();
                let mut rest = Vec::new(); read.read_to_end(&mut rest).await.unwrap(); assert!(rest.is_empty());
                let session = client.udp_session(Exit::default()).await.unwrap();
                for payload in [vec![],b"dns".to_vec(),vec![17;8000]] {
                    session.send_to(&udp_target,&payload).await.unwrap();
                    assert_eq!(session.recv_from().await.unwrap(),(udp_target.clone(),payload));
                }
                drop(session); task.abort();
            }
            tcp_task.abort(); udp_task.abort();
        }).await.unwrap();
    }

    #[tokio::test]
    async fn domain_udp_replies_use_actual_source_ip() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let ip = tokio::net::lookup_host(("localhost", 1))
                .await
                .unwrap()
                .next()
                .unwrap()
                .ip();
            let echo = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
            let target = Target {
                host: "localhost".into(),
                port: echo.local_addr().unwrap().port(),
            };
            let echo_task = tokio::spawn(async move {
                let mut buffer = [0; 100];
                loop {
                    let (n, peer) = echo.recv_from(&mut buffer).await.unwrap();
                    echo.send_to(&buffer[..n], peer).await.unwrap();
                }
            });
            for (tls, websocket) in [(false, false), (true, false), (false, true), (true, true)] {
                let (client, proxy) = proxy(tls, websocket).await;
                let session = client.udp_session(Exit::default()).await.unwrap();
                session.send_to(&target, b"domain").await.unwrap();
                assert_eq!(
                    session.recv_from().await.unwrap(),
                    (target.clone(), b"domain".to_vec())
                );
                drop(session);
                proxy.abort();
            }
            echo_task.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tcp_and_tls_preserve_reply_after_client_fin() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for tls in [false, true] {
                let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target = Target {
                    host: "127.0.0.1".into(),
                    port: target_listener.local_addr().unwrap().port(),
                };
                let remote = tokio::spawn(async move {
                    let (mut stream, _) = target_listener.accept().await.unwrap();
                    let mut request = Vec::new();
                    stream.read_to_end(&mut request).await.unwrap();
                    assert_eq!(request, b"request-before-fin");
                    stream.write_all(b"reply-after-fin").await.unwrap();
                    stream.shutdown().await.unwrap();
                });
                let (client, proxy) = proxy(tls, false).await;
                let mut stream = client.connect_tcp(&target, Exit::default()).await.unwrap();
                stream.write_all(b"request-before-fin").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"reply-after-fin", "TLS={tls}");
                remote.await.unwrap();
                proxy.abort();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bad_uuid_and_unsupported_addons_never_reach_handler() {
        for (uuid, addons) in [([1; 16], 0), (USER, 1)] {
            let listener = Listener::new(
                TcpListener::bind("127.0.0.1:0").await.unwrap(),
                vec![USER],
                None,
                Transport::Tcp,
            )
            .unwrap();
            let address = listener.local_addr().unwrap();
            let (tx, mut rx) = mpsc::channel(1);
            let task = tokio::spawn(async move {
                inbound::Listener::serve(&listener, tx).await.unwrap();
            });
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut request = crate::codec::request(uuid, "127.0.0.1", 80).unwrap();
            request[17] = addons;
            stream.write_all(&request).await.unwrap();
            let mut response = [0; 2];
            let result = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut response))
                .await
                .unwrap();
            assert!(matches!(result, Ok(0) | Err(_)));
            assert!(rx.try_recv().is_err());
            task.abort();
        }
    }

    /// After several inner TLS 1.3 round-trips between client and target, both ends must switch to bidirectional direct copy intact.
    #[tokio::test]
    async fn vision_switches_both_ends_to_direct_copy() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = socket.local_addr().unwrap().port();
            let listener = transport::server::Listener::new(socket, Some(tls_config()), Transport::Tcp)
                .unwrap()
                .with_vision(true);
            let (tx, mut rx) = mpsc::channel(1);
            let serving = tokio::spawn(async move {
                let _ = listener.serve(tx).await;
            });
            let client = transport::Client::new(
                Target { host: "127.0.0.1".into(), port },
                Some(Tls { client_fingerprint: None, server_name: Some("localhost".into()), verify_name: None, skip_cert_verify: true, alpn: vec![], ech: None }),
                Transport::Tcp,
                None,
            )
            .unwrap();
            let (stream, client_control) = client.connect_vision(Exit::default()).await.unwrap();
            let request = crate::codec::with_vision(crate::codec::request(USER, "127.0.0.1", 443).unwrap());
            let outer = crate::vision::Vision::new(crate::VlessStream::new(stream, request), USER, client_control.clone());
            let (inner_config, certificate) = certified();
            let target = tokio::spawn(async move {
                let mut accepted = rx.recv().await.unwrap();
                let control = accepted.vision.clone().expect("outer transport is TLS 1.3");
                let (request, vision) = accept(&mut *accepted.stream, &[VISION_USER], true).await.unwrap();
                assert_eq!(vision, Some(USER));
                control.gate_records();
                let mut relay = crate::vision::Vision::server(accepted.stream, USER, control.clone(), vec![0, 0]);
                request.responder.respond(&mut relay, Outcome::Connected).await.unwrap();
                let mut inner = tokio_rustls::TlsAcceptor::from(inner_config).accept(relay).await.unwrap();
                let mut buffer = vec![0; 65536];
                loop {
                    let n = inner.read(&mut buffer).await.unwrap();
                    if n == 0 { break; }
                    inner.write_all(&buffer[..n]).await.unwrap();
                    inner.flush().await.unwrap();
                }
                inner.shutdown().await.unwrap();
                control
            });
            let mut inner = inner_client(certificate, &rustls::version::TLS13)
                .connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), outer)
                .await
                .unwrap();
            for size in [5, 32768, 262144] {
                let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
                let (mut read, mut write) = tokio::io::split(inner);
                let payload = data.clone();
                let writer = tokio::spawn(async move { write.write_all(&payload).await.unwrap(); write.flush().await.unwrap(); write });
                let mut received = vec![0; size];
                read.read_exact(&mut received).await.unwrap();
                assert_eq!(received, data);
                inner = read.unsplit(writer.await.unwrap());
            }
            inner.shutdown().await.unwrap();
            let mut tail = Vec::new();
            inner.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            let server_control = target.await.unwrap();
            assert!(client_control.is_direct(), "client did not switch to direct copy");
            assert!(server_control.is_direct(), "server did not switch to direct copy");
            serving.abort();
        })
        .await
        .unwrap();
    }

    /// Carry plaintext, inner TLS 1.2, and inner TLS 1.3 through the full inbound pipeline; Vision users' UDP carries no flow.
    #[tokio::test]
    async fn vision_inbound_relays_tcp_and_udp() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (client, proxy) = proxy_with(true, false, VISION_USER, Some(crate::VISION)).await;
            let (inner_config, certificate) = certified();
            for version in [None, Some(&rustls::version::TLS12), Some(&rustls::version::TLS13)] {
                let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target = Target { host: "127.0.0.1".into(), port: echo.local_addr().unwrap().port() };
                let acceptor = version.map(|_| tokio_rustls::TlsAcceptor::from(inner_config.clone()));
                let server = tokio::spawn(async move {
                    let (socket, _) = echo.accept().await.unwrap();
                    let mut stream: BoxStream = match acceptor { Some(acceptor) => Box::new(acceptor.accept(socket).await.unwrap()), None => Box::new(socket) };
                    let mut buffer = [0; 16384];
                    loop {
                        let n = stream.read(&mut buffer).await.unwrap();
                        if n == 0 { break; }
                        stream.write_all(&buffer[..n]).await.unwrap();
                        stream.flush().await.unwrap();
                    }
                    stream.shutdown().await.unwrap();
                });
                let stream = client.connect_tcp(&target, Exit::default()).await.unwrap();
                let mut stream: BoxStream = match version {
                    Some(version) => Box::new(inner_client(certificate.clone(), version).connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), stream).await.unwrap()),
                    None => stream,
                };
                for size in [5, 32768, 262144] {
                    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
                    let (mut read, mut write) = tokio::io::split(stream);
                    let payload = data.clone();
                    let writer = tokio::spawn(async move { write.write_all(&payload).await.unwrap(); write.flush().await.unwrap(); write });
                    let mut received = vec![0; size];
                    read.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, data, "{version:?}");
                    stream = read.unsplit(writer.await.unwrap());
                }
                stream.shutdown().await.unwrap();
                let mut tail = Vec::new();
                stream.read_to_end(&mut tail).await.unwrap();
                assert!(tail.is_empty());
                server.await.unwrap();
            }
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = Target { host: "127.0.0.1".into(), port: socket.local_addr().unwrap().port() };
            let echo = tokio::spawn(async move { let mut b = [0; 256]; let (n, peer) = socket.recv_from(&mut b).await.unwrap(); socket.send_to(&b[..n], peer).await.unwrap(); });
            let udp = client.udp_session(Exit::default()).await.unwrap();
            udp.send_to(&target, b"vision udp").await.unwrap();
            assert_eq!(udp.recv_from().await.unwrap().1, b"vision udp");
            echo.await.unwrap();
            proxy.abort();
        })
        .await
        .unwrap();
    }

    /// Plain TCP requests from Vision users and Vision requests from plain users are both rejected before reaching the handler.
    #[tokio::test]
    async fn mismatched_flow_is_rejected() {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Echo target: if a request were not rejected, the client would receive the echo.
            let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = Target { host: "127.0.0.1".into(), port: echo.local_addr().unwrap().port() };
            let echo = tokio::spawn(async move {
                loop {
                    let (mut stream, _) = echo.accept().await.unwrap();
                    tokio::spawn(async move {
                        let (mut read, mut write) = stream.split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
            });
            // Control case: matching flow echoes normally, proving rejections below are not caused by an unreachable target.
            let (client, proxy) = proxy_with(true, false, VISION_USER, Some(crate::VISION)).await;
            let mut stream = client.connect_tcp(&target, Exit::default()).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            let mut reply = [0; 5];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"hello");
            proxy.abort();
            for (user, flow) in [(VISION_USER, None), (User::from(USER), Some(crate::VISION))] {
                let (client, proxy) = proxy_with(true, false, user, flow).await;
                let mut stream = client.connect_tcp(&target, Exit::default()).await.unwrap();
                let _ = stream.write_all(b"hello").await;
                let mut reply = Vec::new();
                let result = stream.read_to_end(&mut reply).await;
                assert!(result.is_err() || reply.is_empty(), "{user:?} {flow:?}");
                proxy.abort();
            }
            echo.abort();
        })
        .await
        .unwrap();
    }

    #[test]
    fn addons_yield_flow_and_ignore_seed() {
        let mut addons = vec![0x0a, 16];
        addons.extend_from_slice(crate::VISION.as_bytes());
        addons.extend_from_slice(&[0x12, 2, 9, 9]);
        assert_eq!(flow(&addons).unwrap(), crate::VISION.as_bytes());
        assert_eq!(flow(&[0x12, 1, 0]).unwrap(), b"");
        assert_eq!(flow(&[]).unwrap(), b"");
        for malformed in [&[0x0a, 5, 1][..], &[0x0b], &[0x0a, 0x80]] {
            assert!(flow(malformed).is_err(), "{malformed:?}");
        }
    }

    #[tokio::test]
    async fn partial_udp_send_survives_cancellation() {
        let (mut peer, server) = tokio::io::duplex(8);
        let address = "127.0.0.1:1000".parse().unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: 53,
        };
        let ingress = Box::new(UdpAcceptor(target.clone()))
            .open(
                Box::new(server),
                DatagramContext {
                    listen: address,
                    local: address,
                    peer: address,
                },
            )
            .await
            .unwrap();
        let mut response = [0; 2];
        peer.read_exact(&mut response).await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                ingress.send_to(&target, &[17; 20])
            )
            .await
            .is_err()
        );
        let reader = tokio::spawn(async move {
            let mut received = [0; 25];
            peer.read_exact(&mut received).await.unwrap();
            received
        });
        ingress.send_to(&target, b"z").await.unwrap();
        let received = reader.await.unwrap();
        assert_eq!(&received[..2], &[0, 20]);
        assert_eq!(&received[2..22], &[17; 20]);
        assert_eq!(&received[22..], &[0, 1, b'z']);
    }

    #[tokio::test]
    async fn partial_udp_frame_survives_receive_cancellation() {
        let (mut client, mut server) = tokio::io::duplex(100);
        client
            .write_all(&crate::codec::udp_request(USER, "::1", 53).unwrap())
            .await
            .unwrap();
        let (request, _) = accept(&mut server, &[USER.into()], false).await.unwrap();
        let Kind::Datagrams(factory) = request.kind else {
            panic!()
        };
        let address = "[::1]:1000".parse().unwrap();
        let ingress = factory
            .open(
                Box::new(server),
                DatagramContext {
                    listen: address,
                    local: address,
                    peer: address,
                },
            )
            .await
            .unwrap();
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [0, 0]);
        client.write_all(&[0, 4, b'a']).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), ingress.recv_from())
                .await
                .is_err()
        );
        client.write_all(b"bcd").await.unwrap();
        assert_eq!(
            ingress.recv_from().await.unwrap(),
            (
                Target {
                    host: "::1".into(),
                    port: 53
                },
                b"abcd".to_vec()
            )
        );
        assert!(
            ingress
                .send_to(
                    &Target {
                        host: "::1".into(),
                        port: 54
                    },
                    b"wrong"
                )
                .await
                .is_err()
        );
        assert!(
            ingress
                .send_to(
                    &Target {
                        host: "::2".into(),
                        port: 53
                    },
                    b"wrong-ip"
                )
                .await
                .is_err()
        );
        drop(client);
        assert!(ingress.recv_from().await.is_err());
    }
}

#[cfg(test)]
mod dynamic_users_tests {
    use super::*;
    use inbound::Listener as _;

    #[tokio::test]
    async fn revokes_only_changed_users_without_rebinding() {
        let registry = inbound::DynamicUserRegistry::default();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = Listener::new(tcp, Vec::<User>::new(), None, Transport::Tcp)
            .unwrap().with_user_registry(registry.clone());
        let address = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let task = tokio::spawn(async move { listener.serve(tx).await });
        let entry = |uuid| inbound::UserEntry { user_id: "a".into(), uuid: [uuid;16], password: "secret".into(), previous_password: None, vless_vision: false, rate_limit: None, max_connections: None };
        async fn connect(address: SocketAddr, uuid: u8) -> tokio::net::TcpStream {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut request = vec![0];
            request.extend_from_slice(&[uuid;16]);
            request.extend_from_slice(&[0, 1, 0, 80, 1, 127, 0, 0, 1]);
            stream.write_all(&request).await.unwrap();
            stream
        }
        let other = inbound::UserEntry { user_id: "b".into(), uuid: [3;16], password: "other".into(), ..entry(1) };
        registry.sync(1, vec![entry(1), other]).unwrap();
        let mut first = connect(address, 1).await;
        let mut accepted = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await.unwrap().unwrap();
        let mut unaffected = connect(address, 3).await;
        let mut other_accepted = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await.unwrap().unwrap();
        registry.patch(1, 2, vec![entry(2)], &[]).unwrap();
        let mut denied_data = [0];
        assert!(tokio::time::timeout(std::time::Duration::from_secs(1), accepted.stream.read(&mut denied_data)).await.unwrap().is_err());
        drop(accepted);
        assert!(matches!(tokio::time::timeout(std::time::Duration::from_secs(1), first.read(&mut denied_data)).await.unwrap(), Ok(0) | Err(_)));
        unaffected.write_all(b"alive").await.unwrap();
        let mut data = [0;5];
        other_accepted.stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"alive");
        let mut old = connect(address, 1).await;
        let mut byte = [0];
        assert!(matches!(tokio::time::timeout(std::time::Duration::from_secs(1), old.read(&mut byte)).await.unwrap(), Ok(0) | Err(_)));
        let _new = connect(address, 2).await;
        assert!(tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        registry.sync(3, vec![]).unwrap();
        let mut denied = connect(address, 2).await;
        assert!(matches!(tokio::time::timeout(std::time::Duration::from_secs(1), denied.read(&mut byte)).await.unwrap(), Ok(0) | Err(_)));
        task.abort();
    }
}
