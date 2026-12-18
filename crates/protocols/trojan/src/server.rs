//! Trojan inbound authentication and shared routing adapter.
use crate::Transport;
use inbound::{
    Accepted, Completion, DatagramAcceptor, DatagramContext, DatagramIngress, Kind, Outcome,
    Request, Responder,
};
use outbound::{BoxStream, Datagrams, Io, Stream, Target};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    task::JoinSet,
};
use tokio_rustls::rustls;

pub struct Listener {
    listener: transport::server::Listener,
    users: inbound::users::UserSource<Vec<[u8; 56]>>,
}

/// Listenerless Trojan handler shared with `ingress`.
pub struct Handler {
    users: inbound::users::UserSource<Vec<[u8; 56]>>,
    transport: Transport,
}

impl Handler {
    pub fn new(passwords: Vec<String>, transport: Transport) -> io::Result<Self> {
        transport
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if passwords.iter().any(|password| password.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty Trojan user password",
            ));
        }
        Ok(Self {
            users: inbound::users::UserSource::new(
                passwords
                    .iter()
                    .map(|password| crate::password_hash(password))
                    .collect(),
            ),
            transport,
        })
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.users = self.users.with_registry(registry, |s| {
            s.by_id
                .values()
                .map(|u| crate::password_hash(&u.password))
                .collect()
        });
        self
    }

    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    pub async fn serve_logical_stream(
        &self,
        mut stream: BoxStream,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let (users, auth) = self.users.connection();
        let accepted = auth.sender(accepted);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        auth.run(async move {
            let _ = tokio::time::timeout_at(deadline, async {
                let timing = outbound::timing::Trace::default();
                let request = timing
                    .scope(outbound::timing::measure(
                        "inbound-handshake",
                        accept(&mut stream, &users),
                    ))
                    .await?;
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

    pub async fn serve_tls_session(
        &self,
        session: transport::server::TlsSession,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        match &self.transport {
            Transport::Tcp => {
                self.serve_logical_stream(session.into_stream(), peer, local, accepted)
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
                self.serve_logical_stream(Box::new(upgraded), peer, local, accepted)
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
                                        let request = timing.scope(outbound::timing::measure("inbound-handshake", accept(&mut conn.stream, &users))).await?;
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
    /// Uses a shared user registry for subsequent handshakes and closes connections when credentials are revoked or rotated.
    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.users = self.users.with_registry(registry, |s| s.by_id.values().map(|u| crate::password_hash(&u.password)).collect());
        self
    }

    pub fn new(
        listener: TcpListener,
        passwords: Vec<String>,
        tls: Arc<rustls::ServerConfig>,
        transport: Transport,
    ) -> io::Result<Self> {
        if passwords.iter().any(|password| password.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty Trojan user password",
            ));
        }
        Ok(Self {
            listener: transport::server::Listener::new(listener, Some(tls), transport)?,
            users: inbound::users::UserSource::new(
                passwords
                    .iter()
                    .map(|password| crate::password_hash(password))
                    .collect(),
            ),
        })
    }

    pub fn new_with_tls(
        listener: TcpListener,
        passwords: Vec<String>,
        tls: transport::server::TlsAcceptor,
        transport: Transport,
    ) -> io::Result<Self> {
        if passwords.iter().any(|password| password.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty Trojan user password",
            ));
        }
        Ok(Self {
            listener: transport::server::Listener::with_tls(listener, Some(tls), transport)?,
            users: inbound::users::UserSource::new(
                passwords
                    .iter()
                    .map(|password| crate::password_hash(password))
                    .collect(),
            ),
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
                            // Move the whole connection into the task so the transport handshake permit is held until protocol parsing completes.
                            let mut connection = connection;
                            let _ = tokio::time::timeout_at(connection.deadline, async {
                                let timing = outbound::timing::Trace::default();
                                let request = timing.scope(outbound::timing::measure("inbound-handshake", accept(&mut connection.stream, &users))).await?;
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

pub async fn accept(stream: &mut dyn Stream, users: &[[u8; 56]]) -> io::Result<Request> {
    let mut hash = [0; 56];
    stream.read_exact(&mut hash).await?;
    let authenticated = users.iter().fold(false, |matched, user| {
        let difference = user
            .iter()
            .zip(&hash)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b));
        matched | (difference == 0)
    });
    if !authenticated {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    inbound::users::authorize_password_matching(|password| crate::password_hash(password) == hash)?;
    crate::codec::crlf(stream).await?;
    let command = stream.read_u8().await?;
    if command != 1 && command != 3 {
        return Err(invalid("invalid Trojan command"));
    }
    let target = crate::codec::read_address(stream).await?;
    if command == 1 && target.port == 0 {
        return Err(invalid("invalid Trojan target port"));
    }
    crate::codec::crlf(stream).await?;
    let kind = if command == 1 {
        Kind::Tcp {
            initial_upload: Vec::new(),
            completion: Completion::Bidirectional,
        }
    } else {
        Kind::Datagrams(Box::new(UdpAcceptor))
    };
    Ok(Request {
        authorization: None,
        user_id: None,
        target,
        protocol: inbound::InboundProtocol::Trojan,
        kind,
        responder: Box::new(Response),
    })
}

struct Response;
impl Responder for Response {
    fn respond<'a>(&'a self, stream: &'a mut dyn Stream, outcome: Outcome) -> Io<'a, ()> {
        Box::pin(async move {
            match outcome {
                Outcome::Connected => stream.flush().await,
                Outcome::Rejected | Outcome::Failed => stream.shutdown().await,
            }
        })
    }
}

struct UdpAcceptor;
impl DatagramAcceptor for UdpAcceptor {
    fn open(
        self: Box<Self>,
        control: BoxStream,
        context: DatagramContext,
    ) -> Io<'static, Arc<dyn DatagramIngress>> {
        Box::pin(async move {
            Ok(Arc::new(UdpIngress {
                udp: crate::udp::Udp::new(control),
                peer: context.peer,
                local: context.local,
            }) as Arc<dyn DatagramIngress>)
        })
    }
}
struct UdpIngress {
    udp: crate::udp::Udp,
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
