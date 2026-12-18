//! SOCKS5 inbound protocol handling. Target routing and traffic forwarding are handled by the caller.
use crate::{NO_ACCEPTABLE_METHODS, NO_AUTH, USER_PASSWORD};
use outbound::{Datagrams, Io, Target};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Connect,
    Bind,
    UdpAssociate,
}

pub struct Identity {
    pub user_id: String,
    pub authorization: Option<inbound::users::Authorization>,
}

pub type Authenticator<'a> = dyn Fn(&[u8], &[u8]) -> Option<Identity> + Send + Sync + 'a;

pub struct Listener {
    transport: transport::server::Listener,
    authenticate: Option<Arc<Authenticator<'static>>>,
    udp: bool,
}

impl Listener {
    pub fn new(
        transport: transport::server::Listener,
        authenticate: Option<Arc<Authenticator<'static>>>,
        udp: bool,
    ) -> Self {
        Self {
            transport,
            authenticate,
            udp,
        }
    }
}

impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.transport.local_addr()
    }

    fn serve<'a>(&'a self, accepted: mpsc::Sender<inbound::Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let (tx, mut rx) = mpsc::channel(128);
            let transport = self.transport.serve(tx);
            tokio::pin!(transport);
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    _ = accepted.closed() => return Ok(()),
                    result = &mut transport => return result,
                    _ = sessions.join_next(), if !sessions.is_empty() => {}
                    connection = rx.recv(), if sessions.len() < 128 => {
                        let Some(connection) = connection else { return Ok(()); };
                        let authenticate = self.authenticate.clone();
                        let accepted = accepted.clone();
                        let udp = self.udp;
                        sessions.spawn(async move {
                            let trace = outbound::timing::Trace::default();
                            let handshake = trace.scope(async {
                                let mut stream = connection.stream;
                                let (request, identity) = outbound::timing::measure(
                                    "inbound-handshake", accept_with_auth(&mut stream, authenticate.as_deref()),
                                ).await?;
                                if !udp && request.command == Command::UdpAssociate {
                                    reply(&mut stream, Reply::CommandUnsupported, None).await?;
                                    return Ok(None);
                                }
                                Ok::<_, io::Error>(Some(inbound::Accepted {
                                    timing: Some(trace.clone()),
                                    stream,
                                    request: request.into_authorized_inbound(identity),
                                    peer: connection.peer,
                                    local: connection.local,
                                }))
                            });
                            if let Ok(Ok(Some(request))) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
                                let _ = accepted.send(request).await;
                            }
                        });
                    }
                }
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub command: Command,
    pub target: Target,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reply {
    Succeeded = 0,
    GeneralFailure = 1,
    NotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    TtlExpired = 6,
    CommandUnsupported = 7,
    AddressUnsupported = 8,
}

impl From<io::ErrorKind> for Reply {
    fn from(error: io::ErrorKind) -> Self {
        match error {
            io::ErrorKind::PermissionDenied => Self::NotAllowed,
            io::ErrorKind::NetworkUnreachable => Self::NetworkUnreachable,
            io::ErrorKind::HostUnreachable | io::ErrorKind::NotFound => Self::HostUnreachable,
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            io::ErrorKind::TimedOut => Self::TtlExpired,
            io::ErrorKind::Unsupported => Self::CommandUnsupported,
            _ => Self::GeneralFailure,
        }
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Completes unauthenticated method negotiation and parses the request without pre-reading payload data or sending an early success reply.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<Request> {
    accept_with_auth(stream, None)
        .await
        .map(|(request, _)| request)
}

pub async fn accept_with_auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    authenticate: Option<&Authenticator<'_>>,
) -> io::Result<(Request, Option<Identity>)> {
    if stream.read_u8().await? != 5 {
        return Err(invalid("invalid SOCKS5 version"));
    }
    accept_after_version_with_auth(stream, authenticate).await
}

/// Used when a mixed inbound has already identified and consumed the version byte.
pub async fn accept_after_version<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<Request> {
    accept_after_version_with_auth(stream, None)
        .await
        .map(|(request, _)| request)
}

async fn accept_after_version_with_auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    authenticate: Option<&Authenticator<'_>>,
) -> io::Result<(Request, Option<Identity>)> {
    let method = if authenticate.is_some() {
        USER_PASSWORD
    } else {
        NO_AUTH
    };
    select_method(stream, method).await?;
    let identity = if let Some(authenticate) = authenticate {
        Some(authenticate_password(stream, authenticate).await?)
    } else {
        None
    };
    Ok((read_request(stream).await?, identity))
}

async fn select_method<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: u8,
) -> io::Result<()> {
    let count = stream.read_u8().await? as usize;
    let mut methods = [0; 255];
    stream.read_exact(&mut methods[..count]).await?;
    let accepted = methods[..count].contains(&method);
    let chosen = if accepted {
        method
    } else {
        NO_ACCEPTABLE_METHODS
    };
    stream.write_all(&[5, chosen]).await?;
    stream.flush().await?;
    if !accepted {
        return Err(invalid("unsupported SOCKS5 authentication method"));
    }
    Ok(())
}

async fn read_request<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<Request> {
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[2] != 0 {
        reply(stream, Reply::GeneralFailure, None).await?;
        return Err(invalid("invalid SOCKS5 request"));
    }
    let command = match head[1] {
        1 => Command::Connect,
        2 => Command::Bind,
        3 => Command::UdpAssociate,
        _ => {
            reply(stream, Reply::CommandUnsupported, None).await?;
            return Err(invalid("invalid SOCKS5 command"));
        }
    };
    let host = match head[3] {
        1 => {
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await?;
            IpAddr::from(bytes).to_string()
        }
        4 => {
            let mut bytes = [0; 16];
            stream.read_exact(&mut bytes).await?;
            IpAddr::from(bytes).to_string()
        }
        3 => {
            let length = stream.read_u8().await? as usize;
            let mut bytes = vec![0; length];
            stream.read_exact(&mut bytes).await?;
            match String::from_utf8(bytes) {
                Ok(host) if !host.is_empty() => host,
                _ => {
                    reply(stream, Reply::AddressUnsupported, None).await?;
                    return Err(invalid("invalid SOCKS5 target"));
                }
            }
        }
        _ => {
            reply(stream, Reply::AddressUnsupported, None).await?;
            return Err(invalid("invalid SOCKS5 address type"));
        }
    };
    let port = stream.read_u16().await?;
    if port == 0 && command == Command::Connect {
        reply(stream, Reply::NotAllowed, None).await?;
        return Err(invalid("invalid SOCKS5 target port"));
    }
    Ok(Request {
        command,
        target: Target { host, port },
    })
}

async fn authenticate_password<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    authenticate: &Authenticator<'_>,
) -> io::Result<Identity> {
    let version = stream.read_u8().await?;
    let length = stream.read_u8().await? as usize;
    let mut username = [0; 255];
    let mut password = [0; 255];
    let identity = if version == 1 && length > 0 {
        stream.read_exact(&mut username[..length]).await?;
        let password_length = stream.read_u8().await? as usize;
        stream.read_exact(&mut password[..password_length]).await?;
        if password_length == 0 {
            None
        } else {
            authenticate(&username[..length], &password[..password_length])
        }
    } else {
        None
    };
    stream.write_all(&[1, u8::from(identity.is_none())]).await?;
    stream.flush().await?;
    identity.ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 authentication failed")
    })
}

/// Sends the corresponding reply from the host on routing rejection, outbound failure, or connection establishment.
pub async fn reply<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: Reply,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    let bound = bound.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut bytes = vec![5, status as u8, 0];
    match bound.ip() {
        IpAddr::V4(ip) => {
            bytes.push(1);
            bytes.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes.push(4);
            bytes.extend_from_slice(&ip.octets());
        }
    }
    bytes.extend_from_slice(&bound.port().to_be_bytes());
    stream.write_all(&bytes).await?;
    stream.flush().await
}

pub struct BindListener {
    listener: TcpListener,
    expected: Vec<IpAddr>,
    port: u16,
}

impl BindListener {
    pub async fn listen(mut local: SocketAddr, target: &Target) -> io::Result<Self> {
        let expected = match target.host.parse::<IpAddr>() {
            Ok(ip) if ip.to_canonical().is_unspecified() => Vec::new(),
            Ok(ip) => vec![ip.to_canonical()],
            Err(_) => {
                let ips: Vec<_> = tokio::net::lookup_host((target.host.as_str(), target.port))
                    .await?
                    .map(|address| address.ip().to_canonical())
                    .collect();
                if ips.is_empty() {
                    return Err(io::ErrorKind::HostUnreachable.into());
                }
                ips
            }
        };
        local.set_port(0);
        let listener = TcpListener::bind(local).await?;
        Ok(Self {
            listener,
            expected,
            port: target.port,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn accept(
        self,
        allowed: impl Fn(SocketAddr) -> bool,
    ) -> io::Result<(TcpStream, SocketAddr)> {
        loop {
            let (stream, peer) = self.listener.accept().await?;
            if (self.expected.is_empty() || self.expected.contains(&peer.ip().to_canonical()))
                && (self.port == 0 || self.port == peer.port())
                && allowed(peer)
            {
                let _ = outbound::configure_tcp(&stream);
                return Ok((stream, peer));
            }
        }
    }
}

/// Inbound UDP association: receiving yields the target address, and sending takes the reply source address.
/// Binds to the TCP peer IP and declared UDP port; an unspecified port is learned from the first valid datagram.
/// Once the TCP control connection closes, receiving returns EOF so the host can cancel outbound tasks and release the association.
pub struct UdpAssociation {
    relay: UdpSocket,
    control: tokio::sync::Mutex<outbound::BoxStream>,
    peer: SocketAddr,
    client: Mutex<Option<SocketAddr>>,
}

impl UdpAssociation {
    pub async fn bind(control: TcpStream, listen: SocketAddr, hint: &Target) -> io::Result<Self> {
        let peer = control.peer_addr()?;
        let local = control.local_addr()?;
        Self::bind_io(Box::new(control), listen, hint, peer, local).await
    }

    async fn bind_io(
        mut control: outbound::BoxStream,
        listen: SocketAddr,
        hint: &Target,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> io::Result<Self> {
        let peer_ip = peer.ip().to_canonical();
        let allowed = match hint.host.parse::<IpAddr>() {
            Ok(ip) => ip.to_canonical().is_unspecified() || ip.to_canonical() == peer_ip,
            Err(_) => tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                tokio::net::lookup_host((hint.host.as_str(), hint.port)),
            )
            .await
            .is_ok_and(|addresses| {
                addresses.is_ok_and(|mut addresses| {
                    addresses.any(|addr| addr.ip().to_canonical() == peer_ip)
                })
            }),
        };
        if !allowed {
            reply(&mut control, Reply::NotAllowed, None).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid SOCKS5 UDP source",
            ));
        }
        let relay = match UdpSocket::bind(listen).await {
            Ok(relay) => relay,
            Err(error) => {
                reply(&mut control, Reply::GeneralFailure, None).await?;
                return Err(error);
            }
        };
        let mut bound = relay.local_addr()?;
        if bound.ip().is_unspecified() {
            bound.set_ip(local.ip());
        }
        reply(&mut control, Reply::Succeeded, Some(bound)).await?;
        Ok(Self {
            relay,
            control: tokio::sync::Mutex::new(control),
            peer,
            client: Mutex::new((hint.port != 0).then(|| SocketAddr::new(peer.ip(), hint.port))),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.relay.local_addr()
    }
    pub fn client_addr(&self) -> Option<SocketAddr> {
        *self.client.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Datagrams for UdpAssociation {
    fn send_to<'a>(&'a self, source: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let Some(client) = self.client_addr() else {
                return Ok(());
            };
            let mut packet = crate::udp_header(&source.host, source.port)
                .map_err(|_| invalid("invalid SOCKS5 UDP source address"))?;
            packet.extend_from_slice(payload);
            self.relay.send_to(&packet, client).await?;
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut control = self.control.lock().await;
            let mut byte = [0];
            loop {
                let (packet, source) = tokio::select! {
                    received = outbound::recv_udp(&self.relay) => received?,
                    read = control.read(&mut byte) => {
                        if read? == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
                        continue;
                    }
                };
                if source.ip().to_canonical() != self.peer.ip().to_canonical() {
                    continue;
                }
                if self.client_addr().is_some_and(|client| client != source) {
                    continue;
                }
                let Some((target, offset)) = crate::parse_udp(&packet) else {
                    continue;
                };
                {
                    let mut client = self.client.lock().unwrap_or_else(|e| e.into_inner());
                    match *client {
                        Some(accepted) if accepted != source => continue,
                        None => *client = Some(source),
                        _ => {}
                    }
                }
                return Ok((
                    Target {
                        host: target.host,
                        port: target.port,
                    },
                    packet[offset..].to_vec(),
                ));
            }
        })
    }
}

struct Response;
impl inbound::Responder for Response {
    fn connected<'a>(
        &'a self,
        stream: &'a mut dyn outbound::Stream,
        local: Option<SocketAddr>,
    ) -> Io<'a, ()> {
        Box::pin(reply(stream, Reply::Succeeded, local))
    }

    fn connect_failed<'a>(
        &'a self,
        stream: &'a mut dyn outbound::Stream,
        error: io::ErrorKind,
    ) -> Io<'a, ()> {
        Box::pin(reply(stream, error.into(), None))
    }

    fn respond<'a>(
        &'a self,
        stream: &'a mut dyn outbound::Stream,
        outcome: inbound::Outcome,
    ) -> Io<'a, ()> {
        Box::pin(reply(
            stream,
            match outcome {
                inbound::Outcome::Connected => Reply::Succeeded,
                inbound::Outcome::Rejected => Reply::NotAllowed,
                inbound::Outcome::Failed => Reply::ConnectionRefused,
            },
            None,
        ))
    }
}

struct AssociationRequest(Target);
impl inbound::DatagramAcceptor for AssociationRequest {
    fn open(
        self: Box<Self>,
        control: outbound::BoxStream,
        context: inbound::DatagramContext,
    ) -> Io<'static, std::sync::Arc<dyn inbound::DatagramIngress>> {
        Box::pin(async move {
            let association = UdpAssociation::bind_io(
                control,
                context.listen,
                &self.0,
                context.peer,
                context.local,
            )
            .await?;
            Ok(std::sync::Arc::new(association) as std::sync::Arc<dyn inbound::DatagramIngress>)
        })
    }
}

impl inbound::DatagramIngress for UdpAssociation {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }
    fn source_addr(&self) -> Option<SocketAddr> {
        self.client_addr()
    }
}

impl Request {
    pub fn into_inbound(self) -> inbound::Request {
        self.into_authorized_inbound(None)
    }

    pub fn into_authorized_inbound(self, identity: Option<Identity>) -> inbound::Request {
        let kind = match self.command {
            Command::Connect => inbound::Kind::Tcp {
                initial_upload: Vec::new(),
                completion: inbound::Completion::Bidirectional,
            },
            Command::Bind => inbound::Kind::Bind,
            Command::UdpAssociate => {
                inbound::Kind::Datagrams(Box::new(AssociationRequest(self.target.clone())))
            }
        };
        let (user_id, authorization) = identity
            .map(|identity| (Some(identity.user_id), identity.authorization))
            .unwrap_or_default();
        inbound::Request {
            authorization,
            user_id,
            target: self.target,
            protocol: inbound::InboundProtocol::Socks5,
            kind,
            responder: Box::new(Response),
        }
    }
}
