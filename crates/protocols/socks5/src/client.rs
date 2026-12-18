//! SOCKS5 outbound and hop-by-hop TCP/UDP relay.
use crate::HandshakeError;
use outbound::{
    BoxStream, Connected, Connecting, ConnectingWithInfo, ConnectionInfo, Datagrams, Error, Exit,
    Io, Outbound, Target, UdpConnecting, bind_udp, dial_tcp, timing,
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
const MAX_DATAGRAM: usize = 64 * 1024;

fn map_handshake(error: HandshakeError) -> Error {
    match error {
        HandshakeError::Target(_) => Error::InvalidTarget,
        HandshakeError::Io(error) => Error::Connect(error),
        error => Error::Protocol(error.to_string()),
    }
}

async fn resolve_address(target: &Target) -> io::Result<Option<SocketAddr>> {
    Ok(tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .map(|mut addresses| addresses.next())
        .unwrap_or(None))
}

/// SOCKS5 proxy client. TLS protects TCP control and data streams; native UDP still uses separate datagrams.
pub struct Client {
    server: Target,
    dialer: Option<Arc<dyn Outbound>>,
    node_resolver: Option<transport::NodeResolver>,
    credentials: Option<crate::Credentials>,
    tls: Option<(String, transport::TlsClient)>,
    udp: bool,
}

impl Client {
    pub fn new(server: Target) -> Self {
        Self::with_dialer(server, None)
    }

    pub fn with_dialer(server: Target, dialer: Option<Arc<dyn Outbound>>) -> Self {
        Self {
            server,
            dialer,
            node_resolver: None,
            credentials: None,
            tls: None,
            udp: true,
        }
    }

    pub fn with_node_resolver(mut self, resolver: Option<transport::NodeResolver>) -> Self {
        if let Some((name, tls)) = self.tls.take() {
            self.tls = Some((name, tls.with_node_resolver(resolver.clone())));
        }
        self.node_resolver = resolver;
        self
    }

    pub fn with_credentials(mut self, credentials: Option<crate::Credentials>) -> Self {
        self.credentials = credentials;
        self
    }

    pub fn with_tls(mut self, tls: transport::Tls) -> Result<Self, String> {
        let name = tls
            .server_name
            .clone()
            .unwrap_or_else(|| self.server.host.clone());
        self.tls = Some((
            name,
            transport::TlsClient::new(&tls, false)?
                .with_node_resolver(self.node_resolver.clone()),
        ));
        self.udp = false;
        Ok(self)
    }

    pub fn with_udp(mut self, enabled: bool) -> Self {
        self.udp = enabled;
        self
    }

    async fn dial(
        &self,
        target: &Target,
        exit: Exit,
    ) -> Result<(BoxStream, Option<SocketAddr>), Error> {
        if let Some(dialer) = &self.dialer {
            let stream = dialer.connect_tcp(target, exit).await?;
            let endpoint = target
                .host
                .parse()
                .ok()
                .map(|ip| SocketAddr::new(ip, target.port));
            return Ok((stream, endpoint));
        }
        let stream = dial_tcp(target, exit).await?;
        let peer = stream.peer_addr().map_err(Error::Connect)?;
        Ok((outbound::observe_tcp(stream), Some(peer)))
    }

    async fn open(&self, exit: Exit) -> Result<(BoxStream, Option<SocketAddr>), Error> {
        let Some((name, tls)) = &self.tls else {
            return transport::dial_node(
                &self.server,
                self.node_resolver.as_ref(),
                exit,
                |target, exit| async move { self.dial(&target, exit).await },
            )
            .await;
        };
        let peer = Mutex::new(None);
        let stream = tls
            .dial_with(
                transport::TcpTlsRequest::new(&self.server, name),
                |target, exit| {
                    let peer = &peer;
                    async move {
                        let (stream, address) = self.dial(&target, exit).await?;
                        *peer.lock().unwrap() = address;
                        Ok((stream, address))
                    }
                },
                exit,
            )
            .await?
            .stream;
        Ok((stream, peer.into_inner().unwrap()))
    }

    /// Returns the BIND control stream and bound listen address; call `crate::accept_bind` before forwarding traffic.
    pub async fn bind(
        &self,
        target: &Target,
        exit: Exit,
    ) -> Result<(BoxStream, crate::Bound), Error> {
        let request =
            crate::bind_request(&target.host, target.port).map_err(|_| Error::InvalidTarget)?;
        let (mut stream, _) = self.open(exit).await?;
        let bound = crate::negotiate(&mut stream, &request, self.credentials.as_ref())
            .await
            .map_err(map_handshake)?;
        Ok((stream, bound))
    }
}

impl Outbound for Client {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move { Ok(self.connect_tcp_with_info(target, exit).await?.io) })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            let request = crate::connect_request(&target.host, target.port)
                .map_err(|_| Error::InvalidTarget)?;
            let (mut stream, _) = self.open(exit).await?;
            let bound = timing::measure(
                "socks-handshake",
                crate::negotiate(&mut stream, &request, self.credentials.as_ref()),
            )
            .await
            .map_err(map_handshake)?;
            let local_addr = bound
                .host
                .parse()
                .ok()
                .map(|ip| SocketAddr::new(ip, bound.port));
            let info = ConnectionInfo::default().with_local_addr(local_addr);
            Ok(Connected { io: stream, info })
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            if !self.udp {
                return Err(Error::Unsupported);
            }
            let (mut control, peer) = self.open(exit).await?;
            let bound = crate::associate_with_credentials(&mut control, self.credentials.as_ref())
                .await
                .map_err(|error| match error {
                    HandshakeError::Refused(7) | HandshakeError::MethodRejected => {
                        Error::Unsupported
                    }
                    other => map_handshake(other),
                })?;
            if bound.port == 0 {
                return Err(map_handshake(HandshakeError::Malformed));
            }
            let relay = Target {
                host: match bound.host.parse::<IpAddr>() {
                    Ok(ip) if ip.to_canonical().is_unspecified() => {
                        peer.map_or_else(|| self.server.host.clone(), |addr| addr.ip().to_string())
                    }
                    _ => bound.host,
                },
                port: bound.port,
            };
            if let Some(dialer) = &self.dialer {
                let transport = dialer.udp_session(exit).await?;
                return Ok(Box::new(ChainedSocks5Udp {
                    transport,
                    relay,
                    control: tokio::sync::Mutex::new(control),
                }) as Box<dyn Datagrams>);
            }
            let relay = match relay.host.parse::<IpAddr>() {
                Ok(ip) => SocketAddr::new(ip, relay.port),
                Err(_) => resolve_address(&relay)
                    .await
                    .map_err(Error::Connect)?
                    .ok_or(map_handshake(HandshakeError::Malformed))?,
            };
            let socket = bind_udp(exit, relay.is_ipv6()).map_err(Error::Connect)?;
            Ok(Box::new(Socks5Udp {
                socket,
                relay,
                control: tokio::sync::Mutex::new(control),
            }) as Box<dyn Datagrams>)
        })
    }
}

struct ChainedSocks5Udp {
    transport: Box<dyn Datagrams>,
    relay: Target,
    control: tokio::sync::Mutex<BoxStream>,
}

impl Datagrams for ChainedSocks5Udp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let Ok(mut packet) = crate::udp_header(&target.host, target.port) else {
                return Ok(());
            };
            packet.extend_from_slice(payload);
            self.transport.send_to(&self.relay, &packet).await
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            use tokio::io::AsyncReadExt;
            let mut control = self.control.lock().await;
            let mut byte = [0];
            loop {
                tokio::select! {
                    received = self.transport.recv_from() => {
                        let (source, packet) = received?;
                        if source.port != self.relay.port { continue; }
                        if let Ok(ip) = self.relay.host.parse::<IpAddr>()
                            && source.host.parse::<IpAddr>().ok() != Some(ip) { continue; }
                        let Some((from, offset)) = crate::parse_udp(&packet) else { continue; };
                        return Ok((Target { host: from.host, port: from.port }, packet[offset..].to_vec()));
                    }
                    read = control.read(&mut byte) => {
                        if read? == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
                    }
                }
            }
        })
    }
}

struct Socks5Udp {
    socket: UdpSocket,
    relay: SocketAddr,
    /// The UDP association shares the lifetime of this control connection.
    control: tokio::sync::Mutex<BoxStream>,
}

impl Datagrams for Socks5Udp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let mut datagram = match crate::udp_header(&target.host, target.port) {
                Ok(datagram) => datagram,
                Err(error) => {
                    tracing::warn!(
                        "SOCKS5 UDP encapsulation failed for {}:{}: {error:?}",
                        target.host,
                        target.port
                    );
                    return Ok(());
                }
            };
            datagram.extend_from_slice(payload);
            if let Err(error) = self.socket.send_to(&datagram, self.relay).await {
                tracing::warn!(
                    "SOCKS5 UDP send failed for {}:{} (relay {}): {error}",
                    target.host,
                    target.port,
                    self.relay,
                );
            }
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM + 262];
            use tokio::io::AsyncReadExt;
            let mut control = self.control.lock().await;
            let mut control_bytes = [0u8; 16];
            loop {
                tokio::select! {
                    received = self.socket.recv_from(&mut buffer) => {
                        let (count, source) = received?;
                        if source != self.relay {
                            continue;
                        }
                        let packet = &buffer[..count];
                        let Some((from, offset)) = crate::parse_udp(packet) else {
                            continue;
                        };
                        return Ok((Target { host: from.host, port: from.port }, packet[offset..].to_vec()));
                    }
                    read = control.read(&mut control_bytes) => {
                        if read? == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    fn target(port: u16) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port,
        }
    }

    async fn echo_listener() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    while let Ok(count) = stream.read(&mut buffer).await {
                        if count == 0 || stream.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    async fn round_trip(stream: &mut BoxStream) {
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
    }

    #[tokio::test]
    async fn socks5_forwards_through_the_proxy_to_the_requested_target() {
        let echo = echo_listener().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let proxy = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            client.read_exact(&mut greeting).await.unwrap();
            client.write_all(&[5, 0]).await.unwrap();
            let mut request = [0u8; 10];
            client.read_exact(&mut request).await.unwrap();
            client
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut upstream =
                TcpStream::connect(("127.0.0.1", u16::from_be_bytes([request[8], request[9]])))
                    .await
                    .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            request
        });
        let socks = Client::new(target(proxy_port));
        let mut stream = socks
            .connect_tcp(&target(echo), Exit::default())
            .await
            .unwrap();
        round_trip(&mut stream).await;
        drop(stream);
        let request = proxy.await.unwrap();
        assert_eq!(&request[..4], &[5, 1, 0, 1]);
        assert_eq!(&request[4..8], &[127, 0, 0, 1]);
    }

    async fn udp_echo() -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((count, peer)) = socket.recv_from(&mut buffer).await {
                let _ = socket.send_to(&buffer[..count], peer).await;
            }
        });
        port
    }

    /// Minimal SOCKS5 server: handles UDP ASSOCIATE and forwards datagrams to an echo service after stripping/adding SOCKS5 headers.
    async fn socks5_udp_server(refuse: bool) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            control.read_exact(&mut greeting).await.unwrap();
            control.write_all(&[5, 0]).await.unwrap();
            let mut request = [0u8; 10];
            control.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, 3, 0, 1]);
            if refuse {
                control
                    .write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                return;
            }
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let relay_port = relay.local_addr().unwrap().port().to_be_bytes();
            // Reply with an unspecified address; the client should fall back to the control connection's peer address.
            control
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, relay_port[0], relay_port[1]])
                .await
                .unwrap();
            let mut buffer = [0u8; 2048];
            let (count, client) = relay.recv_from(&mut buffer).await.unwrap();
            let (destination, offset) = crate::parse_udp(&buffer[..count]).unwrap();
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            echo.send_to(
                &buffer[offset..count],
                (destination.host.as_str(), destination.port),
            )
            .await
            .unwrap();
            let (reply_length, _) = echo.recv_from(&mut buffer[400..]).await.unwrap();
            let mut reply = crate::udp_header("127.0.0.1", destination.port).unwrap();
            reply.extend_from_slice(&buffer[400..400 + reply_length]);
            relay.send_to(&reply, client).await.unwrap();
            // Keep the association alive until the control connection closes.
            let mut rest = Vec::new();
            let _ = control.read_to_end(&mut rest).await;
        });
        (port, task)
    }

    #[tokio::test]
    async fn socks5_udp_associates_and_relays_datagrams() {
        let echo = udp_echo().await;
        let (proxy_port, server) = socks5_udp_server(false).await;
        let session = Client::new(target(proxy_port))
            .udp_session(Exit::default())
            .await
            .unwrap();
        session.send_to(&target(echo), b"hello").await.unwrap();
        let (source, payload) = session.recv_from().await.unwrap();
        assert_eq!(payload, b"hello");
        assert_eq!(source, target(echo));
        // Closing the control connection terminates the association.
        drop(session);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_udp_ends_when_the_control_connection_closes() {
        let (proxy_port, server) = socks5_udp_server(false).await;
        let session = Client::new(target(proxy_port))
            .udp_session(Exit::default())
            .await
            .unwrap();
        // The server waits for the first datagram before forwarding; skip sending and abort it directly.
        server.abort();
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(5), session.recv_from()).await;
        assert!(matches!(result, Ok(Err(_))));
    }

    #[tokio::test]
    async fn socks5_udp_refusal_is_unsupported() {
        let (proxy_port, _server) = socks5_udp_server(true).await;
        let result = Client::new(target(proxy_port))
            .udp_session(Exit::default())
            .await;
        assert!(matches!(result, Err(Error::Unsupported)));
    }

    #[tokio::test]
    async fn socks5_surfaces_a_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 13];
            client.read_exact(&mut buffer[..3]).await.unwrap();
            client.write_all(&[5, 0]).await.unwrap();
            client.read_exact(&mut buffer[..10]).await.unwrap();
            client
                .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let result = Client::new(target(port))
            .connect_tcp(&target(443), Exit::default())
            .await;
        assert!(matches!(
            result,
            Err(Error::Protocol(message)) if message.contains("reply code 5")
        ));
    }
}
