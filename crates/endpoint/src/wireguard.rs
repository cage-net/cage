//! WireGuard endpoint: single-peer WireGuard tunnel carrying TCP and UDP via a userspace stack.
//!
//! Handshake, timers, and encryption/decryption are handled by boringtun. The `reserved` bytes are written after encapsulation
//! and zeroed before decapsulation; they are excluded from the MAC, matching WARP server behavior. boringtun validates
//! the first 4 header bytes together as the message type and drops packets if `reserved` is not cleared.
use crate::{
    network::{Network, Shared, resolve, tasks_until_closed},
    stack::{Buffers, Stack, StackConfig, copy_packet},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError},
    x25519,
};
use outbound::{BoxStream, Connecting, Datagrams, Error, Exit, Outbound, Target, UdpConnecting};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};
use tokio::sync::watch;

const HANDSHAKE_INIT: u8 = 1;
const HANDSHAKE_RESPONSE: u8 = 2;
/// Encapsulation overhead for data messages: 16-byte header plus 16-byte authentication tag.
const OVERHEAD: usize = 32;
/// Handshake messages are at most 148 bytes; receive buffers must accommodate any UDP payload.
const BUFFER: usize = 1 << 16;
/// Timer tick interval recommended by boringtun.
const TICK: Duration = Duration::from_millis(250);
/// Wait time for the initial handshake, during which boringtun retransmits every 5 seconds.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Mark the tunnel disconnected if an initiated handshake stays unanswered; boringtun's own 90s retry window is too long.
const UNANSWERED: Duration = Duration::from_secs(20);
const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(20);

pub struct Settings<'a> {
    pub server: String,
    pub port: u16,
    pub private_key: &'a str,
    pub peer_public_key: &'a str,
    pub pre_shared_key: Option<&'a str>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub dns: Vec<IpAddr>,
    pub mtu: usize,
    /// Keepalive interval in seconds; 0 disables keepalive.
    pub keepalive: u16,
    pub reserved: [u8; 3],
    pub buffers: Buffers,
}

/// Validated endpoint configuration.
pub struct Config {
    server: String,
    port: u16,
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    pre_shared_key: Option<[u8; 32]>,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    dns: Vec<IpAddr>,
    mtu: usize,
    keepalive: u16,
    reserved: [u8; 3],
    buffers: Buffers,
    packet_pool_capacity: usize,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn new(settings: Settings) -> Result<Self, String> {
        if settings.ipv4.is_none() && settings.ipv6.is_none() {
            return Err("must provide a tunnel IPv4 or IPv6 address".into());
        }
        Ok(Self {
            private_key: key(settings.private_key, "private key")?,
            peer_public_key: key(settings.peer_public_key, "peer public key")?,
            pre_shared_key: settings
                .pre_shared_key
                .map(|psk| key(psk, "pre-shared key"))
                .transpose()?,
            server: settings.server,
            port: settings.port,
            ipv4: settings.ipv4,
            ipv6: settings.ipv6,
            dns: settings.dns,
            mtu: settings.mtu,
            keepalive: settings.keepalive,
            reserved: settings.reserved,
            buffers: settings.buffers,
            packet_pool_capacity: 0,
        })
    }

    /// Maximum number of raw IP packets pooled per newly created tunnel; zero disables pooling.
    pub fn with_packet_pool_capacity(mut self, capacity: usize) -> Self {
        self.packet_pool_capacity = capacity;
        self
    }
}

fn key(text: &str, what: &str) -> Result<[u8; 32], String> {
    B64.decode(text.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| format!("invalid {what}"))
}

/// Decodes Base64-encoded `reserved` bytes, such as WARP's `client_id`.
pub fn decode_reserved(text: &str) -> Option<[u8; 3]> {
    B64.decode(text.trim())
        .ok()
        .and_then(|bytes| <[u8; 3]>::try_from(bytes).ok())
}

/// UDP transport carrying WireGuard packets.
enum Carrier {
    /// Native socket connected to the server.
    Socket(tokio::net::UdpSocket),
    /// UDP session over an upstream endpoint.
    Session {
        session: Box<dyn Datagrams>,
        target: Target,
    },
}

impl Carrier {
    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Carrier::Socket(socket) => socket.send(packet).await.map(|_| ()),
            Carrier::Session { session, target } => session.send_to(target, packet).await,
        }
    }

    /// Receives one packet into `buf` and returns its length. An error indicates the transport is no longer usable.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Carrier::Socket(socket) => loop {
                match socket.recv(buf).await {
                    // Connected sockets can receive transient errors such as ICMP unreachable; they do not mean the transport is dead.
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                        ) => {}
                    result => return result,
                }
            },
            Carrier::Session { session, .. } => loop {
                let (_, payload) = session.recv_from().await?;
                if let Some(buf) = buf.get_mut(..payload.len()) {
                    buf.copy_from_slice(&payload);
                    return Ok(payload.len());
                }
            },
        }
    }
}

/// Protocol state and transport carrier for a single tunnel.
struct Peer {
    tunn: Mutex<Tunn>,
    carrier: Carrier,
    reserved: [u8; 3],
    /// Start time of the current handshake attempt; cleared upon receiving a handshake response.
    handshake: Mutex<Option<Instant>>,
    established: watch::Sender<bool>,
}

impl Peer {
    /// Sends a packet generated by boringtun. Drops individual packets on send failure, matching UDP semantics.
    async fn send(&self, packet: &mut [u8]) {
        if packet.first() == Some(&HANDSHAKE_INIT) {
            self.handshake
                .lock()
                .unwrap()
                .get_or_insert_with(Instant::now);
        }
        write_reserved(packet, self.reserved);
        if let Err(error) = self.carrier.send(packet).await {
            tracing::debug!(%error, "WireGuard packet send failed");
        }
    }

    fn answered(&self) {
        *self.handshake.lock().unwrap() = None;
        self.established.send_replace(true);
    }

    fn unanswered(&self) -> bool {
        self.handshake
            .lock()
            .unwrap()
            .is_some_and(|since| since.elapsed() >= UNANSWERED)
    }
}

/// Writes `reserved`. Must be called after encapsulation because the MAC does not cover these 3 bytes.
fn write_reserved(packet: &mut [u8], reserved: [u8; 3]) {
    if let Some(bytes) = packet.get_mut(1..4) {
        bytes.copy_from_slice(&reserved);
    }
}

/// Zeroes `reserved`. Must be called before decapsulation or boringtun rejects the packet as invalid.
fn clear_reserved(packet: &mut [u8]) {
    if let Some(bytes) = packet.get_mut(1..4) {
        bytes.fill(0);
    }
}

/// WireGuard endpoint. Connections share a single tunnel using the exit from initial establishment and rebuild it on the next connection after disconnect.
pub struct WireGuard {
    config: Config,
    dialer: Option<Arc<dyn Outbound>>,
    network: Shared,
}

impl WireGuard {
    pub fn new(config: Config, dialer: Option<Arc<dyn Outbound>>) -> Self {
        Self {
            config,
            dialer,
            network: Shared::default(),
        }
    }

    async fn network(&self, exit: Exit) -> Result<Arc<Network>, Error> {
        self.network
            .get(
                ESTABLISH_TIMEOUT,
                establish(&self.config, self.dialer.as_ref(), exit),
                "WireGuard tunnel establishment timed out",
            )
            .await
    }
}

/// Establishes the tunnel: initiates a handshake via `dialer`'s UDP session or a native socket and returns once a response is received.
pub(crate) async fn establish(
    config: &Config,
    dialer: Option<&Arc<dyn Outbound>>,
    exit: Exit,
) -> Result<Network, Error> {
    let address = resolve(&config.server, config.port).await?;
    let carrier = match dialer {
        Some(dialer) => Carrier::Session {
            session: dialer.udp_session(exit).await?,
            target: Target {
                host: address.ip().to_string(),
                port: address.port(),
            },
        },
        None => {
            let socket = outbound::bind_udp(exit, address.is_ipv6()).map_err(Error::Connect)?;
            socket.connect(address).await.map_err(Error::Connect)?;
            Carrier::Socket(socket)
        }
    };
    let mtu = inner_mtu(config.mtu, &carrier, address);
    let mut index = [0; 4];
    getrandom::fill(&mut index).map_err(|error| Error::Protocol(error.to_string()))?;
    let tunn = Tunn::new(
        x25519::StaticSecret::from(config.private_key),
        x25519::PublicKey::from(config.peer_public_key),
        config.pre_shared_key,
        (config.keepalive > 0).then_some(config.keepalive),
        // boringtun shifts the index left by 8 bits and only uses the low 24 bits.
        u32::from_ne_bytes(index) >> 8,
        None,
    );
    let (established, mut ready) = watch::channel(false);
    let peer = Arc::new(Peer {
        tunn: Mutex::new(tunn),
        carrier,
        reserved: config.reserved,
        handshake: Mutex::new(None),
        established,
    });
    let (stack, io) = Stack::new(StackConfig {
        mtu,
        ipv4: config.ipv4,
        ipv6: config.ipv6,
        buffers: config.buffers,
        packet_pool_capacity: config.packet_pool_capacity,
    })
    .map_err(Error::Connect)?;
    let alive = Arc::new(AtomicBool::new(true));
    let watch = |future: _| tasks_until_closed(alive.clone(), future);

    let receiver = peer.clone();
    let incoming = io.incoming;
    let input_pool = io.pool.clone();
    let source = Some(address.ip());
    let mut tasks = vec![watch(Box::pin(async move {
        let mut datagram = vec![0; BUFFER];
        let mut buf = vec![0; BUFFER];
        loop {
            let len = match receiver.carrier.recv(&mut datagram).await {
                Ok(len) => len,
                Err(error) => {
                    tracing::info!(%error, "WireGuard tunnel disconnected");
                    return;
                }
            };
            let datagram = &mut datagram[..len];
            clear_reserved(datagram);
            let kind = datagram.first().copied();
            let mut first = true;
            loop {
                let result = if first {
                    receiver
                        .tunn
                        .lock()
                        .unwrap()
                        .decapsulate(source, datagram, &mut buf)
                } else {
                    // Flush queued packets after the handshake completes until none remain to send.
                    receiver
                        .tunn
                        .lock()
                        .unwrap()
                        .decapsulate(None, &[], &mut buf)
                };
                match result {
                    TunnResult::WriteToNetwork(packet) => {
                        if first && kind == Some(HANDSHAKE_RESPONSE) {
                            receiver.answered();
                        }
                        receiver.send(packet).await;
                    }
                    TunnResult::WriteToTunnelV4(packet, _)
                    | TunnResult::WriteToTunnelV6(packet, _) => {
                        if incoming
                            .send(copy_packet(packet, input_pool.as_ref()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        break;
                    }
                    TunnResult::Done => break,
                    TunnResult::Err(error) => {
                        tracing::debug!(?error, "invalid WireGuard packet");
                        break;
                    }
                }
                first = false;
            }
        }
    }))];

    let sender = peer.clone();
    let waker = stack.clone();
    let mut outgoing = io.outgoing;
    let output_pool = io.pool;
    tasks.push(watch(Box::pin(async move {
        let mut buf = vec![0; BUFFER];
        while let Some(packet) = outgoing.recv().await {
            let result = sender.tunn.lock().unwrap().encapsulate(&packet, &mut buf);
            if let Some(pool) = &output_pool {
                pool.recycle(packet);
            }
            match result {
                TunnResult::WriteToNetwork(packet) => sender.send(packet).await,
                TunnResult::Err(error) => tracing::debug!(?error, "WireGuard encapsulation failed"),
                _ => {}
            }
            waker.wake();
        }
    })));

    let timer = peer.clone();
    tasks.push(watch(Box::pin(async move {
        let mut buf = vec![0; BUFFER];
        let mut interval = tokio::time::interval(TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let result = timer.tunn.lock().unwrap().update_timers(&mut buf);
            match result {
                TunnResult::WriteToNetwork(packet) => timer.send(packet).await,
                // Session keys expired after prolonged inactivity; the next send will re-handshake and the tunnel stays usable.
                TunnResult::Err(WireGuardError::ConnectionExpired) => {}
                TunnResult::Err(error) => tracing::debug!(?error, "WireGuard timer error"),
                _ => {}
            }
            if timer.unanswered() {
                tracing::info!("WireGuard handshake timed out; tunnel disconnected");
                return;
            }
        }
    })));

    let network = Network::new(
        stack,
        config.ipv4.is_some(),
        config.ipv6.is_some(),
        &config.dns,
        alive,
        tasks,
        Box::new(()),
    );
    let mut buf = vec![0; BUFFER];
    let result = peer
        .tunn
        .lock()
        .unwrap()
        .format_handshake_initiation(&mut buf, false);
    if let TunnResult::WriteToNetwork(packet) = result {
        peer.send(packet).await;
    }
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, ready.wait_for(|ready| *ready)).await {
        Ok(Ok(_)) => {}
        _ => return Err(Error::Protocol("WireGuard handshake timed out".into())),
    }
    tracing::info!(%address, mtu, "WireGuard tunnel established");
    Ok(network)
}

/// Inner MTU: when carried over an upstream tunnel, outer packets must not exceed the upstream tunnel's MTU.
fn inner_mtu(configured: usize, carrier: &Carrier, server: SocketAddr) -> usize {
    let Carrier::Session { session, .. } = carrier else {
        return configured;
    };
    let Some(limit) = session.mtu() else {
        return configured;
    };
    let headers = if server.is_ipv6() { 40 } else { 20 } + 8 + OVERHEAD;
    configured.min(limit.saturating_sub(headers))
}

impl Outbound for WireGuard {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            let network = self.network(exit).await?;
            Ok(Box::new(network.connect_tcp(target).await?) as BoxStream)
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { self.network(exit).await?.udp_session() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Peer is a boringtun responder with non-zero `reserved` in both directions: handshake and data interoperate under MAC verification,
    /// and in-tunnel UDP is echoed back unchanged by the peer.
    #[tokio::test]
    async fn exchanges_udp_with_nonzero_reserved_both_ways() {
        exchange_udp(None).await;
    }

    #[tokio::test]
    async fn exchanges_udp_with_a_packet_pool() {
        exchange_udp(Some(16)).await;
    }

    async fn exchange_udp(packet_pool_capacity: Option<usize>) {
        let client_secret = x25519::StaticSecret::from([1; 32]);
        let server_secret = x25519::StaticSecret::from([2; 32]);
        let server_public = x25519::PublicKey::from(&server_secret);
        let mut server = Tunn::new(
            server_secret,
            x25519::PublicKey::from(&client_secret),
            None,
            None,
            1,
            None,
        );
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut datagram = vec![0; BUFFER];
            let mut buf = vec![0; BUFFER];
            loop {
                let (len, client) = socket.recv_from(&mut datagram).await.unwrap();
                let datagram = &mut datagram[..len];
                assert_eq!(datagram[1..4], [1, 2, 3]);
                clear_reserved(datagram);
                let mut reply = match server.decapsulate(None, datagram, &mut buf) {
                    TunnResult::WriteToNetwork(packet) => packet.to_vec(),
                    TunnResult::WriteToTunnelV4(packet, _) => {
                        // Swap IPv4 and UDP source/destination addresses and ports; checksums stay valid.
                        let mut packet = packet.to_vec();
                        let header = usize::from(packet[0] & 0x0f) * 4;
                        let (source, rest) = packet[12..20].split_at_mut(4);
                        source.swap_with_slice(rest);
                        let (source, rest) = packet[header..header + 4].split_at_mut(2);
                        source.swap_with_slice(rest);
                        let mut encrypted = vec![0; BUFFER];
                        match server.encapsulate(&packet, &mut encrypted) {
                            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
                            other => panic!("{other:?}"),
                        }
                    }
                    TunnResult::Done => continue,
                    other => panic!("{other:?}"),
                };
                write_reserved(&mut reply, [4, 5, 6]);
                socket.send_to(&reply, client).await.unwrap();
            }
        });

        let private_key = B64.encode(client_secret.to_bytes());
        let peer_public_key = B64.encode(server_public.as_bytes());
        let config = Config::new(Settings {
            server: "127.0.0.1".into(),
            port,
            private_key: &private_key,
            peer_public_key: &peer_public_key,
            pre_shared_key: None,
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 2)),
            ipv6: None,
            dns: Vec::new(),
            mtu: 1420,
            keepalive: 0,
            reserved: [1, 2, 3],
            buffers: Buffers::default(),
        })
        .unwrap();
        let config = match packet_pool_capacity {
            Some(capacity) => config.with_packet_pool_capacity(capacity),
            None => config,
        };
        let session = WireGuard::new(config, None)
            .udp_session(Exit::default())
            .await
            .unwrap();
        let target = Target {
            host: "10.0.0.1".into(),
            port: 7,
        };
        session.send_to(&target, b"ping").await.unwrap();
        let (source, payload) = tokio::time::timeout(Duration::from_secs(5), session.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((source, payload.as_slice()), (target, &b"ping"[..]));
    }
}
