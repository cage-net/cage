//! Cloudflare WARP IP tunnel (MASQUE `cf-connect-ip`). Prefers HTTP/3 and falls back to HTTP/2 when unavailable;
//! auto-registration also supports WireGuard transport. Carries TCP and UDP inside the tunnel via the userspace stack.
mod api;
mod h2;
mod h3;
pub mod l4;
mod registration;
mod tls;

pub use registration::{Storage, release_memory_devices, set_data_dir};

use crate::{
    network::{Network, Shared, resolve, tasks_until_closed},
    stack::{Buffers, Stack, StackConfig, copy_packet},
    wireguard,
};
use outbound::{
    BoxStream, Connecting, Direct, Error, Exit, Outbound, Target, UdpConnecting, quic::wrap_socket,
};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::ServerName;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

const SNI: &str = "consumer-masque.cloudflareclient.com";
const AUTHORITY: &str = "cloudflareaccess.com";
const PROTOCOL: &str = "cf-connect-ip";
/// HTTP/2 endpoint is not returned by the registration API; follows usque's default.
const H2_SERVER: &str = "162.159.198.2";
/// Local connection ID length. Shorter IDs cause the server to intermittently disconnect with PROTOCOL_VIOLATION.
const CID_LEN: usize = 20;
/// Matches the official client's Initial packet size; path MTU discovery raises it afterward.
const INITIAL_MTU: u16 = 1242;
const QUIC_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
/// Covers device registration, license assignment, and re-registration after revocation.
const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(60);
const MASQUE_PORT: u16 = 443;
const WIREGUARD_PORT: u16 = 2408;
/// Matches the WireGuard endpoint default.
const WIREGUARD_KEEPALIVE: u16 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Prefers HTTP/3 and falls back to HTTP/2 when unavailable.
    Auto,
    H3,
    H2,
    /// Auto-registration only: registers an X25519 key on the device, which cannot be used with MASQUE simultaneously.
    WireGuard,
}

pub struct Settings<'a> {
    /// QUIC or WireGuard endpoint; defaults to the registration result when auto-registered.
    pub server: Option<String>,
    /// Defaults to 443 for MASQUE and 2408 for WireGuard.
    pub port: Option<u16>,
    pub h2_server: Option<String>,
    pub transport: Transport,
    pub mtu: usize,
    pub account: Account<'a>,
    pub buffers: Buffers,
}

pub enum Account<'a> {
    /// Credentials supplied directly in config; neither registered nor persisted.
    Manual {
        private_key: &'a str,
        peer_public_key: &'a str,
        ipv4: Ipv4Addr,
        ipv6: Option<Ipv6Addr>,
    },
    /// Registers a device and stores credentials on first use; `key` is the storage key.
    Registered {
        key: String,
        storage: Storage,
        license: Option<String>,
    },
}

/// Validated endpoint configuration.
#[derive(Debug)]
pub struct Config {
    server: Option<String>,
    port: u16,
    h2_server: Option<String>,
    transport: Transport,
    mtu: usize,
    buffers: Buffers,
    packet_pool_capacity: usize,
    source: Source,
}

#[derive(Debug)]
enum Source {
    Manual(Profile),
    Registered(registration::Registration),
}

/// Credentials and addresses used for a single tunnel.
#[derive(Debug)]
enum Profile {
    Masque(Masque),
    WireGuard(wireguard::Config),
}

#[derive(Debug)]
struct Masque {
    credentials: tls::Credentials,
    server: String,
    h2_server: String,
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
}

impl Config {
    pub fn new(settings: Settings) -> Result<Self, String> {
        let h2_server = || {
            settings
                .h2_server
                .clone()
                .unwrap_or_else(|| H2_SERVER.into())
        };
        let source = match settings.account {
            Account::Manual {
                private_key,
                peer_public_key,
                ipv4,
                ipv6,
            } => {
                if settings.transport == Transport::WireGuard {
                    return Err("manual credentials do not support WireGuard transport".into());
                }
                Source::Manual(Profile::Masque(Masque {
                    credentials: tls::Credentials::new(private_key, peer_public_key)?,
                    server: settings.server.clone().ok_or("missing endpoint address")?,
                    h2_server: h2_server(),
                    ipv4,
                    ipv6,
                }))
            }
            Account::Registered {
                key,
                storage,
                license,
            } => Source::Registered(registration::Registration {
                key,
                storage,
                license,
                tunnel: match settings.transport {
                    Transport::WireGuard => registration::Tunnel::WireGuard,
                    _ => registration::Tunnel::Masque,
                },
            }),
        };
        let port = settings.port.unwrap_or(match settings.transport {
            Transport::WireGuard => WIREGUARD_PORT,
            _ => MASQUE_PORT,
        });
        Ok(Self {
            server: settings.server,
            port,
            h2_server: settings.h2_server,
            transport: settings.transport,
            mtu: settings.mtu,
            buffers: settings.buffers,
            packet_pool_capacity: 0,
            source,
        })
    }

    /// Number of raw IP packets pooled per newly created tunnel for each transport; zero disables pooling.
    pub fn with_packet_pool_capacity(mut self, capacity: usize) -> Self {
        self.packet_pool_capacity = capacity;
        self
    }

    /// Credentials and addresses from a registered device; a configured endpoint address takes precedence.
    fn profile(&self, device: &registration::Device) -> Result<Profile, Error> {
        let invalid = |what: &str| Error::Protocol(format!("invalid {what} in WARP credentials"));
        let server = self.server.clone().unwrap_or_else(|| {
            if device.endpoint_v4.is_empty() {
                device.endpoint_v6.clone()
            } else {
                device.endpoint_v4.clone()
            }
        });
        let ipv4 = device.ipv4.parse().map_err(|_| invalid("tunnel IPv4 address"))?;
        let ipv6 = match device.ipv6.as_str() {
            "" => None,
            ipv6 => Some(ipv6.parse().map_err(|_| invalid("tunnel IPv6 address"))?),
        };
        if self.transport != Transport::WireGuard {
            return Ok(Profile::Masque(Masque {
                credentials: tls::Credentials::new(&device.private_key, &device.endpoint_pub_key)
                    .map_err(Error::Protocol)?,
                server,
                h2_server: self.h2_server.clone().unwrap_or_else(|| H2_SERVER.into()),
                ipv4,
                ipv6,
            }));
        }
        let reserved = match device.client_id.as_str() {
            "" => [0; 3],
            id => wireguard::decode_reserved(id).ok_or_else(|| invalid("client_id"))?,
        };
        let config = wireguard::Config::new(wireguard::Settings {
            server,
            port: self.port,
            private_key: &device.wireguard_private_key,
            peer_public_key: &device.wireguard_peer_public_key,
            pre_shared_key: None,
            ipv4: Some(ipv4),
            ipv6,
            dns: Vec::new(),
            mtu: self.mtu,
            keepalive: WIREGUARD_KEEPALIVE,
            reserved,
            buffers: self.buffers,
        })
        .map_err(|error| invalid(error.trim_start_matches("invalid ")))?;
        Ok(Profile::WireGuard(
            config.with_packet_pool_capacity(self.packet_pool_capacity),
        ))
    }
}

/// WARP endpoint. All connections share one tunnel because concurrent sessions for the same device can evict each other,
/// so tunnels are not opened per exit; the tunnel keeps the exit from its initial establishment and rebuilds on the next connection after disconnect.
pub struct Warp {
    config: Config,
    dialer: Option<Arc<dyn Outbound>>,
    network: Shared,
}

impl Warp {
    pub fn new(config: Config, dialer: Option<Arc<dyn Outbound>>) -> Self {
        Self {
            config,
            dialer,
            network: Shared::default(),
        }
    }

    async fn network(&self, exit: Exit) -> Result<Arc<Network>, Error> {
        self.network
            .get(ESTABLISH_TIMEOUT, self.establish(exit), "WARP tunnel establishment timed out")
            .await
    }

    async fn establish(&self, exit: Exit) -> Result<Network, Error> {
        let registration = match &self.config.source {
            Source::Manual(profile) => return self.connect(profile, exit).await,
            Source::Registered(registration) => registration,
        };
        // Access the device API through the same exit as the tunnel.
        let dialer = self.dialer.clone().unwrap_or_else(|| Arc::new(Direct));
        let api = api::Api::new(api::BASE, dialer, exit);
        let device = registration::acquire(registration, &api)
            .await
            .map_err(Error::Protocol)?;
        let error = match self.connect(&self.config.profile(&device)?, exit).await {
            Ok(network) => return Ok(network),
            Err(error) => error,
        };
        match registration::renew(registration, &device, &api).await {
            Ok(Some(device)) => self.connect(&self.config.profile(&device)?, exit).await,
            Ok(None) => Err(error),
            Err(renew) => {
                tracing::warn!(error = %renew, "WARP device check failed");
                Err(error)
            }
        }
    }

    async fn connect(&self, profile: &Profile, exit: Exit) -> Result<Network, Error> {
        let profile = match profile {
            Profile::WireGuard(config) => {
                return wireguard::establish(config, self.dialer.as_ref(), exit).await;
            }
            Profile::Masque(profile) => profile,
        };
        match self.config.transport {
            Transport::H3 => self.over_h3(profile, exit).await,
            Transport::H2 => self.over_h2(profile, exit).await,
            Transport::Auto | Transport::WireGuard => match self.over_h3(profile, exit).await {
                Ok(network) => Ok(network),
                Err(error) => {
                    tracing::warn!(%error, "WARP HTTP/3 tunnel unavailable; falling back to HTTP/2");
                    self.over_h2(profile, exit).await
                }
            },
        }
    }

    async fn over_h3(&self, profile: &Masque, exit: Exit) -> Result<Network, Error> {
        let config = &self.config;
        let (endpoint, conn, address) = connect_quic(
            &profile.credentials,
            resolve(&profile.server, config.port).await?,
            self.dialer.as_ref(),
            exit,
            SNI,
        )
        .await?;

        let control = h3::open_control(&conn).await.map_err(Error::Connect)?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|error| Error::Connect(io::Error::other(error)))?;
        let quarter = send.id().index();
        send.write_all(&h3::connect_headers(AUTHORITY, PROTOCOL))
            .await
            .map_err(|error| Error::Connect(io::Error::other(error)))?;
        let status = tokio::time::timeout(RESPONSE_TIMEOUT, async {
            // Server may send unknown frame types (GREASE) first; ignore them per RFC 9114.
            loop {
                match h3::read_frame(&mut recv).await? {
                    Some((0x01, block)) => return Ok(h3::response_status(&block)),
                    Some(_) => continue,
                    None => return Err(io::Error::other("request stream ended before response")),
                }
            }
        })
        .await
        .map_err(|_| Error::Protocol("CONNECT response timed out".into()))?
        .map_err(Error::Connect)?;
        if status != Some(200) {
            return Err(Error::Protocol(match status {
                Some(status) => format!("CONNECT response status {status}"),
                None => "invalid CONNECT response".into(),
            }));
        }
        let Some(limit) = conn.max_datagram_size() else {
            return Err(Error::Protocol("server did not enable QUIC datagrams".into()));
        };
        // Datagrams are never fragmented: inner MTU must fit within the current limit minus Quarter Stream ID and Context ID.
        let mtu = config.mtu.min(limit.saturating_sub(4));
        let (stack, io) = Stack::new(StackConfig {
            mtu,
            ipv4: Some(profile.ipv4),
            ipv6: profile.ipv6,
            buffers: config.buffers,
            packet_pool_capacity: config.packet_pool_capacity,
        })
        .map_err(Error::Connect)?;
        let alive = Arc::new(AtomicBool::new(true));
        let watch = |future: _| tasks_until_closed(alive.clone(), future);
        let mut tasks = vec![tokio::spawn(h3::drain_uni(conn.clone())).abort_handle()];
        // Control and request streams must remain open; closing the request stream ends the tunnel.
        tasks.push(watch(Box::pin(async move {
            let _control = control;
            let _send = send;
            while let Ok(Some(_)) = h3::read_frame(&mut recv).await {}
        })));
        let reader = conn.clone();
        let incoming = io.incoming;
        let input_pool = io.pool.clone();
        tasks.push(watch(Box::pin(async move {
            let error = loop {
                match reader.read_datagram().await {
                    Ok(datagram) => {
                        if let Some(packet) = h3::decode_datagram(quarter, &datagram)
                            && incoming
                                .send(copy_packet(packet, input_pool.as_ref()))
                                .await
                                .is_err()
                        {
                            return;
                        }
                    }
                    Err(error) => break error,
                }
            };
            tracing::info!(%error, "WARP tunnel disconnected (HTTP/3)");
        })));
        let writer = conn.clone();
        let waker = stack.clone();
        let mut outgoing = io.outgoing;
        let output_pool = io.pool;
        tasks.push(watch(Box::pin(async move {
            while let Some(packet) = outgoing.recv().await {
                let datagram = h3::encode_datagram(quarter, &packet);
                if let Some(pool) = &output_pool {
                    pool.recycle(packet);
                }
                // Wait for send buffer space: quinn silently drops the oldest datagram when full,
                // so waiting here applies QUIC congestion control backpressure to the stack.
                while writer.datagram_send_buffer_space() < datagram.len() {
                    if writer.close_reason().is_some() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                match writer.send_datagram(datagram) {
                    Ok(()) | Err(quinn::SendDatagramError::TooLarge) => {}
                    Err(_) => return,
                }
                waker.wake();
            }
        })));
        tracing::info!(%address, mtu, "WARP tunnel established (HTTP/3)");
        Ok(Network::new(
            stack,
            true,
            profile.ipv6.is_some(),
            &[],
            alive,
            tasks,
            Box::new(QuicGuard { endpoint, conn }),
        ))
    }

    async fn over_h2(&self, profile: &Masque, exit: Exit) -> Result<Network, Error> {
        let config = &self.config;
        let address = resolve(&profile.h2_server, 443).await?;
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        let authority = format!("{AUTHORITY}:443");
        let mut tunnel = None;
        // Some networks block TLS to cloudflareclient.com by SNI; the server still serves the same certificate and service when SNI is omitted.
        for server_name in [
            ServerName::try_from(SNI).unwrap(),
            ServerName::IpAddress(address.ip().into()),
        ] {
            let stream = match &self.dialer {
                Some(dialer) => dialer.connect_tcp(&target, exit).await?,
                None => Direct.connect_tcp(&target, exit).await?,
            };
            let tls = profile
                .credentials
                .client_config(b"h2")
                .map_err(Error::Protocol)?;
            match h2::connect(stream, server_name, tls, &authority).await {
                Ok(connected) => {
                    tunnel = Some(connected);
                    break;
                }
                Err(None) => continue,
                Err(Some(error)) => return Err(Error::Connect(error)),
            }
        }
        let tunnel = tunnel.ok_or_else(|| Error::Protocol("HTTP/2 TLS handshake failed".into()))?;
        let (stack, io) = Stack::new(StackConfig {
            mtu: config.mtu,
            ipv4: Some(profile.ipv4),
            ipv6: profile.ipv6,
            buffers: config.buffers,
            packet_pool_capacity: config.packet_pool_capacity,
        })
        .map_err(Error::Connect)?;
        let alive = Arc::new(AtomicBool::new(true));
        let watch = |future: _| tasks_until_closed(alive.clone(), future);
        let waker = stack.clone();
        let driver = tunnel.driver;
        let tasks = vec![
            watch(Box::pin(async move {
                let _ = driver.await;
            })),
            watch(Box::pin(h2::write(
                tunnel.send,
                io.outgoing,
                io.pool.clone(),
                move || waker.wake(),
            ))),
            watch(Box::pin(h2::read(tunnel.body, io.incoming, io.pool))),
        ];
        tracing::info!(%address, mtu = config.mtu, "WARP tunnel established (HTTP/2)");
        Ok(Network::new(
            stack,
            true,
            profile.ipv6.is_some(),
            &[],
            alive,
            tasks,
            Box::new(()),
        ))
    }
}

/// Shared QUIC connection setup for both the IP tunnel and L4; uses consistent authentication and upstream dialing.
async fn connect_quic(
    credentials: &tls::Credentials,
    address: std::net::SocketAddr,
    dialer: Option<&Arc<dyn Outbound>>,
    exit: Exit,
    sni: &str,
) -> Result<(quinn::Endpoint, quinn::Connection, std::net::SocketAddr), Error> {
    let tls = credentials.client_config(b"h3").map_err(Error::Protocol)?;
    let mut client = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(|error| Error::Protocol(error.to_string()))?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(INITIAL_MTU)
        .datagram_receive_buffer_size(Some(4 << 20))
        .datagram_send_buffer_size(256 << 10)
        // Detect broken paths via idle timeout so the next connection rebuilds the tunnel.
        .keep_alive_interval(Some(Duration::from_secs(15)))
        .max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
            30_000,
        ))));
    client.transport_config(Arc::new(transport));
    let mut endpoint_config = quinn::EndpointConfig::default();
    endpoint_config
        .cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(CID_LEN)));
    let socket = match dialer {
        Some(dialer) => outbound::quic::Socket::new(
            dialer.udp_session(exit).await?,
            address,
            Target {
                host: address.ip().to_string(),
                port: address.port(),
            },
        ) as Arc<dyn quinn::AsyncUdpSocket>,
        None => {
            let socket = outbound::bind_udp(exit, address.is_ipv6())
                .and_then(|socket| socket.into_std())
                .map_err(Error::Connect)?;
            wrap_socket(socket, exit.dscp).map_err(Error::Connect)?
        }
    };
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        endpoint_config,
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(Error::Connect)?;
    let connecting = endpoint
        .connect_with(client, address, sni)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let conn = tokio::time::timeout(QUIC_TIMEOUT, connecting)
        .await
        .map_err(|_| Error::Protocol("QUIC handshake timed out".into()))?
        .map_err(|error| Error::Protocol(format!("QUIC handshake failed: {error}")))?;

    Ok((endpoint, conn, address))
}

struct QuicGuard {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
}

impl Drop for QuicGuard {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
        // Keep the endpoint alive until the close frame is sent; it exits automatically once idle.
        let endpoint = self.endpoint.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { endpoint.wait_idle().await });
        }
    }
}

impl Outbound for Warp {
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
