//! Hysteria 2 outbound: HTTP/3 authentication, TCP streams and fragmented UDP datagrams.
pub mod server;
mod codec;
mod hop;
mod obfs;
mod udp;
pub mod uri;

pub use hop::{
    DEFAULT_INTERVAL as DEFAULT_HOP_INTERVAL, Hop, MIN_INTERVAL as MIN_HOP_INTERVAL, parse_ports,
};
use outbound::{BoxStream, Connecting, Datagrams, Error, Exit, Outbound, Target, UdpConnecting};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::Mutex,
};

#[derive(Clone, Debug)]
pub struct Config {
    pub server: Target,
    pub password: String,
    pub server_name: Option<String>,
    pub verify_name: Option<String>,
    pub skip_cert_verify: bool,
    pub client_fingerprint: Option<String>,
    pub quic_version: Option<outbound::QuicVersion>,
    pub ech: Option<transport::Ech>,
    /// Optional Salamander pre-shared key.
    pub obfs_password: Option<String>,
    pub windows: outbound::QuicWindows,
    pub transmit: outbound::QuicTransmit,
    /// Port hopping configuration; when set, connection ports are chosen from here and `server.port` is ignored.
    pub hop: Option<Hop>,
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        codec::address(&self.server).map_err(|_| "Invalid server address or port".to_owned())?;
        http::HeaderValue::from_str(&self.password).map_err(|_| "Password contains unsupported characters".to_owned())?;
        if self.password.is_empty() {
            return Err("Password cannot be empty".into());
        }
        if let Some(hop) = &self.hop {
            if hop.ports.len() < 2 {
                return Err("Port hopping requires at least two ports".into());
            }
            if hop.ports.contains(&0) {
                return Err("Invalid server address or port".into());
            }
            if hop.interval < hop::MIN_INTERVAL {
                return Err("Hop interval must be at least 5 seconds".into());
            }
        }
        if self.obfs_password.as_ref().is_some_and(|p| p.len() < 4) {
            return Err("Obfuscation password is too short".into());
        }
        if self.server_name.as_ref().is_some_and(|name| {
            name.is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace())
        }) {
            return Err("Invalid server name".into());
        }
        Ok(())
    }
}

pub(crate) struct Live {
    connection: quinn::Connection,
    quality_probe: outbound::quic::QuicQualityProbe,
    udp_enabled: bool,
    sessions: std::sync::Mutex<HashMap<u32, tokio::sync::mpsc::Sender<udp::Packet>>>,
    next_session: std::sync::atomic::AtomicU32,
    _endpoint: quinn::Endpoint,
    driver: tokio::task::AbortHandle,
    hopper: Option<tokio::task::AbortHandle>,
    // Keep the HTTP/3 sender alive: dropping its last handle closes the QUIC connection.
    _requests: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
}
impl Drop for Live {
    fn drop(&mut self) {
        self.driver.abort();
        if let Some(hopper) = &self.hopper {
            hopper.abort();
        }
        self.connection.close(0u32.into(), b"closed");
    }
}

pub struct Hysteria2 {
    config: Config,
    dialer: Option<Arc<dyn Outbound>>,
    client: transport::quic::Client,
    connections: Mutex<HashMap<Exit, Arc<Live>>>,
}

impl Hysteria2 {
    pub fn with_dialer(config: Config, dialer: Option<Arc<dyn Outbound>>) -> Result<Self, String> {
        Self::with_node_resolver(config, dialer, None)
    }

    pub fn with_node_resolver(
        config: Config,
        dialer: Option<Arc<dyn Outbound>>,
        node_resolver: Option<transport::NodeResolver>,
    ) -> Result<Self, String> {
        config.validate()?;
        let server_name = config
            .server_name
            .as_deref()
            .unwrap_or(&config.server.host);
        let ech = config
            .ech
            .clone()
            .map(|ech| transport::EchSource::new(&config.server, server_name, ech))
            .transpose()?;
        let mut transport = outbound::quic::transport_config();
        transport
            .congestion_controller_factory(Arc::new(quinn::congestion::QuicheBbrConfig::default()))
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
        outbound::quic::apply_windows(&mut transport, config.windows);
        outbound::quic::apply_transmit(&mut transport, config.transmit);
        let client = transport::quic::Client::new(
            transport::quic::ClientOptions {
                alpn: vec![b"h3".to_vec()],
                skip_cert_verify: config.skip_cert_verify,
                zero_rtt: false,
                client_fingerprint: config.client_fingerprint.clone(),
                quic_version: config.quic_version,
                verify_name: config.verify_name.clone(),
                ech,
            },
            Arc::new(transport),
        )?
        .with_node_resolver(node_resolver);
        Ok(Self {
            config,
            dialer,
            client,
            connections: Mutex::new(HashMap::new()),
        })
    }

    async fn acquire(&self, exit: Exit) -> Result<Arc<Live>, Error> {
        let mut connections = self.connections.lock().await;
        if let Some(live) = connections
            .get(&exit)
            .filter(|l| l.connection.close_reason().is_none())
        {
            return Ok(live.clone());
        }
        connections.remove(&exit);
        let live = tokio::time::timeout(Duration::from_secs(15), self.establish(exit))
            .await
            .map_err(|_| Error::Connect(io::ErrorKind::TimedOut.into()))??;
        connections.insert(exit, live.clone());
        Ok(live)
    }

    async fn establish(&self, exit: Exit) -> Result<Arc<Live>, Error> {
        let server_name = tls::normalize_server_name(
            self.config
                .server_name
                .as_deref()
                .unwrap_or(&self.config.server.host),
        );
        let mut destinations = self
            .client
            .resolve(&self.config.server, server_name, Duration::from_secs(5), exit)
            .await
            .map_err(|error| {
                if error.kind() == io::ErrorKind::InvalidData {
                    protocol(error)
                } else {
                    Error::Connect(error)
                }
            })?;
        if !self.client.uses_ech_dns() {
            destinations.sort_by_key(|d| d.address.is_ipv6());
        }
        let mut last = Error::Connect(io::ErrorKind::NotFound.into());
        for destination in destinations {
            match tokio::time::timeout(Duration::from_secs(5), self.establish_at(&destination, exit))
                .await
            {
                Ok(Ok(live)) => return Ok(live),
                Ok(Err(e)) => last = e,
                Err(_) => last = Error::Connect(io::ErrorKind::TimedOut.into()),
            }
        }
        Err(last)
    }

    async fn establish_at(
        &self,
        destination: &transport::quic::Destination,
        exit: Exit,
    ) -> Result<Arc<Live>, Error> {
        let apparent = destination.address;
        let binder = Binder {
            dialer: self.dialer.clone(),
            obfs_password: self.config.obfs_password.clone(),
            exit,
        };
        let socket = match &self.config.hop {
            Some(hop) => {
                let port = hop::pick(&hop.ports, None);
                binder.bind_mapped(apparent, port).await?
            }
            None => binder.bind(apparent).await?,
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(Error::Connect)?;
        let server_name = tls::normalize_server_name(
            self.config
                .server_name
                .as_deref()
                .unwrap_or(&self.config.server.host),
        );
        let connection = self
            .client
            .connect_on(&endpoint, destination, server_name)
            .await
            .map_err(protocol)?;
        let (mut driver, mut requests) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(protocol)?;
        let task =
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        // Aborting on cancellation/failure prevents orphaned HTTP/3 drivers.
        let mut guard = DriverGuard(Some(task.abort_handle()));
        let request = http::Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .header("hysteria-auth", &self.config.password)
            .header("hysteria-cc-rx", "0")
            .body(())
            .map_err(protocol)?;
        let mut stream = requests.send_request(request).await.map_err(protocol)?;
        stream.finish().await.map_err(protocol)?;
        let response = stream.recv_response().await.map_err(protocol)?;
        if response.status().as_u16() != 233 {
            connection.close(0u32.into(), b"authentication failed");
            return Err(Error::Protocol("Hysteria2 authentication failed; check the password".into()));
        }
        let hopper = self.config.hop.clone().map(|hop| {
            let endpoint = endpoint.clone();
            tokio::spawn(async move {
                let mut current = None;
                loop {
                    tokio::time::sleep(hop.interval).await;
                    let port = hop::pick(&hop.ports, current);
                    match binder.bind_mapped(apparent, port).await {
                        Ok(socket) => match endpoint.rebind_abstract(socket) {
                            Ok(()) => {
                                current = Some(port);
                                tracing::debug!(port, "Hysteria2 hopped to new port");
                            }
                            Err(error) => tracing::debug!(%error, "Hysteria2 port hop failed"),
                        },
                        Err(error) => tracing::debug!(%error, "Hysteria2 port hop failed"),
                    }
                }
            })
            .abort_handle()
        });
        let udp_enabled = response
            .headers()
            .get("hysteria-udp")
            .is_some_and(|v| v == "true");
        let live = Arc::new(Live {
            connection,
            quality_probe: outbound::quic::QuicQualityProbe::default(),
            udp_enabled,
            sessions: Default::default(),
            next_session: std::sync::atomic::AtomicU32::new(0),
            _endpoint: endpoint,
            driver: guard.0.take().unwrap(),
            hopper,
            _requests: requests,
        });
        udp::receive(&live);
        Ok(live)
    }
}
/// Creates an outbound UDP socket for each server port.
struct Binder {
    dialer: Option<Arc<dyn Outbound>>,
    obfs_password: Option<String>,
    exit: Exit,
}
impl Binder {
    async fn bind(&self, address: SocketAddr) -> Result<Arc<dyn quinn::AsyncUdpSocket>, Error> {
        if self.dialer.is_none() && self.obfs_password.is_none() {
            // Keep Quinn's native batching, segmentation and ECN support on direct paths.
            let socket = outbound::bind_udp(self.exit, address.is_ipv6())
                .map_err(Error::Connect)?
                .into_std()
                .map_err(Error::Connect)?;
            return outbound::quic::wrap_socket(socket, self.exit.dscp).map_err(Error::Connect);
        }
        let transport = match &self.dialer {
            Some(dialer) => dialer.udp_session(self.exit).await?,
            None => outbound::Direct.udp_session(self.exit).await?,
        };
        let transport = obfs::wrap(transport, self.obfs_password.clone());
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        Ok(outbound::quic::Socket::new(transport, address, target))
    }
    /// Sends packets to `port` while still presenting `apparent` to Quinn.
    async fn bind_mapped(
        &self,
        apparent: SocketAddr,
        port: u16,
    ) -> Result<Arc<dyn quinn::AsyncUdpSocket>, Error> {
        let real = SocketAddr::new(apparent.ip(), port);
        Ok(Arc::new(hop::Mapped {
            inner: self.bind(real).await?,
            apparent,
            real,
        }))
    }
}
struct DriverGuard(Option<tokio::task::AbortHandle>);
impl Drop for DriverGuard {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}
fn protocol(error: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("Hysteria2: {error}"))
}

impl Outbound for Hysteria2 {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            let address = codec::address(target).map_err(|_| Error::InvalidTarget)?;
            let live = self.acquire(exit).await?;
            let mut request = Vec::new();
            codec::varint(&mut request, 0x401);
            codec::varint(&mut request, address.len());
            request.extend_from_slice(address.as_bytes());
            codec::varint(&mut request, 0);
            let (send, recv) = tokio::time::timeout(Duration::from_secs(15), async {
                let (mut send, mut recv) = live.connection.open_bi().await.map_err(protocol)?;
                send.write_all(&request).await.map_err(protocol)?;
                let status = recv.read_u8().await.map_err(protocol)?;
                let message = codec::read_string(&mut recv).await.map_err(protocol)?;
                codec::read_string(&mut recv).await.map_err(protocol)?;
                if status != 0 {
                    return Err(Error::Protocol(format!(
                        "Hysteria2 failed to connect to target: {}",
                        String::from_utf8_lossy(&message)
                    )));
                }
                Ok((send, recv))
            })
            .await
            .map_err(|_| Error::Connect(io::ErrorKind::TimedOut.into()))??;
            let reporter = outbound::quality::current_reporter();
            if let Some(reporter) = &reporter
                && let Some(rtt) = live.connection.measured_rtt()
            {
                reporter.record_rtt(rtt);
            }
            Ok(Box::new(Stream {
                send,
                recv,
                live,
                reporter,
            }) as BoxStream)
        })
    }
    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            let live = self.acquire(exit).await?;
            if !live.udp_enabled {
                return Err(Error::Unsupported);
            }
            Ok(Box::new(udp::Session::new(live)?) as Box<dyn Datagrams>)
        })
    }
}
struct Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    live: Arc<Live>,
    reporter: Option<outbound::quality::PathReporter>,
}
impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(reporter) = &self.reporter {
            self.live.quality_probe.sample(&self.live.connection, reporter);
        }
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}
