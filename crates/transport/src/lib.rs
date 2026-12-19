//! Common stream transport for proxy protocols: dialing, optional TLS, and WebSocket.
//!
//! Clients return logical byte streams and servers deliver logical byte streams; authentication,
//! target addressing, and datagram framing belong to upper-layer protocols. Logical streams do not
//! need to map 1:1 to underlying connections—transports can internally manage HTTP/2 connections and
//! substreams without exposing connection multiplexing or framing to protocols.

#[cfg(feature = "internal-boringssl")]
mod boringssl;
#[cfg(feature = "ech")]
pub mod ech;
#[cfg(feature = "ech")]
mod ech_config;
#[cfg(feature = "ech")]
pub mod ech_server;
#[cfg(feature = "internal-boringssl")]
mod fingerprint;
mod fingerprint_profile;
mod grpc;
pub mod diagnostics;
#[cfg(target_os = "linux")]
pub mod ktls;
pub mod prewarm;
pub mod quic;
#[cfg(feature = "internal-boringssl")]
pub mod quic_fingerprint;
pub mod server;
pub mod uri;
pub mod ws;
pub mod vision;

pub use dns::https::HttpsTransport;
pub use fingerprint_profile::tls_fingerprint_profiles;
#[cfg(feature = "internal-boringssl")]
use fingerprint_profile::FingerprintProfile;

/// Require authenticated TLS EOF for protocols with directional shutdown.
/// Call on the original TLS stream, before adding any read prefixes.
pub fn require_close_notify(stream: BoxStream) -> BoxStream {
    #[cfg(feature = "internal-boringssl")]
    let stream = boringssl::require_close_notify(stream);
    stream
}

pub const ECH_SUPPORTED: bool = cfg!(feature = "ech");
pub const TLS_FINGERPRINT_SUPPORTED: bool = cfg!(feature = "tls-fingerprint");

pub fn build_features() -> Vec<&'static str> {
    let mut features = tls::build_features().to_vec();
    if ECH_SUPPORTED {
        features.push("ech");
    }
    if TLS_FINGERPRINT_SUPPORTED {
        features.push("tls-fingerprint");
    }
    features
}

use outbound::{BoxStream, Error, Exit, Outbound, Target, dial_tcp, observe_tcp};
use std::{future::Future, io, net::SocketAddr, sync::Arc};
use tokio_rustls::TlsConnector;

pub use dns::NodeResolver;

/// Client ECH source: manual config list, encrypted DNS discovery, or a validated source shared across carriers on the same node.
#[derive(Debug, Clone)]
pub enum Ech {
    ConfigList(String),
    Dns(dns::https::EchResolver),
    Shared(EchSource),
}

impl Ech {
    /// Constructs an ECH source from node configuration fields; errors if both are set.
    pub fn from_parts(
        config_list: Option<&str>,
        dns: Option<dns::https::EchResolver>,
    ) -> Result<Option<Self>, String> {
        match (config_list, dns) {
            (Some(_), Some(_)) => Err("ECH must use either manual configuration or DNS discovery, not both".into()),
            (Some(list), None) => Ok(Some(Self::ConfigList(list.to_owned()))),
            (None, Some(resolver)) => Ok(Some(Self::Dns(resolver))),
            (None, None) => Ok(None),
        }
    }
}

#[cfg(feature = "ech")]
#[derive(Clone)]
enum EchSourceInner {
    Manual(Arc<ech::ClientConfig>),
    Dns(dns::https::EchResolver),
}

/// Validated client ECH source shareable across carriers (holds manual retry cache or encrypted DNS resolver).
#[derive(Clone)]
pub struct EchSource {
    #[cfg(feature = "ech")]
    inner: EchSourceInner,
}

impl std::fmt::Debug for EchSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchSource")
            .field("dns", &self.is_dns())
            .finish()
    }
}

impl EchSource {
    /// Validates and builds an ECH source from the target dial address and handshake SNI.
    pub fn new(server: &Target, server_name: &str, ech: Ech) -> Result<Self, String> {
        #[cfg(not(feature = "ech"))]
        {
            let _ = (server, server_name, ech);
            Err("the `ech` feature is not enabled in this build".into())
        }
        #[cfg(feature = "ech")]
        {
            let name = tls::normalize_server_name(server_name);
            match ech {
                Ech::Shared(shared) => {
                    match &shared.inner {
                        EchSourceInner::Manual(config) => config.check_name(name)?,
                        EchSourceInner::Dns(_) => check_ech_dns_names(&server.host, name)?,
                    }
                    Ok(shared)
                }
                Ech::ConfigList(list) => {
                    let config = ech::ClientConfig::from_base64(&list, name)?;
                    Ok(Self {
                        inner: EchSourceInner::Manual(Arc::new(config)),
                    })
                }
                Ech::Dns(resolver) => {
                    check_ech_dns_names(&server.host, name)?;
                    Ok(Self {
                        inner: EchSourceInner::Dns(resolver),
                    })
                }
            }
        }
    }

    #[cfg(feature = "ech")]
    pub(crate) fn from_tls(ech: Ech, server_name: Option<&str>) -> Result<Self, String> {
        match ech {
            Ech::Shared(shared) => {
                if let (EchSourceInner::Manual(config), Some(name)) = (&shared.inner, server_name) {
                    config.check_name(tls::normalize_server_name(name))?;
                }
                Ok(shared)
            }
            Ech::ConfigList(list) => {
                let config = match server_name {
                    Some(name) => {
                        ech::ClientConfig::from_base64(&list, tls::normalize_server_name(name))?
                    }
                    None => ech::ClientConfig::from_base64_unchecked(&list)?,
                };
                Ok(Self {
                    inner: EchSourceInner::Manual(Arc::new(config)),
                })
            }
            Ech::Dns(resolver) => {
                if let Some(name) = server_name {
                    check_dns_sni(tls::normalize_server_name(name))?;
                }
                Ok(Self {
                    inner: EchSourceInner::Dns(resolver),
                })
            }
        }
    }

    pub fn is_dns(&self) -> bool {
        #[cfg(feature = "ech")]
        {
            matches!(self.inner, EchSourceInner::Dns(_))
        }
        #[cfg(not(feature = "ech"))]
        {
            false
        }
    }

    #[cfg(feature = "ech")]
    pub(crate) fn manual(&self) -> Option<&Arc<ech::ClientConfig>> {
        match &self.inner {
            EchSourceInner::Manual(config) => Some(config),
            EchSourceInner::Dns(_) => None,
        }
    }

    #[cfg(feature = "ech")]
    pub(crate) fn dns(&self) -> Option<&dns::https::EchResolver> {
        match &self.inner {
            EchSourceInner::Dns(resolver) => Some(resolver),
            EchSourceInner::Manual(_) => None,
        }
    }
}

#[cfg(feature = "ech")]
fn check_dns_sni(name: &str) -> Result<(), String> {
    if !matches!(
        tls::server_name(name),
        Ok(tokio_rustls::rustls::pki_types::ServerName::DnsName(_))
    ) {
        return Err("ECH discovery requires a domain name as the TLS server name".into());
    }
    Ok(())
}

#[cfg(feature = "ech")]
fn check_ech_dns_names(server_host: &str, server_name: &str) -> Result<(), String> {
    if !matches!(
        tls::server_name(server_host),
        Ok(tokio_rustls::rustls::pki_types::ServerName::DnsName(_))
    ) {
        return Err("ECH discovery requires a domain name as the server address".into());
    }
    check_dns_sni(server_name)
}

#[derive(Debug, Clone, Default)]
pub struct Tls {
    /// TLS handshake SNI; defaults to the server address.
    pub server_name: Option<String>,
    /// TLS certificate verification name; defaults to the handshake SNI.
    pub verify_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub skip_cert_verify: bool,
    pub client_fingerprint: Option<String>,
    pub ech: Option<Ech>,
}

#[derive(Debug, Clone, Default)]
pub enum Transport {
    #[default]
    Tcp,
    WebSocket {
        path: String,
        /// `Host` header; client defaults to SNI then server address; server imposes no restriction by default.
        host: Option<String>,
    },
    Grpc {
        service_name: String,
    },
}

impl Transport {
    pub fn validate(&self) -> Result<(), String> {
        if let Self::Grpc { service_name } = self {
            if service_name.is_empty()
                || !service_name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            {
                return Err("invalid gRPC service name".into());
            }
        }
        if let Self::WebSocket { path, host } = self {
            if !path.starts_with('/') || !header_safe(path) {
                return Err("invalid WebSocket path".into());
            }
            if host.as_deref().is_some_and(|host| !header_safe(host)) {
                return Err("invalid WebSocket host".into());
            }
        }
        Ok(())
    }
}

/// Validates values written to an HTTP request line or header: non-empty and free of whitespace or control characters.
fn header_safe(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| !c.is_control() && !c.is_whitespace())
}

#[derive(Clone)]
enum Connector {
    Rustls(TlsConnector),
    #[cfg(feature = "internal-boringssl")]
    Profile(fingerprint::Connector),
}

/// TCP TLS dialing and handshake parameters; dial target, handshake SNI, and certificate verification name are passed independently.
pub struct TcpTlsRequest<'a> {
    pub target: &'a Target,
    pub server_name: &'a str,
    pub verify_name: Option<&'a str>,
    pub exporter: Option<&'a [u8]>,
    pub https_transport: dns::https::HttpsTransport,
    pub require_alpn: Option<&'a [u8]>,
}

impl<'a> TcpTlsRequest<'a> {
    pub fn new(target: &'a Target, server_name: &'a str) -> Self {
        Self {
            target,
            server_name,
            verify_name: None,
            exporter: None,
            https_transport: dns::https::HttpsTransport::Tcp,
            require_alpn: None,
        }
    }
}

/// TLS handshake over a stream already opened by the caller, or full dial + ECH handshake.
#[derive(Clone)]
pub struct TlsClient {
    connector: Connector,
    verify_name: Option<String>,
    ech: Option<EchSource>,
    node_resolver: Option<NodeResolver>,
}

pub struct TlsConnection {
    pub stream: BoxStream,
    pub alpn: Option<Vec<u8>>,
    /// Effective SNI after handshake (inner SNI when ECH is accepted).
    pub server_name: Option<String>,
    /// Whether the peer accepted ECH.
    pub ech_accepted: bool,
    pub binding: Option<[u8; 32]>,
}

fn socket_target(address: SocketAddr) -> Target {
    Target {
        host: address.ip().to_string(),
        port: address.port(),
    }
}

/// Opens a server connection to one of the addresses accepted by the node resolver.
pub async fn dial_node<T, F, Fut>(
    target: &Target,
    resolver: Option<&NodeResolver>,
    exit: Exit,
    mut open: F,
) -> Result<T, Error>
where
    F: FnMut(Target, Exit) -> Fut,
    Fut: Future<Output = Result<T, Error>>,
{
    let Some(resolver) = resolver else {
        return open(target.clone(), exit).await;
    };
    let addresses = resolver
        .resolve(&target.host, target.port, exit)
        .await
        .map_err(Error::Connect)?;
    let mut last = Error::InvalidTarget;
    for address in addresses {
        match open(socket_target(address), exit).await {
            Ok(connection) => return Ok(connection),
            Err(error) => last = error,
        }
    }
    Err(last)
}

impl TlsClient {
    #[cfg(target_os = "linux")]
    pub fn with_kernel_tls(mut self) -> Self {
        match &mut self.connector {
            Connector::Rustls(connector) => {
                let mut config = (**connector.config()).clone();
                config.enable_secret_extraction = true;
                *connector = TlsConnector::from(Arc::new(config));
            }
            #[cfg(feature = "internal-boringssl")]
            Connector::Profile(_) => {}
        }
        self
    }

    pub fn with_node_resolver(mut self, resolver: Option<NodeResolver>) -> Self {
        self.node_resolver = resolver;
        self
    }

    #[cfg(feature = "ech")]
    pub fn with_ech(tls: &Tls) -> Result<Self, String> {
        if tls.skip_cert_verify {
            return Err("TLS certificate verification is required when ECH is enabled".into());
        }
        if let Some(name) = tls.verify_name.as_deref() {
            tls::server_name(name)?;
        }
        ech::validate_alpn(&tls.alpn)?;
        let ech = tls
            .ech
            .clone()
            .map(|ech| EchSource::from_tls(ech, tls.server_name.as_deref()))
            .transpose()?;
        #[cfg(feature = "tls-fingerprint")]
        let profile = tls
            .client_fingerprint
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|_| "invalid TLS fingerprint")?;
        #[cfg(all(feature = "internal-boringssl", not(feature = "tls-fingerprint")))]
        let profile = None;
        // The fingerprint build also supplies the historical implicit Chromium ClientHello.
        #[cfg(feature = "internal-boringssl")]
        let connector = Connector::Profile(fingerprint::Connector::new(tls, profile, true)?);
        #[cfg(not(feature = "internal-boringssl"))]
        let connector = {
            // Also serves as the no-ECH control for cage test ech.
            let config = tls::client_config_with_verify_name(
                &tls.alpn, false, true, tls.verify_name.as_deref(),
            )?;
            Connector::Rustls(TlsConnector::from(Arc::new(config)))
        };
        Ok(Self {
            connector,
            verify_name: tls
                .verify_name
                .as_deref()
                .map(|name| tls::normalize_server_name(name).to_owned()),
            ech,
            node_resolver: None,
        })
    }

    /// Suppress the dummy ECH extension in the ordinary handshake used as a control.
    #[cfg(feature = "ech")]
    #[cfg_attr(not(feature = "internal-boringssl"), allow(unused_mut))]
    pub fn without_ech_grease(mut self) -> Self {
        #[cfg(feature = "internal-boringssl")]
        if let Connector::Profile(connector) = &mut self.connector {
            connector.disable_ech_grease();
        }
        self
    }

    pub fn new(tls: &Tls, tls13_only: bool) -> Result<Self, String> {
        Self::new_with_resumption(tls, tls13_only, true)
    }

    pub fn new_with_resumption(tls: &Tls, tls13_only: bool, session_resumption: bool) -> Result<Self, String> {
        Self::build(tls, tls13_only, session_resumption, false)
    }

    pub fn new_for_wire(tls: &Tls, session_resumption: bool) -> Result<Self, String> {
        Self::build(tls, true, session_resumption, true)
    }

    fn build(
        tls: &Tls,
        tls13_only: bool,
        session_resumption: bool,
        wire: bool,
    ) -> Result<Self, String> {
        if let Some(name) = tls.verify_name.as_deref() {
            tls::server_name(name)?;
        }
        if tls.ech.is_some() {
            #[cfg(feature = "ech")]
            {
                return Self::with_ech(tls);
            }
            #[cfg(not(feature = "ech"))]
            {
                return Err("the `ech` feature is not enabled in this build".into());
            }
        }
        let verify_name = tls
            .verify_name
            .as_deref()
            .map(|name| tls::normalize_server_name(name).to_owned());
        #[cfg(feature = "tls-fingerprint")]
        if let Some(profile) = tls
            .client_fingerprint
            .as_deref()
            .and_then(|name| name.parse().ok())
        {
            return fingerprint::Connector::new(tls, Some(profile), tls13_only).map(|connector| Self {
                connector: Connector::Profile(connector),
                verify_name,
                ech: None,
                node_resolver: None,
            });
        }
        let mut config = if wire {
            tls::wire_client_config(&tls.alpn, tls.skip_cert_verify, verify_name.as_deref())
        } else {
            tls::client_config_with_verify_name(
                &tls.alpn,
                tls.skip_cert_verify,
                tls13_only,
                verify_name.as_deref(),
            )
        }?;
        if !session_resumption {
            config.resumption = tokio_rustls::rustls::client::Resumption::disabled();
        }
        Ok(Self {
            connector: Connector::Rustls(TlsConnector::from(Arc::new(config))),
            verify_name,
            ech: None,
            node_resolver: None,
        })
    }

    pub fn has_ech(&self) -> bool {
        self.ech.is_some()
    }

    pub fn uses_ech_dns(&self) -> bool {
        self.ech.as_ref().is_some_and(EchSource::is_dns)
    }

    pub async fn connect(
        &self,
        server_name: &str,
        stream: BoxStream,
        exporter: Option<&[u8]>,
    ) -> Result<TlsConnection, Error> {
        if self.ech.is_some() {
            return Err(Error::Protocol(
                "ECH-enabled TLS client must connect via dial_tcp/dial_with".into(),
            ));
        }
        self.connect_inner(
            server_name,
            self.verify_name.as_deref(),
            stream,
            exporter,
            #[cfg(feature = "ech")]
            None,
        )
        .await
    }

    #[cfg(feature = "ech")]
    pub async fn connect_ech(
        &self,
        server_name: &str,
        stream: BoxStream,
        exporter: Option<&[u8]>,
        ech: &ech::Attempt,
    ) -> Result<TlsConnection, Error> {
        self.connect_inner(
            server_name,
            self.verify_name.as_deref(),
            stream,
            exporter,
            Some(ech),
        )
        .await
    }

    /// Unified TCP dial, optional encrypted DNS ECH discovery, TLS handshake, verified retry, and ECH acceptance check.
    pub async fn dial_tcp(
        &self,
        request: TcpTlsRequest<'_>,
        dialer: Option<&dyn Outbound>,
        exit: Exit,
    ) -> Result<TlsConnection, Error> {
        self.dial_with(
            request,
            |target: Target, exit| async move {
                match dialer {
                    Some(dialer) => {
                        let stream = dialer.connect_tcp(&target, exit).await?;
                        let peer = target
                            .host
                            .parse()
                            .ok()
                            .map(|ip| SocketAddr::new(ip, target.port));
                        Ok((stream, peer))
                    }
                    None => {
                        let tcp = dial_tcp(&target, exit).await?;
                        let peer = tcp.peer_addr().ok();
                        Ok((observe_tcp(tcp), peer))
                    }
                }
            },
            exit,
        )
        .await
    }

    /// Same as [`Self::dial_tcp`], allowing protocols to customize underlying TCP opening (e.g. applying socket options).
    pub async fn dial_with<F, Fut>(
        &self,
        request: TcpTlsRequest<'_>,
        mut open_tcp: F,
        exit: Exit,
    ) -> Result<TlsConnection, Error>
    where
        F: FnMut(Target, Exit) -> Fut,
        Fut: Future<Output = Result<(BoxStream, Option<SocketAddr>), Error>>,
    {
        let server_name = tls::normalize_server_name(request.server_name);
        let verify_name = request
            .verify_name
            .or(self.verify_name.as_deref())
            .map(tls::normalize_server_name);

        #[cfg(feature = "ech")]
        if let Some(source) = &self.ech {
            if let Some(resolver) = source.dns() {
                let endpoints = resolver
                    .discover(
                        &request.target.host,
                        request.target.port,
                        request.https_transport,
                        exit,
                    )
                    .await
                    .map_err(Error::Connect)?;
                let mut destinations = Vec::new();
                for endpoint in endpoints {
                    let Ok(config) = ech::ClientConfig::from_wire(&endpoint.config_list, server_name)
                    else {
                        continue;
                    };
                    let config = Arc::new(config);
                    for address in endpoint.addresses {
                        destinations.push((address, config.clone()));
                    }
                }
                if destinations.is_empty() {
                    return Err(Error::Protocol(
                        "no supported ECH configuration in HTTPS records".into(),
                    ));
                }
                let mut last = Error::Connect(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no available ECH endpoint",
                ));
                for (address, config) in destinations {
                    let target = socket_target(address);
                    let result = match open_tcp(target, exit).await {
                        Ok((tcp, _)) => {
                            self.handshake_ech_tcp(
                                server_name,
                                verify_name,
                                tcp,
                                request.exporter,
                                &config,
                                Some(address),
                                &mut open_tcp,
                                exit,
                            )
                            .await
                        }
                        Err(error) => Err(error),
                    };
                    match result {
                        Ok(secured) => {
                            if let Some(expected) = request.require_alpn
                                && secured.alpn.as_deref() != Some(expected)
                            {
                                last = Error::Connect(io::Error::new(
                                    io::ErrorKind::NotFound,
                                    "ECH endpoint did not negotiate required ALPN",
                                ));
                                continue;
                            }
                            return Ok(secured);
                        }
                        Err(error) => last = error,
                    }
                }
                return Err(last);
            }
            if let Some(config) = source.manual() {
                let (tcp, peer) =
                    dial_node(request.target, self.node_resolver.as_ref(), exit, &mut open_tcp)
                        .await?;
                let secured = self
                    .handshake_ech_tcp(
                        server_name,
                        verify_name,
                        tcp,
                        request.exporter,
                        config,
                        peer,
                        &mut open_tcp,
                        exit,
                    )
                    .await?;
                if let Some(expected) = request.require_alpn
                    && secured.alpn.as_deref() != Some(expected)
                {
                    return Err(Error::Protocol("server did not negotiate required ALPN".into()));
                }
                return Ok(secured);
            }
        }

        let (tcp, _) =
            dial_node(request.target, self.node_resolver.as_ref(), exit, &mut open_tcp).await?;
        let secured = self
            .connect_inner(
                server_name,
                verify_name,
                tcp,
                request.exporter,
                #[cfg(feature = "ech")]
                None,
            )
            .await?;
        if let Some(expected) = request.require_alpn
            && secured.alpn.as_deref() != Some(expected)
        {
            return Err(Error::Protocol("server did not negotiate required ALPN".into()));
        }
        Ok(secured)
    }

    #[cfg(feature = "ech")]
    #[allow(clippy::too_many_arguments)]
    async fn handshake_ech_tcp<F, Fut>(
        &self,
        server_name: &str,
        verify_name: Option<&str>,
        tcp: BoxStream,
        exporter: Option<&[u8]>,
        ech: &ech::ClientConfig,
        address: Option<SocketAddr>,
        open_tcp: &mut F,
        exit: Exit,
    ) -> Result<TlsConnection, Error>
    where
        F: FnMut(Target, Exit) -> Fut,
        Fut: Future<Output = Result<(BoxStream, Option<SocketAddr>), Error>>,
    {
        let attempt = ech.attempt(address);
        let error = match self
            .connect_inner(server_name, verify_name, tcp, exporter, Some(&attempt))
            .await
        {
            Ok(secured) => return Ok(secured),
            Err(error) => error,
        };
        let Some(retry) = attempt.retry() else {
            return Err(error);
        };
        let retry_target =
            socket_target(address.expect("ECH retry requires a known peer address"));
        let (tcp, _) = open_tcp(retry_target, exit).await?;
        let secured = self
            .connect_inner(server_name, verify_name, tcp, exporter, Some(&retry))
            .await?;
        ech.remember(&attempt, &retry);
        Ok(secured)
    }

    async fn connect_inner(
        &self,
        server_name: &str,
        _verify_name: Option<&str>,
        stream: BoxStream,
        exporter: Option<&[u8]>,
        #[cfg(feature = "ech")] ech: Option<&ech::Attempt>,
    ) -> Result<TlsConnection, Error> {
        match &self.connector {
            Connector::Rustls(connector) => {
                #[cfg(all(feature = "ech", feature = "internal-boringssl"))]
                if ech.is_some() {
                    return Err(Error::Protocol("TLS connector is not configured for ECH".into()));
                }
                #[cfg(all(feature = "ech", not(feature = "internal-boringssl")))]
                let prepared = if let Some(attempt) = ech {
                    let base = connector.config();
                    let mut config = attempt
                        .rustls_config(server_name, _verify_name, &base.alpn_protocols)
                        .map_err(Error::Protocol)?;
                    config.enable_secret_extraction = base.enable_secret_extraction;
                    Some(TlsConnector::from(Arc::new(config)))
                } else {
                    None
                };
                #[cfg(all(feature = "ech", not(feature = "internal-boringssl")))]
                let connector = prepared.as_ref().unwrap_or(connector);
                let name = tls::server_name(server_name).map_err(Error::Protocol)?;
                let stream = outbound::timing::measure(
                    "tls-handshake",
                    async { connector.connect(name, stream).await },
                )
                .await
                .map_err(tls_error)?;
                let tls = stream.get_ref().1;
                let ech_accepted = tls.ech_status() == tokio_rustls::rustls::client::EchStatus::Accepted;
                #[cfg(feature = "ech")]
                if ech.is_some() && !ech_accepted {
                    return Err(Error::Protocol("server did not accept ECH".into()));
                }
                let alpn = tls.alpn_protocol().map(<[u8]>::to_vec);
                let binding = exporter
                    .map(|label| {
                        tls.export_keying_material([0; 32], label, None)
                            .map_err(|error| Error::Protocol(format!("TLS key export failed: {error}")))
                    })
                    .transpose()?;
                Ok(TlsConnection {
                    stream: Box::new(stream),
                    alpn,
                    server_name: Some(tls::normalize_server_name(server_name).to_owned()),
                    ech_accepted,
                    binding,
                })
            }
            #[cfg(feature = "internal-boringssl")]
            Connector::Profile(connector) => {
                let stream = outbound::timing::measure(
                    "tls-handshake",
                    connector.connect(
                        server_name,
                        _verify_name,
                        stream,
                        #[cfg(feature = "ech")]
                        ech,
                    ),
                )
                .await
                .map_err(tls_error)?;
                let tls = stream.ssl();
                let ech_accepted = tls.ech_accepted();
                #[cfg(feature = "ech")]
                if ech.is_some() && !ech_accepted {
                    return Err(Error::Protocol("server did not accept ECH".into()));
                }
                let alpn = tls.selected_alpn_protocol().map(<[u8]>::to_vec);
                let binding = exporter
                    .map(|label| {
                        let mut output = [0; 32];
                        boringssl::export_keying_material(tls, &mut output, label, None)
                            .map_err(|error| Error::Protocol(format!("TLS key export failed: {error}")))?;
                        Ok::<_, Error>(output)
                    })
                    .transpose()?;
                Ok(TlsConnection {
                    stream: Box::new(stream),
                    alpn,
                    server_name: Some(tls::normalize_server_name(server_name).to_owned()),
                    ech_accepted,
                    binding,
                })
            }
        }
    }
}

/// Reusable logical-stream client with independently configured upstream dialer and transport framing.
pub struct Client {
    server: Target,
    server_name: String,
    verify_name: Option<String>,
    connector: Option<TlsClient>,
    transport: Transport,
    dialer: Option<Arc<dyn Outbound>>,
    node_resolver: Option<NodeResolver>,
    grpc: grpc::Pool,
}

impl Client {
    /// Vision requires a TLS 1.3 stream whose read/write directions can bypass TLS independently.
    pub async fn connect_vision(&self, exit: Exit) -> Result<(BoxStream, vision::Control), Error> {
        self.open_vision(exit, true).await
    }

    // During prewarm no VLESS request has been sent yet, so there is no passthrough data; allow processing all TLS control records at once.
    async fn open_vision(&self, exit: Exit, gated: bool) -> Result<(BoxStream, vision::Control), Error> {
        if !matches!(self.transport, Transport::Tcp) {
            return Err(Error::Protocol("Vision requires TCP + TLS".into()));
        }
        let tls = self
            .connector
            .as_ref()
            .ok_or_else(|| Error::Protocol("Vision requires TLS".into()))?;
        if tls.has_ech() {
            return Err(Error::Protocol("Vision does not support ECH yet".into()));
        }
        let connector = match &tls.connector {
            Connector::Rustls(connector) => connector,
            #[cfg(feature = "internal-boringssl")]
            Connector::Profile(_) => {
                return Err(Error::Protocol("Vision does not support custom TLS fingerprints yet".into()));
            }
        };
        let stream = self.dial_plain(exit).await?;
        let name = tls::server_name(&self.server_name).map_err(Error::Protocol)?;
        let secured = outbound::timing::measure(
            "tls-handshake",
            connector.connect(name, vision::Records::new(stream)),
        )
        .await
        .map_err(tls_error)?;
        if secured.get_ref().1.protocol_version()
            != Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_3)
        {
            return Err(Error::Protocol("Vision requires TLS 1.3".into()));
        }
        let (stream, control) = vision::Stream::new(secured);
        if gated {
            control.gate_records();
        }
        Ok((Box::new(stream), control))
    }

    pub fn new(
        server: Target,
        tls: Option<Tls>,
        transport: Transport,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> Result<Self, String> {
        Self::with_node_resolver(server, tls, transport, dialer, None)
    }

    pub fn with_node_resolver(
        server: Target,
        mut tls: Option<Tls>,
        transport: Transport,
        dialer: Option<Arc<dyn Outbound>>,
        node_resolver: Option<NodeResolver>,
    ) -> Result<Self, String> {
        if server.host.is_empty() || server.port == 0 {
            return Err("invalid server address or port".into());
        }
        transport.validate()?;
        if matches!(transport, Transport::Grpc { .. })
            && let Some(tls) = &mut tls
        {
            if tls.alpn.is_empty() {
                tls.alpn = vec![b"h2".to_vec()];
            }
            if tls.alpn != [b"h2".to_vec()] {
                return Err("gRPC transport requires h2".into());
            }
        }
        let server_name = tls
            .as_ref()
            .and_then(|tls| tls.server_name.clone())
            .unwrap_or_else(|| server.host.clone());
        let verify_name = tls.as_ref().and_then(|tls| tls.verify_name.clone());
        if let Some(tls) = &mut tls
            && let Some(ech) = tls.ech.take()
        {
            let source = EchSource::new(&server, &server_name, ech)?;
            tls.ech = Some(Ech::Shared(source));
        }
        let connector = tls
            .as_ref()
            .map(|tls| TlsClient::new(tls, false))
            .transpose()?
            .map(|client| client.with_node_resolver(node_resolver.clone()));
        Ok(Self {
            server,
            server_name,
            verify_name,
            connector,
            transport,
            dialer,
            node_resolver,
            grpc: grpc::Pool::default(),
        })
    }

    /// Establishes a readable/writable logical stream without writing any proxy protocol header.
    pub async fn connect(&self, exit: Exit) -> Result<BoxStream, Error> {
        if let Transport::Grpc { service_name } = &self.transport {
            return self.grpc.connect(self, exit, service_name).await;
        }
        let mut stream = self.open_network(exit).await?;
        if let Transport::WebSocket { path, host } = &self.transport {
            let host = host.as_deref().unwrap_or(&self.server_name);
            stream = Box::new(
                outbound::timing::measure("websocket-handshake", ws::connect(stream, host, path))
                    .await?,
            );
        }
        Ok(stream)
    }

    async fn open_network(&self, exit: Exit) -> Result<BoxStream, Error> {
        if let Some(connector) = &self.connector {
            let https_transport = match &self.transport {
                Transport::WebSocket { .. } => dns::https::HttpsTransport::Http1,
                Transport::Tcp | Transport::Grpc { .. } => dns::https::HttpsTransport::Tcp,
            };
            let require_alpn =
                matches!(self.transport, Transport::Grpc { .. }).then_some(b"h2".as_slice());
            let secured = connector
                .dial_tcp(
                    TcpTlsRequest {
                        target: &self.server,
                        server_name: &self.server_name,
                        verify_name: self.verify_name.as_deref(),
                        exporter: None,
                        https_transport,
                        require_alpn,
                    },
                    self.dialer.as_deref(),
                    exit,
                )
                .await?;
            return Ok(secured.stream);
        }
        self.dial_plain(exit).await
    }

    async fn dial_plain(&self, exit: Exit) -> Result<BoxStream, Error> {
        dial_node(
            &self.server,
            self.node_resolver.as_ref(),
            exit,
            |target, exit| async move {
                match &self.dialer {
                    Some(dialer) => dialer.connect_tcp(&target, exit).await,
                    None => Ok(observe_tcp(dial_tcp(&target, exit).await?)),
                }
            },
        )
        .await
    }
}

fn tls_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::InvalidData {
        Error::Protocol(format!("TLS handshake failed: {error}"))
    } else {
        Error::Connect(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_falls_back_when_the_fingerprint_is_unavailable() {
        let client = |profile: &str| {
            TlsClient::new(
                &Tls {
                    client_fingerprint: Some(profile.into()),
                    ..Tls::default()
                },
                false,
            )
            .unwrap()
        };
        assert!(matches!(client("chrome_154").connector, Connector::Rustls(_)));
        let firefox = client("firefox");
        #[cfg(feature = "tls-fingerprint")]
        assert!(matches!(firefox.connector, Connector::Profile(_)));
        #[cfg(not(feature = "tls-fingerprint"))]
        assert!(matches!(firefox.connector, Connector::Rustls(_)));
    }
}
