//! Shared client TLS configuration and ECH-aware QUIC dialing for protocols carried over Quinn.

use outbound::{Exit, Outbound, Target};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

/// Negotiated QUIC TLS metadata across both Rustls and BoringSSL backends.
#[derive(Debug, Clone, Default)]
pub struct HandshakeInfo {
    pub alpn: Option<Vec<u8>>,
    pub server_name: Option<String>,
    pub ech_accepted: bool,
}

/// Extract ALPN, effective SNI (inner SNI when ECH is accepted), and ECH status from a QUIC connection.
pub fn handshake_info(connection: &quinn::Connection) -> HandshakeInfo {
    let Some(data) = connection.handshake_data() else {
        return HandshakeInfo::default();
    };
    #[cfg(feature = "internal-boringssl")]
    if let Some(data) = data.downcast_ref::<crate::quic_fingerprint::HandshakeData>() {
        return HandshakeInfo {
            alpn: data.protocol.clone(),
            server_name: data.server_name.clone(),
            ech_accepted: data.ech_accepted,
        };
    }
    if let Some(data) = data.downcast_ref::<quinn::crypto::rustls::HandshakeData>() {
        return HandshakeInfo {
            alpn: data.protocol.clone(),
            server_name: data.server_name.clone(),
            ech_accepted: data.ech_accepted,
        };
    }
    HandshakeInfo::default()
}

pub fn client_config(
    alpn: &[Vec<u8>],
    skip_cert_verify: bool,
    zero_rtt: bool,
    fingerprint: Option<&str>,
    version: Option<outbound::QuicVersion>,
) -> Result<quinn_proto::ClientConfig, String> {
    client_config_with_verify_name(alpn, skip_cert_verify, zero_rtt, fingerprint, version, None)
}

pub fn client_config_with_verify_name(
    alpn: &[Vec<u8>],
    skip_cert_verify: bool,
    zero_rtt: bool,
    fingerprint: Option<&str>,
    version: Option<outbound::QuicVersion>,
    verify_name: Option<&str>,
) -> Result<quinn_proto::ClientConfig, String> {
    let crypto = client_crypto(alpn, skip_cert_verify, zero_rtt, fingerprint, verify_name)?;
    let mut client = quinn_proto::ClientConfig::new(crypto);
    if version == Some(outbound::QuicVersion::V2) {
        client.version(quinn_proto::QUIC_V2);
    }
    Ok(client)
}

fn client_crypto(
    alpn: &[Vec<u8>],
    skip_cert_verify: bool,
    zero_rtt: bool,
    _fingerprint: Option<&str>,
    verify_name: Option<&str>,
) -> Result<Arc<dyn quinn_proto::crypto::ClientConfig>, String> {
    #[cfg(feature = "tls-fingerprint")]
    if let Some(profile) = _fingerprint
        .and_then(|name| name.parse::<crate::FingerprintProfile>().ok())
        .filter(|profile| !zero_rtt || profile.supports_early_data())
    {
        return Ok(Arc::new(
            crate::quic_fingerprint::ClientConfig::with_profile_and_verify_name(
                alpn,
                skip_cert_verify,
                zero_rtt,
                profile,
                verify_name,
            )?,
        ));
    }

    let mut tls = tls::client_config_with_verify_name(alpn, skip_cert_verify, true, verify_name)?;
    tls.enable_early_data = zero_rtt;
    let crypto = quinn_proto::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| error.to_string())?;
    Ok(Arc::new(crypto))
}

#[derive(Clone)]
pub struct ClientOptions {
    pub alpn: Vec<Vec<u8>>,
    pub skip_cert_verify: bool,
    pub zero_rtt: bool,
    pub client_fingerprint: Option<String>,
    pub quic_version: Option<outbound::QuicVersion>,
    pub verify_name: Option<String>,
    pub ech: Option<crate::EchSource>,
}

/// One resolved QUIC target address and its matching ECH configuration (if enabled).
pub struct Destination {
    pub address: SocketAddr,
    #[cfg(feature = "ech")]
    ech: Option<Arc<crate::ech::ClientConfig>>,
}

impl Destination {
    pub fn plain(address: SocketAddr) -> Self {
        Self {
            address,
            #[cfg(feature = "ech")]
            ech: None,
        }
    }

    /// Rebind the target address (for example, port hopping) while preserving the ECH configuration.
    pub fn with_address(&self, address: SocketAddr) -> Self {
        Self {
            address,
            #[cfg(feature = "ech")]
            ech: self.ech.clone(),
        }
    }
}

#[cfg(all(feature = "ech", feature = "internal-boringssl"))]
type EchTls = crate::quic_fingerprint::ClientConfig;

#[cfg(all(feature = "ech", not(feature = "internal-boringssl")))]
#[derive(Clone)]
struct EchTls {
    alpn: Vec<Vec<u8>>,
    verify_name: Option<String>,
}

#[derive(Clone)]
enum Backend {
    Standard(quinn::ClientConfig),
    #[cfg(feature = "ech")]
    Ech {
        tls: EchTls,
        ech: crate::EchSource,
    },
}

/// Unified QUIC client supporting standard TLS (including optional 0-RTT) and ECH with verified retry.
#[derive(Clone)]
pub struct Client {
    backend: Backend,
    node_resolver: Option<crate::NodeResolver>,
    #[cfg(feature = "ech")]
    transport: Arc<quinn::TransportConfig>,
    #[cfg(feature = "ech")]
    tokens: Arc<quinn::TokenMemoryCache>,
    #[cfg(feature = "ech")]
    version: Option<outbound::QuicVersion>,
}

impl Client {
    pub fn new(
        options: ClientOptions,
        transport: Arc<quinn::TransportConfig>,
    ) -> Result<Self, String> {
        #[cfg(feature = "ech")]
        let tokens = Arc::new(quinn::TokenMemoryCache::default());
        let version = options.quic_version;
        let backend = if let Some(ech) = options.ech {
            if options.skip_cert_verify {
                return Err("TLS certificate verification is required when ECH is enabled".into());
            }
            if options.zero_rtt {
                return Err("QUIC 0-RTT is not supported when ECH is enabled".into());
            }
            #[cfg(feature = "ech")]
            {
                crate::ech::validate_alpn(&options.alpn)?;
                #[cfg(feature = "internal-boringssl")]
                let tls = EchTls::for_ech(
                    &options.alpn,
                    options.client_fingerprint.as_deref(),
                    options.verify_name.as_deref(),
                )?;
                #[cfg(not(feature = "internal-boringssl"))]
                let tls = {
                    if let Some(name) = options.verify_name.as_deref() {
                        tls::server_name(name)?;
                    }
                    EchTls {
                        alpn: options.alpn,
                        verify_name: options.verify_name,
                    }
                };
                Backend::Ech { tls, ech }
            }
            #[cfg(not(feature = "ech"))]
            {
                let _ = ech;
                return Err("the `ech` feature is not enabled in this build".into());
            }
        } else {
            let mut config = client_config_with_verify_name(
                &options.alpn,
                options.skip_cert_verify,
                options.zero_rtt,
                options.client_fingerprint.as_deref(),
                version,
                options.verify_name.as_deref(),
            )?;
            config.transport_config(transport.clone());
            Backend::Standard(config)
        };
        Ok(Self {
            backend,
            node_resolver: None,
            #[cfg(feature = "ech")]
            transport,
            #[cfg(feature = "ech")]
            tokens,
            #[cfg(feature = "ech")]
            version,
        })
    }

    pub fn uses_ech(&self) -> bool {
        #[cfg(feature = "ech")]
        {
            matches!(self.backend, Backend::Ech { .. })
        }
        #[cfg(not(feature = "ech"))]
        {
            false
        }
    }

    pub fn with_node_resolver(mut self, resolver: Option<crate::NodeResolver>) -> Self {
        self.node_resolver = resolver;
        self
    }

    pub fn uses_ech_dns(&self) -> bool {
        #[cfg(feature = "ech")]
        {
            matches!(&self.backend, Backend::Ech { ech, .. } if ech.is_dns())
        }
        #[cfg(not(feature = "ech"))]
        {
            false
        }
    }

    /// Returns the underlying `quinn::ClientConfig` when ECH is not enabled (e.g. for 0-RTT flows).
    pub fn standard_config(&self) -> Option<&quinn::ClientConfig> {
        match &self.backend {
            Backend::Standard(config) => Some(config),
            #[cfg(feature = "ech")]
            Backend::Ech { .. } => None,
        }
    }

    /// Resolve dial destinations, using HTTPS DNS discovery when `echDns` is configured.
    pub async fn resolve(
        &self,
        server: &Target,
        _server_name: &str,
        budget: Duration,
        _exit: Exit,
    ) -> io::Result<Vec<Destination>> {
        #[cfg(feature = "ech")]
        if let Backend::Ech { ech, .. } = &self.backend
            && let Some(resolver) = ech.dns()
        {
            let server_name = tls::normalize_server_name(_server_name);
            let endpoints = tokio::time::timeout(
                budget,
                resolver.discover(
                    &server.host,
                    server.port,
                    dns::https::HttpsTransport::H3,
                    _exit,
                ),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC ECH discovery timed out"))??;
            let mut destinations = Vec::new();
            for endpoint in endpoints {
                let Ok(config) = crate::ech::ClientConfig::from_wire(&endpoint.config_list, server_name)
                else {
                    continue;
                };
                let config = Arc::new(config);
                destinations.extend(endpoint.addresses.into_iter().map(|address| Destination {
                    address,
                    ech: Some(config.clone()),
                }));
            }
            if destinations.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "no supported ECH configuration in HTTPS records",
                ));
            }
            return Ok(destinations);
        }

        let host = tls::normalize_server_name(&server.host);
        let addresses: Vec<SocketAddr> = if let Ok(ip) = host.parse() {
            vec![SocketAddr::new(ip, server.port)]
        } else if let Some(resolver) = &self.node_resolver {
            tokio::time::timeout(budget, resolver.resolve(host, server.port, _exit))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC server resolution timed out"))??
        } else {
            let resolved: Vec<SocketAddr> =
                tokio::time::timeout(budget, tokio::net::lookup_host((host, server.port)))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC server resolution timed out"))??
                    .collect();
            if resolved.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "server resolution returned no addresses",
                ));
            }
            resolved
        };
        Ok(addresses
            .into_iter()
            .map(|address| Destination {
                address,
                #[cfg(feature = "ech")]
                ech: match &self.backend {
                    Backend::Ech { ech, .. } => ech.manual().cloned(),
                    Backend::Standard(_) => None,
                },
            })
            .collect())
    }

    /// Perform a QUIC handshake on a caller-created endpoint, handling ECH retry and acceptance.
    pub async fn connect_on(
        &self,
        endpoint: &quinn::Endpoint,
        destination: &Destination,
        server_name: &str,
    ) -> io::Result<quinn::Connection> {
        let server_name = tls::normalize_server_name(server_name);
        let connect = |config: quinn::ClientConfig| async move {
            let connecting = endpoint
                .connect_with(config, destination.address, server_name)
                .map_err(io::Error::other)?;
            outbound::timing::measure("quic-handshake", connecting)
                .await
                .map_err(io::Error::other)
        };
        match &self.backend {
            Backend::Standard(config) => connect(config.clone()).await,
            #[cfg(feature = "ech")]
            Backend::Ech { tls, .. } => {
                let ech = destination
                    .ech
                    .as_deref()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing ECH configuration"))?;
                let dial = |attempt: crate::ech::Attempt| async move {
                    #[cfg(feature = "internal-boringssl")]
                    let crypto = tls.clone().with_ech_attempt(attempt);
                    #[cfg(not(feature = "internal-boringssl"))]
                    let crypto = {
                        let config = attempt
                            .rustls_config(server_name, tls.verify_name.as_deref(), &tls.alpn)
                            .map_err(io::Error::other)?;
                        quinn::crypto::rustls::QuicClientConfig::try_from(config)
                            .map_err(io::Error::other)?
                    };
                    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
                    config
                        .transport_config(self.transport.clone())
                        .token_store(self.tokens.clone());
                    if self.version == Some(outbound::QuicVersion::V2) {
                        config.version(quinn::QUIC_V2);
                    }
                    let connection = connect(config).await?;
                    if !handshake_info(&connection).ech_accepted {
                        connection.close(0u32.into(), b"ech required");
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "server did not accept ECH"));
                    }
                    Ok(connection)
                };
                let attempt = ech.attempt(Some(destination.address));
                let connection = match dial(attempt.clone()).await {
                    Ok(connection) => connection,
                    Err(error) => {
                        let retry = attempt.retry().ok_or(error)?;
                        let connection = dial(retry.clone()).await?;
                        ech.remember(&attempt, &retry);
                        connection
                    }
                };
                Ok(connection)
            }
        }
    }

    /// Resolve destinations and connect over a direct or proxied UDP socket within `budget`.
    pub async fn connect(
        &self,
        server: &Target,
        server_name: &str,
        dialer: Option<&dyn Outbound>,
        budget: Duration,
        exit: Exit,
    ) -> io::Result<(SocketAddr, quinn::Endpoint, quinn::Connection)> {
        let destinations = self.resolve(server, server_name, budget, exit).await?;
        let deadline = tokio::time::Instant::now() + budget;
        let mut last = Err(io::Error::new(io::ErrorKind::NotFound, "no available QUIC endpoint"));
        let count = destinations.len();
        for (index, destination) in destinations.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let slot_budget = remaining / (count - index) as u32;
            let dial = async {
                let socket: Arc<dyn quinn::AsyncUdpSocket> = if let Some(dialer) = dialer {
                    let datagrams = dialer.udp_session(exit).await.map_err(|err| match err {
                        outbound::Error::Connect(cause) => cause,
                        outbound::Error::Unsupported => {
                            io::Error::new(io::ErrorKind::Unsupported, "current outbound does not support UDP")
                        }
                        other => io::Error::other(other.to_string()),
                    })?;
                    outbound::quic::Socket::new(
                        datagrams,
                        destination.address,
                        crate::socket_target(destination.address),
                    )
                } else {
                    outbound::quic::direct_udp_socket(destination.address, exit)?
                };
                let endpoint = quinn::Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    None,
                    socket,
                    Arc::new(quinn::TokioRuntime),
                )?;
                let connection = self.connect_on(&endpoint, destination, server_name).await?;
                Ok::<_, io::Error>((destination.address, endpoint, connection))
            };
            last = tokio::time::timeout(slot_budget, dial)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake exceeded connection budget"))
                .and_then(|result| result);
            if last.is_ok() {
                break;
            }
        }
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_proto::{Side, transport_parameters::TransportParameters};

    fn hello_fingerprint(fingerprint: Option<&str>, zero_rtt: bool) -> String {
        let mut wire_params: &[u8] = &[0x04, 0x02, 0x41, 0x00];
        let params = TransportParameters::read(Side::Server, &mut wire_params).unwrap();
        let mut session = client_crypto(&[b"h3".to_vec()], false, zero_rtt, fingerprint, None)
            .unwrap()
            .start_session(1, "localhost", &params)
            .unwrap();
        let mut hello = Vec::new();
        session.write_handshake(&mut hello);
        inspect::ja4::quic(&hello).unwrap()
    }

    #[test]
    fn quic_falls_back_when_the_fingerprint_is_unavailable() {
        assert_eq!(
            hello_fingerprint(Some("chrome_154"), false),
            hello_fingerprint(None, false)
        );
        assert_eq!(
            hello_fingerprint(Some("firefox_128"), true),
            hello_fingerprint(None, true)
        );
        let firefox = hello_fingerprint(Some("firefox_128"), false);
        let default = hello_fingerprint(None, false);
        #[cfg(feature = "tls-fingerprint")]
        assert_ne!(firefox, default);
        #[cfg(not(feature = "tls-fingerprint"))]
        assert_eq!(firefox, default);
    }
}
