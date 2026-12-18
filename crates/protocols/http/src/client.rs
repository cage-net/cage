mod auth;
mod h1;
mod h2;
mod h3;
mod udp;

use auth::Authentication;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use outbound::{BoxStream, Connecting, Error, Exit, Outbound, QuicVersion, Target, UdpConnecting};
use std::{collections::HashMap, future::Future, io, sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::timeout};
use transport::{Tls, TlsClient};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_EXITS: usize = 16;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Carrier {
    #[default]
    H1,
    H2,
    H3,
}

#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

#[derive(Clone)]
pub struct Config {
    pub server: Target,
    pub carrier: Carrier,
    pub tls: Option<Tls>,
    pub credentials: Option<Credentials>,
    pub quic_version: Option<QuicVersion>,
}

enum CarrierConfig {
    H1(Option<TlsClient>),
    H2(TlsClient, Pool<h2::Session>),
    H3(transport::quic::Client, Pool<h3::Session>),
}

pub struct Client {
    server: Target,
    server_name: String,
    verify_name: Option<String>,
    dialer: Option<Arc<dyn Outbound>>,
    node_resolver: Option<transport::NodeResolver>,
    carrier: CarrierConfig,
    auth: Authentication,
}

impl Client {
    pub fn new(server: Target) -> Self {
        Self::with_dialer(server, None)
    }

    pub fn with_dialer(server: Target, dialer: Option<Arc<dyn Outbound>>) -> Self {
        Self {
            server_name: server.host.clone(),
            verify_name: None,
            server,
            dialer,
            node_resolver: None,
            carrier: CarrierConfig::H1(None),
            auth: Authentication::new(None, false),
        }
    }

    pub fn with_config(config: Config, dialer: Option<Arc<dyn Outbound>>) -> Result<Self, String> {
        Self::with_node_resolver(config, dialer, None)
    }

    pub fn with_node_resolver(
        config: Config,
        dialer: Option<Arc<dyn Outbound>>,
        node_resolver: Option<transport::NodeResolver>,
    ) -> Result<Self, String> {
        authority(&config.server).map_err(|_| "invalid HTTP proxy server address".to_owned())?;
        if config.carrier != Carrier::H3 && config.quic_version.is_some() {
            return Err("QUIC version can only be specified for HTTP/3 outbounds".into());
        }
        if config.credentials.as_ref().is_some_and(|credentials| {
            credentials.username.is_empty() || credentials.password.is_empty()
        }) {
            return Err("HTTP proxy username and password must not be empty".into());
        }
        let tls_enabled = config.tls.is_some();
        let server_name = config
            .tls
            .as_ref()
            .and_then(|tls| tls.server_name.as_deref())
            .unwrap_or(&config.server.host);
        let server_name = tls::normalize_server_name(server_name).to_owned();
        let verify_name = config
            .tls
            .as_ref()
            .and_then(|tls| tls.verify_name.clone());
        if tls_enabled {
            tls::server_name(&server_name)?;
        }
        let carrier = match (config.carrier, config.tls) {
            (Carrier::H1, tls) => CarrierConfig::H1(
                tls.map(|mut tls| {
                    if let Some(ech) = tls.ech.take() {
                        let source = transport::EchSource::new(&config.server, &server_name, ech)?;
                        tls.ech = Some(transport::Ech::Shared(source));
                    }
                    tls.alpn = vec![b"http/1.1".to_vec()];
                    TlsClient::new(&tls, false)
                        .map(|client| client.with_node_resolver(node_resolver.clone()))
                })
                .transpose()?,
            ),
            (Carrier::H2, Some(mut tls)) => {
                if let Some(ech) = tls.ech.take() {
                    let source = transport::EchSource::new(&config.server, &server_name, ech)?;
                    tls.ech = Some(transport::Ech::Shared(source));
                }
                tls.alpn = vec![b"h2".to_vec()];
                CarrierConfig::H2(
                    TlsClient::new(&tls, false)?.with_node_resolver(node_resolver.clone()),
                    Pool::default(),
                )
            }
            (Carrier::H3, Some(tls)) => {
                let ech = tls
                    .ech
                    .map(|ech| transport::EchSource::new(&config.server, &server_name, ech))
                    .transpose()?;
                let mut tcfg = outbound::quic::transport_config();
                tcfg.congestion_controller_factory(Arc::new(taut::TautConfig::default()));
                tcfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
                tcfg.datagram_send_buffer_size(2 * 1024 * 1024);
                let quic = transport::quic::Client::new(
                    transport::quic::ClientOptions {
                        alpn: vec![b"h3".to_vec()],
                        skip_cert_verify: tls.skip_cert_verify,
                        zero_rtt: false,
                        client_fingerprint: tls.client_fingerprint,
                        quic_version: config.quic_version,
                        verify_name: tls.verify_name,
                        ech,
                    },
                    Arc::new(tcfg),
                )?
                .with_node_resolver(node_resolver.clone());
                CarrierConfig::H3(quic, Pool::default())
            }
            (Carrier::H2 | Carrier::H3, None) => {
                return Err("HTTP/2 and HTTP/3 outbounds require TLS".into());
            }
        };
        Ok(Self {
            server: config.server,
            server_name,
            verify_name,
            dialer,
            node_resolver,
            carrier,
            auth: Authentication::new(config.credentials, tls_enabled),
        })
    }

    async fn open_tcp(&self, exit: Exit, tls: Option<&TlsClient>) -> Result<BoxStream, Error> {
        if let Some(tls) = tls {
            let (https_transport, require_alpn) = match self.carrier {
                CarrierConfig::H1(_) => (transport::HttpsTransport::Http1, None),
                CarrierConfig::H2(..) => (transport::HttpsTransport::Tcp, Some(b"h2".as_slice())),
                CarrierConfig::H3(..) => unreachable!(),
            };
            let secured = tls
                .dial_tcp(
                    transport::TcpTlsRequest {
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
            let valid = match self.carrier {
                CarrierConfig::H1(_) => {
                    secured.alpn.as_deref() == Some(b"http/1.1".as_slice())
                        || secured.alpn.is_none()
                }
                CarrierConfig::H2(..) => secured.alpn.as_deref() == Some(b"h2".as_slice()),
                CarrierConfig::H3(..) => unreachable!(),
            };
            if !valid {
                return Err(Error::Protocol("proxy server did not negotiate the selected HTTP version".into()));
            }
            Ok(secured.stream)
        } else {
            let stream = transport::dial_node(
                &self.server,
                self.node_resolver.as_ref(),
                exit,
                |target, exit| async move {
                    let stream: BoxStream = match &self.dialer {
                        Some(dialer) => dialer.connect_tcp(&target, exit).await?,
                        None => Box::new(outbound::observe_tcp(
                            outbound::dial_tcp(&target, exit).await?,
                        )),
                    };
                    Ok(stream)
                },
            )
            .await?;
            Ok(stream)
        }
    }
}

impl Outbound for Client {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            let authority = authority(target)?;
            let connect = async {
                match &self.carrier {
                    CarrierConfig::H1(tls) => {
                        h1::connect(self, &authority, exit, tls.as_ref()).await
                    }
                    CarrierConfig::H2(tls, pool) => {
                        let session = pool
                            .get(
                                exit,
                                h2::Session::closed,
                                h2::Session::connect(self, exit, tls),
                            )
                            .await?;
                        h2::connect(session, &self.auth, &authority, exit).await
                    }
                    CarrierConfig::H3(config, pool) => {
                        let session = pool
                            .get(
                                exit,
                                h3::Session::closed,
                                h3::Session::connect(self, exit, config),
                            )
                            .await?;
                        h3::connect(session, &self.auth, &authority, exit).await
                    }
                }
            };
            if matches!(self.carrier, CarrierConfig::H1(None)) {
                connect.await
            } else {
                with_timeout(connect).await
            }
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            let CarrierConfig::H3(config, pool) = &self.carrier else {
                return Err(Error::Unsupported);
            };
            let session = with_timeout(pool.get(
                exit,
                h3::Session::closed,
                h3::Session::connect(self, exit, config),
            ))
            .await?;
            let proxy = authority(&self.server)?;
            udp::session(session, self.auth.clone(), proxy, exit)
        })
    }
}

struct Pool<T>(Mutex<HashMap<Exit, Arc<Mutex<Option<Arc<T>>>>>>);

impl<T> Default for Pool<T> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<T> Pool<T> {
    async fn get(
        &self,
        exit: Exit,
        closed: impl Fn(&T) -> bool,
        connect: impl Future<Output = Result<T, Error>>,
    ) -> Result<Arc<T>, Error> {
        let slot = {
            let mut entries = self.0.lock().await;
            if !entries.contains_key(&exit)
                && entries.len() >= MAX_EXITS
                && let Some(old) = entries.keys().next().copied()
            {
                entries.remove(&old);
            }
            entries.entry(exit).or_default().clone()
        };
        let mut current = slot.lock().await;
        if let Some(session) = current.as_ref().filter(|session| !closed(session)) {
            return Ok(session.clone());
        }
        *current = None;
        let session = Arc::new(connect.await?);
        *current = Some(session.clone());
        Ok(session)
    }
}

fn authority(target: &Target) -> Result<String, Error> {
    let host = tls::normalize_server_name(&target.host);
    let authority = if host.contains(':') {
        format!("[{host}]:{}", target.port)
    } else {
        format!("{host}:{}", target.port)
    };
    crate::parse_authority(&authority, None).map_err(|_| Error::InvalidTarget)?;
    Ok(authority)
}

fn connect_request(uri: &str, auth: Option<HeaderValue>) -> Result<Request<()>, Error> {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .body(())
        .map_err(protocol)?;
    if let Some(value) = auth {
        request
            .headers_mut()
            .insert(header::PROXY_AUTHORIZATION, value);
    }
    Ok(request)
}

fn response_error(status: StatusCode) -> Error {
    Error::Protocol(format!("HTTP proxy rejected connection (status {})", status.as_u16()))
}

fn response_auth(
    auth: &Authentication,
    exit: Exit,
    uri: &str,
    status: StatusCode,
    headers: &HeaderMap,
) -> Result<HeaderValue, Error> {
    if status != StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        return Err(response_error(status));
    }
    auth.retry(exit, uri, headers)
}

fn protocol(error: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("HTTP proxy connection failed: {error}"))
}

async fn with_timeout<T>(future: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    timeout(CONNECT_TIMEOUT, future)
        .await
        .map_err(|_| Error::Connect(io::Error::from(io::ErrorKind::TimedOut)))?
}
