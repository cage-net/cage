//! Server frontend (`ingress`): unified TLS/ECH termination, connection- and HTTP request-level routing, and multi-upstream HTTP(S)/TCP reverse proxying.
use crate::dns_server;
use bytes::Bytes;

mod quic;
use engine::{
    InboundConfig, InboundKind, IngressConfig, IngressRoute, matches_hostname, matches_http_path,
    normalize_hostname_pattern, normalize_http_host, normalize_sni,
};
use futures_util::future::poll_fn;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Version};
use http_body::Body;
use hyper_util::rt::TokioIo;
use inbound::Accepted;
use outbound::BoxStream;
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
};
use tokio_rustls::TlsConnector;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
const H2_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const H2_STREAM_WINDOW: u32 = 6 * 1024 * 1024;
const H2_CONNECTION_WINDOW: u32 = 15 * 1024 * 1024;
const H2_MAX_CONCURRENT_STREAMS: u32 = 256;
const MAX_CONCURRENT_CONNECTIONS: usize = 4096;
// Match the HTTP/1 parser's default head limits when inspecting a Wire handshake.

enum ProtocolHandler {
    Vless(Arc<vless::server::Handler>),
    Trojan(Arc<trojan::server::Handler>),
    AnyTls(Arc<anytls::server::Handler>),
    CageCable(Arc<cage_cable::server::Handler>),
    CageWire(Arc<cage_wire::server::Handler>),
    Http(Arc<http_proxy::server::Handler>),
    Adaptive(Arc<crate::adaptive::Handler>),
    Tuic(Arc<tuic::server::Handler>),
    Hysteria2(Arc<hysteria2::server::Handler>),
}

/// In-process target handler bound to a specific `InboundConfig`.
pub(crate) struct InboundTarget {
    name: String,
    capabilities: engine::IngressCapabilities,
    handler: ProtocolHandler,
    accepted: mpsc::Sender<Accepted>,
}

impl InboundTarget {
    pub(crate) fn build_with_wire(
        config: &InboundConfig,
        registry: inbound::DynamicUserRegistry,
        accepted: mpsc::Sender<Accepted>,
        cable_admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
        wire: Option<Arc<cage_wire::server::Handler>>,
    ) -> Result<Self, String> {
        let unsupported = || {
            format!(
                "Inbound '{}' is not supported as an ingress target",
                config.name
            )
        };
        let capabilities = config.ingress_capabilities().ok_or_else(unsupported)?;
        let handler = match config.kind {
            InboundKind::Vless => {
                let transport = engine::network_transport(
                    config.network,
                    &config.ws_path,
                    None,
                    config.grpc_service_name.as_deref(),
                );
                let h = vless::server::Handler::new(Vec::<vless::server::User>::new(), transport)
                    .map_err(|e| format!("Inbound '{}' configuration failed: {e}", config.name))?
                    .with_user_registry(registry);
                ProtocolHandler::Vless(Arc::new(h))
            }
            InboundKind::Trojan => {
                let transport = engine::network_transport(
                    config.network,
                    &config.ws_path,
                    None,
                    config.grpc_service_name.as_deref(),
                );
                let h = trojan::server::Handler::new(Vec::new(), transport)
                    .map_err(|e| format!("Inbound '{}' configuration failed: {e}", config.name))?
                    .with_user_registry(registry);
                ProtocolHandler::Trojan(Arc::new(h))
            }
            InboundKind::AnyTls => {
                let h = anytls::server::Handler::new(Vec::new())
                    .map_err(|e| format!("Inbound '{}' configuration failed: {e}", config.name))?
                    .with_user_registry(registry);
                ProtocolHandler::AnyTls(Arc::new(h))
            }
            InboundKind::CageWire=>{let handler=match wire{Some(handler)=>handler,None=>Arc::new(crate::protocol_listener::wire_handler(config,registry,None)?)};ProtocolHandler::CageWire(handler)}
            InboundKind::CageCable => {
                let server_cfg =
                    crate::protocol_listener::cable_server_config(config, None, cable_admission)?;
                let h = cage_cable::server::Handler::new(Vec::new(), server_cfg)
                    .with_user_registry(registry);
                ProtocolHandler::CageCable(Arc::new(h))
            }
            InboundKind::Http => {
                let server_cfg = http_proxy::server::ServerConfig {
                    fallback: config.fallback.clone(),
                    max_connections: config.max_connections.map(std::num::NonZeroUsize::get),
                };
                let h = http_proxy::server::Handler::new(Vec::new(), server_cfg)
                    .map_err(|e| format!("Inbound '{}' configuration failed: {e}", config.name))?
                    .with_user_registry(registry);
                ProtocolHandler::Http(Arc::new(h))
            }
            InboundKind::Tuic => {
                let handler = tuic::server::Handler::new(Vec::new())
                    .map_err(|e| format!("Inbound '{}' configuration failed: {e}", config.name))?
                    .with_user_registry(registry);
                ProtocolHandler::Tuic(Arc::new(handler))
            }
            InboundKind::Hysteria2 => {
                if config.obfs_password.is_some() {
                    return Err(format!(
                        "Inbound '{}' has Salamander enabled and cannot use a shared QUIC ingress",
                        config.name
                    ));
                }
                let page = config
                    .masquerade
                    .as_ref()
                    .map(|p| hysteria2::server::Masquerade {
                        status: p.status,
                        content_type: p.content_type.clone(),
                        body: p.body.clone(),
                    })
                    .unwrap_or_default();
                let handler = hysteria2::server::Handler::new(Vec::new(), page)
                    .map_err(|e| format!("Inbound '{}' configuration failed: {e}", config.name))?
                    .with_user_registry(registry);
                ProtocolHandler::Hysteria2(Arc::new(handler))
            }
            InboundKind::Adaptive => {
                let mut dynamic_config = config.clone();
                dynamic_config.users.clear();
                let h =
                    crate::adaptive::Handler::new(&dynamic_config)?.with_user_registry(registry);
                ProtocolHandler::Adaptive(Arc::new(h))
            }
            _ => return Err(unsupported()),
        };
        Ok(Self {
            name: config.name.clone(),
            capabilities,
            handler,
            accepted,
        })
    }

    async fn serve_quic_session(&self, connection: quinn::Connection, local: SocketAddr) {
        let accepted = self.accepted.clone();
        match &self.handler {
            ProtocolHandler::CageCable(h) => {
                h.serve_quic_session(connection, local, accepted).await
            }
            ProtocolHandler::Http(h) => h.serve_quic_session(connection, local, accepted).await,
            ProtocolHandler::Adaptive(h) => h.serve_quic_session(connection, local, accepted).await,
            ProtocolHandler::Tuic(h) => h.serve_quic_session(connection, local, accepted).await,
            ProtocolHandler::Hysteria2(h) => {
                h.serve_quic_session(connection, local, accepted).await
            }
            _ => {}
        }
    }

    fn wants_vision(&self) -> bool {
        matches!(&self.handler, ProtocolHandler::Vless(h) if h.wants_vision())
    }

    fn needs_cable_exporter(&self) -> bool {
        matches!(&self.handler, ProtocolHandler::CageCable(h) if h.config().access.direct)
    }

    fn needs_wire_exporter(&self) -> bool {
        matches!(&self.handler, ProtocolHandler::CageWire(_))
    }

    #[cfg(target_os = "linux")]
    fn wants_kernel_tls(&self) -> bool {
        matches!(&self.handler, ProtocolHandler::CageWire(h) if h.kernel_tls_enabled())
    }

    async fn serve_tls_session(
        &self,
        session: transport::server::TlsSession,
        vision: Option<transport::vision::Control>,
        peer: SocketAddr,
        local: SocketAddr,
    ) {
        let accepted = self.accepted.clone();
        match &self.handler {
            ProtocolHandler::Vless(h) => {
                h.serve_tls_session(session, vision, peer, local, accepted)
                    .await;
            }
            ProtocolHandler::Trojan(h) => {
                h.serve_tls_session(session, peer, local, accepted).await;
            }
            ProtocolHandler::AnyTls(h) => {
                h.serve_stream(session.into_stream(), peer, local, accepted)
                    .await;
            }
            ProtocolHandler::CageCable(h) => {
                h.serve_tls_session(session, peer, local, accepted).await;
            }
            ProtocolHandler::Http(h) => {
                h.serve_tls_session(session, peer, local, accepted).await;
            }
            ProtocolHandler::Adaptive(h) => {
                h.serve_tls_session(session, peer, local, accepted).await;
            }
            ProtocolHandler::CageWire(_)
            | ProtocolHandler::Tuic(_)
            | ProtocolHandler::Hysteria2(_) => {}
        }
    }

    fn http_handler(&self, alpn: &str) -> Option<&ProtocolHandler> {
        self.capabilities.supports_request(alpn).then_some(&self.handler)
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_h2_request(
        &self,
        request: Request<h2::RecvStream>,
        mut response: h2::server::SendResponse<Bytes>,
        cable_exporter: Option<[u8; 32]>,
        routes: &cage_cable::server::H2Routes,
        peer: SocketAddr,
        local: SocketAddr,
    ) {
        let accepted = self.accepted.clone();
        match self.http_handler("h2") {
            Some(ProtocolHandler::CageCable(h)) => {
                h.serve_h2_request(
                    request,
                    response,
                    cable_exporter,
                    routes,
                    peer,
                    local,
                    accepted,
                )
                .await;
                return;
            }
            Some(ProtocolHandler::Vless(h)) => {
                if let transport::Transport::Grpc { service_name } = h.transport() {
                    if let Ok(Some(stream)) =
                        transport::server::accept_grpc_h2_request(request, response, service_name)
                            .await
                    {
                        h.serve_logical_stream(stream, None, peer, local, accepted)
                            .await;
                    }
                    return;
                }
            }
            Some(ProtocolHandler::Trojan(h)) => {
                if let transport::Transport::Grpc { service_name } = h.transport() {
                    if let Ok(Some(stream)) =
                        transport::server::accept_grpc_h2_request(request, response, service_name)
                            .await
                    {
                        h.serve_logical_stream(stream, peer, local, accepted).await;
                    }
                    return;
                }
            }
            _ => {}
        }
        let _ = response.send_response(
            Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .version(Version::HTTP_2)
                .body(())
                .unwrap(),
            true,
        );
    }

    async fn serve_http1_request(
        &self,
        mut stream: BoxStream,
        cable_exporter: Option<[u8; 32]>,
        peer: SocketAddr,
        local: SocketAddr,
    ) {
        let accepted = self.accepted.clone();
        match self.http_handler("http/1.1") {
            Some(ProtocolHandler::CageCable(h)) => {
                h.serve_http1_request(stream, cable_exporter, peer, local, accepted)
                    .await;
                return;
            }
            Some(ProtocolHandler::Vless(h)) => {
                if let transport::Transport::WebSocket { path, host } = h.transport() {
                    let Ok(Ok(upgraded)) = tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        transport::ws::accept(stream, path, host.as_deref()),
                    )
                    .await
                    else {
                        return;
                    };
                    h.serve_logical_stream(Box::new(upgraded), None, peer, local, accepted)
                        .await;
                    return;
                }
            }
            Some(ProtocolHandler::Trojan(h)) => {
                if let transport::Transport::WebSocket { path, host } = h.transport() {
                    let Ok(Ok(upgraded)) = tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        transport::ws::accept(stream, path, host.as_deref()),
                    )
                    .await
                    else {
                        return;
                    };
                    h.serve_logical_stream(Box::new(upgraded), peer, local, accepted)
                        .await;
                    return;
                }
            }
            _ => {}
        }
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    }
}

#[derive(Clone, Debug)]
struct HttpUpstream {
    connect_addr: String,
    server_name: String,
    authority: String,
    tls: bool,
}

impl HttpUpstream {
    fn parse(raw: &str) -> Result<Self, String> {
        let (tls, rest) = if let Some(rest) = raw.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = raw.strip_prefix("http://") {
            (false, rest)
        } else {
            let (host, port) = raw
                .rsplit_once(':')
                .ok_or_else(|| format!("Invalid upstream address '{raw}'"))?;
            if host.is_empty() || !port.parse::<u16>().is_ok_and(|p| p != 0) {
                return Err(format!("Invalid upstream address '{raw}'"));
            }
            let server_name = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            return Ok(Self {
                connect_addr: raw.to_owned(),
                server_name,
                authority: raw.to_owned(),
                tls: false,
            });
        };

        let auth = rest.strip_suffix('/').unwrap_or(rest);
        let default_port = if tls { 443 } else { 80 };
        let (server_name, connect_addr) = if let Some(after) = auth.strip_prefix('[') {
            let (host, suffix) = after
                .split_once(']')
                .ok_or_else(|| format!("Invalid upstream address '{raw}'"))?;
            let port = if suffix.is_empty() {
                default_port
            } else {
                suffix
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .filter(|p| *p != 0)
                    .ok_or_else(|| format!("Invalid upstream address '{raw}'"))?
            };
            (host.to_owned(), format!("[{host}]:{port}"))
        } else if let Some((host, port_str)) = auth.rsplit_once(':') {
            let port = port_str
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("Invalid upstream address '{raw}'"))?;
            (host.to_owned(), format!("{host}:{port}"))
        } else {
            (auth.to_owned(), format!("{auth}:{default_port}"))
        };

        Ok(Self {
            connect_addr,
            server_name,
            authority: auth.to_owned(),
            tls,
        })
    }
}

enum ConnTarget {
    Inbound(Arc<InboundTarget>),
    TcpUpstream(String),
}

struct CompiledConnRoute {
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    ech: Option<bool>,
    target: ConnTarget,
}

impl CompiledConnRoute {
    fn matches(&self, sni: Option<&str>, alpn: Option<&[u8]>, ech_accepted: bool) -> bool {
        if let Some(expected) = &self.sni
            && !sni.is_some_and(|actual| matches_hostname(expected, actual))
        {
            return false;
        }
        if let Some(expected) = &self.alpn
            && alpn != Some(expected.as_slice())
        {
            return false;
        }
        if let Some(expected) = self.ech
            && ech_accepted != expected
        {
            return false;
        }
        true
    }
}

#[derive(Clone)]
enum HttpTarget {
    Inbound(Arc<InboundTarget>),
    Upstream(HttpUpstream),
    Doh(Arc<dns_server::Queries>),
}

struct CompiledHttpRoute {
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    ech: Option<bool>,
    host: Option<String>,
    path: Option<String>,
    path_prefix: Option<String>,
    headers: Vec<(HeaderName, HeaderValue)>,
    target: HttpTarget,
}

impl CompiledHttpRoute {
    fn matches(
        &self,
        sni: Option<&str>,
        alpn: Option<&[u8]>,
        ech_accepted: bool,
        host: Option<&str>,
        path: &str,
        headers: &HeaderMap,
    ) -> bool {
        if let Some(expected) = &self.sni
            && !sni.is_some_and(|actual| matches_hostname(expected, actual))
        {
            return false;
        }
        if let Some(expected) = &self.alpn
            && alpn != Some(expected.as_slice())
        {
            return false;
        }
        if let Some(expected) = self.ech
            && ech_accepted != expected
        {
            return false;
        }
        if let Some(expected) = &self.host
            && !host.is_some_and(|actual| matches_hostname(expected, actual))
        {
            return false;
        }
        matches_http_path(self.path.as_deref(), self.path_prefix.as_deref(), path)
            && self.headers.iter().all(|(name, expected)| {
                headers
                    .get_all(name)
                    .iter()
                    .any(|actual| actual.as_bytes() == expected.as_bytes())
            })
    }
}

struct IngressState {
    tcp_tuning: outbound::tcp_tuning::Provider,
    tls: transport::server::TlsAcceptor,
    enable_vision: bool,
    needs_cable_exporter: bool,
    needs_wire_exporter: bool,
    conn_routes: Vec<CompiledConnRoute>,
    http_routes: Vec<CompiledHttpRoute>,
    fallback: Option<HttpUpstream>,
}

impl IngressState {
    fn has_http_layer(&self) -> bool {
        !self.http_routes.is_empty() || self.fallback.is_some()
    }

    fn may_match_wire(&self, sni: Option<&str>, alpn: Option<&[u8]>, ech_accepted: bool) -> bool {
        matches!(alpn, None | Some(b"http/1.1"))
            && self.http_routes.iter().any(|r| {
                matches!(&r.target, HttpTarget::Inbound(target) if target.needs_wire_exporter())
                    && r.sni.as_deref().is_none_or(|expected| {
                        sni.is_some_and(|actual| matches_hostname(expected, actual))
                    })
                    && r.alpn.as_deref().is_none_or(|expected| alpn == Some(expected))
                    && r.ech.is_none_or(|expected| ech_accepted == expected)
            })
    }

    fn match_conn(
        &self,
        sni: Option<&str>,
        alpn: Option<&[u8]>,
        ech_accepted: bool,
    ) -> Option<&ConnTarget> {
        self.conn_routes
            .iter()
            .find(|r| {
                let compatible = if alpn == Some(b"h3") {
                    matches!(&r.target, ConnTarget::Inbound(target) if target.capabilities.h3_connection)
                } else {
                    match &r.target {
                        ConnTarget::Inbound(target) => target.capabilities.tcp_connection,
                        ConnTarget::TcpUpstream(_) => true,
                    }
                };
                compatible && r.matches(sni, alpn, ech_accepted)
            })
            .map(|r| &r.target)
    }

    fn match_http_iter<'a>(
        &'a self,
        sni: Option<&'a str>,
        alpn: Option<&'a [u8]>,
        ech_accepted: bool,
        host: Option<&'a str>,
        path: &'a str,
        headers: &'a HeaderMap,
    ) -> impl Iterator<Item = HttpTarget> + 'a {
        self.http_routes
            .iter()
            .filter(move |r| {
                // Skip unusable Cable routes before handing the request to an inbound.
                // The next HTTP route or the ingress website owns the original body.
                if let HttpTarget::Inbound(target) = &r.target
                    && let ProtocolHandler::CageCable(handler) = &target.handler
                {
                    let carrier = match alpn {
                        Some(b"h2") => cage_cable::Carrier::H2,
                        Some(b"h3") => cage_cable::Carrier::H3,
                        _ => cage_cable::Carrier::Ws,
                    };
                    if !handler.config().valid_route_headers(carrier) {
                        return false;
                    }
                }
                // Cage Wire only takes over authenticated HTTP/1.1 requests; on h2/h3
                // it transparently passes through to subsequent routes or fallback.
                if matches!(&r.target, HttpTarget::Inbound(target) if target.needs_wire_exporter())
                    && !matches!(alpn, None | Some(b"http/1.1"))
                {
                    return false;
                }
                r.matches(sni, alpn, ech_accepted, host, path, headers)
            })
            .map(|r| r.target.clone())
    }
}

/// Running `ingress` instance bound to a TCP listening socket.
pub(crate) struct Listener {
    pub(crate) name: String,
    pub(crate) address: SocketAddr,
    tcp: TcpListener,
    endpoint: Option<quinn::Endpoint>,
    state: Arc<IngressState>,
}

impl Listener {
    pub(crate) async fn bind_all(
        config: &IngressConfig,
        inbounds: &[InboundConfig],
        targets: &HashMap<String, Arc<InboundTarget>>,
        certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
        transmit: outbound::QuicTransmit,
        dns: (&engine::LiveEngine, outbound::Exit),
    ) -> Result<Vec<Self>, String> {
        let alpn = config.effective_tcp_alpn(inbounds);
        let alpn_by_sni = config.effective_alpn_by_sni()?;
        let policy = if config.tls.active_ech().is_some() {
            let rules = config.ech_sni_rules()?;
            let mut public = config.clone();
            public.routes.retain(|route| {
                !route.sni.as_deref().and_then(|s| normalize_hostname_pattern(s).ok())
                    .is_some_and(|s| rules.iter().any(|(pattern, required)| *required && *pattern == s))
            });
            Some((rules, public.effective_tcp_alpn(inbounds)))
        } else {
            None
        };
        let tls = crate::protocol_listener::build_tcp_tls_acceptor_with_alpn_by_sni(
            &format!("Ingress '{}'", config.name),
            &config.tls,
            &alpn,
            &alpn_by_sni,
            policy,
            certificate_resolver.clone(),
        )?;
        let mut conn_routes = Vec::new();
        let mut http_routes = Vec::new();
        let mut wants_vision = false;
        let mut needs_cable_exporter = false;
        let mut needs_wire_exporter = false;

        for route in &config.routes {
            let sni = route
                .sni
                .as_deref()
                .map(normalize_hostname_pattern)
                .transpose()?;
            let alpn = route.alpn.as_ref().map(|v| v.as_bytes().to_vec());
            let host = route
                .host
                .as_deref()
                .map(normalize_hostname_pattern)
                .transpose()?;
            compile_route(
                route,
                sni,
                alpn,
                host,
                targets,
                &mut conn_routes,
                &mut http_routes,
                &mut wants_vision,
                &mut needs_cable_exporter,
                &mut needs_wire_exporter,
                dns,
            )?;
        }

        #[cfg(target_os = "linux")]
        let tls = if http_routes.iter().any(|route| {
            matches!(&route.target, HttpTarget::Inbound(target) if target.wants_kernel_tls())
        }) {
            tls.with_kernel_tls()
        } else {
            tls
        };

        let fallback = config
            .fallback
            .as_deref()
            .map(HttpUpstream::parse)
            .transpose()?;

        let state = Arc::new(IngressState {
            tcp_tuning: dns.0.tcp_tuning_provider(),
            enable_vision: wants_vision && tls.supports_vision(),
            tls,
            needs_cable_exporter,
            needs_wire_exporter,
            conn_routes,
            http_routes,
            fallback,
        });

        let mut bound = Vec::with_capacity(config.listen.len());
        for &address in &config.listen {
            let tcp = TcpListener::bind(address).await.map_err(|error| {
                format!("Failed to bind {address}: ingress '{}': {error}", config.name)
            })?;
            let actual = tcp.local_addr().unwrap_or(address);
            let endpoint = if config.h3 {
                Some(crate::protocol_listener::bind_ingress_h3(
                    config,
                    actual,
                    transmit,
                    certificate_resolver.clone(),
                )?)
            } else {
                None
            };
            bound.push(Self {
                name: config.name.clone(),
                address: actual,
                tcp,
                endpoint,
                state: state.clone(),
            });
        }
        Ok(bound)
    }

    pub(crate) async fn serve(self) -> io::Result<()> {
        let local = self.tcp.local_addr()?;
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                incoming = self.tcp.accept(), if tasks.len() < MAX_CONCURRENT_CONNECTIONS => {
                    let (tcp, peer) = incoming?;
                    let state = self.state.clone();
                    tasks.spawn(outbound::tcp_tuning::scope_value((state.tcp_tuning)(), async move {
                        handle_connection(tcp, peer, local, state).await;
                    }));
                }
                incoming = async {
                    match &self.endpoint { Some(endpoint) => endpoint.accept().await, None => std::future::pending().await }
                }, if tasks.len() < MAX_CONCURRENT_CONNECTIONS => {
                    let Some(incoming) = incoming else { return Ok(()); };
                    let state = self.state.clone();
                    tasks.spawn(outbound::tcp_tuning::scope(state.tcp_tuning.clone(), async move {
                        let Ok(Ok(connection)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming.into_future()).await else { return; };
                        quic::handle_quic_connection(connection, local, state).await;
                    }));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_route(
    route: &IngressRoute,
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    host: Option<String>,
    targets: &HashMap<String, Arc<InboundTarget>>,
    conn_routes: &mut Vec<CompiledConnRoute>,
    http_routes: &mut Vec<CompiledHttpRoute>,
    wants_vision: &mut bool,
    needs_cable_exporter: &mut bool,
    needs_wire_exporter: &mut bool,
    dns: (&engine::LiveEngine, outbound::Exit),
) -> Result<(), String> {
    if route.is_http() {
        let target = if let Some(name) = &route.inbound {
            let target = targets
                .get(&name.to_lowercase())
                .cloned()
                .ok_or_else(|| format!("Target inbound '{name}' is not initialized"))?;
            if target.needs_cable_exporter() {
                *needs_cable_exporter = true;
            }
            if target.needs_wire_exporter() {
                *needs_wire_exporter = true;
            }
            HttpTarget::Inbound(target)
        } else if let Some(upstream) = &route.upstream {
            HttpTarget::Upstream(HttpUpstream::parse(upstream)?)
        } else if let Some(access) = route.doh {
            HttpTarget::Doh(Arc::new(dns_server::Queries::new(dns.0.clone(), dns.1, access)))
        } else {
            return Err("Route is missing a target".into());
        };
        http_routes.push(CompiledHttpRoute {
            sni,
            alpn,
            ech: route.ech,
            host,
            path: route.path.clone(),
            path_prefix: route.path_prefix.clone(),
            headers: route.compile_headers()?,
            target,
        });
    } else {
        let target = if let Some(name) = &route.inbound {
            let target = targets
                .get(&name.to_lowercase())
                .cloned()
                .ok_or_else(|| format!("Target inbound '{name}' is not initialized"))?;
            if target.wants_vision() {
                *wants_vision = true;
            }
            ConnTarget::Inbound(target)
        } else if let Some(upstream) = &route.upstream {
            ConnTarget::TcpUpstream(upstream.clone())
        } else {
            return Err("Route is missing a target".into());
        };
        conn_routes.push(CompiledConnRoute {
            sni,
            alpn,
            ech: route.ech,
            target,
        });
    }
    Ok(())
}

async fn handle_connection(
    tcp: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<IngressState>,
) {
    let _ = outbound::configure_tcp(&tcp);
    let _ = tcp.set_nodelay(true);
    let observed = transport::diagnostics::observe_tcp(tcp, peer);
    let (session, vision) = if state.enable_vision {
        match tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            state.tls.accept_with_vision(Box::new(observed)),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            _ => return,
        }
    } else {
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, state.tls.accept(Box::new(observed))).await {
            Ok(Ok(session)) => (session, None),
            _ => return,
        }
    };

    let sni = session.server_name().and_then(normalize_sni);
    let alpn = session.alpn().map(<[u8]>::to_vec);
    let ech_accepted = session.ech_accepted();

    let cable_exporter = if state.needs_cable_exporter {
        session.export_tls13_binding(cage_cable::server::EXPORTER_LABEL).ok().flatten()
    } else {
        None
    };
    let wire_exporter = if state.needs_wire_exporter {
        session.export_tls13_binding(cage_wire::EXPORTER_LABEL).ok().flatten()
    } else {
        None
    };

    match state.match_conn(sni.as_deref(), alpn.as_deref(), ech_accepted) {
        Some(ConnTarget::Inbound(inbound)) => {
            inbound
                .serve_tls_session(session, vision, peer, local)
                .await;
            return;
        }
        Some(ConnTarget::TcpUpstream(addr)) => {
            serve_tcp_upstream(session.into_stream(), addr).await;
            return;
        }
        None if state.has_http_layer() => {}
        None => return,
    }

    match alpn.as_deref() {
        Some(b"h2") => {
            serve_h2(
                session.into_stream(),
                sni,
                alpn,
                ech_accepted,
                cable_exporter,
                peer,
                local,
                state,
            )
            .await;
        }
        Some(b"http/1.1") | None => {
            serve_http1(
                session,
                sni,
                alpn,
                ech_accepted,
                cable_exporter,
                wire_exporter,
                peer,
                local,
                state,
            )
            .await;
        }
        Some(_) => {}
    }
}

async fn serve_tcp_upstream(mut client: BoxStream, addr: &str) {
    let Ok(Ok(mut upstream)) =
        tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect(addr)).await
    else {
        return;
    };
    let _ = outbound::configure_tcp(&upstream);
    let _ = outbound::relay::copy_bidirectional(&mut client, &mut upstream).await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_h2(
    stream: BoxStream,
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    ech_accepted: bool,
    cable_exporter: Option<[u8; 32]>,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<IngressState>,
) {
    // SETTINGS belongs to the shared HTTP connection, not an individual route.
    let max_frame = state.http_routes.iter().filter_map(|route| {
        if let HttpTarget::Inbound(target) = &route.target
            && let ProtocolHandler::CageCable(handler) = &target.handler {
            Some(handler.config().h2.max_frame_size_kib)
        } else { None }
    }).max().unwrap_or(16).clamp(16,136);
    let Ok(Ok(mut connection)) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        h2::server::Builder::new()
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
            .max_frame_size(max_frame * 1024)
            .handshake::<_, Bytes>(stream),
    )
    .await
    else {
        return;
    };

    let cable_routes = Arc::new(cage_cable::server::H2Routes::default());
    let cable_session =
        cable_exporter.map(|key| Arc::new(cage_cable::server::DirectSession::new(key)));
    let mut flows = JoinSet::new();

    loop {
        let next = next_request(connection.accept(), &mut flows).await;
        let (request, response) = match next {
            Some(Some(Ok(pair))) => pair,
            Some(None) => break,
            Some(Some(Err(_))) => return,
            None => {
                connection.graceful_shutdown();
                let _ = tokio::time::timeout(
                    HANDSHAKE_TIMEOUT,
                    poll_fn(|cx| connection.poll_closed(cx)),
                )
                .await;
                return;
            }
        };

        let host = request
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| {
                request
                    .headers()
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok())
            })
            .and_then(normalize_http_host);
        let path = http_request_target(request.uri());
        let targets: Vec<HttpTarget> = state
            .match_http_iter(
                sni.as_deref(),
                alpn.as_deref(),
                ech_accepted,
                host.as_deref(),
                path,
                request.headers(),
            )
            .collect();
        let fallback = state.fallback.clone();
        let session = cable_session.clone();
        let routes = cable_routes.clone();
        outbound::tcp_tuning::spawn(&mut flows, async move {
            let mut current = Some((request, response));
            for target in targets {
                let Some((req, resp)) = current.take() else {
                    break;
                };
                match target {
                    HttpTarget::Inbound(inbound) => {
                        if let Some(ProtocolHandler::CageCable(cable)) = inbound.http_handler("h2")
                        {
                            match cable
                                .try_serve_h2_request_in_session(
                                    req,
                                    resp,
                                    session.as_deref(),
                                    &routes,
                                    peer,
                                    local,
                                    inbound.accepted.clone(),
                                )
                                .await
                            {
                                cage_cable::server::IngressOutcome::Unrecognized(pair) => {
                                    current = Some(pair);
                                    continue;
                                }
                                cage_cable::server::IngressOutcome::Handled => return,
                            }
                        }
                        inbound
                            .serve_h2_request(req, resp, cable_exporter, &routes, peer, local)
                            .await;
                        return;
                    }
                    HttpTarget::Upstream(upstream) => {
                        proxy_h2_to_upstream(req, resp, &upstream, peer).await;
                        return;
                    }
                    HttpTarget::Doh(queries) => {
                        queries.doh_h2(req, resp, peer, local).await;
                        return;
                    }
                }
            }
            if let Some((req, resp)) = current {
                match fallback {
                    Some(upstream) => {
                        proxy_h2_to_upstream(req, resp, &upstream, peer).await;
                    }
                    None => {
                        send_h2_status(resp, StatusCode::NOT_FOUND);
                    }
                }
            }
        });
    }

    let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        while flows.join_next().await.is_some() {}
    })
    .await;
}

pub(crate) async fn next_request<T>(incoming: impl Future<Output = T>, flows: &mut JoinSet<()>) -> Option<T> {
    tokio::pin!(incoming);
    let mut idle_since = tokio::time::Instant::now();
    loop {
        let idle = flows.is_empty();
        tokio::select! {
            request = &mut incoming => return Some(request),
            _ = flows.join_next(), if !idle => idle_since = tokio::time::Instant::now(),
            _ = tokio::time::sleep_until(idle_since + H2_IDLE_TIMEOUT), if idle => return None,
        }
    }
}

fn upgrade_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
    let requested = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    if !requested {
        return None;
    }
    headers
        .get(http::header::UPGRADE)
        .filter(|value| value.to_str().is_ok_and(|value| !value.trim().is_empty()))
        .cloned()
}

fn set_upgrade_headers(headers: &mut HeaderMap, protocol: HeaderValue) {
    headers.insert(
        http::header::CONNECTION,
        HeaderValue::from_static("upgrade"),
    );
    headers.insert(http::header::UPGRADE, protocol);
}

enum PendingUpgrade {
    Upstream {
        client: hyper::upgrade::OnUpgrade,
        upstream: hyper::upgrade::OnUpgrade,
        _driver: DriverGuard,
    },
    CableWs {
        client: hyper::upgrade::OnUpgrade,
        handler: Arc<cage_cable::server::Handler>,
        authenticated: cage_cable::server::AdmittedWs,
        accepted: mpsc::Sender<Accepted>,
    },
}

pub(crate) fn http_request_target(uri: &http::Uri) -> &str {
    uri.path_and_query().map_or_else(|| uri.path(), |pq| pq.as_str())
}

fn http1_host(uri: &http::Uri, headers: &HeaderMap) -> Option<String> {
    uri.authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            headers
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
        })
        .and_then(normalize_http_host)
}

/// Inspect the first request head before Hyper interprets HTTP body framing.
/// The caller retains every byte read, including any bytes after the head.
async fn read_wire_request_head(
    session: &mut transport::server::TlsSession,
    prefix: &mut Vec<u8>,
) -> Option<(usize, http::Uri, HeaderMap)> {
    let mut chunk = [0; 4096];
    let limit = cage_wire::carrier::MAX_HTTP1_HEADER;
    while prefix.len() < limit {
        let capacity = chunk.len().min(limit - prefix.len());
        let n = session.read(&mut chunk[..capacity]).await.ok()?;
        if n == 0 {
            return None;
        }
        prefix.extend_from_slice(&chunk[..n]);
        let check_len = prefix.len().min(4);
        if &prefix[..check_len] != &b"GET "[..check_len] {
            return None;
        }
        if let Some(head) = cage_wire::carrier::parse_http_head(prefix).ok()? {
            return Some(head);
        }
    }
    None
}

async fn send_local_http1_not_found(
    session: transport::server::TlsSession,
    already_buffered: usize,
) {
    let mut stream = session.into_stream();
    let response = cage_cable::default_http1_response_bytes(StatusCode::NOT_FOUND);
    let wrote = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        stream.write_all(&response).await?;
        stream.flush().await?;
        stream.shutdown().await
    })
    .await;
    if matches!(wrote, Ok(Ok(()))) {
        let mut remaining = (64 * 1024usize).saturating_sub(already_buffered);
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            let mut scratch = [0u8; 4096];
            while remaining != 0 {
                let size = remaining.min(scratch.len());
                match stream.read(&mut scratch[..size]).await {
                    Ok(n) if n != 0 => remaining -= n,
                    _ => break,
                }
            }
        })
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_http1(
    mut session: transport::server::TlsSession,
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    ech_accepted: bool,
    cable_exporter: Option<[u8; 32]>,
    wire_exporter: Option<[u8; 32]>,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<IngressState>,
) {
    let mut prefix = Vec::new();
    if let Some(binding) = wire_exporter
        && state.may_match_wire(sni.as_deref(), alpn.as_deref(), ech_accepted)
    {
        let Ok(head) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            read_wire_request_head(&mut session, &mut prefix),
        )
        .await
        else {
            return;
        };
        if let Some((end, uri, headers)) = head {
            let host = http1_host(&uri, &headers);
            let target_path = http_request_target(&uri);
            for target in state.match_http_iter(
                sni.as_deref(),
                alpn.as_deref(),
                ech_accepted,
                host.as_deref(),
                target_path,
                &headers,
            ) {
                let HttpTarget::Inbound(inbound) = target else {
                    break;
                };
                let ProtocolHandler::CageWire(handler) = &inbound.handler else {
                    if let ProtocolHandler::CageCable(_) = &inbound.handler {
                        continue;
                    }
                    break;
                };
                match handler.decide_http1(&uri, &headers, &binding) {
                    cage_cable::AuthDecision::Accepted(auth) => {
                        handler
                            .serve_http1_authenticated(
                                session,
                                prefix.split_off(end),
                                auth,
                                peer,
                                local,
                                inbound.accepted.clone(),
                            )
                            .await;
                        return;
                    }
                    cage_cable::AuthDecision::RecognizedInvalid => {
                        send_local_http1_not_found(session, prefix.len().saturating_sub(end)).await;
                        return;
                    }
                    cage_cable::AuthDecision::Unrecognized => {}
                }
            }
        }
    }

    let stream = outbound::with_read_prefix(session.into_stream(), prefix);
    let relay = Arc::new(Mutex::new(None::<PendingUpgrade>));
    let pending_relay = relay.clone();
    let sni = Arc::new(sni);
    let alpn = Arc::new(alpn);
    let service = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        let state = state.clone();
        let sni = sni.clone();
        let alpn = alpn.clone();
        let pending_relay = pending_relay.clone();
        let fut: Pin<Box<dyn Future<Output = Result<Response<ProxyBody>, io::Error>> + Send>> =
            Box::pin(async move {
                let host = http1_host(req.uri(), req.headers());
                let targets: Vec<HttpTarget> = state
                    .match_http_iter(
                        sni.as_deref(),
                        alpn.as_deref(),
                        ech_accepted,
                        host.as_deref(),
                        http_request_target(req.uri()),
                        req.headers(),
                    )
                    .collect();
                let mut selected = None;
                for target in targets {
                    if let HttpTarget::Inbound(inbound) = &target {
                        if inbound.needs_wire_exporter() {
                            continue;
                        }
                        if let Some(ProtocolHandler::CageCable(cable)) =
                            inbound.http_handler("http/1.1")
                        {
                            match cable.classify_http1_request(&req, cable_exporter) {
                                cage_cable::AuthDecision::Unrecognized => continue,
                                cage_cable::AuthDecision::RecognizedInvalid => {
                                    return Ok(empty_http1_response(StatusCode::NOT_FOUND, true));
                                }
                                cage_cable::AuthDecision::Accepted(ws_auth) => {
                                    let Some(ws_auth) = cable.admit_ws(ws_auth, local) else {
                                        return Err(io::ErrorKind::ConnectionAborted.into());
                                    };
                                    let response = ws_auth.response(ProxyBody::Empty);
                                    let client = hyper::upgrade::on(&mut req);
                                    *pending_relay.lock().unwrap() =
                                        Some(PendingUpgrade::CableWs {
                                            client,
                                            handler: cable.clone(),
                                            authenticated: ws_auth,
                                            accepted: inbound.accepted.clone(),
                                        });
                                    return Ok(response);
                                }
                            }
                        }
                    }
                    selected = Some(target);
                    break;
                }
                if let Some(HttpTarget::Doh(queries)) = selected {
                    let response = queries.doh(req, flow::Transport::Tcp, peer, local).await;
                    return Ok::<_, io::Error>(response.map(|wire| ProxyBody::Full(Some(wire))));
                }
                let upgrade = upgrade_protocol(req.headers());
                let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));
                let (parts, body) = req.into_parts();

                // The protocol handler still owns its own HTTP handshake and auth; each HTTP request gets an
                // independent in-process connection rather than handing the whole persistent connection to one route.
                let result = match selected {
                    Some(HttpTarget::Inbound(inbound)) => {
                        let (client, server) = tokio::io::duplex(64 * 1024);
                        let handler = TaskGuard(tokio::spawn(outbound::tcp_tuning::inherit(async move {
                            inbound
                                .serve_http1_request(Box::new(server), cable_exporter, peer, local)
                                .await;
                        })));
                        forward_http1(
                            parts,
                            body,
                            Box::new(client),
                            "",
                            None,
                            upgrade.clone(),
                            Some(handler),
                        )
                        .await
                    }
                    Some(HttpTarget::Upstream(upstream)) => {
                        forward_to_http1_with_upgrade(parts, body, &upstream, peer, upgrade.clone())
                            .await
                    }
                    Some(HttpTarget::Doh(_)) => unreachable!(),
                    None => match &state.fallback {
                        Some(upstream) => {
                            forward_to_http1_with_upgrade(
                                parts,
                                body,
                                upstream,
                                peer,
                                upgrade.clone(),
                            )
                            .await
                        }
                        None => {
                            return Ok::<_, io::Error>(empty_http1_response(
                                StatusCode::NOT_FOUND,
                                true,
                            ));
                        }
                    },
                };

                let (mut res, driver) = match result {
                    Ok(result) => result,
                    Err(status) => return Ok(empty_http1_response(status, false)),
                };

                if res.status() == StatusCode::SWITCHING_PROTOCOLS {
                    let Some((client, requested, accepted)) = client_upgrade
                        .zip(upgrade.as_ref())
                        .zip(upgrade_protocol(res.headers()))
                        .map(|((client, requested), accepted)| (client, requested, accepted))
                    else {
                        return Ok(empty_http1_response(StatusCode::BAD_GATEWAY, false));
                    };
                    if !requested
                        .to_str()
                        .ok()
                        .zip(accepted.to_str().ok())
                        .is_some_and(|(requested, accepted)| {
                            requested.split(',').any(|protocol| {
                                protocol.trim().eq_ignore_ascii_case(accepted.trim())
                            })
                        })
                    {
                        return Ok(empty_http1_response(StatusCode::BAD_GATEWAY, false));
                    }
                    let upstream = hyper::upgrade::on(&mut res);
                    let mut out = Response::new(ProxyBody::Empty);
                    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    copy_filtered_headers(res.headers(), out.headers_mut(), false);
                    set_upgrade_headers(out.headers_mut(), accepted);
                    *pending_relay.lock().unwrap() = Some(PendingUpgrade::Upstream {
                        client,
                        upstream,
                        _driver: driver,
                    });
                    return Ok(out);
                }

                let (res_parts, res_body) = res.into_parts();
                let mut out = Response::new(ProxyBody::Upstream {
                    inner: res_body,
                    _driver: driver,
                });
                *out.status_mut() = res_parts.status;
                copy_filtered_headers(&res_parts.headers, out.headers_mut(), false);
                Ok(out)
            });
        fut
    });

    let conn = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    if conn.await.is_err() {
        return;
    }
    let upgraded = relay.lock().unwrap().take();
    match upgraded {
        Some(PendingUpgrade::Upstream {
            client,
            upstream,
            _driver,
        }) => {
            if let Ok((client, upstream)) = tokio::try_join!(client, upstream) {
                let mut client = TokioIo::new(client);
                let mut upstream = TokioIo::new(upstream);
                let _ = outbound::relay::copy_bidirectional(&mut client, &mut upstream).await;
            }
        }
        Some(PendingUpgrade::CableWs {
            client,
            handler,
            authenticated,
            accepted,
        }) => {
            if let Ok(Ok(upgraded)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, client).await {
                handler
                    .serve_http1_upgraded(
                        TokioIo::new(upgraded),
                        bytes::BytesMut::new(),
                        authenticated,
                        peer,
                        local,
                        accepted,
                    )
                    .await;
            }
        }
        None => {}
    }
}

struct TaskGuard(tokio::task::JoinHandle<()>);
impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct DriverGuard {
    _driver: TaskGuard,
    _handler: Option<TaskGuard>,
}

enum ProxyBody {
    Empty,
    Full(Option<Bytes>),
    Upstream {
        inner: hyper::body::Incoming,
        _driver: DriverGuard,
    },
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Full(wire) => Poll::Ready(wire.take().filter(|wire| !wire.is_empty()).map(|wire| Ok(http_body::Frame::data(wire)))),
            Self::Upstream { inner, .. } => Pin::new(inner).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(wire) => wire.as_ref().is_none_or(Bytes::is_empty),
            Self::Upstream { inner, .. } => inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            Self::Empty => http_body::SizeHint::with_exact(0),
            Self::Full(wire) => {
                http_body::SizeHint::with_exact(wire.as_ref().map_or(0, Bytes::len) as u64)
            }
            Self::Upstream { inner, .. } => inner.size_hint(),
        }
    }
}

fn empty_http1_response(status: StatusCode, close_http1: bool) -> Response<ProxyBody> {
    cage_cable::default_http_response(
        status,
        Version::HTTP_11,
        close_http1,
        ProxyBody::Empty,
    )
}

pub(crate) struct H2RecvBody {
    recv: h2::RecvStream,
    data_done: bool,
}

impl H2RecvBody {
    pub(crate) fn new(recv: h2::RecvStream) -> Self {
        Self { recv, data_done: false }
    }
}

impl Body for H2RecvBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if !self.data_done {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        let _ = self.recv.flow_control().release_capacity(chunk.len());
                    }
                    return Poll::Ready(Some(Ok(http_body::Frame::data(chunk))));
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Some(Err(io::Error::other(err))));
                }
                Poll::Ready(None) => self.data_done = true,
            }
        }
        match self.recv.poll_trailers(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(trailers))) => {
                Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(io::Error::other(err)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.recv.is_end_stream()
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "transfer-encoding"
            | "upgrade"
            | "te"
    )
}

fn copy_filtered_headers(src: &HeaderMap, dst: &mut HeaderMap, is_request: bool) {
    let mut dynamic_hop: Vec<String> = Vec::new();
    for val in src.get_all(http::header::CONNECTION) {
        if let Ok(text) = val.to_str() {
            for token in text.split(',') {
                let tok = token.trim().to_ascii_lowercase();
                if !tok.is_empty() {
                    dynamic_hop.push(tok);
                }
            }
        }
    }
    for (name, value) in src {
        if is_hop_by_hop(name) || dynamic_hop.iter().any(|h| h == name.as_str()) {
            continue;
        }
        if is_request && name == http::header::HOST {
            dst.insert(name.clone(), value.clone());
        } else {
            dst.append(name.clone(), value.clone());
        }
    }
}

fn upstream_tls_connector() -> Result<&'static TlsConnector, StatusCode> {
    static CONNECTOR: OnceLock<Option<TlsConnector>> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            tls::client_config(&[b"http/1.1".to_vec()], false, false)
                .ok()
                .map(|cfg| TlsConnector::from(Arc::new(cfg)))
        })
        .as_ref()
        .ok_or(StatusCode::BAD_GATEWAY)
}

async fn connect_http_upstream(upstream: &HttpUpstream) -> Result<BoxStream, StatusCode> {
    let Ok(Ok(tcp)) =
        tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect(&upstream.connect_addr)).await
    else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    let _ = outbound::configure_tcp(&tcp);
    if upstream.tls {
        let server_name =
            tls::server_name(&upstream.server_name).map_err(|_| StatusCode::BAD_GATEWAY)?;
        let Ok(Ok(tls_stream)) = tokio::time::timeout(
            UPSTREAM_TIMEOUT,
            upstream_tls_connector()?.connect(server_name, tcp),
        )
        .await
        else {
            return Err(StatusCode::BAD_GATEWAY);
        };
        Ok(Box::new(tls_stream))
    } else {
        Ok(Box::new(tcp))
    }
}

async fn forward_to_http1<B>(
    parts: http::request::Parts,
    body: B,
    upstream: &HttpUpstream,
    peer: SocketAddr,
) -> Result<(Response<hyper::body::Incoming>, DriverGuard), StatusCode>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (response, driver) =
        forward_to_http1_with_upgrade(parts, body, upstream, peer, None).await?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Err(StatusCode::BAD_GATEWAY);
    }
    Ok((response, driver))
}

async fn forward_to_http1_with_upgrade<B>(
    parts: http::request::Parts,
    body: B,
    upstream: &HttpUpstream,
    peer: SocketAddr,
    upgrade: Option<HeaderValue>,
) -> Result<(Response<hyper::body::Incoming>, DriverGuard), StatusCode>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = connect_http_upstream(upstream).await?;
    forward_http1(
        parts,
        body,
        stream,
        &upstream.authority,
        Some(peer),
        upgrade,
        None,
    )
    .await
}

async fn forward_http1<B>(
    parts: http::request::Parts,
    body: B,
    stream: BoxStream,
    authority: &str,
    peer: Option<SocketAddr>,
    upgrade: Option<HeaderValue>,
    handler: Option<TaskGuard>,
) -> Result<(Response<hyper::body::Incoming>, DriverGuard), StatusCode>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let uri: http::Uri = path_and_query
        .parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut req = Request::new(body);
    *req.method_mut() = parts.method;
    *req.uri_mut() = uri;
    *req.version_mut() = Version::HTTP_11;
    copy_filtered_headers(&parts.headers, req.headers_mut(), true);
    if let Some(protocol) = upgrade {
        set_upgrade_headers(req.headers_mut(), protocol);
    }

    // Preserve client Host / :authority; fall back to the upstream authority if absent.
    if !req.headers().contains_key(http::header::HOST) {
        let host_value = parts
            .uri
            .authority()
            .map(|a| a.as_str())
            .unwrap_or(authority);
        if let Ok(val) = HeaderValue::from_str(host_value) {
            req.headers_mut().insert(http::header::HOST, val);
        }
    }
    if let Some(peer) = peer {
        let forwarded_for = match req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
        {
            Some(existing) if !existing.trim().is_empty() => format!("{existing}, {}", peer.ip()),
            _ => peer.ip().to_string(),
        };
        if let Ok(val) = HeaderValue::from_str(&forwarded_for) {
            req.headers_mut()
                .insert(HeaderName::from_static("x-forwarded-for"), val);
        }
        req.headers_mut().insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static("https"),
        );
    }

    let Ok(Ok((mut sender, conn))) = tokio::time::timeout(
        UPSTREAM_TIMEOUT,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    let driver = DriverGuard {
        _driver: TaskGuard(tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        })),
        _handler: handler,
    };
    let Ok(Ok(res)) = tokio::time::timeout(UPSTREAM_TIMEOUT, sender.send_request(req)).await else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    Ok((res, driver))
}

fn send_h2_status(mut response: h2::server::SendResponse<Bytes>, status: StatusCode) {
    let res = cage_cable::default_http_response(status, Version::HTTP_2, false, ());
    let _ = response.send_response(res, true);
}

async fn proxy_h2_to_upstream(
    request: Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    upstream: &HttpUpstream,
    peer: SocketAddr,
) {
    let (parts, recv) = request.into_parts();
    let (upstream_res, _driver) = match forward_to_http1(
        parts,
        H2RecvBody {
            recv,
            data_done: false,
        },
        upstream,
        peer,
    )
    .await
    {
        Ok(res) => res,
        Err(status) => {
            send_h2_status(response, status);
            return;
        }
    };

    let (res_parts, mut body) = upstream_res.into_parts();
    let empty = body.is_end_stream();
    let mut h2_res = Response::new(());
    *h2_res.status_mut() = res_parts.status;
    *h2_res.version_mut() = Version::HTTP_2;
    copy_filtered_headers(&res_parts.headers, h2_res.headers_mut(), false);

    let Ok(mut send) = response.send_response(h2_res, empty) else {
        return;
    };
    if empty {
        return;
    }

    loop {
        match poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(mut data) => {
                    while !data.is_empty() {
                        let wanted = data.len().min(16 * 1024);
                        send.reserve_capacity(wanted);
                        let Some(Ok(avail)) = poll_fn(|cx| send.poll_capacity(cx)).await else {
                            return;
                        };
                        if avail == 0 {
                            continue;
                        }
                        let n = data.len().min(avail);
                        if send.send_data(data.split_to(n), false).is_err() {
                            return;
                        }
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let _ = send.send_trailers(trailers);
                        return;
                    }
                }
            },
            None => {
                let _ = send.send_data(Bytes::new(), true);
                return;
            }
            Some(Err(_)) => {
                send.send_reset(h2::Reason::INTERNAL_ERROR);
                return;
            }
        }
    }
}
