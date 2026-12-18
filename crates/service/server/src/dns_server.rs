use crate::{
    certificates,
    ingress::{H2RecvBody, next_request},
    protocol_listener,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use dns::{EncryptedListener, EncryptedProtocol, ListenerAccess, QueryContext};
use engine::LiveEngine;
use flow::Transport;
use futures_util::FutureExt;
use http::{Method, Request, Response, StatusCode, header};
use http_body::Body;
use std::{
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_WIRE: usize = u16::MAX as usize;
const MAX_CONNECTIONS: usize = 256;
const QUERIES_PER_SECOND: usize = 4096;
const MAX_HTTP_STREAMS: u32 = 64;
const MEDIA_TYPE: &str = "application/dns-message";

pub(crate) struct Queries {
    live: LiveEngine,
    exit: outbound::Exit,
    access: ListenerAccess,
    budget: Mutex<(Instant, usize)>,
}

impl Queries {
    pub(crate) fn new(live: LiveEngine, exit: outbound::Exit, access: ListenerAccess) -> Self {
        Self {
            live,
            exit,
            access,
            budget: Mutex::new((Instant::now(), 0)),
        }
    }

    fn allows(&self, peer: SocketAddr) -> bool {
        self.access.allow_public
            || match peer.ip().to_canonical() {
                IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
                IpAddr::V6(ip) => {
                    ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
                }
            }
    }

    fn admit(&self) -> bool {
        let mut budget = self.budget.lock().unwrap();
        let now = Instant::now();
        if now.duration_since(budget.0) >= Duration::from_secs(1) {
            *budget = (now, 0);
        }
        if budget.1 == QUERIES_PER_SECOND {
            return false;
        }
        budget.1 += 1;
        true
    }

    async fn exchange(
        &self,
        protocol: EncryptedProtocol,
        transport: Transport,
        request: &[u8],
        peer: SocketAddr,
        local: SocketAddr,
    ) -> io::Result<Vec<u8>> {
        let service = self
            .live
            .snapshot()
            .engine
            .dns()
            .ok_or(io::ErrorKind::NotConnected)?;
        let context = QueryContext {
            transport,
            exit: self.exit,
        };
        service
            .exchange_encrypted(context, protocol, request, peer, local)
            .await
    }

    pub(crate) async fn doh<B>(
        &self,
        request: Request<B>,
        transport: Transport,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> Response<Bytes>
    where
        B: Body + Unpin,
    {
        match self.doh_wire(request, transport, peer, local).await {
            Ok(wire) => Response::builder()
                .header(header::CONTENT_TYPE, MEDIA_TYPE)
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::CONTENT_LENGTH, wire.len())
                .body(Bytes::from(wire))
                .unwrap(),
            Err(status) => {
                let mut response = Response::builder()
                    .status(status)
                    .body(Bytes::new())
                    .unwrap();
                if status == StatusCode::METHOD_NOT_ALLOWED {
                    response
                        .headers_mut()
                        .insert(header::ALLOW, http::HeaderValue::from_static("GET, POST"));
                }
                response
            }
        }
    }

    async fn doh_wire<B>(
        &self,
        request: Request<B>,
        transport: Transport,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> Result<Vec<u8>, StatusCode>
    where
        B: Body + Unpin,
    {
        if !self.allows(peer) {
            return Err(StatusCode::FORBIDDEN);
        }
        if !self.admit() {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let wire = match *request.method() {
            Method::GET => Bytes::from(get_query(request.uri())?),
            Method::POST => {
                if !request
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .is_some_and(|value| {
                        value.as_bytes().eq_ignore_ascii_case(MEDIA_TYPE.as_bytes())
                    })
                {
                    return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
                }
                timeout(IO_TIMEOUT, read_body(request.into_body()))
                    .await
                    .map_err(|_| StatusCode::REQUEST_TIMEOUT)??
            }
            _ => return Err(StatusCode::METHOD_NOT_ALLOWED),
        };
        self.exchange(EncryptedProtocol::Doh, transport, &wire, peer, local)
            .await
            .map_err(|error| match error.kind() {
                io::ErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
                io::ErrorKind::NotConnected => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            })
    }

    pub(crate) async fn doh_h2(
        &self,
        request: Request<h2::RecvStream>,
        mut send: h2::server::SendResponse<Bytes>,
        peer: SocketAddr,
        local: SocketAddr,
    ) {
        let (parts, wire) = self
            .doh(request.map(H2RecvBody::new), Transport::Tcp, peer, local)
            .await
            .into_parts();
        if let Ok(mut body) = send.send_response(Response::from_parts(parts, ()), wire.is_empty())
            && !wire.is_empty()
        {
            let _ = body.send_data(wire, true);
        }
    }
}

fn get_query(uri: &http::Uri) -> Result<Vec<u8>, StatusCode> {
    let params = uri.query().ok_or(StatusCode::BAD_REQUEST)?;
    let mut queries = params
        .split('&')
        .filter_map(|param| param.strip_prefix("dns="));
    let encoded = queries.next().ok_or(StatusCode::BAD_REQUEST)?;
    if queries.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if encoded.len() > (MAX_WIRE * 4).div_ceil(3) {
        return Err(StatusCode::URI_TOO_LONG);
    }
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

async fn read_body<B: Body + Unpin>(mut body: B) -> Result<Bytes, StatusCode> {
    if body.size_hint().lower() > MAX_WIRE as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut wire = BytesMut::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        if let Ok(data) = frame.map_err(|_| StatusCode::BAD_REQUEST)?.into_data() {
            if data.remaining() > MAX_WIRE - wire.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            wire.put(data);
        }
    }
    Ok(wire.freeze())
}

struct Listener {
    address: SocketAddr,
    queries: Arc<Queries>,
    socket: Socket,
}

pub(crate) struct Listeners {
    plain: Option<dns::Listeners>,
    encrypted: Vec<Listener>,
}

impl Listeners {
    pub(crate) async fn bind(
        config: Option<&dns::Config>,
        plain_enabled: bool,
        resolvers: &certificates::Resolvers,
        transmit: outbound::QuicTransmit,
        live: &LiveEngine,
        exit: outbound::Exit,
    ) -> Result<Option<Self>, String> {
        let Some(config) = config else {
            return Ok(None);
        };
        let mut encrypted = Vec::new();
        for listener in config.encrypted_listeners() {
            let resolver = Listener::resolver(listener, resolvers)?;
            encrypted.push(Listener::bind(listener, resolver, transmit, live.clone(), exit).await?);
        }
        let plain = if plain_enabled && config.plain_listeners().next().is_some() {
            Some(
                dns::Listeners::bind_addresses(config.plain_listeners())
                    .map_err(|error| format!("DNS listener failed: {error}"))?,
            )
        } else {
            None
        };
        Ok((plain.is_some() || !encrypted.is_empty()).then_some(Self { plain, encrypted }))
    }

    pub(crate) async fn serve(self, live: LiveEngine, exit: outbound::Exit) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        if let Some(plain) = self.plain {
            let tuning = live.tcp_tuning_provider();
            tasks.spawn(outbound::tcp_tuning::scope(tuning, plain.serve_dynamic(Arc::new(move || live.snapshot().engine.dns()), exit)));
        }
        for listener in self.encrypted {
            tasks.spawn(listener.serve());
        }
        match tasks.join_next().await {
            Some(result) => result.map_err(io::Error::other)?,
            None => Ok(()),
        }
    }
}

enum Socket {
    Tcp(TcpListener, transport::server::TlsAcceptor, Option<String>),
    Quic(quinn::Endpoint),
}

impl Listener {
    async fn bind(
        config: &EncryptedListener,
        resolver: Arc<tls::DynamicCertResolver>,
        transmit: outbound::QuicTransmit,
        live: LiveEngine,
        exit: outbound::Exit,
    ) -> Result<Self, String> {
        let address = config.address;
        let label = format!("DNS {:?} {address}", config.kind);
        let tls = engine::InboundTls {
            cert: engine::CertificateConfig {
                file: None,
                acme: None,
            },
            cert_ref: Some(config.tls.cert_ref.clone()),
            ech: None,
            alpn: Vec::new(),
            alpn_by_sni: Default::default(),
            zero_rtt: false,
        };
        let socket = match config.kind {
            EncryptedProtocol::Doq => Socket::Quic(protocol_listener::bind_doq(
                &label, address, &tls, resolver, transmit,
            )?),
            protocol => {
                let (alpn, path) = match protocol {
                    EncryptedProtocol::Dot => (b"dot".to_vec(), None),
                    EncryptedProtocol::Doh => (
                        b"h2".to_vec(),
                        Some(config.path.as_deref().unwrap_or("/dns-query").to_owned()),
                    ),
                    EncryptedProtocol::Doq => unreachable!(),
                };
                let acceptor = protocol_listener::build_tcp_tls_acceptor(
                    &label,
                    &tls,
                    &[alpn],
                    Some(resolver),
                )?;
                let listener = TcpListener::bind(address)
                    .await
                    .map_err(|error| format!("Failed to bind {address} ({label}): {error}"))?;
                Socket::Tcp(listener, acceptor, path)
            }
        };
        let access = ListenerAccess {
            allow_public: config.allow_public,
        };
        Ok(Self {
            address,
            queries: Arc::new(Queries::new(live, exit, access)),
            socket,
        })
    }

    fn resolver(
        config: &EncryptedListener,
        resolvers: &certificates::Resolvers,
    ) -> Result<Arc<tls::DynamicCertResolver>, String> {
        resolvers
            .get(&format!("certs:{}", config.tls.cert_ref))
            .cloned()
            .ok_or_else(|| {
                format!(
                    "Certificate '{}' for DNS listener {} is not loaded",
                    config.tls.cert_ref, config.address
                )
            })
    }

    pub(crate) async fn serve(self) -> io::Result<()> {
        let mut connections = JoinSet::new();
        let local = self.address;
        match self.socket {
            Socket::Tcp(listener, acceptor, path) => {
                let acceptor = Arc::new(acceptor);
                let path = path.map(Arc::<str>::from);
                loop {
                    tokio::select! {
                        _ = connections.join_next(), if !connections.is_empty() => {}
                        incoming = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                            let (stream, peer) = incoming?;
                            if !self.queries.allows(peer) { continue; }
                            let _ = outbound::tcp_tuning::apply_override(&stream, self.queries.live.snapshot().engine.tweak().tcp_not_sent_lowat());
                            let local = stream.local_addr().unwrap_or(local);
                            let (acceptor, path, queries) = (acceptor.clone(), path.clone(), self.queries.clone());
                            connections.spawn(async move {
                                if let Ok(Ok(session)) = timeout(IO_TIMEOUT, acceptor.accept(Box::new(stream))).await {
                                    match path {
                                        Some(path) if session.alpn() == Some(b"h2") => {
                                            serve_doh_h2(session, path, queries, peer, local).await;
                                        }
                                        None => { let _ = serve_dot(session, queries, peer, local).await; }
                                        Some(_) => {}
                                    }
                                }
                            });
                        }
                    }
                }
            }
            Socket::Quic(endpoint) => loop {
                tokio::select! {
                    _ = connections.join_next(), if !connections.is_empty() => {}
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else { return Ok(()) };
                        if connections.len() >= MAX_CONNECTIONS || !self.queries.allows(incoming.remote_address()) {
                            incoming.refuse();
                            continue;
                        }
                        if self.queries.access.allow_public && !incoming.remote_address_validated() {
                            let _ = incoming.retry();
                            continue;
                        }
                        let queries = self.queries.clone();
                        connections.spawn(async move {
                            if let Ok(Ok(connection)) = timeout(IO_TIMEOUT, incoming.into_future()).await {
                                serve_doq(connection, queries, local).await;
                            }
                        });
                    }
                }
            },
        }
    }
}

async fn serve_dot(
    mut session: transport::server::TlsSession,
    queries: Arc<Queries>,
    peer: SocketAddr,
    local: SocketAddr,
) -> io::Result<()> {
    while let Some(wire) = timeout(IDLE_TIMEOUT, dns::read_frame(&mut session)).await?? {
        if !queries.admit() {
            return Ok(());
        }
        let reply = queries
            .exchange(EncryptedProtocol::Dot, Transport::Tcp, &wire, peer, local)
            .await?;
        timeout(IO_TIMEOUT, dns::write_frame(&mut session, &reply)).await??;
    }
    Ok(())
}

async fn serve_doh_h2(
    session: transport::server::TlsSession,
    path: Arc<str>,
    queries: Arc<Queries>,
    peer: SocketAddr,
    local: SocketAddr,
) {
    let handshake = h2::server::Builder::new()
        .max_concurrent_streams(MAX_HTTP_STREAMS)
        .max_header_list_size(96 * 1024)
        .handshake(session);
    let Ok(Ok(mut connection)) = timeout(IO_TIMEOUT, handshake).await else {
        return;
    };
    let mut requests = JoinSet::new();
    while let Some(Some(Ok((request, mut send)))) =
        next_request(connection.accept(), &mut requests).await
    {
        let status = if request.uri().path() != &*path {
            Some(StatusCode::NOT_FOUND)
        } else if requests.len() >= MAX_HTTP_STREAMS as usize {
            Some(StatusCode::SERVICE_UNAVAILABLE)
        } else {
            None
        };
        if let Some(status) = status {
            let response = Response::builder().status(status).body(()).unwrap();
            let _ = send.send_response(response, true);
        } else {
            let queries = queries.clone();
            requests.spawn(async move {
                queries.doh_h2(request, send, peer, local).await;
            });
        }
    }
}

async fn serve_doq(connection: quinn::Connection, queries: Arc<Queries>, local: SocketAddr) {
    let local = connection
        .local_ip()
        .map_or(local, |ip| SocketAddr::new(ip, local.port()));
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            _ = streams.join_next(), if !streams.is_empty() => {}
            stream = connection.accept_bi(), if streams.len() < 64 => {
                let Ok((send, recv)) = stream else { return };
                let (queries, connection) = (queries.clone(), connection.clone());
                streams.spawn(async move { doq_stream(connection, send, recv, queries, local).await; });
            }
        }
    }
}

async fn doq_stream(
    connection: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    queries: Arc<Queries>,
    local: SocketAddr,
) {
    const INTERNAL_ERROR: u32 = 1;
    const PROTOCOL_ERROR: u32 = 2;
    const CANCELLED: u32 = 3;
    const EXCESSIVE_LOAD: u32 = 4;
    let read = async {
        let Ok(Some(wire)) = dns::read_frame(&mut recv).await else {
            return None;
        };
        if wire.starts_with(&[0, 0]) && matches!(recv.read(&mut [0]).await, Ok(None)) {
            Some(wire)
        } else {
            None
        }
    };
    let result = tokio::select! {
        result = timeout(IO_TIMEOUT, read) => result,
        _ = send.stopped() => return,
    };
    let wire = match result {
        Ok(Some(wire)) => wire,
        Ok(None) => {
            // A reset request was cancelled; truncated or trailing data is a protocol error.
            match recv.received_reset().now_or_never() {
                Some(Ok(Some(_))) => {
                    let _ = send.reset(CANCELLED.into());
                }
                _ => connection.close(PROTOCOL_ERROR.into(), b"invalid DNS message"),
            }
            return;
        }
        Err(_) => {
            let _ = recv.stop(CANCELLED.into());
            let _ = send.reset(CANCELLED.into());
            return;
        }
    };
    let peer = connection.remote_address();
    if !queries.allows(peer) || !queries.admit() {
        let _ = send.reset(EXCESSIVE_LOAD.into());
        return;
    }
    let reply = tokio::select! {
        reply = queries.exchange(EncryptedProtocol::Doq, Transport::Udp, &wire, peer, local) => reply,
        _ = send.stopped() => return,
    };
    match reply {
        Ok(reply) => {
            if matches!(
                timeout(IO_TIMEOUT, dns::write_frame(&mut send, &reply)).await,
                Ok(Ok(()))
            ) {
                let _ = send.finish();
            } else {
                let _ = send.reset(INTERNAL_ERROR.into());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
            connection.close(PROTOCOL_ERROR.into(), b"invalid DNS query");
        }
        Err(_) => {
            let _ = send.reset(INTERNAL_ERROR.into());
        }
    }
}
