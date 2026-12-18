//! Authenticated HTTPS forward proxy (HTTP/1.1, HTTP/2, HTTP/3 CONNECT, plain HTTP forwarding,
//! and RFC 9298 MASQUE CONNECT-UDP) with Digest SHA-256 authentication.
use super::{
    digest::{Digest, Failure, Verifiers, verifier},
    fallback::{self, PrefixedStream, TIMEOUT, read_http_head},
    forward_http,
    udp::{self, DgramRoutes, H3DgramContext, spawn_dgram_reader},
};
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use inbound::{Accepted, Completion, InboundProtocol, Kind, Outcome, Responder};
use outbound::{
    Io, Stream, Target,
    relay::{HALF_CLOSE_IDLE, Progress, finish_half_closed},
};
use std::{
    collections::HashMap,
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream},
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::JoinSet,
};

const H2_STREAM_WINDOW: u32 = 6 * 1024 * 1024;
const H2_CONNECTION_WINDOW: u32 = 15 * 1024 * 1024;
const H2_MAX_CONCURRENT_STREAMS: u32 = 128;
const CARRIER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_MAX_CONNECTIONS: usize = 1024;

#[derive(Clone)]
pub struct User {
    pub uuid: [u8; 16],
    pub password: String,
}

#[derive(Clone, Default)]
pub struct ServerConfig {
    pub fallback: Option<String>,
    pub max_connections: Option<usize>,
}

pub struct Context<'a> {
    pub digest: &'a Digest,
    pub users: &'a Verifiers,
    pub accepted: mpsc::Sender<Accepted>,
    pub peer: SocketAddr,
    pub local: SocketAddr,
}

impl Context<'_> {
    pub(crate) fn authenticate(
        &self,
        headers: &HeaderMap,
        method: &Method,
        targets: &[&str],
    ) -> Result<[u8; 16], Box<Response<()>>> {
        self.digest
            .authenticate(headers, method, targets, self.users)
            .map_err(|reason| {
                if matches!(reason, Failure::Overloaded) {
                    return Box::new(response(StatusCode::SERVICE_UNAVAILABLE));
                }
                let mut res = response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
                match self.digest.challenge(reason) {
                    Ok(challenge) => {
                        res.headers_mut()
                            .insert(header::PROXY_AUTHENTICATE, challenge);
                    }
                    Err(_) => *res.status_mut() = StatusCode::SERVICE_UNAVAILABLE,
                }
                Box::new(res)
            })
    }

    fn tunnel(
        &self,
        uuid: [u8; 16],
        target: Target,
        completion: Completion,
    ) -> (DuplexStream, Accepted, oneshot::Receiver<Outcome>) {
        let (left, right) = tokio::io::duplex(32 * 1024);
        let (result, outcome) = oneshot::channel();
        let request = inbound::Request {
            target,
            protocol: InboundProtocol::Http,
            authorization: None,
            user_id: Some(outbound::uri::format_uuid(uuid)),
            kind: Kind::Tcp {
                initial_upload: Vec::new(),
                completion,
            },
            responder: Box::new(ReportOutcome::new(result)),
        };
        (left, self.accepted(request, Box::new(right)), outcome)
    }

    pub(crate) fn accepted(
        &self,
        request: inbound::Request,
        stream: outbound::BoxStream,
    ) -> Accepted {
        Accepted {
            timing: None,
            stream,
            request,
            peer: self.peer,
            local: self.local,
        }
    }

    pub(crate) async fn connect(
        &self,
        uuid: [u8; 16],
        target: Target,
        completion: Completion,
    ) -> Result<DuplexStream, StatusCode> {
        let (stream, accepted, outcome) = self.tunnel(uuid, target, completion);
        self.accepted
            .send(accepted)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        match outcome.await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)? {
            Outcome::Connected => Ok(stream),
            Outcome::Rejected => Err(StatusCode::FORBIDDEN),
            Outcome::Failed => Err(StatusCode::BAD_GATEWAY),
        }
    }
}

#[derive(Clone)]
pub(crate) struct ReportOutcome(Arc<Mutex<Option<oneshot::Sender<Outcome>>>>);

impl ReportOutcome {
    pub(crate) fn new(result: oneshot::Sender<Outcome>) -> Self {
        Self(Arc::new(Mutex::new(Some(result))))
    }

    pub(crate) fn report(&self, outcome: Outcome) -> io::Result<()> {
        if let Some(result) = self.0.lock().unwrap().take() {
            result
                .send(outcome)
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        }
        Ok(())
    }
}

impl Responder for ReportOutcome {
    fn respond<'a>(&'a self, _: &'a mut dyn Stream, outcome: Outcome) -> Io<'a, ()> {
        Box::pin(async move { self.report(outcome) })
    }
}

pub fn is_proxy_request(method: &Method, uri: &Uri) -> bool {
    *method == Method::CONNECT || uri.scheme_str() == Some("http")
}

pub fn is_http1_proxy(head: &[u8]) -> bool {
    let Some(line) = head.split(|&b| b == b'\n').next() else {
        return false;
    };
    let mut fields = line
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|s| !s.is_empty());
    fields.next() == Some(b"CONNECT")
        || fields.next().is_some_and(|target| {
            target
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
        })
}

pub(crate) fn response(status: StatusCode) -> Response<()> {
    Response::builder().status(status).body(()).unwrap()
}

pub(crate) fn response_with_body_boundary(mut response: Response<()>) -> Response<()> {
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    response
}

/// Handle a single HTTP/1.1 forward-proxy request (`CONNECT` or `http://` absolute-URI).
pub async fn handle_http1<S>(mut stream: S, head: &[u8], leftover: BytesMut, ctx: Context<'_>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut parsed_headers = [httparse::EMPTY_HEADER; 128];
    let mut parsed = httparse::Request::new(&mut parsed_headers);
    let result = (|| {
        if !parsed.parse(head).ok()?.is_complete() {
            return None;
        }
        let method = Method::from_bytes(parsed.method?.as_bytes()).ok()?;
        let target = parsed.path?;
        let mut headers = HeaderMap::new();
        let mut connect_has_length = false;
        for field in parsed.headers.iter() {
            if method == Method::CONNECT {
                if field.name.eq_ignore_ascii_case("transfer-encoding") {
                    return None;
                }
                if field.name.eq_ignore_ascii_case("content-length") {
                    let value = std::str::from_utf8(field.value).ok()?;
                    if connect_has_length || value.trim() != "0" {
                        return None;
                    }
                    connect_has_length = true;
                }
            }
            if field.name.eq_ignore_ascii_case("proxy-authorization") {
                headers.append(
                    header::PROXY_AUTHORIZATION,
                    HeaderValue::from_bytes(field.value).ok()?,
                );
            }
        }
        Some((method, target, headers))
    })();
    let Some((method, target, headers)) = result else {
        let _ = write_http1_error(&mut stream, response(StatusCode::BAD_REQUEST)).await;
        return;
    };
    let target_uri = target.parse::<Uri>().ok();
    let digest_path = target_uri
        .as_ref()
        .and_then(Uri::path_and_query)
        .map_or("/", |pq| pq.as_str());
    let digest_targets = if method == Method::CONNECT {
        &[target][..]
    } else {
        &[target, digest_path][..]
    };
    let uuid = match ctx.authenticate(&headers, &method, digest_targets) {
        Ok(uuid) if inbound::users::authorize_uuid(&uuid).is_ok() => uuid,
        Ok(_) => {
            let _ = write_http1_error(&mut stream, response(StatusCode::FORBIDDEN)).await;
            return;
        }
        Err(error) => {
            let _ = write_http1_error(&mut stream, *error).await;
            return;
        }
    };
    let Ok(mut request) = super::parse_head(head) else {
        let _ = write_http1_error(&mut stream, response(StatusCode::BAD_REQUEST)).await;
        return;
    };
    request.user_id = Some(outbound::uri::format_uuid(uuid));
    let (left, mut right) = tokio::io::duplex(32 * 1024);
    let (result, outcome) = oneshot::channel();
    let original = std::mem::replace(&mut request.responder, Box::new(ReportOutcome::new(result)));
    let item = ctx.accepted(request, Box::new(left));
    if ctx.accepted.send(item).await.is_err() {
        let _ = write_http1_error(&mut stream, response(StatusCode::SERVICE_UNAVAILABLE)).await;
        return;
    }
    let Ok(outcome) = outcome.await else {
        return;
    };
    let mut stream = PrefixedStream {
        prefix: leftover,
        inner: stream,
    };
    if original.respond(&mut stream, outcome).await.is_ok() && matches!(outcome, Outcome::Connected)
    {
        let _ = outbound::relay::copy_bidirectional(&mut stream, &mut right).await;
    }
}

async fn write_http1_error(
    stream: &mut (impl AsyncWrite + Unpin),
    response: Response<()>,
) -> io::Result<()> {
    let status = response.status();
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    );
    if let Some(challenge) = response.headers().get(header::PROXY_AUTHENTICATE) {
        head.push_str("Proxy-Authenticate: ");
        head.push_str(challenge.to_str().unwrap());
        head.push_str("\r\n");
    }
    head.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.shutdown().await
}

async fn connect_request<B>(
    request: &Request<B>,
    ctx: &Context<'_>,
) -> Result<DuplexStream, Box<Response<()>>> {
    let uri = request.uri();
    let authority = uri
        .authority()
        .filter(|_| uri.scheme().is_none() && uri.path_and_query().is_none())
        .ok_or_else(|| Box::new(response(StatusCode::BAD_REQUEST)))?;
    let uuid = ctx.authenticate(request.headers(), request.method(), &[authority.as_str()])?;
    if inbound::users::authorize_uuid(&uuid).is_err() {
        return Err(Box::new(response(StatusCode::FORBIDDEN)));
    }
    let target = crate::parse_authority(authority.as_str(), None)
        .map_err(|_| Box::new(response(StatusCode::BAD_REQUEST)))?;
    ctx.connect(uuid, target, Completion::Bidirectional)
        .await
        .map_err(|status| Box::new(response(status)))
}

/// Handle a single HTTP/2 forward-proxy request (`CONNECT` or `http://` scheme).
pub async fn handle_h2(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    ctx: Context<'_>,
) {
    if request.extensions().get::<h2::ext::Protocol>().is_some() {
        let _ = respond.send_response(
            response_with_body_boundary(response(StatusCode::NOT_IMPLEMENTED)),
            true,
        );
        return;
    }
    if request.method() != Method::CONNECT {
        forward_http::h2(request, respond, ctx).await;
        return;
    }
    let upstream = match connect_request(&request, &ctx).await {
        Ok(upstream) => upstream,
        Err(error) => {
            let _ = respond.send_response(response_with_body_boundary(*error), true);
            return;
        }
    };
    let Ok(mut send) = respond.send_response(response(StatusCode::OK), false) else {
        return;
    };
    let mut recv = request.into_body();
    let (mut read, mut write) = tokio::io::split(upstream);
    let upload_progress = Progress::new();
    let download_progress = Progress::new();
    let _ = relay(
        async {
            while let Some(data) = recv.data().await {
                let data = data.map_err(io::Error::other)?;
                write.write_all(&data).await?;
                upload_progress.record(data.len());
                recv.flow_control()
                    .release_capacity(data.len())
                    .map_err(io::Error::other)?;
            }
            write.shutdown().await?;
            Ok(upload_progress.bytes())
        },
        &upload_progress,
        async {
            let mut buffer = vec![0; 16 * 1024];
            loop {
                let n = read.read(&mut buffer).await?;
                if n == 0 {
                    send.send_data(Bytes::new(), true)
                        .map_err(io::Error::other)?;
                    return Ok(download_progress.bytes());
                }
                send_h2_data(&mut send, Bytes::copy_from_slice(&buffer[..n])).await?;
                download_progress.record(n);
            }
        },
        &download_progress,
    )
    .await;
}

async fn send_h2_data(send: &mut h2::SendStream<Bytes>, mut data: Bytes) -> io::Result<()> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let capacity = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?
            .map_err(io::Error::other)?;
        if capacity != 0 {
            send.send_data(data.split_to(capacity.min(data.len())), false)
                .map_err(io::Error::other)?;
        }
    }
    Ok(())
}

/// Handle a single HTTP/3 forward-proxy request (`CONNECT`, `CONNECT-UDP`, or `http://` scheme).
pub async fn handle_h3<S>(
    request: Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    ctx: Context<'_>,
    dgram: Option<H3DgramContext>,
) where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin + 'static,
    S::SendStream: Send + 'static,
{
    if let Some(protocol) = request.extensions().get::<h3::ext::Protocol>() {
        if *protocol == h3::ext::Protocol::CONNECT_UDP {
            udp::handle(request, stream, ctx, dgram).await;
        } else {
            finish_h3(&mut stream, response(StatusCode::NOT_IMPLEMENTED)).await;
        }
        return;
    }
    if request.method() != Method::CONNECT {
        forward_http::h3(request, stream, ctx).await;
        return;
    }
    let upstream = match connect_request(&request, &ctx).await {
        Ok(upstream) => upstream,
        Err(error) => {
            finish_h3(&mut stream, *error).await;
            return;
        }
    };
    if stream
        .send_response(response(StatusCode::OK))
        .await
        .is_err()
    {
        return;
    }
    let (mut send, mut recv) = stream.split();
    let (mut read, mut write) = tokio::io::split(upstream);
    let upload_progress = Progress::new();
    let download_progress = Progress::new();
    let _ = relay(
        async {
            while let Some(mut data) = recv.recv_data().await.map_err(io::Error::other)? {
                while data.has_remaining() {
                    let chunk = data.chunk();
                    write.write_all(chunk).await?;
                    let n = chunk.len();
                    upload_progress.record(n);
                    data.advance(n);
                }
            }
            write.shutdown().await?;
            Ok(upload_progress.bytes())
        },
        &upload_progress,
        async {
            let mut buffer = vec![0; 16 * 1024];
            loop {
                let n = read.read(&mut buffer).await?;
                if n == 0 {
                    send.finish().await.map_err(io::Error::other)?;
                    return Ok(download_progress.bytes());
                }
                send.send_data(Bytes::copy_from_slice(&buffer[..n]))
                    .await
                    .map_err(io::Error::other)?;
                download_progress.record(n);
            }
        },
        &download_progress,
    )
    .await;
}

pub(crate) async fn finish_h3<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    response: Response<()>,
) where
    S: h3::quic::SendStream<Bytes>,
{
    if stream
        .send_response(response_with_body_boundary(response))
        .await
        .is_ok()
    {
        let _ = stream.finish().await;
    }
}

async fn relay(
    upload: impl Future<Output = io::Result<u64>>,
    upload_progress: &Progress,
    download: impl Future<Output = io::Result<u64>>,
    download_progress: &Progress,
) -> io::Result<()> {
    tokio::pin!(upload, download);
    tokio::select! {
        result = &mut upload => {
            result?;
            finish_half_closed(download, download_progress, HALF_CLOSE_IDLE).await?;
            Ok(())
        }
        result = &mut download => {
            result?;
            finish_half_closed(upload, upload_progress, HALF_CLOSE_IDLE).await?;
            Ok(())
        }
    }
}

/// Standalone HTTPS/H2/H3/MASQUE forward-proxy listener (TCP TLS + optional UDP QUIC).
pub struct Listener {
    tcp: TcpListener,
    endpoint: Option<quinn::Endpoint>,
    tls: transport::server::TlsAcceptor,
    config: Arc<ServerConfig>,
    users: Arc<inbound::users::UserSource<Verifiers>>,
    digest: Arc<Digest>,
}

/// Listener-less HTTP forward proxy handler reused by `ingress` for connection-level handoff.
pub struct Handler {
    config: Arc<ServerConfig>,
    users: Arc<inbound::users::UserSource<Verifiers>>,
    digest: Arc<Digest>,
    active: Arc<tokio::sync::Semaphore>,
}

impl Handler {
    pub fn new(users: Vec<User>, config: ServerConfig) -> io::Result<Self> {
        let digest = Arc::new(Digest::new()?);
        let verifiers = users
            .into_iter()
            .map(|u| (u.uuid, verifier(u.uuid, &u.password)))
            .collect();
        let max = config.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS);
        Ok(Self {
            config: Arc::new(config),
            users: Arc::new(inbound::users::UserSource::new(verifiers)),
            digest,
            active: Arc::new(tokio::sync::Semaphore::new(max)),
        })
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        let source = inbound::users::UserSource::new(Verifiers::new()).with_registry(registry, |s| {
            s.by_id
                .values()
                .map(|u| (u.uuid, verifier(u.uuid, &u.password)))
                .collect()
        });
        self.users = Arc::new(source);
        self
    }

    pub async fn serve_tls_session(
        &self,
        session: transport::server::TlsSession,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let Ok(_permit) = self.active.try_acquire() else {
            return;
        };
        let alpn = session.alpn().map(<[u8]>::to_vec);
        let stream = session.into_stream();
        match alpn.as_deref() {
            Some(b"h2") => {
                serve_h2_connection(
                    stream,
                    peer,
                    local,
                    self.config.clone(),
                    self.users.clone(),
                    self.digest.clone(),
                    accepted,
                )
                .await;
            }
            Some(b"http/1.1") | None => {
                serve_http1_connection(
                    stream,
                    peer,
                    local,
                    self.config.clone(),
                    self.users.clone(),
                    self.digest.clone(),
                    accepted,
                )
                .await;
            }
            Some(_) => {}
        }
    }
    pub async fn serve_quic_session(
        &self,
        connection: quinn::Connection,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let Ok(_permit) = self.active.try_acquire() else {
            return;
        };
        serve_h3_connection(
            connection,
            local,
            self.config.clone(),
            self.users.clone(),
            self.digest.clone(),
            accepted,
        )
        .await;
    }
}

impl Listener {
    pub fn new(
        tcp: TcpListener,
        endpoint: Option<quinn::Endpoint>,
        mut tls: rustls::ServerConfig,
        users: Vec<User>,
        config: ServerConfig,
    ) -> io::Result<Self> {
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls.max_early_data_size = 0;
        Self::new_with_tls(
            tcp,
            endpoint,
            transport::server::TlsAcceptor::from_rustls(Arc::new(tls)),
            users,
            config,
        )
    }

    pub fn new_with_tls(
        tcp: TcpListener,
        endpoint: Option<quinn::Endpoint>,
        tls: transport::server::TlsAcceptor,
        users: Vec<User>,
        config: ServerConfig,
    ) -> io::Result<Self> {
        let digest = Arc::new(Digest::new()?);
        let verifiers = users
            .into_iter()
            .map(|u| (u.uuid, verifier(u.uuid, &u.password)))
            .collect();
        Ok(Self {
            tcp,
            endpoint,
            tls,
            config: Arc::new(config),
            users: Arc::new(inbound::users::UserSource::new(verifiers)),
            digest,
        })
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        let updated = Arc::try_unwrap(self.users)
            .ok()
            .expect("Listener has not been started")
            .with_registry(registry, |snapshot| {
                snapshot
                    .by_id
                    .values()
                    .map(|u| (u.uuid, verifier(u.uuid, &u.password)))
                    .collect()
            });
        self.users = Arc::new(updated);
        self
    }
}

impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let local = self.tcp.local_addr()?;
            let max_connections = self
                .config
                .max_connections
                .unwrap_or(DEFAULT_MAX_CONNECTIONS);
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = accepted.closed() => break,
                    incoming = self.tcp.accept() => {
                        let (tcp, peer) = incoming?;
                        if tasks.len() >= max_connections {
                            continue;
                        }
                        let tls = self.tls.clone();
                        let config = self.config.clone();
                        let users = self.users.clone();
                        let digest = self.digest.clone();
                        let accepted = accepted.clone();
                        outbound::tcp_tuning::spawn(&mut tasks, async move {
                            let _ = outbound::configure_tcp(&tcp);
                            let Ok(Ok(session)) = tokio::time::timeout(
                                TIMEOUT,
                                tls.accept(Box::new(tcp)),
                            ).await else {
                                return;
                            };
                            let alpn = session.alpn().map(<[u8]>::to_vec);
                            let stream = session.into_stream();
                            match alpn.as_deref() {
                                Some(b"h2") => {
                                    serve_h2_connection(stream, peer, local, config, users, digest, accepted).await;
                                }
                                Some(b"http/1.1") | None => {
                                    serve_http1_connection(stream, peer, local, config, users, digest, accepted).await;
                                }
                                Some(_) => {}
                            }
                        });
                    }
                    incoming = async {
                        match &self.endpoint {
                            Some(ep) => ep.accept().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let Some(incoming) = incoming else { break };
                        if tasks.len() >= max_connections {
                            incoming.refuse();
                            continue;
                        }
                        let config = self.config.clone();
                        let users = self.users.clone();
                        let digest = self.digest.clone();
                        let accepted = accepted.clone();
                        outbound::tcp_tuning::spawn(&mut tasks, async move {
                            let Ok(Ok(connection)) = tokio::time::timeout(TIMEOUT, incoming.into_future()).await else {
                                return;
                            };
                            serve_h3_connection(connection, local, config, users, digest, accepted).await;
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            Ok(())
        })
    }
}

async fn next_request<T>(incoming: impl Future<Output = T>, flows: &mut JoinSet<()>) -> Option<T> {
    tokio::pin!(incoming);
    let mut idle_since = tokio::time::Instant::now();
    loop {
        let idle = flows.is_empty();
        tokio::select! {
            request = &mut incoming => return Some(request),
            _ = flows.join_next(), if !idle => idle_since = tokio::time::Instant::now(),
            _ = tokio::time::sleep_until(idle_since + CARRIER_IDLE_TIMEOUT), if idle => return None,
        }
    }
}

async fn drain_flows(flows: &mut JoinSet<()>) {
    let _ = tokio::time::timeout(TIMEOUT, async {
        while flows.join_next().await.is_some() {}
    })
    .await;
}

async fn serve_http1_connection<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServerConfig>,
    user_source: Arc<inbound::users::UserSource<Verifiers>>,
    digest: Arc<Digest>,
    accepted: mpsc::Sender<Accepted>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(Ok((head, leftover))) = tokio::time::timeout(TIMEOUT, read_http_head(&mut stream)).await
    else {
        return;
    };
    if is_http1_proxy(&head) {
        let (users, auth) = user_source.connection();
        let accepted = auth.sender(accepted);
        auth.run(handle_http1(
            stream,
            &head,
            leftover,
            Context {
                digest: &digest,
                users: &users,
                accepted,
                peer,
                local,
            },
        ))
        .await;
        return;
    }
    fallback::serve_http1_fallback(stream, &head, leftover, config.fallback.as_deref()).await;
}

async fn serve_h2_connection<S>(
    stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServerConfig>,
    user_source: Arc<inbound::users::UserSource<Verifiers>>,
    digest: Arc<Digest>,
    accepted: mpsc::Sender<Accepted>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(Ok(mut connection)) = tokio::time::timeout(
        TIMEOUT,
        h2::server::Builder::new()
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
            .handshake::<_, Bytes>(stream),
    )
    .await
    else {
        return;
    };
    let mut flows = JoinSet::new();
    loop {
        let next = next_request(connection.accept(), &mut flows).await;
        let (request, response) = match next {
            Some(Some(Ok(request))) => request,
            Some(None) => break,
            Some(Some(Err(_))) => return,
            None => {
                connection.graceful_shutdown();
                let _ =
                    tokio::time::timeout(TIMEOUT, poll_fn(|cx| connection.poll_closed(cx))).await;
                return;
            }
        };
        let config = config.clone();
        let (users, auth) = user_source.connection();
        let digest = digest.clone();
        let accepted = auth.sender(accepted.clone());
        inbound::users::spawn(&mut flows, async move {
            auth.run(async move {
                if is_proxy_request(request.method(), request.uri()) {
                    handle_h2(
                        request,
                        response,
                        Context {
                            digest: &digest,
                            users: &users,
                            accepted,
                            peer,
                            local,
                        },
                    )
                    .await;
                } else {
                    fallback::serve_h2(request, response, config.fallback.clone()).await;
                }
            })
            .await;
        });
    }
    drain_flows(&mut flows).await;
}

async fn serve_h3_connection(
    connection: quinn::Connection,
    local: SocketAddr,
    config: Arc<ServerConfig>,
    user_source: Arc<inbound::users::UserSource<Verifiers>>,
    digest: Arc<Digest>,
    accepted: mpsc::Sender<Accepted>,
) {
    let peer = connection.remote_address();
    let quic_conn = connection.clone();
    let dgram_routes: DgramRoutes = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mut dgram_tasks = JoinSet::new();
    spawn_dgram_reader(&mut dgram_tasks, quic_conn.clone(), dgram_routes.clone());

    let mut builder = h3::server::builder();
    builder.enable_datagram(quic_conn.max_datagram_size().is_some());
    builder.enable_extended_connect(true);
    let Ok(Ok(mut h3_conn)) = tokio::time::timeout(
        TIMEOUT,
        builder.build(h3_quinn::Connection::new(connection)),
    )
    .await
    else {
        return;
    };

    let mut flows = JoinSet::new();
    loop {
        let next = tokio::select! {
            biased;
            _ = quic_conn.closed() => return,
            next = next_request(h3_conn.accept(), &mut flows) => next,
        };
        let resolver = match next {
            Some(Ok(Some(resolver))) => resolver,
            Some(Ok(None)) => break,
            Some(Err(_)) => return,
            None => {
                let _ = tokio::time::timeout(TIMEOUT, h3_conn.shutdown(0)).await;
                return;
            }
        };
        let config = config.clone();
        let (users, auth) = user_source.connection();
        let digest = digest.clone();
        let accepted = auth.sender(accepted.clone());
        let quic_conn = quic_conn.clone();
        let dgram_routes = dgram_routes.clone();
        inbound::users::spawn(&mut flows, async move {
            auth.run(async move {
                let Ok(Ok((request, stream))) =
                    tokio::time::timeout(TIMEOUT, resolver.resolve_request()).await
                else {
                    return;
                };
                if is_proxy_request(request.method(), request.uri()) {
                    let qsid = stream.id().into_inner() / 4;
                    let dgram = (quic_conn.max_datagram_size().is_some()
                        && h3::ConnectionState::settings(&stream).enable_datagram())
                    .then_some(H3DgramContext {
                        connection: quic_conn,
                        qsid,
                        routes: dgram_routes,
                    });
                    handle_h3(
                        request,
                        stream,
                        Context {
                            digest: &digest,
                            users: &users,
                            accepted,
                            peer,
                            local,
                        },
                        dgram,
                    )
                    .await;
                } else {
                    fallback::serve_h3(request, stream, config.fallback.clone()).await;
                }
            })
            .await;
        });
    }
    tokio::select! {
        _ = quic_conn.closed() => {},
        _ = drain_flows(&mut flows) => {},
    }
}
