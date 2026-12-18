//! Adaptive multi-protocol inbound: multiplexes TCP TLS (VLESS / Trojan / HTTP proxy / HTTP fallback) and QUIC (Hysteria2 / TUIC / H3 proxy / H3 fallback) on a single port.
use bytes::Bytes;
use engine::{AdaptiveProtocol, InboundConfig};
use inbound::Accepted;
use outbound::Io;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use transport::server::TlsAcceptor;

mod quic;

// Reuse the Adaptive listener transport parameters.
pub(crate) const TRANSMIT: outbound::QuicTransmit = outbound::QuicTransmit {
    segments: Some(32),
    datagrams: Some(64),
    apple_batch: None,
    adaptive: false,
};
pub(crate) fn tune_transport(transport: &mut quinn::TransportConfig) {
    transport.max_pto_backoff(Some(outbound::quic::MAX_PTO_BACKOFF));
}

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TCP_PREFIX: usize = 58;

struct AdaptiveState {
    tls: Option<TlsAcceptor>,
    enable_vless: bool,
    enable_trojan: bool,
    enable_tuic: bool,
    enable_hysteria2: bool,
    enable_http: bool,
    vless_users: Arc<Vec<vless::server::User>>,
    trojan_users: Arc<Vec<[u8; 56]>>,
    tuic_users: Arc<HashMap<[u8; 16], String>>,
    hysteria2_passwords: Arc<Vec<String>>,
    http_users: Arc<http_proxy::server::Verifiers>,
    http_digest: Option<Arc<http_proxy::server::Digest>>,
    fallback: Option<String>,
}

impl AdaptiveState {
    fn build(tls: Option<TlsAcceptor>, config: &InboundConfig) -> Result<Self, String> {
        let protocols = config.effective_adaptive_protocols();
        let enable_vless = protocols.contains(&AdaptiveProtocol::Vless);
        let enable_trojan = protocols.contains(&AdaptiveProtocol::Trojan);
        let enable_tuic = protocols.contains(&AdaptiveProtocol::Tuic);
        let enable_hysteria2 = protocols.contains(&AdaptiveProtocol::Hysteria2);
        let enable_http = protocols.contains(&AdaptiveProtocol::Http);

        let mut tuic_users = HashMap::new();
        let mut vless_users = Vec::new();
        let mut trojan_users = Vec::new();
        let mut hysteria2_passwords = Vec::new();
        let mut http_users = http_proxy::server::Verifiers::new();

        for user in &config.users {
            let uuid = if enable_vless || enable_tuic || enable_http {
                Some(
                    outbound::parse_uuid(&user.uuid)
                        .map_err(|_| format!("Inbound '{}': invalid user UUID", config.name))?,
                )
            } else {
                None
            };
            let password =
                if enable_trojan || enable_tuic || enable_hysteria2 || enable_http {
                    Some(
                        user.password
                            .clone()
                            .filter(|p| !p.is_empty())
                            .ok_or_else(|| format!("Inbound '{}': user is missing password", config.name))?,
                    )
                } else {
                    None
                };

            if enable_tuic {
                let id = uuid.expect("tuic requires uuid");
                let pw = password.clone().expect("tuic requires password");
                if tuic_users.insert(id, pw).is_some() {
                    return Err(format!("Inbound '{}': duplicate user", config.name));
                }
            }
            if enable_vless {
                let id = uuid.expect("vless requires uuid");
                vless_users.push(vless::server::User {
                    uuid: id,
                    vision: false,
                });
            }
            if enable_trojan {
                let pw = password.as_deref().expect("trojan requires password");
                trojan_users.push(trojan::password_hash(pw));
            }
            if enable_hysteria2 {
                hysteria2_passwords.push(password.clone().expect("hysteria2 requires password"));
            }
            if enable_http {
                let id = uuid.expect("http requires uuid");
                let pw = password.as_deref().expect("http requires password");
                if http_users
                    .insert(id, http_proxy::server::verifier(id, pw))
                    .is_some()
                {
                    return Err(format!("Inbound '{}': duplicate user", config.name));
                }
            }
        }

        let http_digest = enable_http
            .then(http_proxy::server::Digest::new)
            .transpose()
            .map_err(|error| format!("Inbound '{}': failed to initialize HTTP auth: {error}", config.name))?
            .map(Arc::new);

        Ok(Self {
            tls,
            enable_vless,
            enable_trojan,
            enable_tuic,
            enable_hysteria2,
            enable_http,
            vless_users: Arc::new(vless_users),
            trojan_users: Arc::new(trojan_users),
            tuic_users: Arc::new(tuic_users),
            hysteria2_passwords: Arc::new(hysteria2_passwords),
            http_users: Arc::new(http_users),
            http_digest,
            fallback: config.fallback.clone(),
        })
    }

    fn snapshot(
        state: &Arc<Self>,
        registry: Option<&inbound::DynamicUserRegistry>,
    ) -> (Arc<Self>, inbound::users::Authentication) {
        let Some(registry) = registry else {
            return (state.clone(), inbound::users::Authentication::new(None));
        };
        let users = registry.snapshot();
        (
            Arc::new(Self {
                tls: state.tls.clone(),
                enable_vless: state.enable_vless,
                enable_trojan: state.enable_trojan,
                enable_tuic: state.enable_tuic,
                enable_hysteria2: state.enable_hysteria2,
                enable_http: state.enable_http,
                tuic_users: Arc::new(
                    users
                        .by_id
                        .values()
                        .map(|u| (u.uuid, u.password.to_string()))
                        .collect(),
                ),
                vless_users: Arc::new(
                    users
                        .by_id
                        .values()
                        .map(|u| vless::server::User {
                            uuid: u.uuid,
                            vision: false,
                        })
                        .collect(),
                ),
                trojan_users: Arc::new(
                    users
                        .by_id
                        .values()
                        .map(|u| trojan::password_hash(&u.password))
                        .collect(),
                ),
                hysteria2_passwords: Arc::new(
                    users
                        .by_id
                        .values()
                        .map(|u| u.password.to_string())
                        .collect(),
                ),
                http_users: if state.enable_http {
                    Arc::new(
                        users
                            .by_id
                            .values()
                            .map(|u| (u.uuid, http_proxy::server::verifier(u.uuid, &u.password)))
                            .collect(),
                    )
                } else {
                    state.http_users.clone()
                },
                http_digest: state.http_digest.clone(),
                fallback: state.fallback.clone(),
            }),
            inbound::users::Authentication::new(Some(users)),
        )
    }
}

/// Listener-less adaptive TCP handler reused for `ingress` connection-level handoff.
pub(crate) struct Handler {
    state: Arc<AdaptiveState>,
    registry: Option<inbound::DynamicUserRegistry>,
}

impl Handler {
    pub(crate) fn new(config: &InboundConfig) -> Result<Self, String> {
        Ok(Self {
            state: Arc::new(AdaptiveState::build(None, config)?),
            registry: None,
        })
    }

    pub(crate) fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.registry = Some(registry);
        self
    }

    pub(crate) async fn serve_tls_session(
        &self,
        session: transport::server::TlsSession,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let (state, auth) = AdaptiveState::snapshot(&self.state, self.registry.as_ref());
        let accepted = auth.sender(accepted);
        auth.run(async move {
            let _ = handle_tcp_session(session, peer, local, state, accepted).await;
        })
        .await;
    }

    pub(crate) async fn serve_quic_session(
        &self,
        connection: quinn::Connection,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let (state, auth) = AdaptiveState::snapshot(&self.state, self.registry.as_ref());
        let accepted = auth.sender(accepted);
        auth.run(async move {
            let _ = handle_quic_session(connection, None, local, state, accepted).await;
        })
        .await;
    }
}

/// Adaptive inbound listener serving TCP TLS and UDP QUIC on the same port.
pub(crate) struct Listener {
    tcp: TcpListener,
    endpoint: quinn::Endpoint,
    state: Arc<AdaptiveState>,
    registry: Option<inbound::DynamicUserRegistry>,
}

impl Listener {
    pub(crate) fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.registry = Some(registry);
        self
    }

    fn user_state(&self) -> (Arc<AdaptiveState>, inbound::users::Authentication) {
        AdaptiveState::snapshot(&self.state, self.registry.as_ref())
    }

    /// Builds an adaptive inbound listener and prepares auth state for the enabled protocols.
    pub(crate) fn new(
        tcp: TcpListener,
        endpoint: quinn::Endpoint,
        tls: TlsAcceptor,
        config: &InboundConfig,
    ) -> Result<Self, String> {
        Ok(Self {
            tcp,
            endpoint,
            registry: None,
            state: Arc::new(AdaptiveState::build(Some(tls), config)?),
        })
    }
}

impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let local = self.tcp.local_addr()?;
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = accepted.closed() => break,
                    incoming = self.tcp.accept() => {
                        let (tcp, peer) = incoming?;
                        let _ = outbound::configure_tcp(&tcp);
                        if tasks.len() >= 128 {
                            continue;
                        }
                        let (state, auth) = self.user_state();
                        let accepted = auth.sender(accepted.clone());
                        inbound::users::spawn(&mut tasks, async move {
                            auth.run(async move { let _ = handle_tcp(tcp, peer, local, state, accepted).await; }).await;
                        });
                    }
                    incoming = self.endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        if tasks.len() >= 128 {
                            incoming.refuse();
                            continue;
                        }
                        let (state, auth) = self.user_state();
                        let accepted = auth.sender(accepted.clone());
                        inbound::users::spawn(&mut tasks, async move {
                            auth.run(async move { let _ = handle_quic(incoming, local, state, accepted).await; }).await;
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            Ok(())
        })
    }
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let copy_len = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..copy_len]);
            self.offset += copy_len;
            if self.offset == self.prefix.len() {
                self.prefix.clear();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

enum TcpClass<S> {
    Vless(PrefixedStream<S>),
    Trojan(PrefixedStream<S>),
    Fallback(PrefixedStream<S>),
}

fn constant_time_contains_16(users: &[vless::server::User], candidate: &[u8]) -> bool {
    users.iter().fold(false, |matched, user| {
        let diff = user
            .uuid
            .iter()
            .zip(candidate)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        matched | (diff == 0)
    })
}

fn constant_time_contains_56(users: &[[u8; 56]], candidate: &[u8]) -> bool {
    users.iter().fold(false, |matched, hash| {
        let diff = hash
            .iter()
            .zip(candidate)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        matched | (diff == 0)
    })
}

async fn classify_tcp_prefix<S: AsyncRead + Unpin>(
    mut stream: S,
    enable_vless: bool,
    vless_users: &[vless::server::User],
    enable_trojan: bool,
    trojan_users: &[[u8; 56]],
) -> io::Result<TcpClass<S>> {
    let mut prefix = Vec::with_capacity(MAX_TCP_PREFIX);
    let mut buf = [0u8; MAX_TCP_PREFIX];
    let deadline = tokio::time::Instant::now() + TIMEOUT;

    loop {
        let space = MAX_TCP_PREFIX - prefix.len();
        if space == 0 {
            return Ok(TcpClass::Fallback(PrefixedStream::new(prefix, stream)));
        }
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut buf[..space])).await {
            Ok(Ok(0)) => {
                if prefix.is_empty() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                return Ok(TcpClass::Fallback(PrefixedStream::new(prefix, stream)));
            }
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                if prefix.is_empty() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                return Ok(TcpClass::Fallback(PrefixedStream::new(prefix, stream)));
            }
        };
        prefix.extend_from_slice(&buf[..n]);

        let vless_candidate = enable_vless && prefix[0] == 0x00;
        if vless_candidate && prefix.len() >= 17 {
            if constant_time_contains_16(vless_users, &prefix[1..17]) {
                return Ok(TcpClass::Vless(PrefixedStream::new(prefix, stream)));
            }
            return Ok(TcpClass::Fallback(PrefixedStream::new(prefix, stream)));
        }

        let trojan_candidate = enable_trojan
            && prefix[..prefix.len().min(56)]
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && (prefix.len() < 57 || prefix[56] == b'\r')
            && (prefix.len() < 58 || prefix[57] == b'\n');

        if trojan_candidate && prefix.len() >= 58 {
            if constant_time_contains_56(trojan_users, &prefix[..56]) {
                return Ok(TcpClass::Trojan(PrefixedStream::new(prefix, stream)));
            }
            return Ok(TcpClass::Fallback(PrefixedStream::new(prefix, stream)));
        }

        if !vless_candidate && !trojan_candidate {
            return Ok(TcpClass::Fallback(PrefixedStream::new(prefix, stream)));
        }
    }
}

async fn handle_tcp(
    tcp: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) -> io::Result<()> {
    let _ = tcp.set_nodelay(true);
    let tcp = transport::diagnostics::observe_tcp(tcp, peer);
    let Some(tls) = &state.tls else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Missing TLS terminator"));
    };
    let session = tokio::time::timeout(TIMEOUT, tls.accept(Box::new(tcp)))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    handle_tcp_session(session, peer, local, state, accepted).await
}

async fn handle_tcp_session(
    session: transport::server::TlsSession,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) -> io::Result<()> {
    let alpn = session.alpn().map(|v| v.to_vec());

    match alpn.as_deref() {
        Some(b"h2") => serve_tcp_h2(session, peer, local, state, accepted).await,
        Some(b"http/1.1") | None => {
            let stream = session.into_stream();
            if !state.enable_vless && !state.enable_trojan {
                serve_tcp_http1_or_fallback(stream, peer, local, state, accepted).await;
                return Ok(());
            }
            match classify_tcp_prefix(
                stream,
                state.enable_vless,
                &state.vless_users,
                state.enable_trojan,
                &state.trojan_users,
            )
            .await?
            {
                TcpClass::Vless(mut prefixed) => {
                    let (request, _) =
                        tokio::time::timeout(TIMEOUT, vless::server::accept(&mut prefixed, &state.vless_users, false))
                            .await
                            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                    accepted
                        .send(Accepted {
                            timing: Some(outbound::timing::Trace::default()),
                            stream: Box::new(prefixed),
                            request,
                            peer,
                            local,
                        })
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                    Ok(())
                }
                TcpClass::Trojan(mut prefixed) => {
                    let request =
                        tokio::time::timeout(TIMEOUT, trojan::server::accept(&mut prefixed, &state.trojan_users))
                            .await
                            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                    accepted
                        .send(Accepted {
                            timing: Some(outbound::timing::Trace::default()),
                            stream: Box::new(prefixed),
                            request,
                            peer,
                            local,
                        })
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                    Ok(())
                }
                TcpClass::Fallback(prefixed) => {
                    serve_tcp_http1_or_fallback(prefixed, peer, local, state, accepted).await;
                    Ok(())
                }
            }
        }
        Some(_) => Ok(()),
    }
}

async fn serve_tcp_http1_or_fallback<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(digest) = state.http_digest.as_deref() else {
        cage_cable::fallback::serve_tcp(stream, state.fallback.as_deref()).await;
        return;
    };
    let Ok(Ok((head, leftover))) =
        tokio::time::timeout(TIMEOUT, http_proxy::server::read_http_head(&mut stream)).await
    else {
        return;
    };
    if http_proxy::server::is_http1_proxy(&head) {
        http_proxy::server::handle_http1(
            stream,
            &head,
            leftover,
            http_proxy::server::Context {
                digest,
                users: &state.http_users,
                accepted,
                peer,
                local,
            },
        )
        .await;
        return;
    }
    http_proxy::server::serve_http1_fallback(stream, &head, leftover, state.fallback.as_deref())
        .await;
}

async fn serve_tcp_h2(
    session: transport::server::TlsSession,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) -> io::Result<()> {
    let stream = session.into_stream();
    let mut connection = tokio::time::timeout(
        TIMEOUT,
        ::h2::server::Builder::new()
            .max_concurrent_streams(256)
            .initial_window_size(8 * 1024 * 1024)
            .initial_connection_window_size(32 * 1024 * 1024)
            .handshake::<_, Bytes>(stream),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    .map_err(io::Error::other)?;

    let mut pending = true;
    let deadline = tokio::time::sleep(TIMEOUT);
    tokio::pin!(deadline);
    let mut flows = JoinSet::new();

    loop {
        tokio::select! {
            _ = &mut deadline, if pending => break,
            request = connection.accept() => {
                let Some(Ok((request, response))) = request else {
                    break;
                };
                pending = false;
                spawn_h2_request(
                    &mut flows,
                    request,
                    response,
                    peer,
                    local,
                    state.clone(),
                    accepted.clone(),
                );
            }
            _ = flows.join_next(), if !flows.is_empty() => {}
        }
    }
    Ok(())
}

fn spawn_h2_request(
    flows: &mut JoinSet<()>,
    mut request: http::Request<::h2::RecvStream>,
    response: ::h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) {
    inbound::users::spawn(flows, async move {
        if let Some(digest) = state.http_digest.as_deref()
            && http_proxy::server::is_proxy_request(request.method(), request.uri())
        {
            http_proxy::server::handle_h2(
                request,
                response,
                http_proxy::server::Context {
                    digest,
                    users: &state.http_users,
                    accepted,
                    peer,
                    local,
                },
            )
            .await;
        } else {
            if state.enable_http {
                request
                    .headers_mut()
                    .remove(http::header::PROXY_AUTHORIZATION);
            }
            cage_cable::fallback::serve_h2(request, response, state.fallback.clone(), None).await;
        }
    });
}

struct H3AuthConn {
    inner: quic::ReplayH3Conn,
    authenticated: Arc<AtomicBool>,
}

impl ::h3::quic::OpenStreams<Bytes> for H3AuthConn {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = quic::ReplayBidi;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ::h3::quic::StreamErrorIncoming>> {
        self.inner.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, ::h3::quic::StreamErrorIncoming>> {
        self.inner.poll_open_send(cx)
    }

    fn close(&mut self, code: ::h3::error::Code, reason: &[u8]) {
        self.inner.close(code, reason);
    }
}

impl ::h3::quic::Connection<Bytes> for H3AuthConn {
    type RecvStream = quic::ReplayRecv;
    type OpenStreams = quic::ReplayOpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ::h3::quic::ConnectionErrorIncoming>> {
        self.inner.poll_accept_recv(cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ::h3::quic::ConnectionErrorIncoming>> {
        if self.authenticated.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        self.inner.poll_accept_bidi(cx)
    }

    fn opener(&self) -> Self::OpenStreams {
        self.inner.opener()
    }
}

enum H3Outcome {
    Hysteria2,
    Fallback,
}

enum H3State {
    Pending,
    Authenticated,
    Fallback,
}

async fn serve_quic_http(
    replay_conn: quic::ReplayH3Conn,
    connection: quinn::Connection,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
    authenticated: Arc<AtomicBool>,
    outcome: oneshot::Sender<H3Outcome>,
) -> io::Result<()> {
    let peer = connection.remote_address();
    let dgram_routes: http_proxy::server::DgramRoutes =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mut dgram_tasks = JoinSet::new();
    let mut builder = ::h3::server::builder();
    if state.enable_http {
        builder.enable_extended_connect(true);
        builder.enable_datagram(connection.max_datagram_size().is_some());
        http_proxy::server::spawn_dgram_reader(
            &mut dgram_tasks,
            connection.clone(),
            dgram_routes.clone(),
        );
    }
    let mut http = builder
        .build(H3AuthConn {
            inner: replay_conn,
            authenticated: authenticated.clone(),
        })
        .await
        .map_err(io::Error::other)?;

    let mut h3_state = H3State::Pending;
    let mut outcome = Some(outcome);
    let mut tasks = JoinSet::new();

    loop {
        match h3_state {
            H3State::Pending => {
                let Some(resolver) = http.accept().await.map_err(io::Error::other)? else {
                    return Ok(());
                };
                let (request, mut stream) =
                    resolver.resolve_request().await.map_err(io::Error::other)?;

                if state.enable_hysteria2
                    && hysteria2::server::authenticate_request(
                        &request,
                        &state.hysteria2_passwords,
                    )
                {
                    authenticated.store(true, Ordering::Release);
                    let response = hysteria2::server::auth_response()?;
                    stream
                        .send_response(response)
                        .await
                        .map_err(io::Error::other)?;
                    stream.finish().await.map_err(io::Error::other)?;
                    if let Some(tx) = outcome.take() {
                        let _ = tx.send(H3Outcome::Hysteria2);
                    }
                    h3_state = H3State::Authenticated;
                    continue;
                }

                if let Some(tx) = outcome.take() {
                    let _ = tx.send(H3Outcome::Fallback);
                }
                h3_state = H3State::Fallback;
                spawn_h3_non_hy2(
                    &mut tasks,
                    request,
                    stream,
                    connection.clone(),
                    dgram_routes.clone(),
                    peer,
                    local,
                    state.clone(),
                    accepted.clone(),
                );
            }
            H3State::Authenticated => {
                if http.accept().await.map_err(io::Error::other)?.is_none() {
                    return Ok(());
                }
            }
            H3State::Fallback => {
                tokio::select! {
                    incoming = http.accept() => {
                        let Some(resolver) = incoming.map_err(io::Error::other)? else {
                            break;
                        };
                        if tasks.len() >= 256 {
                            continue;
                        }
                        let state = state.clone();
                        let accepted = accepted.clone();
                        let connection = connection.clone();
                        let dgram_routes = dgram_routes.clone();
                        inbound::users::spawn(&mut tasks, async move {
                            if let Ok(Ok((request, stream))) =
                                tokio::time::timeout(TIMEOUT, resolver.resolve_request()).await
                            {
                                handle_h3_non_hy2(
                                    request,
                                    stream,
                                    connection,
                                    dgram_routes,
                                    peer,
                                    local,
                                    state,
                                    accepted,
                                )
                                .await;
                            }
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        }
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_h3_non_hy2<S>(
    tasks: &mut JoinSet<()>,
    request: http::Request<()>,
    stream: ::h3::server::RequestStream<S, Bytes>,
    connection: quinn::Connection,
    dgram_routes: http_proxy::server::DgramRoutes,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) where
    S: ::h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin + 'static,
    S::SendStream: Send + 'static,
{
    inbound::users::spawn(tasks, async move {
        handle_h3_non_hy2(
            request,
            stream,
            connection,
            dgram_routes,
            peer,
            local,
            state,
            accepted,
        )
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_h3_non_hy2<S>(
    mut request: http::Request<()>,
    stream: ::h3::server::RequestStream<S, Bytes>,
    connection: quinn::Connection,
    dgram_routes: http_proxy::server::DgramRoutes,
    peer: SocketAddr,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) where
    S: ::h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin + 'static,
    S::SendStream: Send + 'static,
{
    if let Some(digest) = state.http_digest.as_deref()
        && http_proxy::server::is_proxy_request(request.method(), request.uri())
    {
        let qsid = stream.id().into_inner() / 4;
        let dgram = (connection.max_datagram_size().is_some()
            && ::h3::ConnectionState::settings(&stream).enable_datagram())
        .then_some(http_proxy::server::H3DgramContext {
            connection,
            qsid,
            routes: dgram_routes,
        });
        http_proxy::server::handle_h3(
            request,
            stream,
            http_proxy::server::Context {
                digest,
                users: &state.http_users,
                accepted,
                peer,
                local,
            },
            dgram,
        )
        .await;
    } else {
        if state.enable_http {
            request
                .headers_mut()
                .remove(http::header::PROXY_AUTHORIZATION);
        }
        cage_cable::fallback::serve_h3(request, stream, state.fallback.clone()).await;
    }
}

async fn handle_quic(
    incoming: quinn::Incoming,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) -> io::Result<()> {
    let connecting = incoming.accept().map_err(io::Error::other)?;
    let (connection, handshake_done) = connecting
        .into_0rtt()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    handle_quic_session(connection, Some(handshake_done), local, state, accepted).await
}

async fn handle_quic_session(
    connection: quinn::Connection,
    mut handshake_done: Option<quinn::ZeroRttAccepted>,
    local: SocketAddr,
    state: Arc<AdaptiveState>,
    accepted: mpsc::Sender<Accepted>,
) -> io::Result<()> {
    let closing = connection.clone();
    inbound::users::on_revoke(move || closing.close(0u32.into(), b"authorization ended"));

    let (inner, buffered_uni, buffered_bi) = if state.enable_tuic {
        let tuic_users = state.enable_tuic.then_some(state.tuic_users.clone());
        let tuic_auth = tuic_users.map(|users| {
            move |conn: &quinn::Connection, pkt: &[u8; 50]| {
                tuic::server::authenticate(conn, &users, pkt).ok()
            }
        });
        match quic::classify_quic(
            &connection,
            &mut handshake_done,
            tuic_auth,
        )
        .await
        {
            Ok(quic::ClassifiedQuic::Tuic { uuid, buffered_bi }) => {
                let initial_bi = buffered_bi
                    .into_iter()
                    .map(quic::ReplayBidi::into_box_stream)
                    .collect();
                return tuic::server::serve_authenticated(
                    connection,
                    uuid,
                    state.tuic_users.clone(),
                    accepted,
                    local,
                    initial_bi,
                )
                .await;
            }
            Ok(quic::ClassifiedQuic::Http3 {
                inner,
                buffered_uni,
                buffered_bi,
            }) => (inner, buffered_uni, buffered_bi),
            Ok(quic::ClassifiedQuic::AuthFailed) => {
                connection.close(0x0101u32.into(), b"");
                return Ok(());
            }
            Err(err) => {
                connection.close(0u32.into(), b"closed");
                return Err(err);
            }
        }
    } else {
        (
            h3_quinn::Connection::new(connection.clone()),
            VecDeque::new(),
            VecDeque::new(),
        )
    };

    if quic::await_handshake(&connection, &mut handshake_done)
        .await
        .is_err()
    {
        connection.close(0u32.into(), b"closed");
        return Ok(());
    }

    let authenticated = Arc::new(AtomicBool::new(false));
    let (tx, rx) = oneshot::channel();
    let replay_conn = quic::ReplayH3Conn {
        buffered_uni,
        buffered_bi,
        inner,
    };
    let http = serve_quic_http(
        replay_conn,
        connection.clone(),
        local,
        state,
        accepted.clone(),
        authenticated,
        tx,
    );
    tokio::pin!(http);

    let outcome = tokio::time::timeout(TIMEOUT, async {
        tokio::select! {
            result = rx => result.map_err(|_| io::Error::from(io::ErrorKind::ConnectionReset)),
            _ = &mut http => Err(io::Error::from(io::ErrorKind::ConnectionReset)),
        }
    })
    .await;

    match outcome {
        Ok(Ok(H3Outcome::Hysteria2)) => {
            let _ = hysteria2::server::serve_authenticated(connection, accepted, local, http).await;
        }
        Ok(Ok(H3Outcome::Fallback)) => {
            let _ = http.await;
        }
        _ => {
            connection.close(0u32.into(), b"closed");
        }
    }
    Ok(())
}
