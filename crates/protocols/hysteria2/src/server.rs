//! Hysteria2 inbound: authenticates clients and hands off sessions to the engine for routing and forwarding.
use crate::{codec, udp};
use inbound::{
    Accepted, Completion, DatagramAcceptor, DatagramContext, DatagramIngress, Kind, Outcome,
    Request, Responder,
};
use outbound::{BoxStream, Datagrams, Io, Target};
use quinn::{Connection, Endpoint};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, watch},
    task::JoinSet,
};
const TIMEOUT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(120);
const MAX_CONNECTIONS: usize = 128;
const MAX_TASKS: usize = 256;
const MAX_ASSOC: usize = 256;

#[derive(Clone)]
pub struct Masquerade {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}
impl Default for Masquerade {
    fn default() -> Self {
        Self { status: 404, content_type: "text/html; charset=utf-8".into(), body: "<!doctype html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>".into() }
    }
}
impl Masquerade {
    pub fn validate(&self) -> io::Result<()> {
        if !(200..=599).contains(&self.status)
            || self.status == 233
            || self.body.len() > 1024 * 1024
            || http::HeaderValue::from_str(&self.content_type).is_err()
        {
            return Err(invalid("Invalid masquerade page configuration"));
        }
        Ok(())
    }
}
/// Socketless protocol handler that accepts already-handshaken connections from a shared QUIC listener.
pub struct Handler {
    passwords: inbound::users::UserSource<Vec<String>>,
    masquerade: Arc<Masquerade>,
    active: tokio::sync::Semaphore,
}

impl Handler {
    pub fn new(passwords: Vec<String>, masquerade: Masquerade) -> io::Result<Self> {
        masquerade.validate()?;
        let mut seen = std::collections::HashSet::new();
        if passwords
            .iter()
            .any(|p| p.is_empty() || http::HeaderValue::from_str(p).is_err() || !seen.insert(p))
        {
            return Err(invalid("Invalid or duplicate Hysteria2 user password"));
        }
        Ok(Self {
            passwords: inbound::users::UserSource::new(passwords),
            masquerade: Arc::new(masquerade),
            active: tokio::sync::Semaphore::new(MAX_CONNECTIONS),
        })
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.passwords = self.passwords.with_registry(registry, |s| {
            s.by_id.values().map(|u| u.password.to_string()).collect()
        });
        self
    }

    pub async fn serve_quic_session(
        &self,
        connection: Connection,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let Ok(_permit) = self.active.try_acquire() else {
            return;
        };
        let (passwords, auth) = self.passwords.connection();
        let accepted = auth.sender(accepted);
        let masquerade = self.masquerade.clone();
        auth.run(async move {
            serve_session(connection, passwords, masquerade, accepted, local).await;
        })
        .await;
    }
}

pub struct Listener {
    endpoint: Endpoint,
    handler: Handler,
}

impl Listener {
    pub fn new(
        endpoint: Endpoint,
        passwords: Vec<String>,
        masquerade: Masquerade,
    ) -> io::Result<Self> {
        Ok(Self {
            endpoint,
            handler: Handler::new(passwords, masquerade)?,
        })
    }

    /// Uses a shared user registry for subsequent handshakes and closes a user's connections when credentials are revoked or rotated.
    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        self.handler = self.handler.with_user_registry(registry);
        self
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn ended() -> io::Error {
    io::ErrorKind::ConnectionReset.into()
}
struct Close(Connection);
impl Drop for Close {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"closed");
    }
}
impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }
    fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let local = self.local_addr()?;
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    incoming = self.endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        if tasks.len() >= MAX_CONNECTIONS { incoming.refuse(); continue; }
                        let (passwords, auth) = self.handler.passwords.connection(); let accepted = auth.sender(accepted.clone());
                        let masquerade = self.handler.masquerade.clone();
                        let accepted = accepted.clone();
                        inbound::users::spawn(&mut tasks, async move { auth.run(async move {
                            if let Ok(Ok(connection)) = tokio::time::timeout(TIMEOUT, incoming).await {
                                serve_session(connection, passwords, masquerade, accepted, local).await;
                            }
                         }).await; });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            Ok(())
        })
    }
}
async fn serve_session(
    connection: Connection,
    passwords: Arc<Vec<String>>,
    masquerade: Arc<Masquerade>,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
) {
    let _guard = Close(connection.clone());
    let closing = connection.clone();
    inbound::users::on_revoke(move || closing.close(0u32.into(), b"authorization ended"));
    let _ = serve_connection(connection, passwords, masquerade, accepted, local).await;
}
// HTTP/3 keeps processing control streams after authentication, but must never
// consume a proxy bidirectional stream. Quinn's accept futures are cancellation safe.
struct HttpConnection {
    inner: h3_quinn::Connection,
    authenticated: Arc<AtomicBool>,
}
impl h3::quic::OpenStreams<bytes::Bytes> for HttpConnection {
    type SendStream = h3_quinn::SendStream<bytes::Bytes>;
    type BidiStream = h3_quinn::BidiStream<bytes::Bytes>;
    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        h3::quic::OpenStreams::poll_open_bidi(&mut self.inner, cx)
    }
    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        h3::quic::OpenStreams::poll_open_send(&mut self.inner, cx)
    }
    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        <h3_quinn::Connection as h3::quic::OpenStreams<bytes::Bytes>>::close(
            &mut self.inner,
            code,
            reason,
        );
    }
}
impl h3::quic::Connection<bytes::Bytes> for HttpConnection {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = h3_quinn::OpenStreams;
    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, h3::quic::ConnectionErrorIncoming>> {
        <h3_quinn::Connection as h3::quic::Connection<bytes::Bytes>>::poll_accept_recv(
            &mut self.inner,
            cx,
        )
    }
    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::ConnectionErrorIncoming>> {
        if self.authenticated.load(Ordering::Acquire) {
            Poll::Pending
        } else {
            <h3_quinn::Connection as h3::quic::Connection<bytes::Bytes>>::poll_accept_bidi(
                &mut self.inner,
                cx,
            )
        }
    }
    fn opener(&self) -> Self::OpenStreams {
        <h3_quinn::Connection as h3::quic::Connection<bytes::Bytes>>::opener(&self.inner)
    }
}
pub fn authenticate_request(request: &http::Request<()>, passwords: &[String]) -> bool {
    request.method() == http::Method::POST
        && request.uri().path() == "/auth"
        && request
            .headers()
            .get("hysteria-cc-rx")
            .is_some_and(|v| v == "0")
        && request.headers().get("hysteria-auth").is_some_and(|v| {
            passwords
                .iter()
                .any(|p| password_matches(p.as_bytes(), v.as_bytes()) && inbound::users::authorize_password(p).is_ok())
        })
}

pub fn auth_response() -> io::Result<http::Response<()>> {
    http::Response::builder()
        .status(233)
        .header("hysteria-udp", "true")
        .header("hysteria-cc-rx", "auto")
        .header("hysteria-padding", padding())
        .body(())
        .map_err(io::Error::other)
}

async fn http(
    connection: Connection,
    passwords: Arc<Vec<String>>,
    page: Arc<Masquerade>,
    authenticated: Arc<AtomicBool>,
    ready: watch::Sender<bool>,
) -> io::Result<()> {
    let mut http = h3::server::Connection::new(HttpConnection {
        inner: h3_quinn::Connection::new(connection),
        authenticated: authenticated.clone(),
    })
    .await
    .map_err(io::Error::other)?;
    while let Some(resolver) = http.accept().await.map_err(io::Error::other)? {
        let (request, mut stream) = tokio::time::timeout(TIMEOUT, resolver.resolve_request())
            .await
            .map_err(|_| ended())?
            .map_err(io::Error::other)?;
        let valid = authenticate_request(&request, &passwords);
        // Gate before emitting the success response, so a fast client cannot race h3.
        if valid {
            authenticated.store(true, Ordering::Release);
        }
        let response = if valid {
            auth_response()?
        } else {
            let response = http::Response::builder()
                .status(page.status)
                .header("content-type", &page.content_type);
            if page.status == 204 {
                response
            } else {
                response.header(
                    "content-length",
                    if page.status == 205 {
                        0
                    } else {
                        page.body.len()
                    },
                )
            }
            .body(())
            .map_err(io::Error::other)?
        };
        tokio::time::timeout(TIMEOUT, async {
            stream
                .send_response(response)
                .await
                .map_err(io::Error::other)?;
            if !valid
                && request.method() != http::Method::HEAD
                && !matches!(page.status, 204 | 205 | 304)
            {
                stream
                    .send_data(bytes::Bytes::copy_from_slice(page.body.as_bytes()))
                    .await
                    .map_err(io::Error::other)?;
            }
            stream.finish().await.map_err(io::Error::other)
        })
        .await
        .map_err(|_| ended())??;
        if valid {
            ready.send_replace(true);
        }
    }
    Ok(())
}
fn password_matches(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |n, (a, b)| n | (a ^ b)) == 0
}
fn padding() -> String {
    let mut seed = [0; 1];
    let _ = getrandom::fill(&mut seed);
    "a".repeat(128 + seed[0] as usize)
}
struct Association {
    sender: mpsc::Sender<(Target, Vec<u8>)>,
    fragments: udp::Reassembler,
    closed: watch::Sender<bool>,
    last: Instant,
}
struct State {
    connection: Connection,
    associations: Mutex<HashMap<u32, Association>>,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
}
impl Drop for State {
    fn drop(&mut self) {
        for (_, a) in self.associations.get_mut().unwrap().drain() {
            let _ = a.closed.send(true);
        }
    }
}
pub async fn serve_authenticated<F>(
    connection: Connection,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
    mut http_task: F,
) -> io::Result<()>
where
    F: std::future::Future + Unpin,
{
    let state = Arc::new(State {
        connection: connection.clone(),
        associations: Mutex::new(HashMap::new()),
        accepted,
        local,
    });
    let mut tasks = JoinSet::new();
    let mut idle = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = connection.closed() => break,
            _ = &mut http_task => break,
            stream = connection.accept_bi() => {
                let Ok((send, recv)) = stream else { break };
                if tasks.len() < MAX_TASKS {
                    let state = state.clone();
                    inbound::users::spawn(&mut tasks, async move { tcp(state, send, recv).await });
                }
            }
            packet = connection.read_datagram() => {
                let Ok(packet) = packet else { break };
                dispatch(&state, &packet)?;
            }
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result { tracing::debug!(%error, "Hysteria2 session task ended"); }
            }
            _ = idle.tick() => state.associations.lock().unwrap().retain(|_, a| {
                let keep = !a.sender.is_closed() && a.last.elapsed() < IDLE;
                if !keep { let _ = a.closed.send(true); }
                keep
            })
        }
    }
    for (_, a) in state.associations.lock().unwrap().drain() {
        let _ = a.closed.send(true);
    }
    Ok(())
}

async fn serve_connection(
    connection: Connection,
    passwords: Arc<Vec<String>>,
    page: Arc<Masquerade>,
    accepted: mpsc::Sender<Accepted>,
    local: SocketAddr,
) -> io::Result<()> {
    let authenticated = Arc::new(AtomicBool::new(false));
    let (ready, mut authorized) = watch::channel(false);
    let http = http(connection.clone(), passwords, page, authenticated, ready);
    tokio::pin!(http);
    tokio::time::timeout(TIMEOUT, async {
        tokio::select! {
            result = authorized.changed() => result.map_err(|_| ended()),
            _ = &mut http => Err(ended()),
        }
    })
    .await
    .map_err(|_| ended())??;
    serve_authenticated(connection, accepted, local, http).await
}
async fn tcp(
    state: Arc<State>,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
) -> io::Result<()> {
    let mut stream = QuicStream { send, recv };
    let target = tokio::time::timeout(TIMEOUT, async {
        if codec::read_varint(&mut stream).await? != 0x401 {
            return Err(invalid("Invalid TCP request"));
        }
        let address = codec::read_string(&mut stream).await?;
        let target = codec::target(&address).ok_or_else(|| invalid("Invalid target"))?;
        codec::read_string(&mut stream).await?;
        Ok(target)
    })
    .await
    .map_err(|_| ended())??;
    let item = Accepted {
        timing: None,
        stream: Box::new(stream),
        request: Request {
            authorization: None,
            user_id: None,
            target,
            protocol: inbound::InboundProtocol::Hysteria2,
            kind: Kind::Tcp {
                initial_upload: vec![],
                completion: Completion::Bidirectional,
            },
            responder: Box::new(Reply),
        },
        peer: state.connection.remote_address(),
        local: state.local,
    };
    tokio::time::timeout(TIMEOUT, state.accepted.send(item))
        .await
        .map_err(|_| ended())?
        .map_err(|_| ended())
}
struct Reply;
impl Responder for Reply {
    fn respond<'a>(&'a self, stream: &'a mut dyn outbound::Stream, outcome: Outcome) -> Io<'a, ()> {
        Box::pin(async move {
            let mut response = vec![if matches!(outcome, Outcome::Connected) {
                0
            } else {
                1
            }];
            let message = if matches!(outcome, Outcome::Connected) {
                ""
            } else {
                "Connection failed"
            };
            codec::varint(&mut response, message.len());
            response.extend_from_slice(message.as_bytes());
            codec::varint(&mut response, 0);
            stream.write_all(&response).await?;
            if !matches!(outcome, Outcome::Connected) {
                stream.shutdown().await?;
            }
            Ok(())
        })
    }
}
struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}
impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}
impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
impl Drop for QuicStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
    }
}
fn dispatch(state: &Arc<State>, bytes: &[u8]) -> io::Result<()> {
    let Some((id, packet)) = udp::decode(bytes) else {
        return Ok(());
    };
    let mut created = None;
    {
        let mut map = state.associations.lock().unwrap();
        if !map.contains_key(&id) {
            if map.len() >= MAX_ASSOC {
                return Ok(());
            }
            let (sender, receiver) = mpsc::channel(64);
            let (closed, closed_rx) = watch::channel(false);
            map.insert(
                id,
                Association {
                    sender,
                    fragments: udp::Reassembler::default(),
                    closed,
                    last: Instant::now(),
                },
            );
            created = Some(Factory {
                state: Arc::downgrade(state),
                id,
                receiver: Some(receiver),
                closed: closed_rx,
            });
        }
        let a = map.get_mut(&id).unwrap();
        a.last = Instant::now();
        if let Some(result) = a.fragments.accept(packet) {
            let _ = a.sender.try_send(result);
        }
    }
    if let Some(factory) = created {
        let item = Accepted {
            timing: None,
            stream: Box::new(tokio::io::empty()),
            request: Request {
                authorization: None,
                user_id: None,
                target: Target {
                    host: "0.0.0.0".into(),
                    port: 0,
                },
                protocol: inbound::InboundProtocol::Hysteria2,
                kind: Kind::Datagrams(Box::new(factory)),
                responder: Box::new(Reply),
            },
            peer: state.connection.remote_address(),
            local: state.local,
        };
        let _ = state.accepted.try_send(item);
    }
    Ok(())
}
struct Factory {
    state: Weak<State>,
    id: u32,
    receiver: Option<mpsc::Receiver<(Target, Vec<u8>)>>,
    closed: watch::Receiver<bool>,
}
fn remove(state: &Weak<State>, id: u32, closed: &watch::Receiver<bool>) {
    if let Some(state) = state.upgrade() {
        let mut map = state.associations.lock().unwrap();
        if map
            .get(&id)
            .is_some_and(|a| a.closed.subscribe().same_channel(closed))
        {
            if let Some(a) = map.remove(&id) {
                let _ = a.closed.send(true);
            }
        }
    }
}
impl Drop for Factory {
    fn drop(&mut self) {
        if self.receiver.is_some() {
            remove(&self.state, self.id, &self.closed);
        }
    }
}
impl DatagramAcceptor for Factory {
    fn open(
        mut self: Box<Self>,
        _control: BoxStream,
        _context: DatagramContext,
    ) -> Io<'static, Arc<dyn DatagramIngress>> {
        // Transfer ownership to a Drop-guarded object before returning the future so unpolled or cancelled opens still clean up the association.
        let result = self.state.upgrade().ok_or_else(ended).and_then(|state| {
            if *self.closed.borrow() {
                return Err(ended());
            }
            Ok(Arc::new(Udp {
                state,
                id: self.id,
                receiver: tokio::sync::Mutex::new(self.receiver.take().unwrap()),
                closed: self.closed.clone(),
                next: AtomicU16::new(0),
            }) as Arc<dyn DatagramIngress>)
        });
        Box::pin(async move { result })
    }
}

struct Udp {
    state: Arc<State>,
    id: u32,
    receiver: tokio::sync::Mutex<mpsc::Receiver<(Target, Vec<u8>)>>,
    closed: watch::Receiver<bool>,
    next: AtomicU16,
}
impl Drop for Udp {
    fn drop(&mut self) {
        remove(&Arc::downgrade(&self.state), self.id, &self.closed);
    }
}
impl DatagramIngress for Udp {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.state.local)
    }
    fn source_addr(&self) -> Option<SocketAddr> {
        Some(self.state.connection.remote_address())
    }
}
impl Datagrams for Udp {
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut closed = self.closed.clone();
            let mut receiver = self.receiver.lock().await;
            if *closed.borrow() {
                return Err(ended());
            }
            tokio::select! {biased;_=self.state.connection.closed()=>Err(ended()),_=closed.changed()=>Err(ended()),item=receiver.recv()=>item.ok_or_else(ended)}
        })
    }
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if *self.closed.borrow() {
                return Err(ended());
            }
            self.state
                .associations
                .lock()
                .unwrap()
                .get_mut(&self.id)
                .ok_or_else(ended)?
                .last = Instant::now();
            udp::send(&self.state.connection, self.id, &self.next, target, payload)
        })
    }
}

/// Creates a QUIC listening endpoint with optional Salamander obfuscation covering both handshakes and payload traffic.
pub fn endpoint(
    address: SocketAddr,
    crypto: Arc<quinn::rustls::ServerConfig>,
    obfs_password: Option<String>,
    transmit: outbound::QuicTransmit,
) -> io::Result<Endpoint> {
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto).map_err(io::Error::other)?;
    endpoint_with_crypto(address, Arc::new(crypto), obfs_password, transmit)
}

/// Creates a Hysteria2 listening endpoint using any QUIC TLS backend (Rustls or BoringSSL ECH).
pub fn endpoint_with_crypto(
    address: SocketAddr,
    crypto: Arc<dyn quinn::crypto::ServerConfig>,
    obfs_password: Option<String>,
    transmit: outbound::QuicTransmit,
) -> io::Result<Endpoint> {
    endpoint_with_controller(
        address, crypto, obfs_password, transmit, Arc::new(quinn::congestion::QuicheBbrConfig::default()),
    )
}

/// Create a listener with the configured sender-side congestion controller.
pub fn endpoint_with_controller(
    address: SocketAddr,
    crypto: Arc<dyn quinn::crypto::ServerConfig>,
    obfs_password: Option<String>,
    transmit: outbound::QuicTransmit,
    controller: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>,
) -> io::Result<Endpoint> {
    if obfs_password.as_ref().is_some_and(|p| p.len() < 4) {
        return Err(invalid("Obfuscation password is too short"));
    }
    let mut server = quinn::ServerConfig::with_crypto(crypto);
    transport::diagnostics::observe_quic(&mut server);
    let mut transport = outbound::quic::transport_config();
    transport
        .congestion_controller_factory(controller)
        .stream_receive_window((8 * 1024 * 1024u32).into())
        .receive_window((16 * 1024 * 1024u32).into())
        .send_window(16 * 1024 * 1024)
        .max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
    outbound::quic::apply_transmit(&mut transport, transmit);
    server.transport_config(Arc::new(transport));
    let socket = std::net::UdpSocket::bind(address)?;
    socket.set_nonblocking(true)?;
    if let Some(password) = obfs_password {
        Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server),
            crate::obfs::server_socket(socket, password)?,
            Arc::new(quinn::TokioRuntime),
        )
    } else {
        outbound::quic::server_endpoint_with_transmit(
            quinn::EndpointConfig::default(),
            server,
            socket,
            transmit,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;
    use inbound::Listener as _;
    #[tokio::test]
    async fn unauthenticated_http_is_masqueraded_and_never_forwarded() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let crypto = tls::server_config(
                cert.cert.pem().as_bytes(),
                cert.signing_key.serialize_pem().as_bytes(),
                &[b"h3".to_vec()],
                true,
                false,
            )
            .unwrap();
            let endpoint = endpoint(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(crypto),
                None,
                Default::default(),
            )
            .unwrap();
            let address = endpoint.local_addr().unwrap();
            let listener = Listener::new(
                endpoint,
                vec!["secret".into()],
                Masquerade {
                    status: 200,
                    content_type: "text/html".into(),
                    body: "<html>Example site</html>".into(),
                },
            )
            .unwrap();
            let (accepted, mut incoming) = mpsc::channel(4);
            let server = tokio::spawn(async move { listener.serve(accepted).await });
            let crypto = tls::client_config(&[b"h3".to_vec()], true, true).unwrap();
            let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
            )));
            let connection = client.connect(address, "localhost").unwrap().await.unwrap();
            connection
                .send_datagram(bytes::Bytes::from_static(b"unauthorized"))
                .unwrap();
            let (mut driver, mut requests) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .unwrap();
            let driver =
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
            for (method, path, password, rate) in [
                ("GET", "/", "", "0"),
                ("POST", "/auth", "wrong", "0"),
                ("POST", "/auth", "secret", "1000000"),
                ("HEAD", "/", "", "0"),
            ] {
                let request = http::Request::builder()
                    .method(method)
                    .uri(format!("https://hysteria{path}"))
                    .header("hysteria-auth", password)
                    .header("hysteria-cc-rx", rate)
                    .body(())
                    .unwrap();
                let mut stream = requests.send_request(request).await.unwrap();
                stream.finish().await.unwrap();
                let response = stream.recv_response().await.unwrap();
                assert_eq!(response.status(), 200);
                assert!(response.headers().get("hysteria-udp").is_none());
                let mut body = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        body.extend_from_slice(bytes);
                        let n = bytes.len();
                        chunk.advance(n);
                    }
                }
                assert_eq!(
                    body,
                    if method == "HEAD" {
                        b"".as_slice()
                    } else {
                        b"<html>Example site</html>".as_slice()
                    }
                );
            }
            assert!(incoming.try_recv().is_err());
            driver.abort();
            server.abort();
            let _ = server.await;
            connection.closed().await;
        })
        .await
        .unwrap();
    }
}
