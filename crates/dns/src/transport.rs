use crate::{NetworkBackend, Protocol, Upstream, config::rustls_name, wire};
use outbound::{BoxStream, Exit, Outbound, Target};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, task::JoinHandle};

type TlsConfig = Arc<tokio_rustls::rustls::ClientConfig>;
type Key = (SocketAddr, Exit, usize);
/// Maximum idle duration for pooled connections; reconnect after expiry to avoid stale peer or middlebox state.
const IDLE: Duration = Duration::from_secs(60);
/// Evicts an HTTP/2 connection if pending requests receive no response for this duration.
const STALL: Duration = Duration::from_secs(3);
/// Number of idle TCP/DoT connections retained per server address and exit.
const IDLE_STREAMS: usize = 4;

/// Upstream connection pool keyed by server address and exit; dropped with the service so config reloads close old connections.
#[derive(Default)]
pub(crate) struct Pool {
    quic: Mutex<HashMap<Key, Arc<Slot<Quic>>>>,
    h2: Mutex<HashMap<Key, Arc<Slot<H2>>>>,
    streams: Mutex<HashMap<Key, Vec<(BoxStream, Instant)>>>,
}

pub(crate) fn tls_config(config: &Upstream) -> Result<Option<TlsConfig>, String> {
    let (alpn, quic) = match config.kind {
        Protocol::System | Protocol::Udp | Protocol::Tcp => return Ok(None),
        Protocol::Dot => (vec![], false),
        Protocol::Doq => (vec![b"doq".to_vec()], true),
        Protocol::Doh => (vec![b"h2".to_vec()], false),
    };
    tls::client_config(&alpn, false, quic).map(|mut tls| {
        tls.enable_early_data = config.zero_rtt();
        Some(Arc::new(tls))
    })
}
pub(crate) async fn exchange(
    backend: &NetworkBackend,
    address: SocketAddr,
    request: &[u8],
    exit: Exit,
    override_outbound: Option<&Arc<dyn Outbound>>,
) -> io::Result<Vec<u8>> {
    let config = &backend.config;
    let host = if config.kind == Protocol::Doh {
        config
            .doh_url()
            .map_err(io::Error::other)?
            .host_str()
            .unwrap_or_default()
            .to_owned()
    } else {
        config
            .server
            .clone()
            .unwrap_or_else(|| address.ip().to_string())
    };
    let selected = override_outbound.cloned().unwrap_or_else(|| {
        backend.outbound.selected_outbound_for(&host).unwrap_or_else(|| backend.outbound.clone())
    });
    let outbound = &*selected;
    let _request = outbound.request_guard();
    // Group members live as long as the outbound and pool; the pointer is used solely as a key and never dereferenced.
    let key = (address, exit, Arc::as_ptr(&selected) as *const () as usize);
    let target = Target {
        host: address.ip().to_string(),
        port: address.port(),
    };
    match config.kind {
        Protocol::System => Err(io::Error::other("system DNS upstream does not use network transport")),
        Protocol::Udp => {
            exchange_udp(outbound, address, request, exit, override_outbound.is_some()).await
        }
        Protocol::Tcp => {
            backend
                .pool
                .stream(key, request, async || {
                    outbound.connect_tcp(&target, exit).await.map_err(error)
                })
                .await
        }
        Protocol::Dot => {
            let tls = backend.tls.as_ref().unwrap();
            backend
                .pool
                .stream(key, request, || {
                    secure(config, outbound, &target, exit, tls)
                })
                .await
        }
        Protocol::Doq => {
            let slot = slot(&backend.pool.quic, key);
            multiplexed(
                &slot,
                || connect_quic(backend, outbound, address, &target, exit),
                |connection, reused| doq(connection, request, reused),
            )
            .await
        }
        Protocol::Doh => {
            let url = config.doh_url().map_err(io::Error::other)?;
            let slot = slot(&backend.pool.h2, key);
            multiplexed(
                &slot,
                || connect_h2(backend, outbound, &target, exit),
                |connection, _| doh(connection, &url, request),
            )
            .await
        }
    }
}
pub(crate) async fn exchange_udp(
    outbound: &dyn Outbound,
    address: SocketAddr,
    request: &[u8],
    exit: Exit,
    allow_tcp: bool,
) -> io::Result<Vec<u8>> {
    let target = Target { host: address.ip().to_string(), port: address.port() };
    let connected = match outbound.connect_udp_with_initial(
        outbound::UdpAssociation::Multi, &target, exit, request,
    ).await {
        Ok(connected) => connected,
        Err(outbound::Error::Unsupported) if allow_tcp => {
            let mut stream = outbound.connect_tcp(&target, exit).await.map_err(error)?;
            return framed(&mut stream, request).await;
        }
        Err(err) => return Err(error(err)),
    };
    let session = connected.io;
    if !connected.info.initial_upload_consumed() {
        session.send_to(&target, request).await?;
    }
    let query = wire::query(request)?;
    loop {
        let (source, reply) = session.recv_from().await?;
        if source.port != target.port
            || source.host.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_canonical())
                != Some(address.ip().to_canonical())
        {
            continue;
        }
        let Ok(message) = wire::response(&reply, &query, query.id) else {
            continue;
        };
        if message.truncation {
            let mut stream = outbound.connect_tcp(&target, exit).await.map_err(error)?;
            return framed(&mut stream, request).await;
        }
        return Ok(reply);
    }
}

fn error(e: outbound::Error) -> io::Error {
    io::Error::other(format!("{e:?}"))
}
async fn framed(stream: &mut BoxStream, request: &[u8]) -> io::Result<Vec<u8>> {
    wire::write_frame(stream, request).await?;
    wire::read_frame(stream)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "DNS upstream connection closed"))
}

impl Pool {
    /// Each TCP/DoT connection carries one query at a time and is returned on completion; canceled or failed connections are closed.
    async fn stream<F: Future<Output = io::Result<BoxStream>>>(
        &self,
        key: Key,
        request: &[u8],
        connect: impl FnOnce() -> F,
    ) -> io::Result<Vec<u8>> {
        if let Some(mut stream) = self.take(key) {
            match roundtrip(&mut stream, request).await {
                Ok(reply) => {
                    self.put(key, stream);
                    return Ok(reply);
                }
                Err(e) => tracing::debug!("pooled DNS upstream connection failed, reconnecting: {e}"),
            }
        }
        let mut stream = connect().await?;
        let reply = roundtrip(&mut stream, request).await?;
        self.put(key, stream);
        Ok(reply)
    }
    fn take(&self, key: Key) -> Option<BoxStream> {
        let mut streams = self.streams.lock().unwrap();
        let idle = streams.get_mut(&key)?;
        idle.retain(|(_, since)| since.elapsed() < IDLE);
        idle.pop().map(|(stream, _)| stream)
    }
    fn put(&self, key: Key, stream: BoxStream) {
        let mut streams = self.streams.lock().unwrap();
        let idle = streams.entry(key).or_default();
        if idle.len() < IDLE_STREAMS {
            idle.push((stream, Instant::now()));
        }
    }
}
/// Closes the connection without pooling if the response ID mismatches the request (desynchronized stream).
async fn roundtrip(stream: &mut BoxStream, request: &[u8]) -> io::Result<Vec<u8>> {
    let reply = framed(stream, request).await?;
    if reply[..2] != request[..2] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response does not match request",
        ));
    }
    Ok(reply)
}

/// Failure classification: retry once on a new connection for connection failures, never retry invalid responses.
enum Failure {
    Connection(io::Error),
    Response(io::Error),
}
fn broken(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Failure {
    Failure::Connection(io::Error::other(e))
}
fn invalid(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Failure {
    Failure::Response(io::Error::other(e))
}

trait Live {
    fn alive(&self) -> bool;
}
/// Multiplexed connection slot per server address and exit; concurrent queries coalesce onto a single handshake.
struct Slot<C> {
    current: Mutex<Option<Arc<C>>>,
    connecting: tokio::sync::Mutex<()>,
}
fn slot<C>(slots: &Mutex<HashMap<Key, Arc<Slot<C>>>>, key: Key) -> Arc<Slot<C>> {
    slots
        .lock()
        .unwrap()
        .entry(key)
        .or_insert_with(|| {
            Arc::new(Slot {
                current: Mutex::new(None),
                connecting: tokio::sync::Mutex::new(()),
            })
        })
        .clone()
}
impl<C: Live> Slot<C> {
    fn live(&self) -> Option<Arc<C>> {
        let mut current = self.current.lock().unwrap();
        if current
            .as_ref()
            .is_some_and(|connection| !connection.alive())
        {
            *current = None;
        }
        current.clone()
    }
    /// Returns `(connection, was_reused)`.
    async fn get<F: Future<Output = io::Result<C>>>(
        &self,
        connect: impl FnOnce() -> F,
    ) -> io::Result<(Arc<C>, bool)> {
        if let Some(connection) = self.live() {
            return Ok((connection, true));
        }
        let _connecting = self.connecting.lock().await;
        if let Some(connection) = self.live() {
            return Ok((connection, true));
        }
        let connection = Arc::new(connect().await?);
        *self.current.lock().unwrap() = Some(connection.clone());
        Ok((connection, false))
    }
    /// Stops reusing this connection; inflight queries keep their reference and close it when finished.
    fn evict(&self, connection: &Arc<C>) {
        let mut current = self.current.lock().unwrap();
        if current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, connection))
        {
            *current = None;
        }
    }
}
async fn multiplexed<C: Live, F, Q>(
    slot: &Slot<C>,
    connect: impl Fn() -> F,
    query: impl Fn(Arc<C>, bool) -> Q,
) -> io::Result<Vec<u8>>
where
    F: Future<Output = io::Result<C>>,
    Q: Future<Output = Result<Vec<u8>, Failure>>,
{
    let mut retry = true;
    loop {
        let (connection, reused) = slot.get(&connect).await?;
        match query(connection.clone(), reused).await {
            Ok(reply) => return Ok(reply),
            Err(Failure::Response(e)) => return Err(e),
            Err(Failure::Connection(e)) => {
                slot.evict(&connection);
                if !(reused && retry) {
                    return Err(e);
                }
                tracing::debug!("pooled DNS upstream connection failed, reconnecting: {e}");
                retry = false;
            }
        }
    }
}

async fn secure(
    config: &Upstream,
    outbound: &dyn Outbound,
    target: &Target,
    exit: Exit,
    tls: &TlsConfig,
) -> io::Result<BoxStream> {
    let stream = outbound.connect_tcp(target, exit).await.map_err(error)?;
    let host = config.host().map_err(io::Error::other)?;
    let name =
        rustls_name(config.server_name.as_deref().unwrap_or(&host)).map_err(io::Error::other)?;
    let stream = tokio_rustls::TlsConnector::from(tls.clone())
        .connect(name, stream)
        .await?;
    if config.kind == Protocol::Doh && stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice())
    {
        return Err(io::Error::other("DNS upstream failed to negotiate required ALPN protocol"));
    }
    Ok(Box::new(stream))
}

struct Quic {
    connection: quinn::Connection,
    ready: tokio::sync::watch::Receiver<Option<bool>>,
    _endpoint: quinn::Endpoint,
    /// Completes when the connection closes or its runtime shuts down.
    watch: JoinHandle<()>,
}
impl Live for Quic {
    fn alive(&self) -> bool {
        !self.watch.is_finished()
    }
}
impl Drop for Quic {
    fn drop(&mut self) {
        self.watch.abort();
        // RFC 9250: DOQ_NO_ERROR.
        self.connection.close(0u32.into(), b"");
    }
}
async fn connect_quic(
    backend: &NetworkBackend,
    outbound: &dyn Outbound,
    address: SocketAddr,
    target: &Target,
    exit: Exit,
) -> io::Result<Quic> {
    let transport = outbound.udp_session(exit).await.map_err(error)?;
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        outbound::quic::Socket::new(transport, address, target.clone()),
        Arc::new(quinn::TokioRuntime),
    )?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(backend.tls.clone().unwrap())
        .map_err(io::Error::other)?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = outbound::quic::transport_config();
    transport.max_idle_timeout(Some(IDLE.try_into().map_err(io::Error::other)?));
    client.transport_config(Arc::new(transport));
    let host = backend.config.host().map_err(io::Error::other)?;
    let connecting = endpoint
        .connect_with(
            client,
            address,
            backend.config.server_name.as_deref().unwrap_or(&host),
        )
        .map_err(io::Error::other)?;
    let (connection, accepted) = if backend.config.zero_rtt() {
        match connecting.into_0rtt() {
            Ok((connection, accepted)) => (connection, Some(accepted)),
            Err(connecting) => (connecting.await.map_err(io::Error::other)?, None),
        }
    } else {
        (connecting.await.map_err(io::Error::other)?, None)
    };
    let (ready_tx, ready) = tokio::sync::watch::channel(accepted.is_none().then_some(true));
    let watch = tokio::spawn({
        let connection = connection.clone();
        async move {
            if let Some(accepted) = accepted {
                let accepted = accepted.await;
                tracing::debug!(accepted, "DoQ 0-RTT early data negotiation completed");
                ready_tx.send_replace(Some(accepted));
            }
            connection.closed().await;
        }
    });
    Ok(Quic {
        connection,
        ready,
        _endpoint: endpoint,
        watch,
    })
}
/// Uses one bidirectional stream per query; a reused connection with no response or UDP RX packets within ~3x RTT is treated as dead.
async fn doq(quic: Arc<Quic>, request: &[u8], reused: bool) -> Result<Vec<u8>, Failure> {
    // Only standard queries may use 0-RTT early data; other opcodes wait for handshake completion.
    let query = padded(request).map_err(Failure::Response)?;
    if query.op_code != hickory_proto::op::OpCode::Query {
        handshake(&quic).await?;
    }
    loop {
        let (send, recv) = quic.connection.open_bi().await.map_err(broken)?;
        let early = recv.is_0rtt();
        let result = doq_stream(&quic, request, &query, send, recv, reused && !early).await;
        if early && !handshake(&quic).await? {
            // Rejected early data invalidates the old stream; resend once on the now-established connection.
            continue;
        }
        return result;
    }
}
async fn handshake(quic: &Quic) -> Result<bool, Failure> {
    let mut ready = quic.ready.clone();
    let result = ready
        .wait_for(|value| value.is_some())
        .await
        .map_err(broken)?;
    Ok(result.unwrap())
}
async fn doq_stream(
    quic: &Quic,
    request: &[u8],
    query: &hickory_proto::op::Message,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    reused: bool,
) -> Result<Vec<u8>, Failure> {
    let connection = &quic.connection;
    let received = connection.stats().udp_rx.datagrams;
    wire::write_frame(&mut send, &wire::encode(query).map_err(Failure::Response)?)
        .await
        .map_err(broken)?;
    send.finish().map_err(broken)?;
    let read = async {
        let reply = wire::read_frame(&mut recv)
            .await
            .map_err(broken)?
            .ok_or_else(|| invalid("empty DoQ response"))?;
        let mut extra = [0];
        if AsyncReadExt::read(&mut recv, &mut extra)
            .await
            .map_err(broken)?
            != 0
        {
            return Err(invalid("DoQ response contains trailing data"));
        }
        Ok(reply)
    };
    tokio::pin!(read);
    let reply = if reused {
        let probe = connection.rtt() * 3 + Duration::from_millis(100);
        match tokio::time::timeout(probe, &mut read).await {
            Ok(reply) => reply,
            Err(_) if connection.stats().udp_rx.datagrams == received => {
                return Err(broken("DoQ connection unresponsive"));
            }
            Err(_) => read.await,
        }
    } else {
        read.await
    };
    let mut reply = reply?;
    wire::response(&reply, query, 0).map_err(Failure::Response)?;
    reply[..2].copy_from_slice(&request[..2]);
    Ok(reply)
}
/// RFC 9250: zero transaction ID and pad via EDNS to a fixed block multiple when QUIC frame padding is unavailable.
fn padded(request: &[u8]) -> io::Result<hickory_proto::op::Message> {
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
    let mut query = wire::query(request)?;
    query.metadata.id = 0;
    let options = query
        .edns
        .get_or_insert_with(Default::default)
        .options_mut();
    options.remove(EdnsCode::Padding);
    options.remove(EdnsCode::Keepalive);
    options.insert(EdnsOption::Unknown(12, Vec::new()));
    let size = wire::encode(&query)?.len();
    let padding = (128 - size % 128) % 128;
    if size + padding > 65535 {
        return Err(io::Error::other("DoQ request too large"));
    }
    let options = query.edns.as_mut().unwrap().options_mut();
    options.remove(EdnsCode::Padding);
    options.insert(EdnsOption::Unknown(12, vec![0; padding]));
    Ok(query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{answer, certificate, config, query};

    #[test]
    fn zero_rtt_defaults_to_doq_only_and_can_be_disabled() {
        let address = "127.0.0.1:853".parse().unwrap();
        for protocol in ["udp", "tcp", "dot", "doq", "doh"] {
            let mut cfg = config(protocol, address);
            let upstream = &mut cfg.upstream[0];
            assert_eq!(upstream.zero_rtt, None);
            assert_eq!(upstream.zero_rtt(), protocol == "doq");
            if let Some(tls) = tls_config(upstream).unwrap() {
                assert_eq!(tls.enable_early_data, protocol == "doq");
            }
            upstream.zero_rtt = Some(true);
            if protocol == "doq" {
                assert!(tls_config(upstream).unwrap().unwrap().enable_early_data);
                upstream.zero_rtt = Some(false);
                assert!(!upstream.zero_rtt());
                assert!(!tls_config(upstream).unwrap().unwrap().enable_early_data);
                let restored: Upstream =
                    serde_json::from_value(serde_json::to_value(&*upstream).unwrap()).unwrap();
                assert_eq!(restored.zero_rtt, Some(false));
                assert!(cfg.validate().is_ok());
            } else {
                assert!(cfg.validate().unwrap_err().contains("zeroRtt"));
            }
        }
    }

    async fn resumption(reject: bool) {
        let (mut server_tls, client_tls) = certificate(b"doq");
        server_tls.max_early_data_size = u32::MAX;
        let make_server = |tls| {
            quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
            ))
        };
        let endpoint = quinn::Endpoint::server(
            make_server(server_tls.clone()),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let address = endpoint.local_addr().unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            async fn respond(connection: &quinn::Connection, early: bool) {
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                assert_eq!(recv.is_0rtt(), early);
                let query = wire::read_frame(&mut recv).await.unwrap().unwrap();
                wire::write_frame(&mut send, &answer(&query, 1))
                    .await
                    .unwrap();
                send.finish().unwrap();
            }
            let first = endpoint.accept().await.unwrap().await.unwrap();
            respond(&first, false).await;
            first.closed().await;
            if reject {
                server_tls.max_early_data_size = 0;
                endpoint.set_server_config(Some(make_server(server_tls)));
            }
            closed_tx.send(()).unwrap();
            // Server accepts before handshake completion to verify queries actually arrived over 0-RTT streams.
            let (second, accepted) = endpoint
                .accept()
                .await
                .unwrap()
                .accept()
                .unwrap()
                .into_0rtt()
                .unwrap();
            respond(&second, !reject).await;
            respond(&second, !reject).await;
            accepted.await;
            // Each query is delivered exactly once with no third connection required.
            assert!(second.accept_bi().await.is_err());
        });
        let mut cfg = config("doq", address).upstream.remove(0);
        cfg.server_name = Some("resolver.test".into());
        let mut client_tls = (*client_tls).clone();
        client_tls.enable_early_data = true;
        let backend = NetworkBackend {
            config: cfg,
            addresses: vec![address],
            outbound: Arc::new(outbound::Direct),
            tls: Some(Arc::new(client_tls)),
            pool: Pool::default(),
        };
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        let first = Arc::new(
            connect_quic(&backend, &*backend.outbound, address, &target, Exit::default())
                .await
                .unwrap(),
        );
        assert_eq!(*first.ready.borrow(), Some(true));
        assert!(
            doq(first.clone(), &query(1, "first.test."), false)
                .await
                .is_ok()
        );
        drop(first);
        closed_rx.await.unwrap();
        let second = Arc::new(
            connect_quic(&backend, &*backend.outbound, address, &target, Exit::default())
                .await
                .unwrap(),
        );
        // Ticket acquired so the client actually attempts 0-RTT; the rejection test must not degrade into a full handshake.
        assert_eq!(*second.ready.borrow(), None);
        let a = query(2, "second.test.");
        let b = query(3, "third.test.");
        let (a, b) = tokio::join!(
            doq(second.clone(), &a, false),
            doq(second.clone(), &b, true)
        );
        for (id, reply) in [(2, a), (3, b)] {
            let reply = wire::parse(&reply.unwrap_or_else(|_| panic!("DoQ query failed"))).unwrap();
            assert_eq!(reply.id, id);
            assert_eq!(reply.answers.len(), 1);
        }
        assert_eq!(*second.ready.borrow(), Some(!reject));
        drop(second);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn doq_resumes_with_concurrent_early_queries() {
        tokio::time::timeout(Duration::from_secs(5), resumption(false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn doq_rejected_early_queries_retry_once_after_handshake() {
        tokio::time::timeout(Duration::from_secs(5), resumption(true))
            .await
            .unwrap();
    }
}

struct H2 {
    sender: h2::client::SendRequest<bytes::Bytes>,
    task: JoinHandle<()>,
    activity: Mutex<Activity>,
}
/// `busy` tracks the latest response time (or wait start) during a continuous run of pending requests.
struct Activity {
    pending: usize,
    busy: Instant,
    last: Instant,
}
impl Live for H2 {
    fn alive(&self) -> bool {
        let activity = self.activity.lock().unwrap();
        !self.task.is_finished()
            && activity.last.elapsed() < IDLE
            && (activity.pending == 0 || activity.busy.elapsed() < STALL)
    }
}
impl Drop for H2 {
    fn drop(&mut self) {
        self.task.abort();
    }
}
struct Pending<'a>(&'a Mutex<Activity>);
impl<'a> Pending<'a> {
    fn start(activity: &'a Mutex<Activity>) -> Self {
        let mut state = activity.lock().unwrap();
        if state.pending == 0 {
            state.busy = Instant::now();
        }
        state.pending += 1;
        drop(state);
        Self(activity)
    }
    fn responded(&self) {
        let mut state = self.0.lock().unwrap();
        state.busy = Instant::now();
        state.last = state.busy;
    }
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().pending -= 1;
    }
}
async fn connect_h2(backend: &NetworkBackend, outbound: &dyn Outbound, target: &Target, exit: Exit) -> io::Result<H2> {
    let tls = backend.tls.as_ref().unwrap();
    let stream = secure(&backend.config, outbound, target, exit, tls).await?;
    let (sender, connection) = h2::client::handshake(stream)
        .await
        .map_err(io::Error::other)?;
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let now = Instant::now();
    Ok(H2 {
        sender,
        task,
        activity: Mutex::new(Activity {
            pending: 0,
            busy: now,
            last: now,
        }),
    })
}
async fn doh(connection: Arc<H2>, url: &url::Url, request: &[u8]) -> Result<Vec<u8>, Failure> {
    let pending = Pending::start(&connection.activity);
    let http_request = http::Request::builder()
        .method("POST")
        .uri(url.as_str())
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .header("content-length", request.len())
        .body(())
        .map_err(invalid)?;
    let mut sender = connection.sender.clone().ready().await.map_err(broken)?;
    let (response, mut send) = sender.send_request(http_request, false).map_err(broken)?;
    send.send_data(bytes::Bytes::copy_from_slice(request), true)
        .map_err(broken)?;
    let response = response.await.map_err(broken)?;
    pending.responded();
    if response.status() != http::StatusCode::OK
        || response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_none_or(|v| !v.trim().eq_ignore_ascii_case("application/dns-message"))
    {
        return Err(invalid("invalid DoH response status or content type"));
    }
    let mut body = response.into_body();
    let mut wire = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(broken)?;
        if wire.len() + chunk.len() > 65535 {
            return Err(invalid("DoH response too large"));
        }
        wire.extend_from_slice(&chunk);
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(broken)?;
    }
    Ok(wire)
}

#[cfg(test)]
mod group_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Member(AtomicUsize);
    impl Outbound for Member {
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
            Box::pin(async move {
                self.0.fetch_add(1, Ordering::Relaxed);
                let (client, mut server) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    while let Ok(Some(request)) = wire::read_frame(&mut server).await {
                        if wire::write_frame(&mut server, &crate::tests::answer(&request, 1)).await.is_err() { break; }
                    }
                });
                Ok(Box::new(client) as BoxStream)
            })
        }
    }
    struct Group { selected: AtomicUsize, members: Vec<Arc<Member>> }
    impl Outbound for Group {
        fn selected_outbound(&self) -> Option<Arc<dyn Outbound>> {
            Some(self.members[self.selected.load(Ordering::Relaxed)].clone())
        }
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
            Box::pin(async { panic!("DNS must pin the selected group member first") })
        }
    }
    #[tokio::test]
    async fn pooled_dns_connections_are_separate_for_each_selected_group_member() {
        let group = Arc::new(Group { selected:AtomicUsize::new(0), members:vec![Arc::new(Member(AtomicUsize::new(0))),Arc::new(Member(AtomicUsize::new(0)))] });
        let address = "127.0.0.1:53".parse().unwrap();
        let backend = NetworkBackend { config:crate::tests::config("tcp",address).upstream.remove(0), addresses:vec![address],outbound:group.clone(),tls:None,pool:Pool::default() };
        let request = crate::tests::query(1,"group-pool.test.");
        for selected in [0, 0, 1, 1, 0] {
            group.selected.store(selected, Ordering::Relaxed);
            tokio::time::timeout(Duration::from_secs(1), exchange(&backend,address,&request,Exit::default(),None)).await.unwrap().unwrap();
        }
        assert_eq!(group.members[0].0.load(Ordering::Relaxed),1);
        assert_eq!(group.members[1].0.load(Ordering::Relaxed),1);
    }
    struct RoundRobinGroup(Group);
    impl Outbound for RoundRobinGroup {
        fn selected_outbound_for(&self, host: &str) -> Option<Arc<dyn Outbound>> {
            assert_eq!(host, "127.0.0.1");
            let index = self.0.selected.fetch_add(1, Ordering::Relaxed) % self.0.members.len();
            Some(self.0.members[index].clone())
        }
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
            Box::pin(async { panic!("DNS must pin the selected group member first") })
        }
    }
    #[tokio::test]
    async fn round_robin_dns_selects_once_per_exchange_and_reuses_member_pools() {
        let group = Arc::new(RoundRobinGroup(Group {
            selected: AtomicUsize::new(0),
            members: vec![
                Arc::new(Member(AtomicUsize::new(0))),
                Arc::new(Member(AtomicUsize::new(0))),
            ],
        }));
        let address = "127.0.0.1:53".parse().unwrap();
        let backend = NetworkBackend {
            config: crate::tests::config("tcp", address).upstream.remove(0),
            addresses: vec![address],
            outbound: group.clone(),
            tls: None,
            pool: Pool::default(),
        };
        for i in 0..6 {
            let request = crate::tests::query(i, "round-robin-pool.test.");
            tokio::time::timeout(
                Duration::from_secs(1),
                exchange(&backend, address, &request, Exit::default(), None),
            )
            .await
            .unwrap()
            .unwrap();
        }
        assert_eq!(group.0.selected.load(Ordering::Relaxed), 6);
        assert_eq!(group.0.members[0].0.load(Ordering::Relaxed), 1);
        assert_eq!(group.0.members[1].0.load(Ordering::Relaxed), 1);
    }
}
