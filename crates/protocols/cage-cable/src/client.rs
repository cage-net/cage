//! Cage Cable client: H2/H3 and WSS carriers, Alt-Svc-driven upgrades, zero-prefix per-request auth, strict state machine, and staged traffic shaping.

use crate::FlowChannels;
use crate::auth::{self, Mode, TokenMeta};
use crate::crypto::{self, Direction, Key, NONCE_LEN, RecordOpener, RecordSealer};
use crate::datagram::{self, DatagramBatch, UDP_MAX_SOJOURN, next_command};
use crate::grpc::{
    BatchReceiver, DatagramRoute, DirectRawReader, H2Receiver, H2Sender, H3ClientReceiver,
    H3ClientSender, ReadData, RecvItem,
};
use crate::proto::{Event, FlowMode, OpenRequest, PreparedData};
use crate::state::{MAX_PRE_OPEN_BYTES, MAX_PRE_OPEN_MSGS, Role, SharedStreamState, StreamState};
use bytes::Bytes;
use futures_util::future::{BoxFuture, FutureExt, Shared, poll_fn};
use h3::ConnectionState;
use outbound::{
    BoxStream, Connecting, Datagrams, Error, Exit, Io, Outbound, Target, UdpConnecting,
    confirmation::{self, Policy},
};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc, oneshot, watch};

const H3_MAX_STREAMS_PER_CONN: usize = 24;
/// A quiet, already-established connection may absorb a short burst while a
/// new connection is being opened. The actual peer stream limit still applies.
const BURST_STREAMS_PER_CONN: usize = 64;
const H2_MAX_CONNS: usize = 4;
const H3_MAX_CONNS: usize = 3;
/// Timeout for waiting on stream concurrency quota on a reused connection: affects only this dispatch without harming other streams on the same connection (§6.3).
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(2);
/// Server may wait for target dialing to complete before sending response headers; the client starts its timer earlier and must leave headroom for OPEN delivery and rejection responses.
const RESPONSE_HEADERS_TIMEOUT: Duration =
    crate::DEFAULT_DIAL_TIMEOUT.saturating_add(crate::TIMEOUT);
/// Per-attempt H3 connect budget in `auto` mode: once exhausted, stop waiting immediately so the remaining request budget is preserved for H2 fallback (§4.4).
const H3_CONNECT_BUDGET: Duration = Duration::from_secs(4);
/// Idle reclamation timeout for regular single-target UDP associations to prevent silent UDP flows from pinning H2/H3 stream slots indefinitely.
const UDP_ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Idle reclamation timeout for DNS (port 53) single-target associations so short-lived DNS flows release stream slots quickly without saturating the pool.
const UDP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// Minimum stall threshold on in-flight H2 application writes before triggering standard PING verification (`max(6 * SRTT, 10s)`, §7.3).
const H2_STALL_THRESHOLD: Duration = Duration::from_secs(10);
/// Confirmation timeout cap for H2 PING probes.
const H2_PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Streams exceeding 128 KiB cumulative transfer are classified as sustained bulk flows for interactive/bulk isolation (§4.4).
const BULK_STREAM_THRESHOLD: u64 = 128 * 1024;

#[derive(Clone)]
pub struct Client(Arc<Core>);

struct Core {
    config: crate::Config,
    user_key: Key,
    cdn_hash: Option<Key>,
    dialer: Option<Arc<dyn Outbound>>,
    tls: transport::TlsClient,
    tls_http1: transport::TlsClient,
    quic: transport::quic::Client,
    /// H3 hints and cooldown state maintained independently per access network (`Exit`) (§4.4).
    h3_routes: StdMutex<HashMap<Exit, crate::probe::H3RouteState>>,
    h2_pool: Mutex<HashMap<Exit, Vec<Arc<H2Conn>>>>,
    h3_pool: Mutex<HashMap<Exit, Vec<Arc<H3Conn>>>>,
    /// Single-flight connect gates preventing concurrent cold starts or cooldown expirations from dialing duplicate connections.
    h2_connecting: Arc<Mutex<()>>,
    h3_connecting: Arc<Mutex<()>>,
    /// Uplink UDP queue expiration and residency telemetry (§6.2.1).
    udp_stats: Arc<crate::UdpQueueStats>,
    feedback: NodeFeedback,
}

fn outbound_to_io(error: outbound::Error) -> io::Error {
    match error {
        outbound::Error::Connect(err) => err,
        outbound::Error::Protocol(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
        other => io::Error::other(other.to_string()),
    }
}

/// Holds a strong reference to the underlying connection and its active count:
/// when pool rotation retires a connection, the H2/H3 driver is kept alive until the last active stream guard drops.
struct ActiveGuard<C> {
    _conn: Arc<C>,
    counter: Arc<AtomicUsize>,
}
impl<C> ActiveGuard<C> {
    fn new(conn: Arc<C>, counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            _conn: conn,
            counter,
        }
    }
}
impl<C> Drop for ActiveGuard<C> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

enum OpenErr {
    Connect(io::Error),
    CoolingDown,
    Request(io::Error),
}

enum PoolPick<C> {
    Reuse(Arc<C>),
    /// A quiet fallback lets the request proceed while the pool expands.
    /// None means a new connection is genuinely required before dispatch.
    Expand(Option<Arc<C>>),
}

struct OpenedStream {
    io: CableIo,
    open_rx: oneshot::Receiver<io::Result<()>>,
}

impl OpenedStream {
    async fn finish(self, policy: Policy) -> Result<(CableIo, outbound::ConnectionInfo), Error> {
        let mut info = outbound::ConnectionInfo::default();
        if policy == Policy::PipelinedPending {
            info = info.with_remote_confirm(self.open_rx);
        } else {
            self.open_rx
                .await
                .map_err(|_| Error::Connect(io::ErrorKind::BrokenPipe.into()))?
                .map_err(Error::Connect)?;
        }
        Ok((self.io, info))
    }
}

struct WriteBlockGuard<'a>(&'a AtomicUsize);

/// Wakes the stall detector only when a write actually pends; synchronously completed writes need not arm the stall timer.
async fn track_h2_write<F: Future>(
    write: F,
    blocked: &AtomicUsize,
    notify: &tokio::sync::Notify,
) -> F::Output {
    tokio::pin!(write);
    let mut guard = None;
    poll_fn(|cx| {
        let result = write.as_mut().poll(cx);
        if result.is_pending() && guard.is_none() {
            if blocked.fetch_add(1, Ordering::AcqRel) == 0 {
                notify.notify_one();
            }
            guard = Some(WriteBlockGuard(blocked));
        }
        result
    })
    .await
}

impl Drop for WriteBlockGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Tracks per-connection byte volume and marks H2 streams exceeding the bulk-flow threshold (§4.4).
struct StreamTrafficGuard {
    conn_bytes: Arc<AtomicU64>,
    stream_bytes: AtomicU64,
    bulk_streams: Option<Arc<AtomicUsize>>,
    marked_bulk: AtomicBool,
}

impl StreamTrafficGuard {
    fn new(conn_bytes: Arc<AtomicU64>, bulk_streams: Option<Arc<AtomicUsize>>) -> Self {
        Self {
            conn_bytes,
            stream_bytes: AtomicU64::new(0),
            bulk_streams,
            marked_bulk: AtomicBool::new(false),
        }
    }

    fn record(&self, len: usize) {
        if len == 0 {
            return;
        }
        let n = len as u64;
        self.conn_bytes.fetch_add(n, Ordering::Relaxed);
        let Some(bulk) = &self.bulk_streams else {
            return;
        };
        if self.marked_bulk.load(Ordering::Relaxed) {
            return;
        }
        let total = self
            .stream_bytes
            .fetch_add(n, Ordering::Relaxed)
            .saturating_add(n);
        if total >= BULK_STREAM_THRESHOLD && !self.marked_bulk.swap(true, Ordering::AcqRel) {
            bulk.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl Drop for StreamTrafficGuard {
    fn drop(&mut self) {
        if self.marked_bulk.load(Ordering::Acquire)
            && let Some(bulk) = &self.bulk_streams
        {
            bulk.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// RAII guard tracking connection-level pending outbound application bytes (increments on enqueue, releases on completion or abort; §4.4, §6.3).
struct PendingTxGuard<'a> {
    health: &'a crate::probe::ConnHealth,
    bytes: usize,
}
impl<'a> PendingTxGuard<'a> {
    fn new(health: &'a crate::probe::ConnHealth, bytes: usize) -> Self {
        health.add_pending_tx(bytes);
        Self { health, bytes }
    }
}
impl Drop for PendingTxGuard<'_> {
    fn drop(&mut self) {
        self.health.sub_pending_tx(self.bytes);
    }
}

struct NodeFeedback {
    draining: AtomicBool,
    load_hint: std::sync::atomic::AtomicU32,
}

impl Default for NodeFeedback {
    fn default() -> Self {
        Self {
            draining: AtomicBool::new(false),
            load_hint: std::sync::atomic::AtomicU32::new(u32::MAX),
        }
    }
}

impl NodeFeedback {
    fn observe(&self, server_flags: u16, load_hint: Option<u8>) {
        if let Some(hint) = load_hint {
            self.load_hint.store(hint.into(), Ordering::Relaxed);
        }
        if server_flags & crate::proto::RESP_DRAINING != 0 {
            self.draining.store(true, Ordering::Release);
        }
    }

    fn load_hint(&self) -> Option<u8> {
        u8::try_from(self.load_hint.load(Ordering::Relaxed)).ok()
    }

    fn rejected(
        &self,
        code: crate::proto::StatusCode,
        server_flags: u16,
        load_hint: Option<u8>,
        trace: Option<&outbound::timing::Trace>,
    ) {
        self.observe(server_flags, load_hint);
        if let Some(trace) = trace {
            trace.link_connected();
            trace.link_event(outbound::link::Event::Accepted);
            match code.fault() {
                cage_proto::status::Fault::Proxy => trace.proxy_failed(code.number().into()),
                cage_proto::status::Fault::Target => {
                    trace.link_event(outbound::link::Event::failure(
                        if code == crate::proto::StatusCode::DnsFailed {
                            "resolve"
                        } else {
                            "connect"
                        },
                        &code.into_io_error(""),
                    ))
                }
                _ => {}
            }
        }
        if code == crate::proto::StatusCode::Draining {
            self.draining.store(true, Ordering::Release);
        }
    }
}

struct H2Conn {
    /// Streams wait independently for concurrency quota; only Direct sealing and synchronous submission are serialized.
    sender: h2::client::SendRequest<Bytes>,
    next_stream_id: StdMutex<u32>,
    exporter: [u8; crypto::EXPORTER_LEN],
    ctx_hash: Key,
    active: Arc<AtomicUsize>,
    write_blocked: Arc<AtomicUsize>,
    active_notify: Arc<tokio::sync::Notify>,
    bytes: Arc<AtomicU64>,
    max_bytes: u64,
    bulk_streams: Arc<AtomicUsize>,
    requests: AtomicUsize,
    health: Arc<crate::probe::ConnHealth>,
    created: Instant,
    max_age: Duration,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for H2Conn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

// A QUIC datagram may arrive ahead of OPEN_OK on the stream; buffer at most one per pending association.
struct ClientDgramRoute {
    fault: watch::Sender<bool>,
    tx: mpsc::Sender<io::Result<InboundMsg>>,
    negotiated: bool,
    multi: bool,
    early_reply: Option<Bytes>,
}

impl ClientDgramRoute {
    fn receive(&mut self, payload: Bytes) {
        if self.negotiated {
            if crate::proto::validate_packet(&payload, self.multi, true).is_err() {
                self.negotiated = false;
                let _ = self.fault.send(true);
            } else {
                let _ = self.tx.try_send(Ok(InboundMsg::Datagram(payload)));
            }
        } else if self.early_reply.is_none() {
            self.early_reply = Some(payload);
        }
    }
}

type ClientDgramRoutes = Arc<StdMutex<HashMap<u64, DatagramRoute<ClientDgramRoute>>>>;

/// Automatically unregisters this stream's unreliable HTTP/3 Datagram route on drop (RFC 9297).
struct DgramRouteGuard {
    state: Arc<SharedStreamState>,
    routes: ClientDgramRoutes,
    qsid: u64,
}
impl Drop for DgramRouteGuard {
    fn drop(&mut self) {
        self.routes.lock().unwrap().remove(&self.qsid);
    }
}

struct H3Conn {
    /// `h3::client::SendRequest` natively supports `Clone`, enabling lock-free concurrent stream creation without serializing quota waits.
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    exporter: [u8; crypto::EXPORTER_LEN],
    ctx_hash: Key,
    endpoint: quinn::Endpoint,
    remote_addr: SocketAddr,
    connection: quinn::Connection,
    dgram_routes: ClientDgramRoutes,
    dgram_reader: Option<tokio::task::JoinHandle<()>>,
    probe_state: Arc<StdMutex<crate::probe::H3ProbeState>>,
    health: Arc<crate::probe::ConnHealth>,
    active: Arc<AtomicUsize>,
    active_notify: Arc<tokio::sync::Notify>,
    bytes: Arc<AtomicU64>,
    max_bytes: u64,
    requests: AtomicUsize,
    peer_goaway: Arc<AtomicU64>,
    created: Instant,
    max_age: Duration,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for H3Conn {
    fn drop(&mut self) {
        self.driver.abort();
        if let Some(task) = self.dgram_reader.take() {
            task.abort();
        }
    }
}

struct PendingHeader {
    name: http::HeaderName,
    token: auth::PreparedToken,
    buffer: bytes::BytesMut,
}

struct RequestContext {
    client_nonce: [u8; NONCE_LEN],
    ctx_hash: Key,
    meta: TokenMeta,
}

impl RequestContext {
    // Commit the same value to the Token and both record directions for this attempt.
    fn finish_header(
        &mut self,
        pending: PendingHeader,
        ts_or_stream_id: u64,
        headers: &mut http::HeaderMap,
    ) -> Vec<u8> {
        self.meta.ts_or_stream_id = ts_or_stream_id;
        let (mut value, token) = pending.token.finish_header(ts_or_stream_id, pending.buffer);
        value.set_sensitive(true);
        headers.insert(pending.name, value);
        token
    }

    fn request_sealer(&self, user_key: &Key) -> RecordSealer {
        let direct = self.meta.mode == Mode::Direct;
        let cipher = self.meta.cipher();
        let secret = zeroize::Zeroizing::new(crypto::c2s_key_hash(
            user_key,
            &self.client_nonce,
            &self.ctx_hash,
            crypto::record_binding(cipher, direct),
            self.meta.ts_or_stream_id,
        ));
        RecordSealer::with_cipher(&secret, Direction::ClientToServer, cipher).for_direct(direct)
    }

    fn cdn_response_opener(&self, user_key: &Key) -> RecordOpener {
        RecordOpener::new_deferred_s2c_with_hash(
            *user_key,
            self.client_nonce,
            self.ctx_hash,
            self.meta.ts_or_stream_id,
            self.meta.cipher(),
        )
    }
}

fn rand_u16() -> u16 {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    u16::from_be_bytes(b)
}

fn jittered_max_bytes() -> u64 {
    // Soft byte limit: randomized jitter between 50 and 200 MiB (§4.4).
    let extra_mib = u64::from(rand_u16()) % 151;
    (50 + extra_mib) * 1024 * 1024
}

fn jittered_max_age() -> Duration {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    let extra = u64::from(u16::from_be_bytes(b)) % 600;
    Duration::from_secs(300 + extra)
}

type PreparedRequest = (http::Request<()>, RequestContext, Option<PendingHeader>);

impl Core {
    fn http_response_opener(
        &self,
        headers: &http::HeaderMap,
        token: Option<Vec<u8>>,
        context: &RequestContext,
        state: &SharedStreamState,
        gate: &UploadGate,
    ) -> io::Result<Option<RecordOpener>> {
        if context.meta.mode == Mode::Cdn {
            return Ok(Some(context.cdn_response_opener(&self.user_key)));
        }
        let token = token.ok_or(io::ErrorKind::InvalidData)?;
        let expected = crypto::server_proof(
            &self.user_key,
            &context.ctx_hash,
            &token,
            http::StatusCode::OK,
        );
        auth::verify_proof(
            &expected,
            headers
                .get_all(&self.config.proof_header)
                .iter()
                .map(http::HeaderValue::as_bytes),
        )?;
        state.update(|st| st.proof_ready = true);
        // Recheck the byte limit, but a full framed-unit budget no longer
        // blocks TCP Raw. Never signal OPEN_OK or grant H3 datagrams here.
        gate.publish(UploadGate::VERIFIED);
        Ok(None)
    }
}

impl Client {
    pub fn new(config: crate::Config) -> Result<Self, String> {
        Self::with_dialer(config, None)
    }

    pub fn with_dialer(
        config: crate::Config,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> Result<Self, String> {
        Self::with_dns(config, dialer, None)
    }

    pub fn with_dns(
        config: crate::Config,
        dialer: Option<Arc<dyn Outbound>>,
        resolver: Option<dns::https::EchResolver>,
    ) -> Result<Self, String> {
        Self::with_node_resolver(config, dialer, resolver, None)
    }

    pub fn with_node_resolver(
        config: crate::Config,
        dialer: Option<Arc<dyn Outbound>>,
        ech_resolver: Option<dns::https::EchResolver>,
        node_resolver: Option<transport::NodeResolver>,
    ) -> Result<Self, String> {
        crate::validate_service_id(&config.service_id)?;
        if !crate::valid_path(&config.path) {
            return Err("invalid Cage Cable HTTP path".into());
        }
        if !crate::valid_auth_header(&config.auth_header, config.carrier) {
            return Err("invalid Cage Cable authentication header".into());
        }
        if !crate::valid_proof_header(&config.proof_header) {
            return Err("invalid Cage Cable proof header".into());
        }
        if !config.h2.is_valid() || !(1..=128).contains(&config.record_size_kib) {
            return Err("invalid Cable H2 or record size".into());
        }
        if config.server.host.is_empty() || config.server.port == 0 {
            return Err("invalid server host or port".into());
        }
        let server_name = config.server_name.as_deref().unwrap_or(&config.server.host);
        let ech = transport::Ech::from_parts(config.ech_config_list.as_deref(), ech_resolver)?
            .map(|ech| transport::EchSource::new(&config.server, server_name, ech))
            .transpose()?;

        let make_tls = |alpn| {
            let options = transport::Tls {
                server_name: config.server_name.clone(),
                verify_name: config.verify_name.clone(),
                alpn,
                skip_cert_verify: config.skip_cert_verify,
                client_fingerprint: config.client_fingerprint.clone(),
                ech: ech.clone().map(transport::Ech::Shared),
            };
            transport::TlsClient::new(&options, true)
                .map(|client| client.with_node_resolver(node_resolver.clone()))
        };
        let user_key = crypto::user_key(&config.psk, &config.user_id);

        // Always advertise ["h2", "http/1.1"] over TCP+TLS to avoid an anomalous h2-only ALPN fingerprint.
        let tls = make_tls(vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
        // The WSS carrier uses standard HTTP/1.1 Upgrade, so ALPN advertises only ["http/1.1"].
        let tls_http1 = make_tls(vec![b"http/1.1".to_vec()])?;

        let mut tcfg = outbound::quic::transport_config();
        match config.congestion {
            crate::Congestion::Cubic => tcfg
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default())),
            crate::Congestion::Bbr => tcfg
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default())),
            crate::Congestion::BbrQuiche => tcfg.congestion_controller_factory(Arc::new(
                quinn::congestion::QuicheBbrConfig::default(),
            )),
            crate::Congestion::Bbr2 => tcfg.congestion_controller_factory(Arc::new(
                quinn::congestion::QuicheBbr2Config::default(),
            )),
            crate::Congestion::NewReno => tcfg.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            )),
            crate::Congestion::Taut => {
                tcfg.congestion_controller_factory(Arc::new(taut::TautConfig::default()))
            }
        };
        // Match browser idle timeout (45s) without rigid 3s heartbeats; PTO backoff is uncapped by default (configurable),
        // while keeping the repository's large Quinn flow-control windows and batching parameters for throughput.
        tcfg.max_idle_timeout(Some(Duration::from_secs(45).try_into().unwrap()));
        // Enable RFC 9221 QUIC Datagram for unreliable Direct H3 UDP forwarding (CAP_H3_DATAGRAM).
        tcfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        tcfg.datagram_send_buffer_size(2 * 1024 * 1024);
        if let Some(backoff) = config.max_pto_backoff {
            tcfg.max_pto_backoff(Some(backoff));
        }
        outbound::quic::apply_windows(&mut tcfg, config.windows);
        outbound::quic::apply_transmit(&mut tcfg, config.transmit.or(crate::TRANSMIT));
        let transport = Arc::new(tcfg);
        // Disable QUIC 0-RTT in favor of a standard 1-RTT handshake; share the ECH source and retry cache with H2/WSS.
        let quic = transport::quic::Client::new(
            transport::quic::ClientOptions {
                alpn: vec![crate::ALPN_H3.to_vec()],
                skip_cert_verify: config.skip_cert_verify,
                zero_rtt: false,
                client_fingerprint: config.client_fingerprint.clone(),
                quic_version: config.quic_version,
                verify_name: config.verify_name.clone(),
                ech,
            },
            transport,
        )?
        .with_node_resolver(node_resolver);

        let cdn_hash = (config.mode == Mode::Cdn)
            .then(|| {
                crypto::cdn_hash(
                    &config.service_id,
                    &config.path,
                    config.carrier == crate::Carrier::Ws,
                )
            })
            .transpose()?;
        Ok(Self(Arc::new(Core {
            config,
            cdn_hash,
            user_key,
            dialer,
            tls,
            tls_http1,
            quic,
            h3_routes: StdMutex::new(HashMap::new()),
            h2_pool: Mutex::new(HashMap::new()),
            h3_pool: Mutex::new(HashMap::new()),
            h2_connecting: Arc::new(Mutex::new(())),
            h3_connecting: Arc::new(Mutex::new(())),
            udp_stats: Arc::new(crate::UdpQueueStats::default()),
            feedback: NodeFeedback::default(),
        })))
    }

    pub fn is_draining(&self) -> bool {
        self.0.feedback.draining.load(Ordering::Acquire)
    }
    /// The most recent load sample, if the node has sent one.
    pub fn load_hint(&self) -> Option<u8> {
        self.0.feedback.load_hint()
    }

    /// Returns uplink UDP queue expiration and residency metrics for this client (§6.2.1).
    pub fn udp_queue_stats(&self) -> Arc<crate::UdpQueueStats> {
        self.0.udp_stats.clone()
    }

    /// Returns cumulative request counts for active H3 connections in the pool for the given exit (for pooling and routing inspection).
    pub async fn h3_pool_request_counts(&self, exit: Exit) -> Vec<usize> {
        let pools = self.0.h3_pool.lock().await;
        pools
            .get(&exit)
            .map(|list| {
                list.iter()
                    .map(|c| c.requests.load(Ordering::Relaxed))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns sent/received QUIC DATAGRAM frame counts on the given exit to verify the selected UDP carrier.
    pub async fn h3_datagram_counts(&self, exit: Exit) -> (u64, u64) {
        let pools = self.0.h3_pool.lock().await;
        let mut frames = (0, 0);
        for conn in pools.get(&exit).into_iter().flatten() {
            let stats = conn.connection.stats();
            frames.0 += stats.frame_tx.datagram;
            frames.1 += stats.frame_rx.datagram;
        }
        frames
    }

    /// Invoked when the system reports an access-network change (e.g., Wi-Fi to cellular) (§4.4):
    /// - Resets H3 cooldown for the new network so new requests evaluate and connect independently;
    /// - Migrates existing active H3 connections to a new exit socket when permitted and increments `path_epoch`;
    /// - Leaves existing H2 connections on their current TCP sockets to continue if viable or fail per stream.
    pub async fn on_network_change(&self, new_exit: Exit) {
        {
            let mut routes = self.0.h3_routes.lock().unwrap();
            for route in routes.values_mut() {
                route.reset_for_new_network();
            }
            routes.entry(new_exit).or_default().reset_for_new_network();
        }
        if self.0.dialer.is_some() {
            return;
        }
        let h3_conns: Vec<Arc<H3Conn>> = {
            let pools = self.0.h3_pool.lock().await;
            pools
                .values()
                .flat_map(|list| list.iter().cloned())
                .filter(|c| {
                    c.active.load(Ordering::Acquire) > 0
                        && c.connection.close_reason().is_none()
                        && !c.driver.is_finished()
                })
                .collect()
        };
        let now = Instant::now();
        for conn in h3_conns {
            if let Ok(sock) = outbound::quic::direct_udp_socket(conn.remote_addr, new_exit) {
                if conn.endpoint.rebind_abstract(sock).is_ok() {
                    let next_pn = conn.connection.next_data_packet_number();
                    conn.health.advance_path_epoch();
                    conn.probe_state
                        .lock()
                        .unwrap()
                        .on_path_changed(now, next_pn);
                    conn.connection.ping();
                    conn.active_notify.notify_one();
                }
            }
        }
    }

    fn effective_carrier(&self, exit: Exit) -> crate::Carrier {
        match self.0.config.carrier {
            crate::Carrier::H2 => crate::Carrier::H2,
            crate::Carrier::H3 => crate::Carrier::H3,
            crate::Carrier::Ws => crate::Carrier::Ws,
            crate::Carrier::Auto => {
                // CDN mode stays on the H2 baseline by default; Direct mode checks per-exit Alt-Svc hints and cooldown (§4.4).
                if self.0.config.mode == Mode::Direct
                    && self
                        .0
                        .h3_routes
                        .lock()
                        .unwrap()
                        .get(&exit)
                        .is_some_and(|r| r.can_try_h3(Instant::now()))
                {
                    crate::Carrier::H3
                } else {
                    crate::Carrier::H2
                }
            }
        }
    }

    fn context_hash(&self, exporter: &Key, ws: bool) -> io::Result<Key> {
        if let Some(hash) = self.0.cdn_hash {
            return Ok(hash);
        }
        crypto::direct_hash(&self.0.config.service_id, exporter, ws)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }

    fn build_request(
        &self,
        authority: &str,
        exporter: &[u8; crypto::EXPORTER_LEN],
        ctx: Key,
        ws: bool,
    ) -> io::Result<PreparedRequest> {
        let mut rand_buf = [0u8; NONCE_LEN + 2];
        getrandom::fill(&mut rand_buf).map_err(io::Error::other)?;
        let client_nonce: [u8; NONCE_LEN] = rand_buf[..NONCE_LEN].try_into().unwrap();
        let pad_len = 8
            + (usize::from(u16::from_be_bytes([
                rand_buf[NONCE_LEN],
                rand_buf[NONCE_LEN + 1],
            ])) % 40);
        const ZERO_AUTH_PAD: [u8; 48] = [0u8; 48];
        let mut context = RequestContext {
            client_nonce,
            ctx_hash: ctx,
            meta: TokenMeta {
                mode: self.0.config.mode,
                aes256_gcm: crypto::resolve_cipher(self.0.config.inner_cipher)
                    == crypto::InnerCipher::Aes256Gcm,
                ts_or_stream_id: 0,
            },
        };
        let token = auth::prepare_token(
            &self.0.user_key,
            &ctx,
            client_nonce,
            context.meta,
            &ZERO_AUTH_PAD[..pad_len],
            (self.0.config.mode == Mode::Direct).then_some((&self.0.config.user_id, exporter)),
            ws,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let uri: http::Uri = format!("https://{authority}{}", self.0.config.path)
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid request URI"))?;

        let mut req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header(
                http::header::USER_AGENT,
                cage_proto::auth_header::GRPC_USER_AGENT,
            )
            .body(())
            .map_err(io::Error::other)?;
        let auth = PendingHeader {
            buffer: token.header_buffer(&self.0.config.auth_header),
            name: http::HeaderName::from_bytes(self.0.config.auth_header.as_bytes())
                .map_err(io::Error::other)?,
            token,
        };
        let pending = match self.0.config.mode {
            Mode::Direct => Some(auth),
            Mode::Cdn => {
                context.finish_header(auth, auth::unix_now_secs(), req.headers_mut());
                None
            }
        };
        Ok((req, context, pending))
    }

    async fn select_h2(&self, exit: Exit) -> PoolPick<H2Conn> {
        let mut pools = self.0.h2_pool.lock().await;
        let list = pools.entry(exit).or_default();
        // Connections hitting soft age or byte limits enter irreversible Draining and leave the dispatch pool (existing streams remain guarded by ActiveGuard).
        list.retain(|c| {
            let expired =
                c.created.elapsed() >= c.max_age || c.bytes.load(Ordering::Relaxed) >= c.max_bytes;
            if expired {
                c.health.mark_draining();
            }
            !c.driver.is_finished() && !expired && !c.health.is_draining()
        });
        if let Some(best) = list
            .iter()
            .filter(|c| c.health.is_dispatchable())
            .min_by_key(|c| {
                let active = c.active.load(Ordering::Relaxed);
                (
                    active >= c.sender.current_max_send_streams(),
                    c.health
                        .dispatch_rank(c.bulk_streams.load(Ordering::Relaxed), active),
                )
            })
            .cloned()
        {
            // Write backlog, bulk-stream isolation, and exhausted stream quota still require immediate expansion; only soft thresholds expand in the background.
            let active = best.active.load(Ordering::Relaxed);
            let peer_limit = best.sender.current_max_send_streams();
            if (best.bulk_streams.load(Ordering::Relaxed) > 0 || best.health.is_write_congested())
                && list.len() < H2_MAX_CONNS
            {
                return PoolPick::Expand(None);
            }
            if list.len() >= H2_MAX_CONNS
                || active < self.0.config.h2.soft_stream_limit.min(peer_limit)
            {
                return PoolPick::Reuse(best);
            }
            if active < BURST_STREAMS_PER_CONN.min(peer_limit) {
                return PoolPick::Expand(Some(best));
            }
        }
        PoolPick::Expand(None)
    }

    fn server_name(&self) -> &str {
        tls::normalize_server_name(
            self.0
                .config
                .server_name
                .as_deref()
                .unwrap_or(&self.0.config.server.host),
        )
    }

    async fn connect_tls(
        &self,
        connector: &transport::TlsClient,
        carrier: dns::https::HttpsTransport,
        require_alpn: Option<&[u8]>,
        exit: Exit,
    ) -> io::Result<transport::TlsConnection> {
        connector
            .dial_tcp(
                transport::TcpTlsRequest {
                    target: &self.0.config.server,
                    server_name: self.server_name(),
                    verify_name: self.0.config.verify_name.as_deref(),
                    exporter: Some(crypto::EXPORTER_LABEL),
                    https_transport: carrier,
                    require_alpn,
                },
                self.0.dialer.as_deref(),
                exit,
            )
            .await
            .map_err(outbound_to_io)
    }

    async fn acquire_h2(&self, exit: Exit) -> io::Result<Arc<H2Conn>> {
        match self.select_h2(exit).await {
            PoolPick::Reuse(conn) => return Ok(conn),
            PoolPick::Expand(Some(conn)) => {
                self.expand_h2_in_background(exit);
                return Ok(conn);
            }
            PoolPick::Expand(None) => {}
        }
        let wait = outbound::timing::current().map(|t| t.span("cable-h2-connect-gate"));
        let _gate = self.0.h2_connecting.lock().await;
        if let Some(wait) = wait {
            wait.complete();
        }
        match self.select_h2(exit).await {
            PoolPick::Reuse(conn) | PoolPick::Expand(Some(conn)) => return Ok(conn),
            PoolPick::Expand(None) => {}
        }
        self.connect_h2(exit).await
    }

    fn expand_h2_in_background(&self, exit: Exit) {
        let Ok(gate) = self.0.h2_connecting.clone().try_lock_owned() else {
            return;
        };
        let client = self.clone();
        tokio::spawn(async move {
            let _gate = gate;
            // Recheck after scheduling: short-lived requests may already be gone.
            if matches!(client.select_h2(exit).await, PoolPick::Expand(Some(_))) {
                let _ = tokio::time::timeout(crate::TIMEOUT, client.connect_h2(exit)).await;
            }
        });
    }

    async fn connect_h2(&self, exit: Exit) -> io::Result<Arc<H2Conn>> {
        let bulk_profile = self
            .0
            .h2_pool
            .lock()
            .await
            .get(&exit)
            .is_some_and(|list| !list.is_empty());
        let send_buffer = if bulk_profile {
            self.0.config.h2.bulk_send_buffer_kib
        } else {
            self.0.config.h2.interactive_send_buffer_kib
        } * 1024;
        let secured = self
            .connect_tls(
                &self.0.tls,
                dns::https::HttpsTransport::Tcp,
                Some(b"h2"),
                exit,
            )
            .await?;
        let exporter = secured.binding.expect("requested TLS exporter");
        let ctx_hash = self.context_hash(&exporter, false)?;
        let (sender, mut connection) = h2::client::Builder::new()
            .initial_window_size(crate::H2_STREAM_WINDOW)
            .initial_connection_window_size(crate::H2_CONNECTION_WINDOW)
            // Cap per-stream h2 send buffering at 64 KiB so, paired with TCP_NOTSENT_LOWAT, large uploads apply prompt backpressure
            // on narrow links and SSH/interactive streams on the same TCP connection can interleave at 16 KiB frame boundaries.
            .max_send_buffer_size(send_buffer)
            .max_frame_size(self.0.config.h2.max_frame_size_kib * 1024)
            .handshake::<_, Bytes>(secured.stream)
            .await
            .map_err(io::Error::other)?;
        let ping_pong = connection.ping_pong();
        let active = Arc::new(AtomicUsize::new(0));
        let write_blocked = Arc::new(AtomicUsize::new(0));
        let active_notify = Arc::new(tokio::sync::Notify::new());
        let health = Arc::new(crate::probe::ConnHealth::new());
        let blocked_drv = write_blocked.clone();
        let notify_drv = active_notify.clone();
        let health_drv = health.clone();
        let driver = tokio::spawn(async move {
            tokio::pin!(connection);
            let mut ping_pong = ping_pong;
            let mut pending_pong = false;
            // Emit at most one PING per write-stall episode; reset the timer only after application writes resume (§7.3).
            let mut probed_this_stall = false;
            let mut ping_epoch = 0u64;
            let timer = tokio::time::sleep(H2_STALL_THRESHOLD);
            tokio::pin!(timer);
            loop {
                let is_blocked = blocked_drv.load(Ordering::Acquire) > 0;
                if !is_blocked {
                    probed_this_stall = false;
                }
                let arm_timer = pending_pong || (is_blocked && !probed_this_stall);
                tokio::select! {
                    _ = &mut connection => break,
                    _ = notify_drv.notified(), if !arm_timer => {
                        timer.as_mut().reset(tokio::time::Instant::now() + H2_STALL_THRESHOLD);
                    }
                    pong = async {
                        match ping_pong.as_mut() {
                            Some(pp) if pending_pong => {
                                poll_fn(|cx| pp.poll_pong(cx)).await
                            }
                            _ => std::future::pending().await,
                        }
                    } => {
                        pending_pong = false;
                        if pong.is_err() {
                            health_drv.mark_path_unreachable();
                            break;
                        }
                        // Matching PING ACK confirms peer reachability; if writes remain blocked, write_stalled is still cleared only by write progress (§7.3).
                        health_drv.mark_path_confirmed(ping_epoch);
                    }
                    _ = &mut timer, if arm_timer => {
                        if pending_pong {
                            health_drv.mark_path_unreachable();
                            pending_pong = false;
                        } else if let Some(pp) = ping_pong.as_mut() {
                            health_drv.mark_write_stalled(true);
                            ping_epoch = health_drv.path_epoch();
                            if pp.send_ping(h2::Ping::opaque()).is_ok() {
                                pending_pong = true;
                                probed_this_stall = true;
                                timer.as_mut().reset(tokio::time::Instant::now() + H2_PING_TIMEOUT);
                            } else {
                                health_drv.mark_path_unreachable();
                                break;
                            }
                        }
                    }
                }
            }
        });
        let conn = Arc::new(H2Conn {
            sender,
            next_stream_id: StdMutex::new(1),
            exporter,
            ctx_hash,
            active,
            write_blocked,
            active_notify,
            bytes: Arc::new(AtomicU64::new(0)),
            max_bytes: jittered_max_bytes(),
            bulk_streams: Arc::new(AtomicUsize::new(0)),
            requests: AtomicUsize::new(0),
            health,
            created: Instant::now(),
            max_age: jittered_max_age(),
            driver,
        });
        let mut pools = self.0.h2_pool.lock().await;
        let list = pools.entry(exit).or_default();
        if list.len() >= H2_MAX_CONNS {
            let evicted = list.remove(0);
            evicted.health.mark_draining();
        }
        list.push(conn.clone());
        Ok(conn)
    }

    async fn select_h3(&self, exit: Exit) -> PoolPick<H3Conn> {
        let mut pools = self.0.h3_pool.lock().await;
        let list = pools.entry(exit).or_default();
        list.retain(|c| {
            let expired =
                c.created.elapsed() >= c.max_age || c.bytes.load(Ordering::Relaxed) >= c.max_bytes;
            if expired {
                c.health.mark_draining();
                c.probe_state.lock().unwrap().mark_draining();
            }
            !c.driver.is_finished()
                && c.connection.close_reason().is_none()
                && !expired
                && !c.health.is_draining()
        });
        if let Some(best) = list
            .iter()
            .filter(|c| c.health.is_dispatchable())
            .min_by_key(|c| c.health.dispatch_rank(0, c.active.load(Ordering::Relaxed)))
            .cloned()
        {
            if best.health.is_write_congested() && list.len() < H3_MAX_CONNS {
                return PoolPick::Expand(None);
            }
            if best.active.load(Ordering::Relaxed) < H3_MAX_STREAMS_PER_CONN
                || list.len() >= H3_MAX_CONNS
            {
                return PoolPick::Reuse(best);
            }
            if best.active.load(Ordering::Relaxed) < BURST_STREAMS_PER_CONN {
                return PoolPick::Expand(Some(best));
            }
        }
        PoolPick::Expand(None)
    }

    async fn acquire_h3(&self, exit: Exit) -> io::Result<Option<Arc<H3Conn>>> {
        match self.select_h3(exit).await {
            PoolPick::Reuse(conn) => return Ok(Some(conn)),
            PoolPick::Expand(Some(conn)) => {
                self.expand_h3_in_background(exit);
                return Ok(Some(conn));
            }
            PoolPick::Expand(None) => {}
        }
        let wait = outbound::timing::current().map(|t| t.span("cable-h3-connect-gate"));
        let _gate = self.0.h3_connecting.lock().await;
        if let Some(wait) = wait {
            wait.complete();
        }
        match self.select_h3(exit).await {
            PoolPick::Reuse(conn) | PoolPick::Expand(Some(conn)) => return Ok(Some(conn)),
            PoolPick::Expand(None) => {}
        }
        // Single-flight guard: if a concurrent request in `auto` mode just failed to connect and entered cooldown, do not retry H3 immediately (§4.4).
        if self.0.config.carrier == crate::Carrier::Auto
            && !self
                .0
                .h3_routes
                .lock()
                .unwrap()
                .get(&exit)
                .is_some_and(|r| r.can_try_h3(Instant::now()))
        {
            return Ok(None);
        }

        let result = self.connect_h3(exit).await;
        if self.0.config.carrier == crate::Carrier::Auto
            && let Err(err) = &result
            && is_h3_transport_failure(err)
        {
            self.0
                .h3_routes
                .lock()
                .unwrap()
                .entry(exit)
                .or_default()
                .on_transport_failure(Instant::now());
        }
        result.map(Some)
    }

    fn expand_h3_in_background(&self, exit: Exit) {
        let Ok(gate) = self.0.h3_connecting.clone().try_lock_owned() else {
            return;
        };
        let client = self.clone();
        tokio::spawn(async move {
            let _gate = gate;
            // An optional expansion failure must not cool down a working H3 path.
            if matches!(client.select_h3(exit).await, PoolPick::Expand(Some(_))) {
                let _ = tokio::time::timeout(crate::TIMEOUT, client.connect_h3(exit)).await;
            }
        });
    }

    async fn connect_h3(&self, exit: Exit) -> io::Result<Arc<H3Conn>> {
        let connect_budget = if self.0.config.carrier == crate::Carrier::Auto {
            H3_CONNECT_BUDGET
        } else {
            crate::TIMEOUT
        };

        let (address, endpoint, connection) = self
            .0
            .quic
            .connect(
                &self.0.config.server,
                self.server_name(),
                self.0.dialer.as_deref(),
                connect_budget,
                exit,
            )
            .await?;
        let mut exporter = [0u8; crypto::EXPORTER_LEN];
        connection
            .export_keying_material(&mut exporter, crypto::EXPORTER_LABEL, b"")
            .map_err(|_| io::Error::other("failed to export QUIC TLS exporter keying material"))?;

        let ctx_hash = self.context_hash(&exporter, false)?;
        let datagrams = self.0.config.mode == Mode::Direct
            && self.0.config.h3_datagram
            && connection.max_datagram_size().is_some();
        let (mut driver_conn, send_request) = h3::client::builder()
            .enable_datagram(datagrams)
            .build(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(io::Error::other)?;

        // H3 transport connect succeeded; clear cooldown state for this access network.
        self.0
            .h3_routes
            .lock()
            .unwrap()
            .entry(exit)
            .or_default()
            .on_success();

        let active = Arc::new(AtomicUsize::new(0));
        let active_notify = Arc::new(tokio::sync::Notify::new());
        let health = Arc::new(crate::probe::ConnHealth::new());
        let initial_largest_acked = connection.largest_acked_data_packet();
        let probe_state = Arc::new(StdMutex::new(crate::probe::H3ProbeState::new(
            Instant::now(),
            initial_largest_acked,
            crate::probe::H3ProbeConfig::default(),
        )));

        let active_ka = active.clone();
        let notify_ka = active_notify.clone();
        let health_ka = health.clone();
        let probe_ka = probe_state.clone();
        let conn_ka = connection.clone();
        let endpoint_ka = endpoint.clone();
        let rebind_target = self.0.dialer.is_none().then_some((address, exit));
        let mut migrated_for_fault = false;
        let peer_goaway = Arc::new(AtomicU64::new(u64::MAX));
        let goaway_ka = peer_goaway.clone();
        let health_ga = health.clone();
        let probe_ga = probe_state.clone();
        let driver = tokio::spawn(async move {
            let close_fut = poll_fn(move |cx| {
                let res = driver_conn.poll_close(cx);
                if let Some(id) = driver_conn.peer_goaway_id()
                    && goaway_ka.swap(id, Ordering::AcqRel) != id
                {
                    health_ga.mark_draining();
                    probe_ga.lock().unwrap().mark_draining();
                }
                res
            });
            tokio::pin!(close_fut);
            let timer = tokio::time::sleep(Duration::from_secs(1));
            tokio::pin!(timer);
            loop {
                let now = Instant::now();
                let active_n = active_ka.load(Ordering::Acquire);
                let largest_acked = conn_ka.largest_acked_data_packet();
                let idle = conn_ka.negotiated_idle_timeout();
                let rtt = conn_ka.rtt();
                let (action, wakeup, observed_epoch) = {
                    let mut st = probe_ka.lock().unwrap();
                    // Use the highest acknowledged 1-RTT packet number (largest_acked_data_packet) as uplink confirmation evidence:
                    // duplicate ACKs, out-of-order older ACKs, and delayed ACKs from old paths do not refresh feedback (§7.3).
                    let action = st.poll(now, active_n, largest_acked, idle, rtt, rand_u16());
                    let wakeup = st.next_wakeup(now, active_n, idle, rtt);
                    (action, wakeup, st.path_epoch())
                };
                match action {
                    crate::probe::H3ProbeAction::SendPing => {
                        conn_ka.ping();
                    }
                    crate::probe::H3ProbeAction::MarkDegraded => {
                        health_ka.mark_path_unreachable();
                        // Rebind the source port at most once per blackhole fault while active streams exist to avoid repeated migration (§4.4).
                        if active_n > 0 && !migrated_for_fault {
                            if let Some((addr, ex)) = rebind_target {
                                migrated_for_fault = true;
                                if let Ok(sock) = outbound::quic::direct_udp_socket(addr, ex)
                                    && endpoint_ka.rebind_abstract(sock).is_ok()
                                {
                                    let next_pn = conn_ka.next_data_packet_number();
                                    health_ka.advance_path_epoch();
                                    probe_ka.lock().unwrap().on_path_changed(now, next_pn);
                                    conn_ka.ping();
                                }
                            }
                        }
                    }
                    crate::probe::H3ProbeAction::Recovered => {
                        if health_ka.mark_path_confirmed(observed_epoch) {
                            migrated_for_fault = false;
                        }
                    }
                    crate::probe::H3ProbeAction::None => {}
                }
                if let Some(next_at) = wakeup {
                    // While active, check at least every 1s for new ACK feedback and RTT/idle changes to postpone or tighten probes promptly;
                    // when idle (active == 0), park on active_notify with zero timer wakeups.
                    let cap = now + Duration::from_secs(1);
                    let wake = next_at.min(cap);
                    timer.as_mut().reset(tokio::time::Instant::from_std(wake));
                    tokio::select! {
                        _ = &mut close_fut => break,
                        _ = notify_ka.notified() => {}
                        _ = &mut timer => {}
                    }
                } else {
                    tokio::select! {
                        _ = &mut close_fut => break,
                        _ = notify_ka.notified() => {}
                    }
                }
            }
        });

        let dgram_routes: ClientDgramRoutes = Arc::new(StdMutex::new(HashMap::new()));
        let dgram_reader = connection.max_datagram_size().map(|_| {
            let conn_dg = connection.clone();
            let routes_dg = dgram_routes.clone();
            tokio::spawn(async move {
                while let Ok(raw) = conn_dg.read_datagram().await {
                    let Ok((qsid, payload)) = crate::proto::decode_h3_datagram(raw) else {
                        conn_dg.close(
                            quinn::VarInt::from_u32(crate::proto::H3_DATAGRAM_ERROR),
                            b"invalid HTTP/3 Datagram",
                        );
                        break;
                    };
                    if let Some(route) = routes_dg
                        .lock()
                        .unwrap()
                        .get_mut(&qsid)
                        .and_then(|route| route.resolve(&conn_dg, qsid))
                    {
                        route.receive(payload);
                    }
                }
            })
        });

        let conn = Arc::new(H3Conn {
            sender: send_request,
            exporter,
            ctx_hash,
            endpoint,
            remote_addr: address,
            connection,
            dgram_routes,
            dgram_reader,
            probe_state,
            health,
            active,
            active_notify,
            bytes: Arc::new(AtomicU64::new(0)),
            max_bytes: jittered_max_bytes(),
            requests: AtomicUsize::new(0),
            peer_goaway,
            created: Instant::now(),
            max_age: jittered_max_age(),
            driver,
        });
        let mut pools = self.0.h3_pool.lock().await;
        let list = pools.entry(exit).or_default();
        if list.len() >= H3_MAX_CONNS {
            let evicted = list.remove(0);
            evicted.health.mark_draining();
            evicted.probe_state.lock().unwrap().mark_draining();
        }
        list.push(conn.clone());
        Ok(conn)
    }

    /// Explicit pipelined connect (returns immediately after sending `OPEN`, allowing initial data within the pre-open budget before `OPEN_OK` arrives).
    pub async fn connect_tcp_pipelined(
        &self,
        target: &Target,
        exit: Exit,
    ) -> io::Result<BoxStream> {
        let opened = self.open_stream(target, FlowMode::Tcp, exit, None).await?;
        Ok(Box::new(opened.io) as BoxStream)
    }

    async fn open_and_finish(
        &self,
        target: &Target,
        mode: FlowMode,
        exit: Exit,
        initial: Option<Bytes>,
        policy: Policy,
    ) -> Result<(CableIo, outbound::ConnectionInfo), Error> {
        if policy == Policy::PipelinedPending {
            let opened = self
                .open_stream(target, mode, exit, initial)
                .await
                .map_err(Error::Connect)?;
            return opened.finish(policy).await;
        }
        let max_retries = 1usize;
        for attempt in 0..=max_retries {
            let payload = if attempt < max_retries {
                initial.clone()
            } else {
                initial.clone()
            };
            let opened = self
                .open_stream(target, mode, exit, payload)
                .await
                .map_err(Error::Connect)?;
            match opened.finish(policy).await {
                Ok(done) => return Ok(done),
                Err(Error::Connect(err)) => {
                    let kind = cage_proto::retry::is_unprocessed_transport(&err)
                        .then_some(cage_proto::retry::RetryKind::UnprocessedTransport);
                    if cage_proto::retry::can_replay(kind, true, attempt, max_retries) {
                        continue;
                    }
                    return Err(Error::Connect(err));
                }
                Err(other) => return Err(other),
            }
        }
        unreachable!()
    }

    async fn fixed_udp(
        &self,
        target: &Target,
        exit: Exit,
        initial: Option<Bytes>,
        policy: Policy,
    ) -> Result<outbound::Connected<Box<dyn Datagrams>>, Error> {
        let consumed = initial.is_some();
        let (io, info) = self
            .open_and_finish(target, FlowMode::UdpFixed, exit, initial, policy)
            .await?;
        Ok(outbound::Connected {
            io: Box::new(FixedUdp {
                target: target.clone(),
                sender: Mutex::new(Some(io.tx.clone())),
                io: Mutex::new(io),
            }),
            info: info.with_initial_upload_consumed(consumed),
        })
    }

    async fn open_stream(
        &self,
        target: &Target,
        flow_mode: FlowMode,
        exit: Exit,
        initial_data: Option<Bytes>,
    ) -> io::Result<OpenedStream> {
        outbound::submission::advance(outbound::submission::State::NotSubmitted);
        if self.is_draining() {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "Cable node draining",
            ));
        }
        let carrier = self.effective_carrier(exit);
        tracing::debug!(configured = ?self.0.config.carrier, selected = ?carrier, "Cable stream carrier");
        match carrier {
            crate::Carrier::H3 => match self
                .open_h3(target, flow_mode, exit, initial_data.clone())
                .await
            {
                Ok(opened) => Ok(opened),
                Err(OpenErr::CoolingDown) => {
                    self.open_h2(target, flow_mode, exit, initial_data).await
                }
                Err(OpenErr::Connect(err))
                    if self.0.config.carrier == crate::Carrier::Auto
                        && is_h3_transport_failure(&err) =>
                {
                    self.open_h2(target, flow_mode, exit, initial_data).await
                }
                Err(OpenErr::Connect(err) | OpenErr::Request(err)) => Err(err),
            },
            crate::Carrier::Ws => self.open_ws(target, flow_mode, exit, initial_data).await,
            crate::Carrier::H2 | crate::Carrier::Auto => {
                if self.0.tls.uses_ech_dns()
                    && self.0.config.carrier == crate::Carrier::Auto
                    && self.0.config.mode == Mode::Direct
                {
                    let error = match self
                        .open_h2(target, flow_mode, exit, initial_data.clone())
                        .await
                    {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => error,
                        result => return result,
                    };
                    // An HTTPS record can advertise QUIC alone. No request was
                    // submitted when discovery found no matching TCP binding.
                    self.0
                        .h3_routes
                        .lock()
                        .unwrap()
                        .entry(exit)
                        .or_default()
                        .on_alt_svc();
                    return match self.open_h3(target, flow_mode, exit, initial_data).await {
                        Ok(opened) => Ok(opened),
                        Err(OpenErr::CoolingDown) => Err(error),
                        Err(OpenErr::Connect(error) | OpenErr::Request(error)) => Err(error),
                    };
                }
                self.open_h2(target, flow_mode, exit, initial_data).await
            }
        }
    }

    async fn open_ws(
        &self,
        target: &Target,
        flow_mode: FlowMode,
        exit: Exit,
        initial_data: Option<Bytes>,
    ) -> io::Result<OpenedStream> {
        let trace = outbound::timing::current();
        if let Some(t) = trace.as_ref() {
            t.link_start("ws");
            t.expect_remote();
        }
        let secured = self
            .connect_tls(
                &self.0.tls_http1,
                dns::https::HttpsTransport::Http1,
                None,
                exit,
            )
            .await
            .inspect_err(|err| {
                if let Some(t) = trace.as_ref() {
                    t.link_lost(err);
                }
            })?;

        let authority = self
            .0
            .config
            .server_name
            .as_deref()
            .unwrap_or(&self.0.config.server.host);
        let exporter = secured.binding.expect("requested TLS exporter");
        let (mut req, mut context, pending) = self.build_request(
            authority,
            &exporter,
            self.context_hash(&exporter, true)?,
            true,
        )?;
        let protection = match self.0.config.mode {
            Mode::Direct => {
                let token = context.finish_header(
                    pending.ok_or(io::ErrorKind::InvalidData)?,
                    1,
                    req.headers_mut(),
                );
                crate::ws::Protection::direct_with_header(
                    &self.0.config.proof_header,
                    crypto::server_proof(
                        &self.0.user_key,
                        &context.ctx_hash,
                        &token,
                        http::StatusCode::SWITCHING_PROTOCOLS,
                    ),
                )
            }
            Mode::Cdn => crate::ws::Protection::Cdn {
                sealer: context.request_sealer(&self.0.user_key),
                opener: context.cdn_response_opener(&self.0.user_key),
            },
        };
        let bearer = req
            .headers()
            .get(&self.0.config.auth_header)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing auth header"))?
            .to_owned();

        let (mut ws_sender, mut ws_receiver) =
            outbound::timing::measure("cable-ws-upgrade", async {
                tokio::time::timeout(
                    crate::TIMEOUT,
                    crate::ws::client_handshake_with_fingerprint(
                        secured.stream,
                        authority,
                        &self.0.config.path,
                        &self.0.config.auth_header,
                        &bearer,
                        self.0.config.client_fingerprint.as_deref(),
                        protection,
                    ),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WSS upgrade handshake timed out"))?
            })
            .await?;

        let state = Arc::new(SharedStreamState::new(StreamState::new(Role::Client)));
        let multi_udp = flow_mode.is_multi_udp();
        let mut shaping = crate::ShapingState::new(self.0.config.shaping);
        let opening =
            OpeningRecords::new(target, flow_mode, initial_data, 0, &mut shaping, &state)?;
        let initial_bytes = opening.payload_bytes;
        let initial_msgs = usize::from(opening.payload.is_some());
        outbound::submission::advance(outbound::submission::State::PossiblySubmitted);
        outbound::timing::measure("cable-open-submit", ws_sender.send_open(&opening)).await?;
        let (tx_out, mut rx_out) = flow_mode.write_channel::<OutboundCmd>();
        let (tx_in, rx_in) = flow_mode.read_channel::<io::Result<InboundMsg>>();
        let (open_tx, open_rx) = oneshot::channel::<io::Result<()>>();
        let (rpc_done_tx, rpc_done_rx) = oneshot::channel::<io::Result<()>>();
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let rpc_err: Arc<StdMutex<Option<io::Error>>> = Arc::new(StdMutex::new(None));

        let traffic = Arc::new(StreamTrafficGuard::new(Arc::new(AtomicU64::new(0)), None));
        let gate = Arc::new(UploadGate::default());
        let gate_w = gate.clone();
        let state_w = state.clone();
        let udp_stats_w = self.0.udp_stats.clone();
        let upload = async move {
            let mut pending_cmd: Option<OutboundCmd> = None;
            loop {
                let cmd = tokio::select! {
                    biased;
                    _ = state_w.wait_for_upload_close(), if flow_mode.is_udp() => {
                        if gate_w.rejected() {
                            return Ok(());
                        }
                        OutboundCmd::Fin
                    }
                    cmd = next_command(&mut pending_cmd, &mut rx_out) => cmd.unwrap_or(OutboundCmd::Abort),
                };
                match cmd {
                    OutboundCmd::PreparedData(data) => {
                        let padding = shaping.upload_padding(data.len(), &state_w, false);
                        state_w.apply_outbound_data()?;
                        ws_sender.send_prepared_data(data, padding).await?;
                    }
                    OutboundCmd::Data(data) => {
                        let padding = shaping.upload_padding(data.len(), &state_w, false);
                        let mut batch = vec![Event::Data(data)];
                        if let Some(pad) = padding {
                            batch.push(Event::Padding(pad));
                        }
                        state_w.apply_outbound_batch(&batch)?;
                        ws_sender.send_batch(&batch).await?;
                    }
                    OutboundCmd::Datagram(data, enqueued_at) => {
                        let sojourn = enqueued_at.elapsed();
                        udp_stats_w.record_uplink(sojourn, sojourn > UDP_MAX_SOJOURN);
                        if sojourn > UDP_MAX_SOJOURN {
                            continue;
                        }
                        let (batch, _) = coalesce_outbound_datagrams(
                            data,
                            multi_udp,
                            gate_w.udp_path(),
                            &mut rx_out,
                            &mut pending_cmd,
                            &udp_stats_w,
                        );
                        state_w.apply_outbound_batch(&batch)?;
                        ws_sender.send_batch(&batch).await?;
                    }
                    OutboundCmd::Fin => {
                        state_w.apply_outbound_batch(&[Event::Fin])?;
                        // The receiver echoes the server's Close after the reverse FIN.
                        return ws_sender.send_batch(&[Event::Fin]).await;
                    }
                    OutboundCmd::Abort => {
                        let batch = [Event::Abort {
                            code: crate::proto::StatusCode::Cancelled,
                        }];
                        if state_w.apply_outbound_batch(&batch).is_ok() {
                            ws_sender.send_batch(&batch).await?;
                        }
                        return ws_sender.finish_close().await;
                    }
                }
            }
        };

        let core = self.0.clone();
        let gate_r = gate.clone();
        let rpc_err_r = rpc_err.clone();
        tokio::spawn(async move {
            let mut open_tx = Some(open_tx);
            let result: io::Result<()> = {
                let receive = async {
                    tokio::select! {
                        _ = &mut cancel_rx => Ok(()),
                        res = drive_client_recv(
                            &state,
                            &tx_in,
                            &gate_r,
                            &mut open_tx,
                            &traffic,
                            trace.as_ref(),
                            &core.feedback,
                            None,
                            &mut ws_receiver,
                        ) => res.map(|_| ()),
                    }
                };
                tokio::pin!(receive);
                // Keep reading after FIN. A failed write must also wake a
                // caller blocked on OPEN or on the peer's final Close.
                tokio::select! {
                    biased;
                    result = upload => match result {
                        Ok(()) => receive.await,
                        Err(error) => Err(error),
                    },
                    result = &mut receive => result,
                }
            };
            if !gate_r.rejected() && (result.is_err() || open_tx.is_some()) {
                gate_r.publish(UploadGate::STOPPED);
            }
            match result {
                Ok(()) => {
                    if let Some(tx) = open_tx.take() {
                        let _ = tx.send(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                    }
                    let _ = rpc_done_tx.send(Ok(()));
                }
                Err(err) => {
                    if let Some(t) = trace.as_ref()
                        && !err
                            .get_ref()
                            .is_some_and(|e| e.is::<cage_proto::status::PeerFailure>())
                    {
                        t.link_lost(&err);
                    }
                    if let Some(tx) = open_tx.take() {
                        let _ = tx.send(Err(cage_proto::status::PeerFailure::copy_error(&err)));
                    }
                    let _ = rpc_done_tx.send(Err(cage_proto::status::PeerFailure::copy_error(&err)));
                    *rpc_err_r.lock().unwrap() =
                        Some(cage_proto::status::PeerFailure::copy_error(&err));
                    let _ = tx_in.send(Err(err)).await;
                }
            }
        });

        Ok(OpenedStream {
            io: CableIo {
                tx: tx_out,
                rx: rx_in,
                direct_reader: None,
                read_chunk: ReadData::default(),
                eof: false,
                shutdown_sent: false,
                reserve_fut: None,
                gate,
                pre_open_bytes: initial_bytes,
                pre_open_msgs: initial_msgs,
                rpc_err,
                rpc_done_rx: Some(rpc_done_rx),
                _cancel_tx: Some(cancel_tx),
                raw_abort: None,
                force_abort: None,
                record_size: self.0.config.record_size_kib as usize * 1024,
                raw_tcp: false,
            },
            open_rx,
        })
    }

    async fn open_h2(
        &self,
        target: &Target,
        flow_mode: FlowMode,
        exit: Exit,
        initial_data: Option<Bytes>,
    ) -> io::Result<OpenedStream> {
        let trace = outbound::timing::current();
        if let Some(t) = trace.as_ref() {
            t.link_start("h2");
            t.expect_remote();
        }
        let authority = self
            .0
            .config
            .server_name
            .as_deref()
            .unwrap_or(&self.0.config.server.host);
        let (conn, active_guard, resp_fut, send_stream, context, token) = 'for_pooled_h2: {
            for attempt in 0..2 {
                let conn =
                    outbound::timing::measure("cable-h2-pool-acquire", self.acquire_h2(exit))
                        .await
                        .inspect_err(|err| {
                            if let Some(t) = trace.as_ref() {
                                t.link_lost(err);
                            }
                        })?;
                let reused = conn.requests.load(Ordering::Relaxed) > 0;
                let active_guard = Arc::new(ActiveGuard::new(conn.clone(), conn.active.clone()));
                let mut sender = conn.sender.clone();
                let ready = outbound::timing::measure("cable-h2-stream-ready", async {
                    match tokio::time::timeout(
                        STREAM_OPEN_TIMEOUT,
                        poll_fn(|cx| sender.poll_ready(cx)),
                    )
                    .await
                    {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(err)) => {
                            conn.health.mark_path_unreachable();
                            Err((true, io::Error::other(err)))
                        }
                        Err(_) => {
                            // Stream quota timeout affects only this dispatch and does not condemn the whole connection path (§6.3, §7.3).
                            Err((
                                false,
                                io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "timed out waiting for stream quota on reused H2 connection",
                                ),
                            ))
                        }
                    }
                })
                .await;
                if let Err((dead_conn, err)) = ready {
                    if dead_conn && reused && attempt == 0 {
                        continue;
                    }
                    if let Some(t) = trace.as_ref() {
                        t.link_lost(&err);
                    }
                    return Err(err);
                }
                let (mut req, mut context, auth) =
                    self.build_request(authority, &conn.exporter, conn.ctx_hash, false)?;
                // This pool owns the HTTP/2 connection and is its only stream initiator.
                // Never hold the submission lock across poll_ready or any other await.
                let mut token = None;
                let (resp_fut, send_stream) = {
                    let slot = auth.map(|auth| {
                        let id = conn.next_stream_id.lock().unwrap();
                        token =
                            Some(context.finish_header(auth, u64::from(*id), req.headers_mut()));
                        id
                    });
                    let (resp_fut, mut send_stream) = match sender.send_request(req, false) {
                        Ok(pair) => pair,
                        Err(err) => {
                            drop(slot);
                            conn.health.mark_path_unreachable();
                            if reused && attempt == 0 {
                                continue;
                            }
                            let err = io::Error::other(err);
                            if let Some(t) = trace.as_ref() {
                                t.link_lost(&err);
                            }
                            return Err(err);
                        }
                    };
                    if let Some(mut next) = slot {
                        let actual = send_stream.stream_id().as_u32();
                        if actual != *next {
                            conn.health.mark_draining();
                            send_stream.send_reset(h2::Reason::CANCEL);
                            if reused && attempt == 0 {
                                drop(next);
                                continue;
                            }
                            return Err(io::Error::other("H2 stream ID out of sync"));
                        }
                        *next = actual + 2;
                        if *next > 0x7fff_ffff {
                            conn.health.mark_draining();
                        }
                    }
                    (resp_fut, send_stream)
                };
                break 'for_pooled_h2 (conn, active_guard, resp_fut, send_stream, context, token);
            }
            unreachable!()
        };
        let stream_id = send_stream.stream_id().as_u32();
        conn.requests.fetch_add(1, Ordering::Relaxed);
        let traffic = Arc::new(StreamTrafficGuard::new(
            conn.bytes.clone(),
            Some(conn.bulk_streams.clone()),
        ));
        conn.active_notify.notify_one();

        let sealer = Some(context.request_sealer(&self.0.user_key));
        let mut h2_sender = H2Sender::new(send_stream, sealer);
        let state = Arc::new(SharedStreamState::new(StreamState::for_http(
            Role::Client,
            self.0.config.mode,
            http::Version::HTTP_2,
        )));

        let multi_udp = flow_mode.is_multi_udp();
        let mut shaping = crate::ShapingState::new(self.0.config.shaping);
        let opening =
            OpeningRecords::new(target, flow_mode, initial_data, 0, &mut shaping, &state)?;
        let initial_bytes = opening.payload_bytes;
        let initial_msgs = usize::from(opening.payload.is_some());
        let raw_tcp = state.inspect(StreamState::uses_raw);
        {
            let _pending = PendingTxGuard::new(&conn.health, initial_bytes);
            let started = Instant::now();
            outbound::submission::advance(outbound::submission::State::PossiblySubmitted);
            outbound::timing::measure("cable-open-submit", h2_sender.send_open(&opening)).await?;
            conn.health.record_write_progress(started.elapsed());
        }
        traffic.record(initial_bytes);
        let core = self.0.clone();
        let (tx_out, mut rx_out) = flow_mode.write_channel::<OutboundCmd>();
        let (tx_in, rx_in) = flow_mode.read_channel::<io::Result<InboundMsg>>();
        let (open_tx, open_rx) = oneshot::channel::<io::Result<()>>();
        let (rpc_done_tx, rpc_done_rx) = oneshot::channel::<io::Result<()>>();
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let (raw_abort_tx, mut raw_abort_w) = crate::grpc::DatagramFault::channel();
        let (force_abort_tx, mut force_abort_w) = crate::grpc::DatagramFault::channel();
        let rpc_err: Arc<StdMutex<Option<io::Error>>> = Arc::new(StdMutex::new(None));

        let gate = Arc::new(UploadGate::default());
        let gate_w = gate.clone();
        let state_w = state.clone();
        let guard_w = active_guard.clone();
        let traffic_w = traffic.clone();
        let health_w = conn.health.clone();
        let udp_stats_w = self.0.udp_stats.clone();
        let wb_counter = conn.write_blocked.clone();
        let wb_notify = conn.active_notify.clone();
        tokio::spawn(async move {
            async fn run_h2_write(
                raw: bool,
                raw_abort: &mut crate::grpc::DatagramFault,
                force_abort: &mut crate::grpc::DatagramFault,
                fut: impl Future<Output = io::Result<()>>,
            ) -> Option<io::Result<()>> {
                tokio::select! {
                    biased;
                    _ = raw_abort.wait(), if raw => None,
                    _ = force_abort.wait() => None,
                    res = fut => Some(res),
                }
            }

            let _guard = guard_w;
            let mut pending_cmd: Option<OutboundCmd> = None;
            loop {
                let cmd = tokio::select! {
                    biased;
                    _ = raw_abort_w.wait(), if h2_sender.is_raw() => {
                        state_w.abort();
                        h2_sender.cancel();
                        break;
                    }
                    _ = force_abort_w.wait() => {
                        state_w.abort();
                        h2_sender.cancel();
                        break;
                    }
                    _ = state_w.wait_for_upload_close() => {
                        if gate_w.rejected() {
                            let _ = h2_sender.finish_request().await;
                            break;
                        }
                        OutboundCmd::Fin
                    }
                    cmd = next_command(&mut pending_cmd, &mut rx_out) => match cmd { Some(cmd) => cmd, None => break },
                };
                let first_raw =
                    if raw_tcp && h2_sender.protecting() && matches!(cmd, OutboundCmd::Data(_)) {
                        let Ok(ready) = state_w.begin_regular_upload() else {
                            break;
                        };
                        ready
                    } else {
                        false
                    };
                match cmd {
                    OutboundCmd::PreparedData(data) => {
                        let data_len = data.len();
                        let padding =
                            shaping.upload_padding(data_len, &state_w, h2_sender.protecting());
                        if state_w.apply_outbound_data().is_err() {
                            break;
                        }
                        let _pending = PendingTxGuard::new(&health_w, data_len);
                        let started = Instant::now();
                        match run_h2_write(
                            false,
                            &mut raw_abort_w,
                            &mut force_abort_w,
                            track_h2_write(
                                h2_sender.send_prepared_data(data, padding),
                                &wb_counter,
                                &wb_notify,
                            ),
                        )
                        .await
                        {
                            Some(Ok(())) => {}
                            Some(Err(_)) => break,
                            None => {
                                state_w.abort();
                                h2_sender.cancel();
                                break;
                            }
                        }
                        health_w.record_write_progress(started.elapsed());
                        traffic_w.record(data_len);
                    }
                    OutboundCmd::Data(data) if h2_sender.is_raw() || first_raw => {
                        if state_w.apply_outbound_raw_data().is_err() {
                            break;
                        }
                        let data_len = data.len();
                        let write = async {
                            if first_raw {
                                h2_sender.send_first_regular(true, &data).await
                            } else {
                                h2_sender.send_raw_data(data).await
                            }
                        };
                        let _pending = PendingTxGuard::new(&health_w, data_len);
                        let started = Instant::now();
                        match run_h2_write(
                            true,
                            &mut raw_abort_w,
                            &mut force_abort_w,
                            track_h2_write(write, &wb_counter, &wb_notify),
                        )
                        .await
                        {
                            Some(Ok(())) => {}
                            Some(Err(_)) => break,
                            None => {
                                state_w.abort();
                                h2_sender.cancel();
                                break;
                            }
                        }
                        health_w.record_write_progress(started.elapsed());
                        traffic_w.record(data_len);
                    }
                    OutboundCmd::Data(data) => {
                        let data_len = data.len();
                        let mut batch = vec![Event::Data(data)];
                        if let Some(pad) =
                            shaping.upload_padding(data_len, &state_w, h2_sender.protecting())
                        {
                            batch.push(Event::Padding(pad));
                        }
                        if state_w.apply_outbound_batch(&batch).is_err() {
                            break;
                        }
                        let _pending = PendingTxGuard::new(&health_w, data_len);
                        let started = Instant::now();
                        match run_h2_write(
                            false,
                            &mut raw_abort_w,
                            &mut force_abort_w,
                            track_h2_write(h2_sender.send_batch(&batch), &wb_counter, &wb_notify),
                        )
                        .await
                        {
                            Some(Ok(())) => {}
                            Some(Err(_)) => break,
                            None => {
                                state_w.abort();
                                h2_sender.cancel();
                                break;
                            }
                        }
                        health_w.record_write_progress(started.elapsed());
                        traffic_w.record(data_len);
                    }
                    OutboundCmd::Datagram(data, enqueued_at) => {
                        let sojourn = enqueued_at.elapsed();
                        if sojourn > UDP_MAX_SOJOURN {
                            udp_stats_w.record_uplink(sojourn, true);
                            continue;
                        }
                        udp_stats_w.record_uplink(sojourn, false);
                        let (batch, data_len) = coalesce_outbound_datagrams(
                            data,
                            multi_udp,
                            gate_w.udp_path(),
                            &mut rx_out,
                            &mut pending_cmd,
                            &udp_stats_w,
                        );
                        if state_w.apply_outbound_batch(&batch).is_err() {
                            break;
                        }
                        let write = async {
                            if h2_sender.protecting() && state_w.begin_regular_upload()? {
                                let frame = crate::grpc::encode_wire_batch(&batch, None)?;
                                h2_sender.send_first_regular(false, &frame).await
                            } else {
                                h2_sender.send_batch(&batch).await
                            }
                        };
                        let _pending = PendingTxGuard::new(&health_w, data_len);
                        let started = Instant::now();
                        match run_h2_write(
                            false,
                            &mut raw_abort_w,
                            &mut force_abort_w,
                            track_h2_write(write, &wb_counter, &wb_notify),
                        )
                        .await
                        {
                            Some(Ok(())) => {}
                            Some(Err(_)) => break,
                            None => {
                                state_w.abort();
                                h2_sender.cancel();
                                break;
                            }
                        }
                        health_w.record_write_progress(started.elapsed());
                        traffic_w.record(data_len);
                    }
                    OutboundCmd::Fin => {
                        let batch = vec![Event::Fin];
                        if state_w.apply_outbound_batch(&batch).is_ok()
                            && run_h2_write(
                                false,
                                &mut raw_abort_w,
                                &mut force_abort_w,
                                h2_sender.send_batch(&batch),
                            )
                            .await
                            .is_none()
                        {
                            state_w.abort();
                            h2_sender.cancel();
                            break;
                        }
                        let _ = h2_sender.finish_request().await;
                        break;
                    }
                    OutboundCmd::Abort => {
                        if h2_sender.is_raw() {
                            state_w.abort();
                            h2_sender.cancel();
                            break;
                        }
                        let batch = vec![Event::Abort {
                            code: crate::proto::StatusCode::Cancelled,
                        }];
                        let validated = state_w.apply_outbound_batch(&batch);
                        if validated.is_ok()
                            && run_h2_write(
                                false,
                                &mut raw_abort_w,
                                &mut force_abort_w,
                                h2_sender.send_batch(&batch),
                            )
                            .await
                            .is_none()
                        {
                            state_w.abort();
                            h2_sender.cancel();
                            break;
                        }
                        let _ = h2_sender.finish_request().await;
                        break;
                    }
                }
            }
        });

        let state_r = state.clone();
        let guard_r = active_guard;
        let gate_r = gate.clone();
        let rpc_err_r = rpc_err.clone();
        let health_r = conn.health.clone();
        let mode = self.0.config.mode;
        tokio::spawn(async move {
            let mut rpc_done = Some(rpc_done_tx);
            let mut open_tx = Some(open_tx);
            let result: io::Result<()> = tokio::select! {
                _ = gate_r.wait_for_cancellation(&mut cancel_rx) => Ok(()),
                res = async {
                    let response = tokio::time::timeout(RESPONSE_HEADERS_TIMEOUT, resp_fut)
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
                        .map_err(|err| classify_h2_response_error(err, mode, stream_id, &health_r))?;
                    if response.status() != http::StatusCode::OK {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("server rejected request: HTTP {}", response.status()),
                        ));
                    }
                    let opener = core.http_response_opener(
                        response.headers(),
                        token,
                        &context,
                        &state_r,
                        &gate_r,
                    )?;
                    let advertised_h3 = response
                        .headers()
                        .get(http::header::ALT_SVC)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.contains("h3="));
                    tracing::debug!(
                        alt_svc_present = response.headers().contains_key(http::header::ALT_SVC),
                        advertised_h3,
                        "Cable authenticated H2 response"
                    );
                    if advertised_h3 {
                        // Record that this access network supports H3, without ever cancelling an existing cooldown (§4.4).
                        core.h3_routes
                            .lock()
                            .unwrap()
                            .entry(exit)
                            .or_default()
                            .on_alt_svc();
                    }
                    let mut receiver = H2Receiver::new(response.into_body(), opener, true);
                    let end = drive_client_recv(
                        &state_r,
                        &tx_in,
                        &gate_r,
                        &mut open_tx,
                        &traffic,
                        trace.as_ref(),
                        &core.feedback,
                        None,
                        &mut receiver,
                    )
                    .await?;
                    if matches!(end, ReceiveEnd::Raw) {
                        let raw = ClientRawReader {
                            _datagram: None,
                            reader: DirectRawReader::new(receiver, state_r.clone()),
                            traffic: traffic.clone(),
                            trace: trace.clone(),
                            _active: guard_r.clone(),
                            rpc_done: rpc_done.take(),
                        };
                        let _ = tx_in.send(Ok(InboundMsg::Direct(Box::new(raw)))).await;
                    }
                    Ok(())
                } => res,
            };
            if !gate_r.rejected() && (result.is_err() || open_tx.is_some()) {
                gate_r.publish(UploadGate::STOPPED);
            }
            match result {
                Ok(()) => {
                    if let Some(tx) = open_tx.take() {
                        let _ = tx.send(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                    }
                    if let Some(tx) = rpc_done {
                        let _ = tx.send(Ok(()));
                    }
                }
                Err(err) => {
                    if let Some(t) = trace.as_ref()
                        && !err
                            .get_ref()
                            .is_some_and(|e| e.is::<cage_proto::status::PeerFailure>())
                    {
                        t.link_lost(&err);
                    }
                    if let Some(tx) = open_tx.take() {
                        let _ = tx.send(Err(cage_proto::status::PeerFailure::copy_error(&err)));
                    }
                    if let Some(tx) = rpc_done {
                        let _ = tx.send(Err(cage_proto::status::PeerFailure::copy_error(&err)));
                    }
                    *rpc_err_r.lock().unwrap() =
                        Some(cage_proto::status::PeerFailure::copy_error(&err));
                    let _ = tx_in.send(Err(err)).await;
                }
            }
        });

        Ok(OpenedStream {
            io: CableIo {
                tx: tx_out,
                rx: rx_in,
                direct_reader: None,
                read_chunk: ReadData::default(),
                eof: false,
                shutdown_sent: false,
                reserve_fut: None,
                gate,
                pre_open_bytes: initial_bytes,
                pre_open_msgs: initial_msgs,
                rpc_err,
                rpc_done_rx: Some(rpc_done_rx),
                _cancel_tx: Some(cancel_tx),
                raw_abort: raw_tcp.then_some(raw_abort_tx),
                force_abort: Some(force_abort_tx),
                record_size: self.0.config.record_size_kib as usize * 1024,
                raw_tcp,
            },
            open_rx,
        })
    }

    async fn open_h3(
        &self,
        target: &Target,
        flow_mode: FlowMode,
        exit: Exit,
        initial_data: Option<Bytes>,
    ) -> Result<OpenedStream, OpenErr> {
        let trace = outbound::timing::current();
        if let Some(t) = trace.as_ref() {
            t.link_start("h3");
            t.expect_remote();
        }
        let authority = self
            .0
            .config
            .server_name
            .as_deref()
            .unwrap_or(&self.0.config.server.host);
        let (conn, active_guard, req_stream, context, token) = 'for_pooled_h3: {
            for attempt in 0..2 {
                let conn =
                    outbound::timing::measure("cable-h3-pool-acquire", self.acquire_h3(exit))
                        .await
                        .map_err(|err| {
                            if let Some(t) = trace.as_ref() {
                                t.link_lost(&err);
                            }
                            OpenErr::Connect(err)
                        })?
                        .ok_or(OpenErr::CoolingDown)?;
                let reused = conn.requests.load(Ordering::Relaxed) > 0;
                let active_guard = Arc::new(ActiveGuard::new(conn.clone(), conn.active.clone()));
                let (req, mut context, auth) = self
                    .build_request(authority, &conn.exporter, conn.ctx_hash, false)
                    .map_err(OpenErr::Request)?;

                let mut token = None;
                let mut sender = conn.sender.clone();
                let opened = outbound::timing::measure("cable-h3-stream-ready", async {
                    let sending = sender.send_request_with_id(req, |id, headers| {
                        if let Some(auth) = auth {
                            token = Some(context.finish_header(auth, id, headers));
                        }
                    });
                    match tokio::time::timeout(STREAM_OPEN_TIMEOUT, sending).await {
                        Ok(Ok(stream)) => Ok(stream),
                        Ok(Err(e)) => {
                            if matches!(e, h3::error::StreamError::RemoteClosing) {
                                conn.health.mark_draining();
                                conn.probe_state.lock().unwrap().mark_draining();
                            } else {
                                conn.health.mark_path_unreachable();
                            }
                            Err((true, io::Error::other(e)))
                        }
                        Err(_) => {
                            // Stream quota timeout affects only this dispatch and does not condemn the whole H3 connection (§6.3, §7.3).
                            Err((
                                false,
                                io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "timed out waiting for stream quota on reused H3 connection",
                                ),
                            ))
                        }
                    }
                })
                .await;
                match opened {
                    Ok(req_stream) => {
                        break 'for_pooled_h3 (conn, active_guard, req_stream, context, token);
                    }
                    Err((dead_conn, err)) => {
                        if dead_conn && reused && attempt == 0 {
                            continue;
                        }
                        if let Some(t) = trace.as_ref() {
                            t.link_lost(&err);
                        }
                        return Err(OpenErr::Request(err));
                    }
                }
            }
            unreachable!()
        };
        let stream_id = req_stream.id().into_inner();
        conn.requests.fetch_add(1, Ordering::Relaxed);
        let traffic = Arc::new(StreamTrafficGuard::new(conn.bytes.clone(), None));
        conn.active_notify.notify_one();

        let qsid = req_stream.id().into_inner() / 4;
        let want_h3_dgram = flow_mode.is_udp()
            && self.0.config.mode == Mode::Direct
            && self.0.config.h3_datagram
            && req_stream.settings().enable_datagram()
            && conn.connection.max_datagram_size().is_some();
        let req_caps = if want_h3_dgram {
            crate::proto::CAP_H3_DATAGRAM
        } else {
            0
        };

        let (h3_send, mut h3_recv) = req_stream.split();
        let sealer = Some(context.request_sealer(&self.0.user_key));
        let mut h3_sender = H3ClientSender::new(h3_send, sealer);
        let state = Arc::new(SharedStreamState::new(StreamState::for_http(
            Role::Client,
            self.0.config.mode,
            http::Version::HTTP_3,
        )));

        let multi_udp = flow_mode.is_multi_udp();
        let mut shaping = crate::ShapingState::new(self.0.config.shaping);
        let opening = OpeningRecords::new(
            target,
            flow_mode,
            initial_data,
            req_caps,
            &mut shaping,
            &state,
        )
        .map_err(OpenErr::Request)?;
        let initial_bytes = opening.payload_bytes;
        let initial_msgs = usize::from(opening.payload.is_some());
        let raw_tcp = state.inspect(StreamState::uses_raw);
        let (tx_in, rx_in) = flow_mode.read_channel::<io::Result<InboundMsg>>();
        let mut fault_r = crate::grpc::DatagramFault::default();
        if want_h3_dgram {
            let (fault, rx) = crate::grpc::DatagramFault::channel();
            fault_r = rx;
            conn.dgram_routes.lock().unwrap().insert(
                qsid,
                DatagramRoute::Active(ClientDgramRoute {
                    fault,
                    tx: tx_in.clone(),
                    negotiated: false,
                    multi: multi_udp,
                    early_reply: None,
                }),
            );
        }
        let dgram_guard = conn.dgram_reader.is_some().then(|| DgramRouteGuard {
            state: state.clone(),
            routes: conn.dgram_routes.clone(),
            qsid,
        });

        let core = self.0.clone();
        let (tx_out, mut rx_out) = flow_mode.write_channel::<OutboundCmd>();
        let (open_tx, open_rx) = oneshot::channel::<io::Result<()>>();
        let (rpc_done_tx, rpc_done_rx) = oneshot::channel::<io::Result<()>>();
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let (raw_abort_tx, mut raw_abort_w) = crate::grpc::DatagramFault::channel();
        let (force_abort_tx, mut force_abort_w) = crate::grpc::DatagramFault::channel();
        let rpc_err: Arc<StdMutex<Option<io::Error>>> = Arc::new(StdMutex::new(None));
        let gate = Arc::new(UploadGate::default());
        let traffic_w = traffic.clone();
        let mut fault_w = fault_r.clone();
        let state_r = state.clone();
        let guard_r = active_guard.clone();
        let gate_r = gate.clone();
        let rpc_err_r = rpc_err.clone();
        let conn_r = conn.clone();
        let mode = self.0.config.mode;
        tokio::spawn(async move {
            let mut rpc_done = Some(rpc_done_tx);
            let mut open_tx = Some(open_tx);
            let result: io::Result<()> = async {
                let response = tokio::select! {
                    _ = &mut cancel_rx => {
                        h3_recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                        return Ok(());
                    }
                    res = tokio::time::timeout(RESPONSE_HEADERS_TIMEOUT, h3_recv.recv_response()) => {
                        res.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
                            .map_err(|err| classify_h3_response_error(err, mode, stream_id, &conn_r))?
                    }
                };
                if response.status() != http::StatusCode::OK {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("server rejected H3 request: HTTP {}", response.status()),
                    ));
                }
                let opener = core.http_response_opener(
                    response.headers(),
                    token,
                    &context,
                    &state_r,
                    &gate_r,
                )?;
                let mut receiver = H3ClientReceiver::new(h3_recv, opener);
                let end = tokio::select! {
                    biased;
                    _ = fault_r.wait(), if want_h3_dgram => {
                        receiver.cancel();
                        Err(io::Error::new(io::ErrorKind::InvalidData, "invalid H3 datagram payload"))
                    }
                    _ = gate_r.wait_for_cancellation(&mut cancel_rx) => {
                        receiver.cancel();
                        Ok(ReceiveEnd::Done)
                    }
                    res = drive_client_recv(
                        &state_r,
                        &tx_in,
                        &gate_r,
                        &mut open_tx,
                        &traffic,
                        trace.as_ref(),
                        &core.feedback,
                        dgram_guard.as_ref(),
                        &mut receiver,
                    ) => res,
                }?;
                if matches!(end, ReceiveEnd::Raw) {
                    let raw = ClientRawReader {
                        _datagram: dgram_guard,
                        reader: DirectRawReader::new(receiver, state_r.clone()),
                        traffic: traffic.clone(),
                        trace: trace.clone(),
                        _active: guard_r.clone(),
                        rpc_done: rpc_done.take(),
                    };
                    let _ = tx_in.send(Ok(InboundMsg::Direct(Box::new(raw)))).await;
                }
                Ok(())
            }
            .await;
            if !gate_r.rejected() && (result.is_err() || open_tx.is_some()) {
                gate_r.publish(UploadGate::STOPPED);
            }
            match result {
                Ok(()) => {
                    if let Some(tx) = open_tx.take() {
                        let _ = tx.send(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                    }
                    if let Some(tx) = rpc_done {
                        let _ = tx.send(Ok(()));
                    }
                }
                Err(err) => {
                    if let Some(t) = trace.as_ref()
                        && !err
                            .get_ref()
                            .is_some_and(|e| e.is::<cage_proto::status::PeerFailure>())
                    {
                        t.link_lost(&err);
                    }
                    if let Some(tx) = open_tx.take() {
                        let _ = tx.send(Err(cage_proto::status::PeerFailure::copy_error(&err)));
                    }
                    if let Some(tx) = rpc_done {
                        let _ = tx.send(Err(cage_proto::status::PeerFailure::copy_error(&err)));
                    }
                    *rpc_err_r.lock().unwrap() =
                        Some(cage_proto::status::PeerFailure::copy_error(&err));
                    let _ = tx_in.send(Err(err)).await;
                }
            }
        });

        // Run the initial write concurrently with response reading, preserving caller timing, submission boundaries, and backpressure.
        outbound::submission::advance(outbound::submission::State::PossiblySubmitted);
        let submitted = {
            let _pending = PendingTxGuard::new(&conn.health, initial_bytes);
            let started = Instant::now();
            tokio::select! {
                biased;
                result = outbound::timing::measure("cable-open-submit", h3_sender.send_open(&opening)) => {
                    if result.is_ok() {
                        conn.health.record_write_progress(started.elapsed());
                        traffic_w.record(initial_bytes);
                    }
                    result
                }
                _ = gate.wait_for_stop() => Err(io::ErrorKind::BrokenPipe.into()),
            }
        };
        if let Err(err) = submitted {
            // STOP_SENDING only closes the uplink; any verified rejection is delivered by the receive task.
            let stopped_by_peer = matches!(
                err.get_ref()
                    .and_then(|e| e.downcast_ref::<h3::error::StreamError>()),
                Some(h3::error::StreamError::RemoteTerminate { .. })
            );
            if (gate.stopped() || stopped_by_peer)
                && let Ok(Ok(Err(response))) =
                    tokio::time::timeout(RESPONSE_HEADERS_TIMEOUT, open_rx).await
            {
                return Err(OpenErr::Request(response));
            }
            if let Some(t) = outbound::timing::current() {
                t.link_lost(&err);
            }
            return Err(OpenErr::Request(err));
        }

        let state_w = state;
        let health_w = conn.health.clone();
        let udp_stats_w = self.0.udp_stats.clone();
        let conn_w = conn.connection.clone();
        let gate_w = gate.clone();
        tokio::spawn(async move {
            async fn run_h3_write(
                raw: bool,
                raw_abort: &mut crate::grpc::DatagramFault,
                force_abort: &mut crate::grpc::DatagramFault,
                fut: impl Future<Output = io::Result<()>>,
            ) -> Option<io::Result<()>> {
                tokio::select! {
                    biased;
                    _ = raw_abort.wait(), if raw => None,
                    _ = force_abort.wait() => None,
                    res = fut => Some(res),
                }
            }

            let _guard = active_guard;
            let mut pending_cmd: Option<OutboundCmd> = None;
            loop {
                let cmd = tokio::select! {
                    biased;
                    _ = fault_w.wait(), if want_h3_dgram => {
                        state_w.abort();
                        h3_sender.cancel();
                        break;
                    }
                    _ = raw_abort_w.wait(), if h3_sender.is_raw() => {
                        state_w.abort();
                        h3_sender.cancel();
                        break;
                    }
                    _ = force_abort_w.wait() => {
                        state_w.abort();
                        h3_sender.cancel();
                        break;
                    }
                    _ = state_w.wait_for_upload_close() => {
                        if gate_w.rejected() {
                            let _ = h3_sender.finish_request().await;
                            break;
                        }
                        OutboundCmd::Fin
                    }
                    cmd = next_command(&mut pending_cmd, &mut rx_out) => match cmd { Some(cmd) => cmd, None => break },
                };
                let first_raw =
                    if raw_tcp && h3_sender.protecting() && matches!(cmd, OutboundCmd::Data(_)) {
                        let Ok(ready) = state_w.begin_regular_upload() else {
                            break;
                        };
                        ready
                    } else {
                        false
                    };
                match cmd {
                    OutboundCmd::PreparedData(data) => {
                        let data_len = data.len();
                        let padding =
                            shaping.upload_padding(data_len, &state_w, h3_sender.protecting());
                        if state_w.apply_outbound_data().is_err() {
                            break;
                        }
                        let _pending = PendingTxGuard::new(&health_w, data_len);
                        let started = Instant::now();
                        match run_h3_write(
                            false,
                            &mut raw_abort_w,
                            &mut force_abort_w,
                            h3_sender.send_prepared_data(data, padding),
                        )
                        .await
                        {
                            Some(Ok(())) => {}
                            Some(Err(_)) => break,
                            None => {
                                state_w.abort();
                                h3_sender.cancel();
                                break;
                            }
                        }
                        health_w.record_write_progress(started.elapsed());
                        traffic_w.record(data_len);
                    }
                    OutboundCmd::Data(data) if h3_sender.is_raw() || first_raw => {
                        if state_w.apply_outbound_raw_data().is_err() {
                            break;
                        }
                        let data_len = data.len();
                        let write = async {
                            if first_raw {
                                h3_sender.send_first_regular(true, &data).await
                            } else {
                                h3_sender.send_raw_data(data).await
                            }
                        };
                        let _pending = PendingTxGuard::new(&health_w, data_len);
                        let started = Instant::now();
                        match run_h3_write(true, &mut raw_abort_w, &mut force_abort_w, write).await
                        {
                            Some(Ok(())) => {}
                            Some(Err(_)) => break,
                            None => {
                                state_w.abort();
                                h3_sender.cancel();
                                break;
                            }
                        }
                        health_w.record_write_progress(started.elapsed());
                        traffic_w.record(data_len);
                    }
                    OutboundCmd::Data(data) => {
                        let data_len = data.len();
                        let mut batch = vec![Event::Data(data)];
                        if let Some(pad) =
                            shaping.upload_padding(data_len, &state_w, h3_sender.protecting())
                        {
                            batch.push(Event::Padding(pad));
                        }
                        if state_w.apply_outbound_batch(&batch).is_err() {
                            break;
                        }
                        let _pending = PendingTxGuard::new(&health_w, data_len);
                        let started = Instant::now();
                        match run_h3_write(
                            false,
                            &mut raw_abort_w,
                            &mut force_abort_w,
                            h3_sender.send_batch(&batch),
                        )
                        .await
                        {
                            Some(Ok(())) => {}
                            Some(Err(_)) => break,
                            None => {
                                state_w.abort();
                                h3_sender.cancel();
                                break;
                            }
                        }
                        health_w.record_write_progress(started.elapsed());
                        traffic_w.record(data_len);
                    }
                    OutboundCmd::Datagram(data, enqueued_at) => {
                        let sojourn = enqueued_at.elapsed();
                        if sojourn > UDP_MAX_SOJOURN {
                            udp_stats_w.record_uplink(sojourn, true);
                            continue;
                        }
                        let path = gate_w.udp_path();
                        if path == UdpPath::H3Datagram {
                            let data_len = data.len();
                            match crate::grpc::send_udp(&conn_w, qsid, &data, multi_udp) {
                                Ok(crate::grpc::UdpDelivery::Sent) => {
                                    udp_stats_w.record_uplink(sojourn, false);
                                    traffic_w.record(data_len);
                                    continue;
                                }
                                Ok(crate::grpc::UdpDelivery::Dropped) => {
                                    udp_stats_w.record_uplink(sojourn, true);
                                    continue;
                                }
                                Ok(crate::grpc::UdpDelivery::Reliable) => {}
                                Err(_) => break,
                            }
                        }
                        udp_stats_w.record_uplink(sojourn, false);
                        let (batch, data_len) = coalesce_outbound_datagrams(
                            data,
                            multi_udp,
                            path,
                            &mut rx_out,
                            &mut pending_cmd,
                            &udp_stats_w,
                        );
                        if state_w.apply_outbound_batch(&batch).is_err() {
                            break;
                        }
                        let write = async {
                            if h3_sender.protecting() && state_w.begin_regular_upload()? {
                                let frame = crate::grpc::encode_wire_batch(&batch, None)?;
                                h3_sender.send_first_regular(false, &frame).await
                            } else {
                                h3_sender.send_batch(&batch).await
                            }
                        };
                        let _pending = PendingTxGuard::new(&health_w, data_len);
                        let started = Instant::now();
                        match run_h3_write(false, &mut raw_abort_w, &mut force_abort_w, write).await
                        {
                            Some(Ok(())) => {}
                            Some(Err(_)) => break,
                            None => {
                                state_w.abort();
                                h3_sender.cancel();
                                break;
                            }
                        }
                        health_w.record_write_progress(started.elapsed());
                        traffic_w.record(data_len);
                    }
                    OutboundCmd::Fin => {
                        let batch = vec![Event::Fin];
                        if state_w.apply_outbound_batch(&batch).is_ok()
                            && run_h3_write(
                                false,
                                &mut raw_abort_w,
                                &mut force_abort_w,
                                h3_sender.send_batch(&batch),
                            )
                            .await
                            .is_none()
                        {
                            state_w.abort();
                            h3_sender.cancel();
                            break;
                        }
                        let _ = h3_sender.finish_request().await;
                        break;
                    }
                    OutboundCmd::Abort => {
                        if h3_sender.is_raw() {
                            state_w.abort();
                            h3_sender.cancel();
                            break;
                        }
                        let batch = vec![Event::Abort {
                            code: crate::proto::StatusCode::Cancelled,
                        }];
                        let validated = state_w.apply_outbound_batch(&batch);
                        if validated.is_ok()
                            && run_h3_write(
                                false,
                                &mut raw_abort_w,
                                &mut force_abort_w,
                                h3_sender.send_batch(&batch),
                            )
                            .await
                            .is_none()
                        {
                            state_w.abort();
                            h3_sender.cancel();
                            break;
                        }
                        let _ = h3_sender.finish_request().await;
                        break;
                    }
                }
            }
        });

        Ok(OpenedStream {
            io: CableIo {
                tx: tx_out,
                rx: rx_in,
                direct_reader: None,
                read_chunk: ReadData::default(),
                eof: false,
                shutdown_sent: false,
                reserve_fut: None,
                gate,
                pre_open_bytes: initial_bytes,
                pre_open_msgs: initial_msgs,
                rpc_err,
                rpc_done_rx: Some(rpc_done_rx),
                _cancel_tx: Some(cancel_tx),
                raw_abort: raw_tcp.then_some(raw_abort_tx),
                force_abort: Some(force_abort_tx),
                record_size: self.0.config.record_size_kib as usize * 1024,
                raw_tcp,
            },
            open_rx,
        })
    }
}

/// Recognizes standard transport-layer unprocessed-stream evidence only on Direct H2 before any server proof or response headers arrive (§7.3).
fn classify_h2_response_error(
    err: h2::Error,
    mode: Mode,
    stream_id: u32,
    health: &crate::probe::ConnHealth,
) -> io::Error {
    if err.is_go_away() && err.is_remote() {
        health.mark_draining();
        // `h2` terminates a pending stream with this error only upon receiving a remote GOAWAY with `last_stream_id < stream_id`.
        if crate::state::can_retry_h2_goaway(
            mode,
            true,
            Some(stream_id),
            stream_id.saturating_sub(1),
        ) {
            return cage_proto::retry::UnprocessedTransport::new("Direct H2 GOAWAY")
                .into_io_error(io::ErrorKind::ConnectionAborted);
        }
    } else if err.is_reset()
        && err.is_remote()
        && err.reason() == Some(h2::Reason::REFUSED_STREAM)
        && mode == Mode::Direct
    {
        return cage_proto::retry::UnprocessedTransport::new("Direct H2 REFUSED_STREAM")
            .into_io_error(io::ErrorKind::ConnectionRefused);
    }
    io::Error::other(err)
}

/// Recognizes standard transport-layer unprocessed-stream evidence only on Direct H3 before any server proof or response headers arrive (§7.3).
fn classify_h3_response_error(
    err: h3::error::StreamError,
    mode: Mode,
    stream_id: u64,
    conn: &H3Conn,
) -> io::Error {
    let goaway_id = conn.peer_goaway.load(Ordering::Acquire);
    let unprocessed_by_goaway = goaway_id != u64::MAX
        && crate::state::can_retry_h3_goaway(mode, true, Some(stream_id), goaway_id);
    match &err {
        h3::error::StreamError::RemoteClosing => {
            conn.health.mark_draining();
            conn.probe_state.lock().unwrap().mark_draining();
            if mode == Mode::Direct {
                return cage_proto::retry::UnprocessedTransport::new("Direct H3 GOAWAY")
                    .into_io_error(io::ErrorKind::ConnectionAborted);
            }
        }
        h3::error::StreamError::RemoteTerminate { code }
            if *code == h3::error::Code::H3_REQUEST_REJECTED =>
        {
            if unprocessed_by_goaway {
                conn.health.mark_draining();
                conn.probe_state.lock().unwrap().mark_draining();
            }
            if mode == Mode::Direct {
                return cage_proto::retry::UnprocessedTransport::new(
                    "Direct H3 H3_REQUEST_REJECTED",
                )
                .into_io_error(io::ErrorKind::ConnectionRefused);
            }
        }
        _ if unprocessed_by_goaway => {
            return cage_proto::retry::UnprocessedTransport::new("Direct H3 GOAWAY")
                .into_io_error(io::ErrorKind::ConnectionAborted);
        }
        _ => {}
    }
    io::Error::other(err)
}

/// Only explicit transport connect failures may trigger automatic fallback and cooldown (§4.4).
fn is_h3_transport_failure(err: &io::Error) -> bool {
    if let Some(cause) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<quinn::ConnectionError>())
    {
        return matches!(
            cause,
            quinn::ConnectionError::TimedOut
                | quinn::ConnectionError::Reset
                | quinn::ConnectionError::VersionMismatch
        );
    }
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NotFound
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
    )
}

impl crate::ShapingState {
    fn upload_padding(
        &mut self,
        len: usize,
        state: &SharedStreamState,
        protected: bool,
    ) -> Option<Bytes> {
        use crate::state::{MAX_PRE_OPEN_PADDING, Phase};
        if self.cfg.max_padding_bytes > MAX_PRE_OPEN_PADDING
            && (protected || state.inspect(|s| s.phase == Phase::Opening))
        {
            self.next_padding_with_budget(len, MAX_PRE_OPEN_PADDING.saturating_sub(self.pad_bytes))
        } else {
            self.next_padding(len)
        }
    }
}

/// OPEN and an already available payload share a submission, never a record.
pub(crate) struct OpeningRecords {
    open: Vec<Event>,
    payload: Option<Vec<Event>>,
    payload_bytes: usize,
}

impl OpeningRecords {
    fn new(
        target: &Target,
        mode: FlowMode,
        initial: Option<Bytes>,
        capabilities: u16,
        shaping: &mut crate::ShapingState,
        state: &SharedStreamState,
    ) -> io::Result<Self> {
        let mut open = vec![Event::Open(OpenRequest {
            mode,
            target: target.clone(),
            capabilities,
        })];
        if let Some(pad) = shaping.next_padding(0) {
            open.push(Event::Padding(pad));
        }
        let payload_bytes = initial.as_ref().map_or(0, Bytes::len);
        if payload_bytes > MAX_PRE_OPEN_BYTES {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let payload = initial.map(|data| {
            let mut batch = vec![match mode {
                FlowMode::Tcp | FlowMode::TcpChunked => Event::Data(data),
                FlowMode::UdpFixed => Event::Datagram(data),
                FlowMode::UdpMulti => Event::MultiDatagram(data),
            }];
            if let Some(pad) = shaping.upload_padding(payload_bytes, state, true) {
                batch.push(Event::Padding(pad));
            }
            batch
        });
        let records = Self {
            open,
            payload,
            payload_bytes,
        };
        for batch in records.batches() {
            state.apply_outbound_batch(batch)?;
        }
        Ok(records)
    }

    pub(crate) fn batches(&self) -> impl Iterator<Item = &[Event]> {
        std::iter::once(self.open.as_slice()).chain(self.payload.as_deref())
    }
}

// The waiter may run on another thread as soon as OPEN_OK or OPEN_ERROR is published.
fn record_timing(events: &[Event], trace: &outbound::timing::Trace, resolved_family: &mut u16) {
    if let Some(flags) = events.iter().find_map(|event| match event {
        Event::OpenOk(ok) => Some(ok.server_flags),
        Event::OpenError { server_flags, .. } => Some(*server_flags),
        _ => None,
    }) {
        *resolved_family = flags & crate::proto::RESP_RESOLVED_FAMILY_MASK;
    }
    for event in events {
        if let Event::Timing(summary) = event {
            let mut snapshot = summary.to_remote_snapshot();
            if *resolved_family != 0 {
                snapshot
                    .attributes
                    .insert("cable.resolved_family".into(), f64::from(*resolved_family));
            }
            trace.update_remote(snapshot);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpPath {
    Single,
    Reliable,
    H3Datagram,
}

/// The receive task is the only publisher. A proof can unblock a raw upload
/// at the framed-unit limit. Only OPEN_OK removes the byte limit. A failure
/// or a closed UDP association must wake the writer without granting credit.
#[derive(Default)]
struct UploadGate {
    phase: AtomicU8,
    writer: futures_util::task::AtomicWaker,
}

impl UploadGate {
    const VERIFIED: u8 = 1;
    const CONFIRMED: u8 = 2;
    const STOPPED: u8 = 3;
    const CONFIRMED_H3_DATAGRAM: u8 = 4;
    const REJECTED: u8 = 5;

    fn rejected(&self) -> bool {
        self.phase.load(Ordering::Acquire) == Self::REJECTED
    }

    // The caller may drop I/O once a full rejection arrives, while the receive task still validates gRPC trailers within the timeout.
    async fn wait_for_cancellation(&self, cancel: &mut oneshot::Receiver<()>) {
        let _ = cancel.await;
        if self.rejected() {
            std::future::pending::<()>().await;
        }
    }

    fn stopped(&self) -> bool {
        matches!(
            self.phase.load(Ordering::Acquire),
            Self::STOPPED | Self::REJECTED
        )
    }

    // CableIo has not been handed to the caller before the initial write finishes, so we have exclusive access to writer here.
    async fn wait_for_stop(&self) {
        poll_fn(|cx| {
            self.writer.register(cx.waker());
            if self.stopped() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }

    // Publish the grant and confirmation together, after the receive route is ready.
    // A writer that saw the opening phase may only submit its current packet.
    fn udp_path(&self) -> UdpPath {
        match self.phase.load(Ordering::Acquire) {
            Self::CONFIRMED => UdpPath::Reliable,
            Self::CONFIRMED_H3_DATAGRAM => UdpPath::H3Datagram,
            _ => UdpPath::Single,
        }
    }

    fn confirm(&self, h3_datagram: bool) {
        self.publish(if h3_datagram {
            Self::CONFIRMED_H3_DATAGRAM
        } else {
            Self::CONFIRMED
        });
    }

    fn publish(&self, phase: u8) {
        self.phase.store(phase, Ordering::Release);
        self.writer.wake();
    }

    fn poll_credit(
        &self,
        cx: &Context<'_>,
        raw_tcp: bool,
        bytes: usize,
        units: usize,
    ) -> Poll<io::Result<usize>> {
        let available = || match self.phase.load(Ordering::Acquire) {
            Self::STOPPED | Self::REJECTED => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Self::CONFIRMED | Self::CONFIRMED_H3_DATAGRAM => Poll::Ready(Ok(usize::MAX)),
            phase
                if bytes < MAX_PRE_OPEN_BYTES
                    && (units < MAX_PRE_OPEN_MSGS || (raw_tcp && phase == Self::VERIFIED)) =>
            {
                Poll::Ready(Ok(MAX_PRE_OPEN_BYTES - bytes))
            }
            _ => Poll::Pending,
        };
        let credit = available();
        if credit.is_ready() {
            return credit;
        }
        self.writer.register(cx.waker());
        available()
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_client_recv<R: BatchReceiver>(
    state: &SharedStreamState,
    tx_in: &mpsc::Sender<io::Result<InboundMsg>>,
    gate: &UploadGate,
    open_tx: &mut Option<oneshot::Sender<io::Result<()>>>,
    traffic: &StreamTrafficGuard,
    trace: Option<&outbound::timing::Trace>,
    feedback: &NodeFeedback,
    h3_datagram: Option<&DgramRouteGuard>,
    receiver: &mut R,
) -> io::Result<ReceiveEnd> {
    let mut fin_delivered = false;
    let mut open_error = None;
    let mut resolved_family = 0;
    loop {
        let item = if open_error.is_some() {
            tokio::time::timeout(crate::TIMEOUT, receiver.next_batch())
                .await
                .map_err(|_| io::ErrorKind::TimedOut)??
        } else {
            receiver.next_batch().await?
        };
        match item {
            RecvItem::AeadEnd => return Err(io::ErrorKind::InvalidData.into()),
            RecvItem::RawData(bytes) => {
                state.apply_inbound_raw_data()?;
                traffic.record(bytes.len());
                if tx_in.send(Ok(InboundMsg::Data(bytes))).await.is_err() {
                    return Ok(ReceiveEnd::Done);
                }
            }
            RecvItem::Batch(events) => {
                state.apply_inbound_batch(&events)?;
                if let Some(trace) = trace {
                    record_timing(&events, trace, &mut resolved_family);
                }
                let mut raw = false;
                for ev in events {
                    match ev {
                        Event::OpenOk(ok) => {
                            raw = state.inspect(|s| s.remote_raw);
                            if raw {
                                receiver.enter_raw()?;
                            }
                            feedback.observe(ok.server_flags, ok.load_hint);
                            let granted = ok.capabilities & crate::proto::CAP_H3_DATAGRAM != 0;
                            if let Some(guard) = h3_datagram {
                                let mut routes = guard.routes.lock().unwrap();
                                if !granted {
                                    routes.insert(
                                        guard.qsid,
                                        DatagramRoute::Unsupported(guard.state.clone()),
                                    );
                                } else if let Some(DatagramRoute::Active(route)) =
                                    routes.get_mut(&guard.qsid)
                                {
                                    route.negotiated = true;
                                    if let Some(payload) = route.early_reply.take() {
                                        route.receive(payload);
                                    }
                                } else {
                                    return Err(io::ErrorKind::InvalidData.into());
                                }
                            } else if granted {
                                return Err(io::ErrorKind::InvalidData.into());
                            }
                            if let Some(t) = trace {
                                t.link_connected();
                            }
                            gate.confirm(granted);
                            if let Some(tx) = open_tx.take() {
                                let _ = tx.send(Ok(()));
                            }
                        }
                        Event::Data(bytes) => {
                            traffic.record(bytes.len());
                            if tx_in
                                .send(Ok(InboundMsg::Data(bytes.into())))
                                .await
                                .is_err()
                            {
                                return Ok(ReceiveEnd::Done);
                            }
                        }
                        Event::Datagram(bytes) | Event::MultiDatagram(bytes) => {
                            traffic.record(bytes.len());
                            if tx_in.send(Ok(InboundMsg::Datagram(bytes))).await.is_err() {
                                return Ok(ReceiveEnd::Done);
                            }
                        }
                        Event::Fin => {
                            if let Some(guard) = h3_datagram {
                                if gate.udp_path() == UdpPath::H3Datagram {
                                    gate.publish(UploadGate::STOPPED);
                                }
                                guard.routes.lock().unwrap().remove(&guard.qsid);
                            }
                            // Deliver read EOF immediately when the server half-closes first, while continuing to await trailer verification after local upload finishes.
                            if !fin_delivered {
                                fin_delivered = true;
                                let _ = tx_in.send(Ok(InboundMsg::Eof)).await;
                            }
                        }
                        Event::OpenError {
                            code,
                            no_target_attempt,
                            load_hint,
                            server_flags,
                        } => {
                            gate.publish(UploadGate::REJECTED);
                            state.request_upload_close();
                            feedback.rejected(code, server_flags, load_hint, trace);
                            let error = code.rejection(no_target_attempt);
                            if let Some(tx) = open_tx.take() {
                                let _ = tx
                                    .send(Err(cage_proto::status::PeerFailure::copy_error(&error)));
                            }
                            open_error = Some(error);
                        }
                        Event::Abort { code } => {
                            if let Some(t) = &trace
                                && code.is_proxy_fault()
                            {
                                t.proxy_failed(code.number().into());
                            }
                            return Err(code.aborted());
                        }
                        Event::Timing(_) => {}
                        Event::Padding(_) | Event::Open(_) => {}
                    }
                }
                if raw {
                    return Ok(ReceiveEnd::Raw);
                }
            }
            RecvItem::Eof { trailers_ok } => {
                state.update(|st| receiver.validate_eof(st, trailers_ok))?;
                if let Some(error) = open_error {
                    return Err(error);
                }
                if !fin_delivered {
                    let _ = tx_in.send(Ok(InboundMsg::Eof)).await;
                }
                return Ok(ReceiveEnd::Done);
            }
        }
    }
}

enum ReceiveEnd {
    Done,
    Raw,
}

struct ClientRawReader {
    _datagram: Option<DgramRouteGuard>,
    reader: DirectRawReader,
    traffic: Arc<StreamTrafficGuard>,
    trace: Option<outbound::timing::Trace>,
    _active: Arc<dyn Send + Sync>,
    rpc_done: Option<oneshot::Sender<io::Result<()>>>,
}

impl ClientRawReader {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<usize>> {
        let result = std::task::ready!(self.reader.poll_read(cx, buf));
        match &result {
            Ok(0) => {
                if let Some(tx) = self.rpc_done.take() {
                    let _ = tx.send(Ok(()));
                }
            }
            Ok(copied) => self.traffic.record(*copied),
            Err(error) => {
                if let Some(trace) = &self.trace {
                    trace.link_lost(error);
                }
                if let Some(tx) = self.rpc_done.take() {
                    let _ = tx.send(Err(io::Error::new(error.kind(), error.to_string())));
                }
            }
        }
        Poll::Ready(result)
    }
}

type ReserveClientWrite = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<OutboundCmd>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

enum OutboundCmd {
    Data(Bytes),
    PreparedData(PreparedData),
    Datagram(Bytes, Instant),
    Fin,
    Abort,
}

fn coalesce_outbound_datagrams(
    first: Bytes,
    multi_udp: bool,
    path: UdpPath,
    rx_out: &mut mpsc::Receiver<OutboundCmd>,
    pending_cmd: &mut Option<OutboundCmd>,
    udp_stats: &crate::UdpQueueStats,
) -> (DatagramBatch, usize) {
    datagram::collect(
        first,
        multi_udp,
        path == UdpPath::Reliable,
        rx_out,
        pending_cmd,
        |cmd| match cmd {
            OutboundCmd::Datagram(bytes, at) => Some((bytes, *at)),
            _ => None,
        },
        |elapsed, expired| udp_stats.record_uplink(elapsed, expired),
    )
}

enum InboundMsg {
    Direct(Box<ClientRawReader>),
    Data(ReadData),
    Datagram(Bytes),
    Eof,
}

struct CableIo {
    tx: mpsc::Sender<OutboundCmd>,
    rx: mpsc::Receiver<io::Result<InboundMsg>>,
    direct_reader: Option<Box<ClientRawReader>>,
    read_chunk: ReadData,
    eof: bool,
    shutdown_sent: bool,
    reserve_fut: Option<ReserveClientWrite>,
    gate: Arc<UploadGate>,
    pre_open_bytes: usize,
    pre_open_msgs: usize,
    rpc_err: Arc<StdMutex<Option<io::Error>>>,
    /// Completion signal for the entire RPC (including final `grpc-status: 0` trailer validation);
    /// awaited once both directions finish so graceful shutdown never misses trailer truncation errors.
    rpc_done_rx: Option<oneshot::Receiver<io::Result<()>>>,
    /// Cancels the background receive task on drop (triggering standard H2 CANCEL / H3 STOP_SENDING even if the client already sent END_STREAM).
    _cancel_tx: Option<oneshot::Sender<()>>,
    raw_abort: Option<tokio::sync::watch::Sender<bool>>,
    force_abort: Option<tokio::sync::watch::Sender<bool>>,
    record_size: usize,
    raw_tcp: bool,
}

impl CableIo {
    fn poll_rpc_done(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = self.rpc_err.lock().unwrap().take() {
            return Poll::Ready(Err(err));
        }
        let Some(rx) = self.rpc_done_rx.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(res)) => {
                self.rpc_done_rx = None;
                Poll::Ready(res)
            }
            Poll::Ready(Err(_)) => {
                self.rpc_done_rx = None;
                if let Some(err) = self.rpc_err.lock().unwrap().take() {
                    Poll::Ready(Err(err))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
    }
}

impl Drop for CableIo {
    fn drop(&mut self) {
        if !self.shutdown_sent {
            if let Some(abort) = self.raw_abort.take() {
                let _ = abort.send(true);
            }
            match self.tx.try_send(OutboundCmd::Abort) {
                Ok(()) => {
                    if let Some(force) = self.force_abort.take()
                        && !self.tx.is_closed()
                        && let Ok(handle) = tokio::runtime::Handle::try_current()
                    {
                        let tx = self.tx.clone();
                        handle.spawn(async move {
                            tokio::select! {
                                biased;
                                _ = tx.closed() => {}
                                _ = tokio::time::sleep(crate::TIMEOUT) => {
                                    let _ = force.send(true);
                                }
                            }
                        });
                    }
                }
                Err(mpsc::error::TrySendError::Full(cmd)) => {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let tx = self.tx.clone();
                        let force = self.force_abort.take();
                        handle.spawn(async move {
                            let sent = tokio::time::timeout(crate::TIMEOUT, async {
                                let _ = tx.send(cmd).await;
                                tx.closed().await;
                            })
                            .await;
                            if sent.is_err()
                                && let Some(force) = force
                            {
                                let _ = force.send(true);
                            }
                        });
                    } else if let Some(force) = self.force_abort.take() {
                        let _ = force.send(true);
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        // Dropping _cancel_tx immediately terminates the background receive stream and triggers standard transport cancellation regardless of END_STREAM.
        let _ = self._cancel_tx.take();
    }
}

impl AsyncRead for CableIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.read_chunk.is_empty() {
                self.read_chunk.read_into(buf);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                // If we already sent FIN (client half-closed first), await full RPC trailer validation here;
                // if still uploading (target half-closed first), deliver EOF immediately so upload can continue and poll_shutdown validates trailers.
                if self.shutdown_sent {
                    return self.poll_rpc_done(cx);
                }
                if let Some(err) = self.rpc_err.lock().unwrap().take() {
                    return Poll::Ready(Err(err));
                }
                return Poll::Ready(Ok(()));
            }
            if let Some(reader) = self.direct_reader.as_mut() {
                match std::task::ready!(reader.poll_read(cx, buf)) {
                    Ok(0) => {
                        self.direct_reader = None;
                        self.eof = true;
                    }
                    Ok(_) => return Poll::Ready(Ok(())),
                    Err(error) => {
                        self.direct_reader = None;
                        self.eof = true;
                        *self.rpc_err.lock().unwrap() =
                            Some(io::Error::new(error.kind(), error.to_string()));
                        return Poll::Ready(Err(error));
                    }
                }
                continue;
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(InboundMsg::Direct(reader)))) => {
                    self.direct_reader = Some(reader)
                }
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    continue;
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(Some(Ok(InboundMsg::Eof))) => {
                    self.eof = true;
                    continue;
                }
                Poll::Ready(Some(Ok(InboundMsg::Data(bytes)))) => {
                    self.read_chunk = bytes;
                }
                Poll::Ready(Some(Ok(InboundMsg::Datagram(_)))) => {}
            }
        }
    }
}

impl AsyncWrite for CableIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(err) = self.rpc_err.lock().unwrap().as_ref() {
            return Poll::Ready(Err(io::Error::new(err.kind(), err.to_string())));
        }
        if self.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let credit = std::task::ready!(self.gate.poll_credit(
            cx,
            self.raw_tcp,
            self.pre_open_bytes,
            self.pre_open_msgs
        ))?;
        let n = bytes.len().min(self.record_size).min(credit);
        // Reserve a send-channel slot first so backpressure parks on Tokio's mpsc semaphore instead of busy-spinning at 100% CPU on slow links.
        let permit = loop {
            match self.reserve_fut.as_mut() {
                Some(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(p)) => {
                        self.reserve_fut = None;
                        break p;
                    }
                    Poll::Ready(Err(_)) => {
                        self.reserve_fut = None;
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                },
                None => match self.tx.clone().try_reserve_owned() {
                    Ok(p) => break p,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.reserve_fut = Some(Box::pin(self.tx.clone().reserve_owned()));
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                },
            }
        };
        if self.raw_tcp {
            permit.send(OutboundCmd::Data(Bytes::copy_from_slice(&bytes[..n])));
        } else {
            permit.send(OutboundCmd::PreparedData(PreparedData::new(&bytes[..n])?));
        }
        if credit != usize::MAX {
            self.pre_open_bytes = self.pre_open_bytes.saturating_add(n);
            self.pre_open_msgs = self.pre_open_msgs.saturating_add(1);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = self.rpc_err.lock().unwrap().take() {
            return Poll::Ready(Err(err));
        }
        if self.shutdown_sent {
            // If the peer already sent FIN (target half-closed first), await full RPC trailer validation here.
            return if self.eof {
                self.poll_rpc_done(cx)
            } else {
                Poll::Ready(Ok(()))
            };
        }
        loop {
            let permit = match self.reserve_fut.as_mut() {
                Some(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(p)) => {
                        self.reserve_fut = None;
                        p
                    }
                    Poll::Ready(Err(_)) => {
                        self.reserve_fut = None;
                        self.shutdown_sent = true;
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                },
                None => match self.tx.clone().try_reserve_owned() {
                    Ok(p) => p,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.reserve_fut = Some(Box::pin(self.tx.clone().reserve_owned()));
                        continue;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.shutdown_sent = true;
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                },
            };
            permit.send(OutboundCmd::Fin);
            self.shutdown_sent = true;
            return if self.eof {
                self.poll_rpc_done(cx)
            } else {
                Poll::Ready(Ok(()))
            };
        }
    }
}

impl Outbound for Client {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            confirmation::scope(
                Policy::ConfirmBeforeSuccess,
                self.connect_tcp_with_info(target, exit),
            )
            .await
            .map(|connected| connected.io)
        })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> outbound::ConnectingWithInfo<'a, BoxStream> {
        self.connect_tcp_with_initial(target, exit, &[])
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial_upload: &'a [u8],
    ) -> outbound::ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            // Initial payload within the pre-open budget is authenticated separately from OPEN and submitted together.
            let (initial, consumed) =
                if !initial_upload.is_empty() && initial_upload.len() <= MAX_PRE_OPEN_BYTES {
                    (Some(Bytes::copy_from_slice(initial_upload)), true)
                } else {
                    (None, false)
                };
            let (io, info) = self
                .open_and_finish(
                    target,
                    FlowMode::Tcp,
                    exit,
                    initial,
                    confirmation::current(),
                )
                .await?;
            Ok(outbound::Connected {
                io: Box::new(io) as BoxStream,
                info: info.with_initial_upload_consumed(consumed),
            })
        })
    }

    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> outbound::ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        // Wrappers scope this call and send the first datagram through their own
        // accounting and address translation before awaiting the receipt.
        Box::pin(async move {
            self.fixed_udp(target, exit, None, confirmation::current())
                .await
        })
    }

    fn connect_udp_with_initial<'a>(
        &'a self,
        association: outbound::UdpAssociation,
        target: &'a Target,
        exit: Exit,
        payload: &'a [u8],
    ) -> outbound::ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        if association == outbound::UdpAssociation::Multi {
            // CableUdp establishes the association lazily on its first send_to.
            return self.udp_session_with_info(exit);
        }
        let initial = (payload.len() <= crate::proto::MAX_DATAGRAM_LEN
            && payload.len() <= MAX_PRE_OPEN_BYTES)
            .then(|| Bytes::copy_from_slice(payload));
        Box::pin(self.fixed_udp(target, exit, initial, Policy::ConfirmBeforeSuccess))
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(128);
            let (closed_tx, _) = watch::channel(false);
            Ok(Box::new(CableUdp {
                client: self.clone(),
                exit,
                targets: Arc::new(Mutex::new(HashMap::new())),
                multi_open: Mutex::new(()),
                tx,
                rx: Mutex::new(rx),
                closed_tx,
            }) as Box<dyn Datagrams>)
        })
    }

    fn notify_network_change<'a>(
        &'a self,
        exit: Exit,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(self.on_network_change(exit))
    }
}

/// A fixed target has one opening result and independent send and receive lifetimes.
struct FixedUdp {
    target: Target,
    sender: Mutex<Option<mpsc::Sender<OutboundCmd>>>,
    io: Mutex<CableIo>,
}

impl Drop for FixedUdp {
    fn drop(&mut self) {
        self.io.get_mut().shutdown_sent = self.sender.get_mut().is_none();
    }
}

impl Datagrams for FixedUdp {
    fn supports_half_close(&self) -> bool {
        true
    }

    fn shutdown_send(&self) -> Io<'_, ()> {
        Box::pin(async move {
            let mut tx = self.sender.lock().await;
            if let Some(sender) = tx.as_ref() {
                sender
                    .send(OutboundCmd::Fin)
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                *tx = None;
            }
            Ok(())
        })
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if target != &self.target {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if payload.len() > crate::proto::MAX_DATAGRAM_LEN {
                return Ok(());
            }
            let sender = self.sender.lock().await;
            sender
                .as_ref()
                .ok_or(io::ErrorKind::BrokenPipe)?
                .send(OutboundCmd::Datagram(
                    Bytes::copy_from_slice(payload),
                    Instant::now(),
                ))
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut io = self.io.lock().await;
            match io.rx.recv().await.transpose()? {
                Some(InboundMsg::Datagram(bytes)) => Ok((self.target.clone(), bytes.to_vec())),
                Some(InboundMsg::Eof) | None => {
                    // The writer acknowledges a peer FIN without waiting for another application write.
                    self.sender.lock().await.take();
                    Err(io::ErrorKind::UnexpectedEof.into())
                }
                _ => Err(io::ErrorKind::InvalidData.into()),
            }
        })
    }
}

type UdpConfirmation = Shared<BoxFuture<'static, Result<(), io::ErrorKind>>>;

struct UdpOpening {
    confirm: UdpConfirmation,
    bytes: usize,
    units: usize,
}

impl UdpOpening {
    fn new(rx: oneshot::Receiver<io::Result<()>>, first_len: usize) -> Self {
        let confirm = async move {
            rx.await
                .map_err(|_| io::ErrorKind::BrokenPipe)?
                .map_err(|e| e.kind())
        }
        .boxed()
        .shared();
        Self {
            confirm,
            bytes: first_len,
            units: 1,
        }
    }

    /// Reserve whole packets under the association map lock. If the next packet
    /// does not fit, all subsequent writers wait outside the lock for OPEN_OK.
    fn reserve(slot: &mut Option<Self>, len: usize) -> io::Result<Option<UdpConfirmation>> {
        let Some(pending) = slot else { return Ok(None) };
        if let Some(result) = pending.confirm.clone().now_or_never() {
            result?;
            *slot = None;
            return Ok(None);
        }
        if pending.units >= MAX_PRE_OPEN_MSGS || pending.bytes + len > MAX_PRE_OPEN_BYTES {
            pending.units = MAX_PRE_OPEN_MSGS;
            return Ok(Some(pending.confirm.clone()));
        }
        pending.units += 1;
        pending.bytes += len;
        Ok(None)
    }
}

struct UdpTargetEntry {
    opening: Option<UdpOpening>,
    tx: mpsc::Sender<OutboundCmd>,
    last_active: Arc<StdMutex<Instant>>,
}

struct CableUdp {
    client: Client,
    exit: Exit,
    targets: Arc<Mutex<HashMap<Target, UdpTargetEntry>>>,
    multi_open: Mutex<()>,
    tx: mpsc::Sender<io::Result<(Target, Vec<u8>)>>,
    rx: Mutex<mpsc::Receiver<io::Result<(Target, Vec<u8>)>>>,
    /// Broadcasts session drop to all idle per-target association tasks so their streams terminate and release active counts immediately.
    closed_tx: watch::Sender<bool>,
}

impl Drop for CableUdp {
    fn drop(&mut self) {
        let _ = self.closed_tx.send(true);
    }
}

impl Datagrams for CableUdp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if payload.len() > crate::proto::MAX_DATAGRAM_LEN {
                return Ok(());
            }
            let multi = self.client.0.config.udp_multi_target;
            let assoc = if multi {
                Target {
                    host: String::new(),
                    port: 0,
                }
            } else {
                target.clone()
            };
            let packet = if multi {
                crate::proto::pack_multi_datagram(target, payload)?
            } else {
                Bytes::copy_from_slice(payload)
            };
            let _singleflight = if multi {
                Some(self.multi_open.lock().await)
            } else {
                None
            };
            let existing = {
                let mut map = self.targets.lock().await;
                if let Some(entry) = map.get_mut(&assoc).filter(|e| !e.tx.is_closed()) {
                    let wait = UdpOpening::reserve(&mut entry.opening, packet.len())?;
                    Some((entry.tx.clone(), entry.last_active.clone(), wait))
                } else {
                    None
                }
            };
            if let Some((sender, last_active, wait)) = existing {
                if let Some(confirm) = wait {
                    confirm.await?;
                }
                *last_active.lock().unwrap() = Instant::now();
                return sender
                    .send(OutboundCmd::Datagram(packet.clone(), Instant::now()))
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe));
            }
            // Initial datagram is authenticated separately from OPEN; multi-target addresses also count toward the pre-open budget, waiting for confirmation if exceeded.
            let pre_send = packet.len() <= MAX_PRE_OPEN_BYTES;
            let flow_mode = if multi {
                FlowMode::UdpMulti
            } else {
                FlowMode::UdpFixed
            };
            let opened = self
                .client
                .open_stream(
                    &assoc,
                    flow_mode,
                    self.exit,
                    pre_send.then(|| packet.clone()),
                )
                .await?;
            let opening = if !pre_send {
                opened
                    .open_rx
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)??;
                opened
                    .io
                    .tx
                    .send(OutboundCmd::Datagram(packet, Instant::now()))
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                None
            } else {
                Some(UdpOpening::new(opened.open_rx, packet.len()))
            };
            let mut io = opened.io;
            io.shutdown_sent = true;
            let tx_cmd = io.tx.clone();
            let last_active = Arc::new(StdMutex::new(Instant::now()));
            let last_active_bg = last_active.clone();
            let idle_timeout = if target.port == 53 {
                UDP_DNS_IDLE_TIMEOUT
            } else {
                UDP_ASSOC_IDLE_TIMEOUT
            };
            let out_tx = self.tx.clone();
            let targets_weak = Arc::downgrade(&self.targets);
            let mut closed_rx = self.closed_tx.subscribe();
            let tgt = assoc.clone();
            tokio::spawn(async move {
                let timer = tokio::time::sleep(idle_timeout);
                tokio::pin!(timer);
                loop {
                    tokio::select! {
                        biased;
                        changed = closed_rx.changed() => {
                            if changed.is_err() || *closed_rx.borrow() {
                                break;
                            }
                        }
                        _ = &mut timer => {
                            let elapsed = last_active_bg.lock().unwrap().elapsed();
                            if elapsed >= idle_timeout {
                                // Idle timeout: send FIN to gracefully reclaim this UDP association and free its H2/H3 stream slot.
                                let _ = io.tx.send(OutboundCmd::Fin).await;
                                break;
                            }
                            timer.as_mut().reset(tokio::time::Instant::now() + (idle_timeout - elapsed));
                        }
                        item = io.rx.recv() => {
                            match item {
                                Some(Ok(InboundMsg::Datagram(pkt))) => {
                                    *last_active_bg.lock().unwrap() = Instant::now();
                                    let reply = if multi {
                                        crate::proto::unpack_multi_reply(pkt)
                                            .map(|(target, payload)| (target, payload.to_vec()))
                                    } else {
                                        Ok((tgt.clone(), pkt.to_vec()))
                                    };
                                    let invalid = reply.is_err();
                                    if out_tx.send(reply).await.is_err() || invalid {
                                        break;
                                    }
                                }
                                Some(Ok(InboundMsg::Eof)) | None => break,
                                Some(Ok(InboundMsg::Data(_))) => {}
                                Some(Ok(InboundMsg::Direct(_))) => break,
                                Some(Err(e)) => {
                                    let _ = out_tx.send(Err(e)).await;
                                    break;
                                }
                            }
                        }
                    }
                }
                if let Some(targets_bg) = targets_weak.upgrade() {
                    // A peer FIN can race a new opening for the same target.
                    let mut targets = targets_bg.lock().await;
                    if targets
                        .get(&tgt)
                        .is_some_and(|entry| entry.tx.same_channel(&io.tx))
                    {
                        targets.remove(&tgt);
                    }
                }
            });
            self.targets.lock().await.insert(
                assoc,
                UdpTargetEntry {
                    opening,
                    tx: tx_cmd,
                    last_active,
                },
            );
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_rejects_invalid_service_id_before_dialing() {
        let server = Target {
            host: "localhost".into(),
            port: 443,
        };
        for service_id in [String::new(), "€".repeat(21_846)] {
            let mut config = crate::Config::new(server.clone(), [1; 16], [2; 32]);
            config.service_id = service_id;
            assert!(Client::new(config).is_err());
        }
    }

    #[tokio::test]
    async fn udp_confirmation_blocks_whole_packets_at_the_preopen_limit() {
        for (initial, extra, blocked) in [
            (0, vec![0; 15], 0),
            (65_507, vec![29], 1),
            (65_507, vec![], 30),
        ] {
            let (tx, rx) = oneshot::channel();
            let mut opening = Some(UdpOpening::new(rx, initial));
            for n in extra {
                assert!(UdpOpening::reserve(&mut opening, n).unwrap().is_none());
            }
            let wait = UdpOpening::reserve(&mut opening, blocked).unwrap().unwrap();
            assert!(wait.clone().now_or_never().is_none());
            let next = UdpOpening::reserve(&mut opening, 0).unwrap().unwrap();
            tx.send(Ok(())).unwrap();
            assert_eq!(tokio::join!(wait, next), (Ok(()), Ok(())));
            assert!(UdpOpening::reserve(&mut opening, 65_507).unwrap().is_none());
            assert!(opening.is_none());
        }
    }

    #[test]
    fn negotiated_h3_datagram_route_buffers_a_burst_while_reader_is_idle() {
        let (tx, mut rx) = FlowMode::UdpFixed.read_channel();
        let mut route = ClientDgramRoute {
            fault: watch::channel(false).0,
            tx,
            negotiated: true,
            multi: false,
            early_reply: None,
        };
        for seq in 0u8..64 {
            route.receive(Bytes::from(vec![seq; 1200]));
        }
        for seq in 0u8..64 {
            let Ok(Ok(InboundMsg::Datagram(packet))) = rx.try_recv() else {
                panic!("lost datagram {seq} from burst");
            };
            assert_eq!(&packet[..], &[seq; 1200]);
        }
    }

    #[tokio::test]
    async fn malformed_datagram_cancels_only_its_flow_even_with_a_full_queue() {
        let (tx, mut invalid) = mpsc::channel(1);
        let (fault, mut read) = crate::grpc::DatagramFault::channel();
        let mut write = read.clone();
        let mut multi = ClientDgramRoute {
            tx,
            fault,
            negotiated: true,
            multi: true,
            early_reply: None,
        };
        let empty = Bytes::from_static(&[1, 1, 1, 1, 1, 0, 53]);
        multi.receive(empty.clone());
        assert_eq!(multi.tx.capacity(), 0);
        multi.receive(Bytes::from_static(&[1, 1, 1, 1, 1, 0, 0]));
        assert!(futures_util::FutureExt::now_or_never(read.wait()).is_some());
        assert!(futures_util::FutureExt::now_or_never(write.wait()).is_some());
        assert!(matches!(invalid.try_recv(), Ok(Ok(InboundMsg::Datagram(pkt))) if pkt == empty));

        let (tx, mut valid) = FlowMode::UdpFixed.read_channel();
        let (fault, mut other) = crate::grpc::DatagramFault::channel();
        let mut fixed = ClientDgramRoute {
            fault,
            tx,
            negotiated: true,
            multi: false,
            early_reply: None,
        };
        fixed.receive(Bytes::new());
        assert!(matches!(valid.try_recv(), Ok(Ok(InboundMsg::Datagram(d))) if d.is_empty()));
        assert!(futures_util::FutureExt::now_or_never(other.wait()).is_none());
        let oversized = Bytes::from(vec![0; crate::proto::MAX_MULTI_DATAGRAM_LEN + 2]);
        let (id, body) = crate::proto::decode_h3_datagram(oversized).unwrap();
        assert_eq!(id, 0);
        fixed.receive(body);
        assert!(futures_util::FutureExt::now_or_never(other.wait()).is_some());
    }

    #[test]
    fn h2_stall_counter_tracks_pending_writes_until_cancelled() {
        let blocked = AtomicUsize::new(0);
        let notify = tokio::sync::Notify::new();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let write = track_h2_write(std::future::ready(()), &blocked, &notify);
        assert!(std::pin::pin!(write).poll(&mut cx).is_ready());
        assert!(std::pin::pin!(notify.notified()).poll(&mut cx).is_pending());

        {
            let write = track_h2_write(std::future::pending::<()>(), &blocked, &notify);
            let mut write = std::pin::pin!(write);
            assert!(write.as_mut().poll(&mut cx).is_pending());
            assert!(std::pin::pin!(notify.notified()).poll(&mut cx).is_ready());
            assert!(write.as_mut().poll(&mut cx).is_pending());
            assert_eq!(blocked.load(Ordering::Relaxed), 1);
        }
        assert_eq!(blocked.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn auto_returns_quic_certificate_failure_without_connecting_to_h2() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = tls::server_config(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            &[b"h3".to_vec()],
            true,
            false,
        )
        .unwrap();
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(quinn::ServerConfig::with_crypto(Arc::new(crypto))),
            std::net::UdpSocket::bind(addr).unwrap(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let _ = endpoint.accept().await.unwrap().await;
            endpoint.wait_idle().await;
        });
        let target = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let mut config = crate::Config::new(target.clone(), [1; 16], [2; 32]);
        config.carrier = crate::Carrier::Auto;
        config.server_name = Some("localhost".into());
        config.skip_cert_verify = false;
        let client = Client::new(config).unwrap();
        let exit = Exit::default();
        client
            .0
            .h3_routes
            .lock()
            .unwrap()
            .entry(exit)
            .or_default()
            .on_alt_svc();
        tokio::select! {
            result = client.open_stream(&target, FlowMode::Tcp, exit, None) => {
                let err = result.err().expect("untrusted QUIC certificate was accepted");
                assert!(err.get_ref().is_some_and(|e| e.is::<quinn::ConnectionError>()));
            }
            _ = tcp.accept() => panic!("certificate failure opened a TCP connection"),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("certificate failure was not returned"),
        }
        assert_eq!(
            client.0.h3_routes.lock().unwrap()[&exit].consecutive_failures,
            0
        );
        server.abort();
    }

    #[test]
    fn opening_keeps_empty_datagrams_and_separates_full_tcp_prefix() {
        for (mode, data) in [
            (FlowMode::Tcp, Bytes::from(vec![42; MAX_PRE_OPEN_BYTES])),
            (FlowMode::UdpFixed, Bytes::new()),
        ] {
            let state = SharedStreamState::new(StreamState::new(Role::Client));
            let records = OpeningRecords::new(
                &Target {
                    host: "example.com".into(),
                    port: 443,
                },
                mode,
                Some(data.clone()),
                0,
                &mut crate::ShapingState::new(crate::ShapingConfig::default()),
                &state,
            )
            .unwrap();
            let mut batches = records.batches();
            assert!(matches!(
                batches.next(),
                Some([Event::Open(_), Event::Padding(_)])
            ));
            let second = batches.next().unwrap();
            match mode {
                FlowMode::Tcp | FlowMode::TcpChunked => {
                    assert_eq!(second, std::slice::from_ref(&Event::Data(data)));
                }
                FlowMode::UdpFixed | FlowMode::UdpMulti => {
                    assert!(matches!(
                        second,
                        [Event::Datagram(d), Event::Padding(pad)]
                            if d.is_empty() && (192..512).contains(&pad.len())
                    ));
                }
            }
            assert!(batches.next().is_none());
        }

        // A small initial TLS ClientHello (e.g. 517 B) must also receive bucketed padding.
        let state = SharedStreamState::new(StreamState::new(Role::Client));
        let hello = Bytes::from(vec![0x16; 517]);
        let records = OpeningRecords::new(
            &Target {
                host: "example.com".into(),
                port: 443,
            },
            FlowMode::Tcp,
            Some(hello.clone()),
            0,
            &mut crate::ShapingState::new(crate::ShapingConfig::default()),
            &state,
        )
        .unwrap();
        let mut batches = records.batches();
        assert!(matches!(
            batches.next(),
            Some([Event::Open(_), Event::Padding(_)])
        ));
        match batches.next() {
            Some([Event::Data(d), Event::Padding(pad)]) => {
                assert_eq!(d, &hello);
                assert!((1280..1792).contains(&(d.len() + pad.len())));
            }
            other => panic!("expected padded initial ClientHello batch, got {other:?}"),
        }
        assert!(batches.next().is_none());
    }

    struct OneMessage(Option<Vec<Event>>);

    impl BatchReceiver for OneMessage {
        fn next_batch(&mut self) -> BoxFuture<'_, io::Result<RecvItem>> {
            Box::pin(async {
                Ok(match self.0.take() {
                    Some(events) => RecvItem::Batch(events),
                    None => RecvItem::Eof { trailers_ok: true },
                })
            })
        }
    }

    fn opening_multi_udp() -> SharedStreamState {
        let state = SharedStreamState::new(StreamState::for_http(
            Role::Client,
            Mode::Direct,
            http::Version::HTTP_3,
        ));
        state
            .apply_outbound_batch(&[Event::Open(OpenRequest {
                mode: FlowMode::UdpMulti,
                target: Target {
                    host: String::new(),
                    port: 0,
                },
                capabilities: crate::proto::CAP_H3_DATAGRAM,
            })])
            .unwrap();
        state
    }

    #[tokio::test]
    async fn invalid_multi_reply_rejects_the_whole_message_before_delivery() {
        use crate::proto::{decode_batch, encode_batch, pack_multi_datagram};
        let packets = ["1.1.1.1", "example.com"].map(|host| {
            Event::MultiDatagram(
                pack_multi_datagram(
                    &Target {
                        host: host.into(),
                        port: 53,
                    },
                    b"reply",
                )
                .unwrap(),
            )
        });
        let decoded = decode_batch(&encode_batch(&packets).unwrap()).unwrap();
        // Both addresses are legal destinations on the uplink.
        let state = opening_multi_udp();
        state.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
        state.apply_outbound_batch(&decoded).unwrap();

        let (tx, mut rx) = mpsc::channel(4);
        let bytes = Arc::new(AtomicU64::new(0));
        let err = drive_client_recv(
            &state,
            &tx,
            &UploadGate::default(),
            &mut None,
            &StreamTrafficGuard::new(bytes.clone(), None),
            None,
            &NodeFeedback::default(),
            None,
            &mut OneMessage(Some(decoded)),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(bytes.load(Ordering::Relaxed), 0);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn rejection_keeps_draining_feedback_separate_from_retry_evidence() {
        use cage_proto::{retry::RetryKind, status::PeerFailure};
        for (code, flags, load_hint, retry) in [
            (0x13, 0x28, None, Some(RetryKind::Draining)),
            (0x12, 0x28, Some(0), Some(RetryKind::QuotaExceeded)),
            (0x12, 0x0a, Some(255), None),
        ] {
            let mut wire = vec![0x02, code, 0, flags, 0x11, 1, 0x40];
            if let Some(hint) = load_hint {
                wire.extend_from_slice(&[0x10, 1, hint]);
            }
            let events = crate::proto::decode_batch(&wire).unwrap();
            let feedback = NodeFeedback::default();
            let trace = outbound::timing::Trace::default();
            let (tx, _rx) = mpsc::channel(1);
            let (confirm, result) = oneshot::channel();
            let err = drive_client_recv(
                &opening_multi_udp(),
                &tx,
                &UploadGate::default(),
                &mut Some(confirm),
                &StreamTrafficGuard::new(Arc::default(), None),
                Some(&trace),
                &feedback,
                None,
                &mut OneMessage(Some(events)),
            )
            .await
            .err()
            .unwrap();
            assert!(feedback.draining.load(Ordering::Acquire));
            assert_eq!(feedback.load_hint(), load_hint);
            assert_eq!(
                trace.snapshot().remote[0]
                    .attributes
                    .get("cable.resolved_family")
                    .copied(),
                (flags & 3 != 0).then_some(f64::from(flags & 3)),
            );
            for error in [err, result.await.unwrap().unwrap_err()] {
                let failure = error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<PeerFailure>()
                    .unwrap();
                assert_eq!(failure.status().number(), code);
                assert_eq!(failure.retry_kind(), retry);
            }
        }
    }

    #[tokio::test]
    async fn abort_before_open_response_records_timing_with_unknown_address_family() {
        let events = crate::proto::decode_batch(&[0x04, 0x40, 0x11, 2, 0x60, 5]).unwrap();
        let trace = outbound::timing::Trace::default();
        let (tx, _rx) = mpsc::channel(1);
        let result = drive_client_recv(
            &opening_multi_udp(),
            &tx,
            &UploadGate::default(),
            &mut None,
            &StreamTrafficGuard::new(Arc::default(), None),
            Some(&trace),
            &NodeFeedback::default(),
            None,
            &mut OneMessage(Some(events)),
        )
        .await;
        assert!(result.is_err());
        let snapshot = trace.snapshot();
        assert_eq!(snapshot.remote[0].duration_ms, 0.005);
        assert!(!snapshot.remote[0].attributes.contains_key("cable.resolved_family"));
    }

    #[test]
    fn h3_udp_never_coalesces_between_open_ok_and_route_publication() {
        for granted in [true, false] {
            let state = opening_multi_udp();
            let gate = UploadGate::default();
            gate.publish(UploadGate::VERIFIED);
            let caps = if granted {
                crate::proto::CAP_H3_DATAGRAM
            } else {
                0
            };
            state.apply_inbound_batch(&[Event::open_ok(caps)]).unwrap();
            // The state machine has accepted OPEN_OK but the route is not installed yet.
            let path = gate.udp_path();
            assert_eq!(path, UdpPath::Single);
            gate.confirm(granted);
            let (tx, mut rx) = mpsc::channel(1);
            tx.try_send(OutboundCmd::Datagram(
                Bytes::from(vec![0; 2500]),
                Instant::now(),
            ))
            .unwrap();
            let (batch, _) = coalesce_outbound_datagrams(
                Bytes::from_static(b"first"),
                false,
                path,
                &mut rx,
                &mut None,
                &crate::UdpQueueStats::default(),
            );
            assert_eq!(batch.len(), 1);
            assert_eq!(rx.len(), 1);
            assert_eq!(
                gate.udp_path(),
                if granted {
                    UdpPath::H3Datagram
                } else {
                    UdpPath::Reliable
                }
            );
        }
    }

    #[tokio::test]
    async fn opportunistic_udp_burst_coalesces_up_to_limit_and_preserves_fin_order() {
        let stats = crate::UdpQueueStats::default();
        let (tx, mut rx) = mpsc::channel(64);
        let mut pending = None;
        let now = Instant::now();

        // 1. An H3 Datagram fallback must leave queued packets for individual path selection.
        tx.send(OutboundCmd::Datagram(Bytes::from_static(b"queued"), now))
            .await
            .unwrap();
        let (single, bytes) = coalesce_outbound_datagrams(
            Bytes::from_static(b"first"),
            false,
            UdpPath::H3Datagram,
            &mut rx,
            &mut pending,
            &stats,
        );
        assert!(matches!(single, DatagramBatch::Single(_)));
        assert_eq!(bytes, 5);
        assert!(pending.is_none());
        let _ = rx.try_recv().unwrap();

        // 2. Established burst: skip expired packet, cap at 16 packets, then coalesce remainder
        //    and stash trailing Fin in pending without reordering.
        let expired = now.checked_sub(UDP_MAX_SOJOURN + Duration::from_millis(50));
        if let Some(ts) = expired {
            tx.send(OutboundCmd::Datagram(Bytes::from_static(b"stale"), ts))
                .await
                .unwrap();
        }
        for i in 1..=17u8 {
            tx.send(OutboundCmd::Datagram(Bytes::from(vec![i; 12]), now))
                .await
                .unwrap();
        }
        tx.send(OutboundCmd::Fin).await.unwrap();

        let (batch1, len1) = coalesce_outbound_datagrams(
            Bytes::from(vec![0u8; 12]),
            false,
            UdpPath::Reliable,
            &mut rx,
            &mut pending,
            &stats,
        );
        assert_eq!(batch1.len(), crate::proto::MAX_EVENTS_PER_BATCH);
        assert_eq!(len1, 16 * 12);
        assert!(pending.is_none());
        let encoded1 = crate::proto::encode_batch(&batch1).unwrap();
        assert_eq!(encoded1[0], crate::proto::MSG_DATAGRAM_BATCH);
        assert_eq!(crate::proto::decode_batch(&encoded1).unwrap(), &batch1[..]);
        if expired.is_some() {
            assert_eq!(stats.uplink_expired.load(Ordering::Relaxed), 1);
        }

        let Some(OutboundCmd::Datagram(p16, ts16)) = next_command(&mut pending, &mut rx).await
        else {
            panic!("expected packet 16");
        };
        assert_eq!(p16.as_ref(), &[16u8; 12]);
        assert!(ts16.elapsed() <= UDP_MAX_SOJOURN);
        let (batch2, len2) = coalesce_outbound_datagrams(
            p16,
            false,
            UdpPath::Reliable,
            &mut rx,
            &mut pending,
            &stats,
        );
        assert_eq!(batch2.len(), 2);
        assert_eq!(len2, 2 * 12);
        assert!(matches!(pending, Some(OutboundCmd::Fin)));
        assert!(matches!(
            next_command(&mut pending, &mut rx).await,
            Some(OutboundCmd::Fin)
        ));

        // 3. Multi-target UDP respects the 64 KiB coalesced plaintext limit and stashes overflow.
        let target = Target {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let big_a = crate::proto::pack_multi_datagram(&target, &vec![0xaa; 32_760]).unwrap();
        let big_b = crate::proto::pack_multi_datagram(&target, &vec![0xbb; 32_760]).unwrap();
        tx.send(OutboundCmd::Datagram(big_b.clone(), now))
            .await
            .unwrap();
        let (big_batch, _) = coalesce_outbound_datagrams(
            big_a,
            true,
            UdpPath::Reliable,
            &mut rx,
            &mut pending,
            &stats,
        );
        assert_eq!(big_batch.len(), 1);
        let encoded_big = crate::proto::encode_batch(&big_batch).unwrap();
        assert_eq!(encoded_big[0], crate::proto::MSG_MULTI_DATAGRAM);
        assert!(matches!(
            next_command(&mut pending, &mut rx).await,
            Some(OutboundCmd::Datagram(pkt, _)) if pkt == big_b
        ));
    }
}
