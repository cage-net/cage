//! TUIC v5 client and server protocol over QUIC, supporting TCP and UDP (native and quic modes).

pub mod server;
mod codec;
use outbound::quic as dialer;
mod stream;
mod udp;
pub mod uri;

pub use codec::CodecError;
pub use outbound::parse_uuid;
pub use stream::TuicStream;

use futures_util::{
    FutureExt,
    future::{BoxFuture, Shared},
};
use outbound::{
    BoxStream, Connected, Connecting, ConnectingWithInfo, ConnectionInfo, Datagrams, Error, Exit,
    Outbound, Target, UdpConnecting, bind_to_interface,
};
use quinn::{ConnectionError, Endpoint, EndpointConfig};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

async fn wait_stage<T, E>(
    stage: &'static str,
    connection: Option<&quinn::Connection>,
    future: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, E> {
    outbound::timing::measure(stage, async {
    tokio::pin!(future);
    match tokio::time::timeout(Duration::from_secs(3), &mut future).await {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!(stage, connection_id = connection.map(quinn::Connection::stable_id), stats = ?connection.map(quinn::Connection::stats), "TUIC connection stage waited over 3s");
            future.await
        }
    }
    }).await
}

/// Close the connection after being continuously idle for this duration.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Migrate new requests to a separate connection if command writes stall on a reused connection.
const CONNECT_PROGRESS_TIMEOUT: Duration = Duration::from_secs(1);
/// Send a PING after receiving no packets for this duration; the peer must acknowledge it, so healthy paths see packets within this interval plus RTT.
const KEEP_ALIVE: Duration = Duration::from_secs(3);
/// Treat the path as broken (e.g., UDP blocked or egress switched) if no packets are received for this long.
/// No new requests are assigned to the connection while existing relays wait for recovery or idle timeout;
/// otherwise new request commands would buffer locally and appear to succeed while never receiving replies.
const STALE_AFTER: Duration = Duration::from_secs(10);
/// Treat the path as stalled if the oldest unacknowledged packet remains unacked for more than
/// `STALL_RTTS` smoothed RTTs and at least `STALL_MIN`.
/// Healthy paths acknowledge packets in roughly one RTT; PTO timers reset on the latest send and keep
/// getting pushed back under continuous traffic, so we don't rely on them. `STALE_AFTER` still covers connections with no unacked data.
const STALL_RTTS: u32 = 3;
const STALL_MIN: Duration = Duration::from_millis(500);
/// Cap on PTO backoff interval. Quinn backs off exponentially without bound by default, reaching 10+ seconds after a brief stall and delaying recovery until the next probe.
pub(crate) const MAX_PTO_BACKOFF: Duration = Duration::from_secs(2);
/// Packet loss measurement window. Throttled paths still trickle packets through so `STALE_AFTER` cannot catch them; detect via loss and latency instead.
const LOSS_WINDOW: Duration = Duration::from_secs(5);
/// Minimum packets sent in a window before evaluating loss rate, avoiding false positives from a few lost heartbeats.
const LOSS_MIN_SENT: u64 = 100;
/// Loss percentage threshold within a window to classify the path as degraded. Sent packets include pure ACKs, so true loss is higher than this ratio.
const LOSS_PERCENT: u64 = 10;
/// Classify the path as degraded when smoothed RTT exceeds both this multiple of min RTT and min RTT plus `RTT_MARGIN`.
const RTT_FACTOR: u32 = 4;
const RTT_MARGIN: Duration = Duration::from_millis(500);
/// Target send/receive buffer size for QUIC sockets, matching quic-go. OS defaults (~200 KiB) cannot absorb
/// a single congestion-control burst, causing heavy receiver packet drops at high bandwidth; actual size is bounded by OS limits.
const SOCKET_BUFFER: usize = 7 << 20;

/// Enlarge QUIC socket send/receive buffers. On Linux with CAP_NET_ADMIN, bypass `rmem_max`/`wmem_max` via `SO_*BUFFORCE`;
/// fall back to OS defaults on failure without affecting I/O.
pub(crate) fn enlarge_buffers(socket: &Socket) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let value = SOCKET_BUFFER as libc::c_int;
        let forced = [libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE]
            .into_iter()
            .all(|name| {
                // SAFETY: `value` is a valid integer and its length matches its type.
                unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        name,
                        (&value as *const libc::c_int).cast(),
                        std::mem::size_of_val(&value) as libc::socklen_t,
                    ) == 0
                }
            });
        if forced {
            return;
        }
    }
    for result in [
        socket.set_recv_buffer_size(SOCKET_BUFFER),
        socket.set_send_buffer_size(SOCKET_BUFFER),
    ] {
        if let Err(error) = result {
            tracing::debug!(%error, "failed to set TUIC socket buffer size");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Congestion {
    Cubic,
    Bbr,
    BbrQuiche,
    Bbr2,
    NewReno,
    /// Taut: custom congestion controller implemented in the `taut` crate.
    #[default]
    Taut,
}

/// Per-exit connection pool. Opens an additional connection in the background once every existing connection reaches `streams_per_connection` active TCP relays,
/// spreading connection-level flow control windows and per-connection packet processing (which is largely single-core); new requests keep using existing connections meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pool {
    /// Maximum number of reusable connections; evicted connections stay alive only for their in-flight relays.
    pub max_connections: usize,
    pub streams_per_connection: usize,
    /// When > 0, keep one standby connection that serves no requests until all active connections become unavailable, avoiding handshake latency.
    pub spare: usize,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            max_connections: 4,
            streams_per_connection: 16,
            spare: 1,
        }
    }
}

/// Carrier mode for UDP datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpMode {
    /// QUIC datagrams: unreliable, low-latency, fragmented when exceeding single-datagram capacity.
    #[default]
    Native,
    /// One unidirectional stream per datagram: reliable with higher overhead, not limited by datagram MTU.
    Quic,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub server: Target,
    pub uuid: [u8; 16],
    pub password: String,
    /// TLS SNI; defaults to the server address.
    pub server_name: Option<String>,
    /// TLS certificate verification name; defaults to the handshake SNI.
    pub verify_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub skip_cert_verify: bool,
    pub client_fingerprint: Option<String>,
    pub quic_version: Option<outbound::QuicVersion>,
    pub ech: Option<transport::Ech>,
    pub congestion: Congestion,
    pub udp_mode: UdpMode,
    /// Allow 0-RTT early data on session resumption; disabled by default.
    pub zero_rtt: bool,
    /// Heartbeat interval while relays are active.
    pub heartbeat: Duration,
    pub windows: outbound::QuicWindows,
    pub transmit: outbound::QuicTransmit,
    pub pool: Pool,
    /// Share a dedicated driver thread per Quinn endpoint; trades off throughput vs short-request latency, disabled by default.
    pub dedicated_drivers: bool,
}

impl Config {
    pub fn new(server: Target, uuid: [u8; 16], password: String) -> Self {
        Self {
            server,
            uuid,
            password,
            server_name: None,
            verify_name: None,
            alpn: vec![b"h3".to_vec()],
            skip_cert_verify: false,
            client_fingerprint: None,
            quic_version: None,
            ech: None,
            congestion: Congestion::default(),
            udp_mode: UdpMode::default(),
            zero_rtt: false,
            heartbeat: Duration::from_secs(10),
            windows: outbound::QuicWindows::default(),
            transmit: outbound::QuicTransmit::default(),
            pool: Pool::default(),
            dedicated_drivers: false,
        }
    }
}

/// A live QUIC connection; for 0-RTT connections, authentication is sent once the handshake completes.
pub(crate) struct Live {
    connection: quinn::Connection,
    ready: watch::Receiver<Option<Result<bool, String>>>,
    handshake: Shared<BoxFuture<'static, bool>>,
    early_data_accepted: Arc<AtomicBool>,
    /// Number of active relays on this connection.
    pub(crate) active: AtomicUsize,
    /// Total active relays across all connections for the owning exit.
    pub(crate) exit_active: Arc<AtomicUsize>,
    /// Whether this connection is currently held in standby.
    standby: AtomicBool,
    pub(crate) blocked_writers: AtomicUsize,
    pub(crate) retired: AtomicBool,
    /// Active UDP sessions: association ID -> inbound queue.
    pub(crate) udp: std::sync::Mutex<HashMap<u16, mpsc::Sender<udp::Inbound>>>,
    pub(crate) next_assoc: AtomicU16,
    probe: std::sync::Mutex<Probe>,
    pub(crate) quality_probe: outbound::quic::QuicQualityProbe,
    endpoint: Endpoint,
    /// Server address, exit, and driver needed for in-place path migration; `None` for connections dialed through an upstream outbound (no migration).
    rebind: Option<(SocketAddr, Exit, Option<Arc<dialer::ClientRuntime>>)>,
}

/// Path health checkpoint. Evaluated only when assigning requests; cumulative counters span the full interval between checks, so no background sampling is needed.
struct Probe {
    /// Cumulative received datagram count and the timestamp it last changed.
    received: u64,
    received_at: std::time::Instant,
    /// Start of the current loss-rate window and cumulative sent/lost packet counts at that time.
    window: std::time::Instant,
    sent: u64,
    lost: u64,
}

impl Probe {
    fn new(now: std::time::Instant) -> Self {
        Self {
            received: 0,
            received_at: now,
            window: now,
            sent: 0,
            lost: 0,
        }
    }

    /// Returns a reason if the path is broken or noticeably degraded. Starts a new loss window once the current one elapses.
    fn assess(
        &mut self,
        stats: &quinn::ConnectionStats,
        unacknowledged_since: Option<std::time::Instant>,
        now: std::time::Instant,
    ) -> Option<Degradation> {
        if stats.udp_rx.datagrams != self.received {
            self.received = stats.udp_rx.datagrams;
            self.received_at = now;
        } else if now - self.received_at >= STALE_AFTER {
            return Some(Degradation::Silent);
        }
        if unacknowledged_since.is_some_and(|since| {
            now.saturating_duration_since(since) >= (stats.path.rtt * STALL_RTTS).max(STALL_MIN)
        }) {
            return Some(Degradation::Unacknowledged);
        }
        let path = &stats.path;
        if path.rtt >= (path.min_rtt * RTT_FACTOR).max(path.min_rtt + RTT_MARGIN) {
            return Some(Degradation::Rtt);
        }
        if now - self.window >= LOSS_WINDOW {
            let sent = path.sent_packets - self.sent;
            let lost = path.lost_packets - self.lost;
            (self.window, self.sent, self.lost) = (now, path.sent_packets, path.lost_packets);
            if sent >= LOSS_MIN_SENT && lost * 100 >= sent * LOSS_PERCENT {
                return Some(Degradation::Loss);
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Degradation {
    /// No packets received for an extended period.
    Silent,
    /// Unacknowledged packets remained unacked for too long.
    Unacknowledged,
    Rtt,
    Loss,
}

impl Degradation {
    fn reason(self) -> &'static str {
        match self {
            Self::Silent => "no packets received for too long",
            Self::Unacknowledged => "no acknowledgments received for too long",
            Self::Rtt => "RTT increased significantly",
            Self::Loss => "packet loss rate too high",
        }
    }

    /// Path stall rather than congestion-induced degradation: rebinding to a new source port may bypass it.
    fn stalled(self) -> bool {
        matches!(self, Self::Silent | Self::Unacknowledged)
    }
}

impl Live {
    fn degradation(&self) -> Option<Degradation> {
        let stats = self.connection.stats();
        let unacknowledged_since = self.connection.unacknowledged_since();
        self.probe
            .lock()
            .unwrap()
            .assess(&stats, unacknowledged_since, std::time::Instant::now())
    }

    /// In-place migration: rebind this connection's endpoint to a fresh UDP socket (new source port) while keeping
    /// the connection, streams, and in-flight data intact; probes and retransmissions go out on the new 5-tuple. Servers accept migration by default.
    fn migrate(&self) {
        let Some((address, exit, driver)) = &self.rebind else {
            return;
        };
        let result = direct_socket(*address, *exit, driver.as_deref())
            .and_then(|socket| self.endpoint.rebind_abstract(socket));
        match result {
            Ok(()) => tracing::info!(
                connection_id = self.connection.stable_id(),
                local = ?self.endpoint.local_addr().ok(),
                "TUIC connection migrated to a new source port"
            ),
            Err(error) => tracing::warn!(
                %error,
                connection_id = self.connection.stable_id(),
                "TUIC path migration failed"
            ),
        }
    }

    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        if self.active.load(Ordering::Acquire) == 0 {
            self.connection.close(0u32.into(), b"retired");
        }
    }

    async fn wait_ready(&self) -> io::Result<bool> {
        let mut ready = self.ready.clone();
        loop {
            if let Some(result) = ready.borrow().clone() {
                return result.map_err(io::Error::other);
            }
            ready
                .changed()
                .await
                .map_err(|_| io::Error::other("connection handshake task ended"))?;
        }
    }
}

pub struct Tuic {
    connector: Arc<Connector>,
    /// Maintain connections per application exit: traffic to the server must depart via that exit to avoid looping back through local TUN.
    /// Held briefly only when selecting or registering connections, never across connection establishment.
    connections: Arc<std::sync::Mutex<HashMap<Exit, Connections>>>,
}

/// Configuration needed to establish connections; shared with background connect tasks and `Tuic`.
struct Connector {
    config: Config,
    dialer: Option<Arc<dyn Outbound>>,
    client: transport::quic::Client,
}

/// In-flight connection attempt; at most one per exit at a time, with waiters sharing the result.
type Establishing = Shared<BoxFuture<'static, Result<Arc<Live>, Arc<Error>>>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// Serve requests or expand the pool when existing connections are busy.
    Serve,
    /// Hold as a standby connection.
    Standby,
}

/// Connections belonging to a single exit.
#[derive(Default)]
struct Connections {
    /// Active connections serving requests.
    live: Vec<Arc<Live>>,
    /// Pre-established connection held out of rotation; promoted immediately without handshake latency when all serving connections fail.
    standby: Option<Arc<Live>>,
    establishing: Option<Establishing>,
    /// Active relay count for this exit, used by the standby connection to decide idleness.
    active: Arc<AtomicUsize>,
}

impl Connections {
    /// Remove closed or degraded connections.
    fn prune(&mut self) {
        self.live.retain(|live| Self::healthy(live));
        if self.standby.as_ref().is_some_and(|live| !Self::healthy(live)) {
            self.standby = None;
        }
    }

    fn healthy(live: &Live) -> bool {
        if live.connection.close_reason().is_some() {
            return false;
        }
        let Some(degradation) = live.degradation() else {
            return true;
        };
        let stats = live.connection.stats().path;
        tracing::warn!(
            connection_id = live.connection.stable_id(),
            reason = degradation.reason(),
            standby = live.standby.load(Ordering::Relaxed),
            rtt_ms = stats.rtt.as_millis() as u64,
            min_rtt_ms = stats.min_rtt.as_millis() as u64,
            sent_packets = stats.sent_packets,
            lost_packets = stats.lost_packets,
            "TUIC connection path degraded; routing new requests to another connection"
        );
        // Migrate on stall so existing relays and UDP sessions recover quickly; migrating doesn't help congestion-induced degradation.
        if degradation.stalled() && live.active.load(Ordering::Acquire) > 0 {
            live.migrate();
        }
        live.retire();
        false
    }

    /// Select an existing connection; the second element indicates the chosen connection is saturated and the pool should expand in the background. Returns `None` if none are usable.
    fn select(&mut self, tcp: bool, limits: Pool) -> (Option<Arc<Live>>, bool) {
        let ready = self
            .live
            .iter()
            .filter(|live| live.blocked_writers.load(Ordering::Relaxed) == 0)
            .min_by_key(|live| live.active.load(Ordering::Relaxed))
            .cloned();
        if let Some(live) = ready {
            let full = tcp
                && live.active.load(Ordering::Relaxed) >= limits.streams_per_connection
                && self.live.len() < limits.max_connections;
            return (Some(live), full);
        }
        if let Some(live) = self.promote(limits.max_connections) {
            return (Some(live), false);
        }
        // Datagrams are not constrained by stream flow control, so a write-stalled connection can still exchange them; UDP sessions (including DNS) need not wait for a new connection.
        if !tcp {
            let live = self.live.iter().min_by_key(|live| live.active.load(Ordering::Relaxed)).cloned();
            return (live, false);
        }
        (None, false)
    }

    fn promote(&mut self, max: usize) -> Option<Arc<Live>> {
        let live = self.standby.take()?;
        live.standby.store(false, Ordering::Relaxed);
        tracing::debug!(connection_id = live.connection.stable_id(), "promoted TUIC standby connection");
        Self::cache(&mut self.live, live.clone(), max);
        Some(live)
    }

    /// Register a newly established connection.
    fn admit(&mut self, live: Arc<Live>, purpose: Purpose, max: usize) {
        let serving = self.live.iter().any(|current| current.blocked_writers.load(Ordering::Relaxed) == 0);
        if purpose == Purpose::Standby && serving && self.standby.is_none() {
            live.standby.store(true, Ordering::Relaxed);
            self.standby = Some(live);
        } else {
            Self::cache(&mut self.live, live, max);
        }
    }

    fn cache(pool: &mut Vec<Arc<Live>>, live: Arc<Live>, max: usize) {
        if pool.iter().any(|current| Arc::ptr_eq(current, &live)) {
            return;
        }
        if pool.len() >= max {
            let index = pool
                .iter()
                .enumerate()
                .min_by_key(|(_, live)| live.active.load(Ordering::Relaxed))
                .map(|(index, _)| index)
                .unwrap();
            pool.remove(index).retire();
        }
        pool.push(live);
    }
}

fn shared_error(error: &Error) -> Error {
    match error {
        Error::InvalidTarget => Error::InvalidTarget,
        Error::Connect(error) => Error::Connect(io::Error::new(error.kind(), error.to_string())),
        Error::Protocol(message) => Error::Protocol(message.clone()),
        Error::Unsupported => Error::Unsupported,
    }
}

impl Tuic {
    pub fn new(config: Config) -> Result<Self, String> {
        Self::with_dialer(config, None)
    }

    pub fn with_dialer(config: Config, dialer: Option<Arc<dyn Outbound>>) -> Result<Self, String> {
        Self::with_node_resolver(config, dialer, None)
    }

    pub fn with_node_resolver(
        config: Config,
        dialer: Option<Arc<dyn Outbound>>,
        node_resolver: Option<transport::NodeResolver>,
    ) -> Result<Self, String> {
        if config.server.host.is_empty() || config.server.port == 0 {
            return Err("invalid server address or port".into());
        }
        let server_name = config
            .server_name
            .as_deref()
            .unwrap_or(&config.server.host);
        let ech = config
            .ech
            .clone()
            .map(|ech| transport::EchSource::new(&config.server, server_name, ech))
            .transpose()?;
        let mut transport = outbound::quic::transport_config();
        match config.congestion {
            Congestion::Cubic => transport
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default())),
            Congestion::Bbr => transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default())),
            Congestion::BbrQuiche => transport.congestion_controller_factory(Arc::new(
                quinn::congestion::QuicheBbrConfig::default(),
            )),
            Congestion::Bbr2 => transport.congestion_controller_factory(Arc::new(
                quinn::congestion::QuicheBbr2Config::default(),
            )),
            Congestion::NewReno => transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            )),
            Congestion::Taut => transport
                .congestion_controller_factory(Arc::new(taut::TautConfig::default())),
        };
        transport.keep_alive_interval(Some(KEEP_ALIVE));
        transport.max_pto_backoff(Some(MAX_PTO_BACKOFF));
        outbound::quic::apply_windows(&mut transport, config.windows);
        outbound::quic::apply_transmit(&mut transport, config.transmit);
        let client = transport::quic::Client::new(
            transport::quic::ClientOptions {
                alpn: config.alpn.clone(),
                skip_cert_verify: config.skip_cert_verify,
                zero_rtt: config.zero_rtt,
                client_fingerprint: config.client_fingerprint.clone(),
                quic_version: config.quic_version,
                verify_name: config.verify_name.clone(),
                ech,
            },
            Arc::new(transport),
        )?
        .with_node_resolver(node_resolver);
        Ok(Self {
            connector: Arc::new(Connector { config, dialer, client }),
            connections: Arc::default(),
        })
    }

    /// Obtain (or establish if necessary) a connection for this exit. Waits for establishment only when no usable connection exists, without blocking other requests.
    #[tracing::instrument(name = "tuic_connect", skip_all, fields(server = %self.connector.config.server.host, port = self.connector.config.server.port, ?exit))]
    async fn acquire(
        &self,
        exit: Exit,
        tcp: bool,
    ) -> Result<(Arc<Live>, bool, stream::ActiveGuard), Error> {
        let limits = self.connector.config.pool;
        let pending = {
            let mut connections = self.connections.lock().unwrap();
            let pool = connections.entry(exit).or_default();
            pool.prune();
            let (selected, full) = pool.select(tcp, limits);
            if full && pool.establishing.is_none() {
                // Already running in a background task; no need to wait.
                let _ = self.establish(exit, pool, Purpose::Serve);
            }
            if let Some(live) = selected {
                self.keep_standby(exit, pool);
                tracing::debug!(connection_id = live.connection.stable_id(), "reusing QUIC connection");
                return Ok((live.clone(), true, stream::ActiveGuard::new(live)));
            }
            match &pool.establishing {
                Some(establishing) => establishing.clone(),
                None => self.establish(exit, pool, Purpose::Serve),
            }
        };
        let live = wait_stage("establish", None, pending)
            .await
            .map_err(|error| shared_error(&error))?;
        // If we waited on a standby connection's establishment, promote it immediately.
        let mut connections = self.connections.lock().unwrap();
        let pool = connections.entry(exit).or_default();
        if pool.standby.as_ref().is_some_and(|standby| Arc::ptr_eq(standby, &live)) {
            pool.promote(limits.max_connections);
        }
        self.keep_standby(exit, pool);
        drop(connections);
        let reservation = stream::ActiveGuard::new(live.clone());
        Ok((live, false, reservation))
    }

    /// Establish a connection in the background and register it on completion. Independent of the triggering request so request cancellation does not abort establishment.
    fn establish(&self, exit: Exit, pool: &mut Connections, purpose: Purpose) -> Establishing {
        let connector = self.connector.clone();
        let connections = self.connections.clone();
        let active = pool.active.clone();
        let establishing = async move {
            let result = connector.establish(exit, active).await;
            let mut connections = connections.lock().unwrap();
            let pool = connections.entry(exit).or_default();
            pool.establishing = None;
            match result {
                Ok(live) => {
                    pool.admit(live.clone(), purpose, connector.config.pool.max_connections);
                    Ok(live)
                }
                Err(error) => {
                    tracing::warn!(%error, standby = purpose == Purpose::Standby, "TUIC connection establishment failed");
                    Err(Arc::new(error))
                }
            }
        }
        .boxed()
        .shared();
        tokio::spawn(establishing.clone());
        pool.establishing = Some(establishing.clone());
        establishing
    }

    /// Replenish a standby connection in the background when serving connections exist but standby is empty.
    fn keep_standby(&self, exit: Exit, pool: &mut Connections) {
        if self.connector.config.pool.spare > 0
            && pool.standby.is_none()
            && pool.establishing.is_none()
            && !pool.live.is_empty()
        {
            let _ = self.establish(exit, pool, Purpose::Standby);
        }
    }

    /// Stop assigning new requests to a reused connection whose command write stalled; existing relays continue using it.
    fn replace_blocked(&self, exit: Exit, blocked: &Arc<Live>) {
        let mut connections = self.connections.lock().unwrap();
        let pool = connections.entry(exit).or_default();
        pool.live.retain(|current| !Arc::ptr_eq(current, blocked));
        blocked.retire();
        tracing::warn!(
            connection_id = blocked.connection.stable_id(),
            "TUIC reused connection write stalled; routing new requests to another connection"
        );
    }

    #[cfg(test)]
    async fn live(&self, exit: Exit) -> Result<Arc<Live>, Error> {
        self.acquire(exit, false).await.map(|(live, _, _)| live)
    }
}

impl Connector {
    async fn establish(&self, exit: Exit, exit_active: Arc<AtomicUsize>) -> Result<Arc<Live>, Error> {
        let server_name = ::tls::normalize_server_name(
            self.config
                .server_name
                .as_deref()
                .unwrap_or(&self.config.server.host),
        );
        let mut destinations = outbound::timing::measure(
            "resolve",
            self.client.resolve(
                &self.config.server,
                server_name,
                Duration::from_secs(10),
                exit,
            ),
        )
        .await
        .map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                Error::Protocol(error.to_string())
            } else {
                Error::Connect(error)
            }
        })?;
        // Prefer IPv4 when not using DNS ECH to avoid waiting out timeouts on unreachable IPv6 addresses.
        if !self.client.uses_ech_dns() {
            destinations.sort_by_key(|d| d.address.is_ipv6());
        }
        let mut last = Error::Connect(io::Error::new(io::ErrorKind::NotFound, "domain resolved to no addresses"));
        for destination in destinations {
            match outbound::timing::measure(
                "quic-connect",
                self.establish_at(&destination, exit, exit_active.clone()),
            )
            .await
            {
                Ok(live) => return Ok(live),
                Err(error) => {
                    tracing::warn!(address = %destination.address, ?error, "TUIC connection failed");
                    last = error;
                }
            }
        }
        Err(last)
    }

    async fn establish_at(
        &self,
        destination: &transport::quic::Destination,
        exit: Exit,
        exit_active: Arc<AtomicUsize>,
    ) -> Result<Arc<Live>, Error> {
        let address = destination.address;
        let started = std::time::Instant::now();
        tracing::debug!(%address, zero_rtt = self.config.zero_rtt, "starting QUIC handshake");
        let driver = self
            .config
            .dedicated_drivers
            .then(dialer::ClientRuntime::acquire)
            .transpose()
            .map_err(Error::Connect)?;
        let runtime: Arc<dyn quinn::Runtime> = match &driver {
            Some(driver) => driver.clone(),
            None => Arc::new(quinn::TokioRuntime),
        };
        let endpoint = if let Some(dialer) = &self.dialer {
            let transport = dialer.udp_session(exit).await?;
            Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                None,
                dialer::Socket::new(
                    transport,
                    address,
                    Target {
                        host: address.ip().to_string(),
                        port: address.port(),
                    },
                ),
                runtime,
            )
            .map_err(Error::Connect)?
        } else {
            let socket = direct_socket(address, exit, driver.as_deref()).map_err(Error::Connect)?;
            Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                None,
                socket,
                runtime,
            )
            .map_err(Error::Connect)?
        };
        let rebind = self.dialer.is_none().then_some((address, exit, driver));

        let server_name = ::tls::normalize_server_name(
            self.config
                .server_name
                .as_deref()
                .unwrap_or(&self.config.server.host),
        );
        let (connection, accepted) = if let Some(client) = self.client.standard_config() {
            let connecting = endpoint
                .connect_with(client.clone(), address, server_name)
                .map_err(|error| Error::Protocol(error.to_string()))?;
            if self.config.zero_rtt {
                match connecting.into_0rtt() {
                    Ok((connection, accepted)) => (connection, Some(accepted)),
                    Err(connecting) => (connecting.await.map_err(connection_error)?, None),
                }
            } else {
                (connecting.await.map_err(connection_error)?, None)
            }
        } else {
            let connection = self
                .client
                .connect_on(&endpoint, destination, server_name)
                .await
                .map_err(|error| Error::Protocol(error.to_string()))?;
            (connection, None)
        };
        let early = accepted.is_some();
        tracing::debug!(
            connection_id = connection.stable_id(),
            early,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "QUIC connection established"
        );
        let handshake = async move {
            match accepted {
                Some(accepted) => accepted.await,
                None => true,
            }
        }
        .boxed()
        .shared();
        let confirmation = handshake.clone();
        // Reserve the authentication stream up front so early UDP unidirectional streams do not claim the first stream ID.
        let authentication = connection.open_uni().await.map_err(connection_error)?;
        let (ready_tx, ready) = watch::channel(None);
        let live = Arc::new(Live {
            connection,
            ready,
            handshake,
            early_data_accepted: Arc::new(AtomicBool::new(false)),
            active: AtomicUsize::new(0),
            exit_active,
            standby: AtomicBool::new(false),
            blocked_writers: AtomicUsize::new(0),
            retired: AtomicBool::new(false),
            udp: std::sync::Mutex::new(HashMap::new()),
            next_assoc: AtomicU16::new(0),
            probe: std::sync::Mutex::new(Probe::new(std::time::Instant::now())),
            quality_probe: outbound::quic::QuicQualityProbe::default(),
            endpoint,
            rebind,
        });
        let pending = live.clone();
        let uuid = self.config.uuid;
        let password = self.config.password.clone();
        let heartbeat = self.config.heartbeat;
        let authenticate = async move {
            let early_accepted = confirmation.await;
            if let Some(error) = pending.connection.close_reason() {
                return Err(error.to_string());
            }
            let mut authentication = if early_accepted {
                authentication
            } else {
                pending
                    .connection
                    .open_uni()
                    .await
                    .map_err(|e| e.to_string())?
            };
            // TUIC v5 uses the standard TLS exporter, so the token must be derived after the handshake completes.
            let mut token = [0u8; 32];
            pending
                .connection
                .export_keying_material(&mut token, &uuid, password.as_bytes())
                .map_err(|_| "failed to export authentication token".to_string())?;
            authentication
                .write_all(&codec::authenticate(uuid, token))
                .await
                .map_err(|e| e.to_string())?;
            authentication.finish().map_err(|e| e.to_string())?;
            tracing::debug!(
                connection_id = pending.connection.stable_id(),
                early_accepted,
                "TUIC authentication sent"
            );
            pending
                .early_data_accepted
                .store(early && early_accepted, Ordering::Release);
            tokio::spawn(maintain(pending.clone(), heartbeat));
            tokio::spawn(udp::receive_datagrams(pending.clone()));
            tokio::spawn(udp::receive_streams(pending));
            Ok(early_accepted)
        };
        if early {
            let connection = live.connection.clone();
            tokio::spawn(async move {
                let result = authenticate.await;
                if result.is_err() {
                    connection.close(0u32.into(), b"authentication setup failed");
                }
                let _ = ready_tx.send(Some(result));
            });
        } else {
            let result = authenticate.await.map_err(Error::Protocol)?;
            let _ = ready_tx.send(Some(Ok(result)));
        }
        Ok(live)
    }
}

/// Direct UDP socket to the server over the given exit with an OS-assigned local port. Shared by initial connect and in-place migration.
fn direct_socket(
    address: SocketAddr,
    exit: Exit,
    driver: Option<&dialer::ClientRuntime>,
) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    let socket = Socket::new(Domain::for_address(address), Type::DGRAM, Some(Protocol::UDP))?;
    outbound::apply_exit(SockRef::from(&socket), exit)?;
    if let Some(index) = exit.interface_index.and_then(NonZeroU32::new) {
        bind_to_interface(SockRef::from(&socket), address.is_ipv4(), index)?;
    }
    let local: SocketAddr = if address.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    enlarge_buffers(&socket);
    socket.bind(&local.into())?;
    socket.set_nonblocking(true)?;
    match driver {
        Some(driver) => driver.wrap_socket(socket.into(), exit.dscp),
        None => dialer::wrap_socket(socket.into(), exit.dscp),
    }
}

/// Periodically send heartbeats while relays are active and close the connection after prolonged idleness. Standby connections are not considered idle while their exit has active relays.
async fn maintain(live: Arc<Live>, interval: Duration) {
    let mut idle = Duration::ZERO;
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        if live.connection.close_reason().is_some() {
            return;
        }
        let busy = live.active.load(Ordering::Relaxed) > 0
            || live.standby.load(Ordering::Relaxed) && live.exit_active.load(Ordering::Relaxed) > 0;
        if busy {
            idle = Duration::ZERO;
            // Ignore send failures when the server does not support datagrams.
            let _ = live
                .connection
                .send_datagram(bytes::Bytes::copy_from_slice(&codec::heartbeat()));
        } else {
            idle += interval;
            if idle >= IDLE_TIMEOUT {
                live.connection.close(0u32.into(), b"idle");
                return;
            }
        }
    }
}

fn connection_error(error: ConnectionError) -> Error {
    match error {
        ConnectionError::TimedOut => Error::Connect(io::ErrorKind::TimedOut.into()),
        ConnectionError::Reset | ConnectionError::LocallyClosed => {
            Error::Connect(io::ErrorKind::ConnectionReset.into())
        }
        other => Error::Protocol(other.to_string()),
    }
}

impl Outbound for Tuic {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            self.connect_tcp_with_info(target, exit)
                .await
                .map(|connected| connected.io)
        })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            let command =
                codec::connect(&target.host, target.port).map_err(|_| Error::InvalidTarget)?;
            tracing::debug!(host = %target.host, port = target.port, "preparing TUIC TCP relay");
            // The cached connection may have just gone stale; rebuild once if so.
            let mut attempts = 2;
            loop {
                let (live, reused, _reservation) = self.acquire(exit, true).await?;
                match wait_stage("open-bi", Some(&live.connection), live.connection.open_bi()).await
                {
                    Ok((mut send, recv)) => {
                        let write = wait_stage(
                            "connect-command",
                            Some(&live.connection),
                            send.write_all(&command),
                        );
                        let result = if reused {
                            match tokio::time::timeout(CONNECT_PROGRESS_TIMEOUT, write).await {
                                Ok(result) => result,
                                Err(_) => {
                                    // Command bytes may have been partially written; reset this stream rather than resending the remainder on it.
                                    let _ = send.reset(0u32.into());
                                    let mut recv = recv;
                                    let _ = recv.stop(0u32.into());
                                    attempts -= 1;
                                    if attempts == 0 {
                                        return Err(Error::Connect(io::ErrorKind::TimedOut.into()));
                                    }
                                    self.replace_blocked(exit, &live);
                                    continue;
                                }
                            }
                        } else {
                            write.await
                        };
                        if let Err(error) = result {
                            if recv.is_0rtt() && !live.wait_ready().await.map_err(Error::Connect)? {
                                continue;
                            }
                            return Err(Error::Connect(error.into()));
                        }
                        let info = ConnectionInfo::new(reused, live.early_data_accepted.clone())
                            .with_node_rtt(live.connection.measured_rtt());
                        if let Some(trace) = outbound::timing::current() {
                            let weak = Arc::downgrade(&live);
                            trace.set_sampler(move || {
                                let Some(live) = weak.upgrade() else {
                                    return Default::default();
                                };
                                let stats = live.connection.stats();
                                [
                                    ("quic.connection_id", live.connection.stable_id() as f64),
                                    ("quic.rtt_ms", stats.path.rtt.as_secs_f64() * 1000.0),
                                    ("quic.min_rtt_ms", stats.path.min_rtt.as_secs_f64() * 1000.0),
                                    ("quic.cwnd_bytes", stats.path.cwnd as f64),
                                    ("quic.sent_packets", stats.path.sent_packets as f64),
                                    ("quic.lost_packets", stats.path.lost_packets as f64),
                                    (
                                        "quic.congestion_events",
                                        stats.path.congestion_events as f64,
                                    ),
                                    ("quic.rx_bytes", stats.udp_rx.bytes as f64),
                                    ("quic.tx_bytes", stats.udp_tx.bytes as f64),
                                    ("quic.peer_data_blocked", stats.frame_rx.data_blocked as f64),
                                    (
                                        "quic.peer_stream_data_blocked",
                                        stats.frame_rx.stream_data_blocked as f64,
                                    ),
                                    (
                                        "quic.active_relays",
                                        live.active.load(Ordering::Relaxed) as f64,
                                    ),
                                ]
                                .into_iter()
                                .map(|(key, value)| (key.to_owned(), value))
                                .collect()
                            });
                        }
                        tracing::debug!(connection_id = live.connection.stable_id(), stream_id = %send.id(), reused, "TUIC CONNECT command sent");
                        let stream = Box::new(TuicStream::new(send, recv, live, command.clone(), info.clone())) as BoxStream;
                        return Ok(Connected { io: stream, info });
                    }
                    Err(error) => {
                        attempts -= 1;
                        if attempts == 0 {
                            return Err(connection_error(error));
                        }
                    }
                }
            }
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            self.udp_session_with_info(exit)
                .await
                .map(|connected| connected.io)
        })
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let (live, reused, _reservation) = self.acquire(exit, false).await?;
            let info = ConnectionInfo::new(reused, live.early_data_accepted.clone())
                .with_node_rtt(live.connection.measured_rtt());
            let session = udp::TuicUdp::new(live, self.connector.config.udp_mode, info.clone())
                .map_err(Error::Connect)?;
            Ok(Connected {
                io: Box::new(session) as Box<dyn Datagrams>,
                info,
            })
        })
    }
}

#[cfg(test)]
mod zero_rtt;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn stats(received: u64, sent: u64, lost: u64, rtt_ms: u64) -> quinn::ConnectionStats {
        let mut stats = quinn::ConnectionStats::default();
        stats.udp_rx.datagrams = received;
        stats.path.sent_packets = sent;
        stats.path.lost_packets = lost;
        stats.path.rtt = Duration::from_millis(rtt_ms);
        stats.path.min_rtt = Duration::from_millis(100);
        stats
    }

    /// Throttled paths keep delivering packets and must be detected via windowed loss rate; windows with too few sent packets are ignored.
    #[test]
    fn throttled_path_is_detected_by_loss_within_window() {
        let start = Instant::now();
        let mut probe = Probe::new(start);
        assert_eq!(probe.assess(&stats(10, 1000, 300, 120), None, start), None);
        // The first window starts at connection establishment; a new window begins once it elapses.
        let next = start + LOSS_WINDOW;
        assert_eq!(
            probe.assess(&stats(20, 1000, 300, 120), None, next),
            Some(Degradation::Loss)
        );
        let next = next + LOSS_WINDOW;
        assert_eq!(probe.assess(&stats(30, 1030, 310, 120), None, next), None);
        let next = next + LOSS_WINDOW;
        assert_eq!(probe.assess(&stats(40, 1530, 330, 120), None, next), None);
        let next = next + LOSS_WINDOW;
        assert_eq!(
            probe.assess(&stats(50, 2030, 400, 120), None, next),
            Some(Degradation::Loss)
        );
    }

    #[test]
    fn inflated_rtt_silence_and_unacknowledged_probes_are_degradation() {
        let start = Instant::now();
        let mut probe = Probe::new(start);
        assert_eq!(probe.assess(&stats(1, 10, 0, 500), None, start), None);
        let rtt = probe.assess(&stats(2, 10, 0, 600), None, start);
        assert_eq!(rtt, Some(Degradation::Rtt));
        assert!(!rtt.unwrap().stalled());
        // At 120 ms RTT the threshold is floored by `STALL_MIN`; longer RTTs scale proportionally.
        let sent = start - STALL_MIN + Duration::from_millis(1);
        assert_eq!(probe.assess(&stats(2, 10, 0, 120), Some(sent), start), None);
        let stalled = probe.assess(&stats(2, 10, 0, 120), Some(start - STALL_MIN), start);
        assert_eq!(stalled, Some(Degradation::Unacknowledged));
        assert!(stalled.unwrap().stalled());
        assert_eq!(
            probe.assess(&stats(2, 10, 0, 300), Some(start - STALL_MIN), start),
            None
        );
        let later = start + STALE_AFTER;
        let silent = probe.assess(&stats(2, 10, 0, 120), None, later);
        assert_eq!(silent, Some(Degradation::Silent));
        assert!(silent.unwrap().stalled());
    }

    #[tokio::test]
    async fn migrate_rebinds_udp_socket_and_keeps_active_stream_alive() {
        use inbound::Listener as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic));
        let mut transport = quinn::TransportConfig::default();
        server::tune_transport(&mut transport);
        server_config.transport_config(Arc::new(transport));
        let endpoint = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let uuid = [9u8; 16];
        let password = "secret".to_string();
        let listener = server::Listener::new(
            endpoint,
            vec![server::User {
                uuid,
                password: password.clone(),
            }],
        )
        .unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let listen_task = tokio::spawn(async move {
            let _ = listener.serve(tx).await;
        });
        let echo_task = tokio::spawn(async move {
            while let Some(mut accepted) = rx.recv().await {
                tokio::spawn(async move {
                    let _ = accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                        .await;
                    let mut buf = [0u8; 64];
                    while let Ok(n) = accepted.stream.read(&mut buf).await {
                        if n == 0 || accepted.stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        for dedicated in [false, true] {
            let mut config = Config::new(
                Target {
                    host: "127.0.0.1".into(),
                    port: address.port(),
                },
                uuid,
                password.clone(),
            );
            config.server_name = Some("localhost".into());
            config.skip_cert_verify = true;
            config.pool.spare = 0;
            config.dedicated_drivers = dedicated;
            let client = Tuic::new(config).unwrap();
            let mut stream = client
                .connect_tcp(&Target { host: "1.1.1.1".into(), port: 80 }, Exit::default())
                .await
                .ok()
                .unwrap();
            stream.write_all(b"before").await.unwrap();
            let mut reply = [0u8; 6];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"before");

            let live = client.live(Exit::default()).await.unwrap();
            let before = live.endpoint.local_addr().unwrap();
            live.migrate();
            let after = live.endpoint.local_addr().unwrap();
            assert_ne!(before.port(), after.port(), "migration should bind a new source port");

            // Existing streams continue exchanging data over the new source port after migration.
            stream.write_all(b"after").await.unwrap();
            let mut reply2 = [0u8; 5];
            stream.read_exact(&mut reply2).await.unwrap();
            assert_eq!(&reply2, b"after");
        }

        listen_task.abort();
        echo_task.abort();
    }
}
