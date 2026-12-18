mod read_prefix;
pub use read_prefix::{read_prefix_inner, take_read_prefix, with_read_prefix};
pub mod bandwidth;
mod datagram;
mod dscp;
pub mod origin;
pub mod quality {
    pub use observation::quality::*;
}
pub mod confirmation;
pub mod link;
pub mod submission;
mod tcp_info;
pub mod tcp_tuning;
pub mod timing;
pub mod uri;
pub use observation::QualityIdentity;
pub use tcp_info::{
    ObservedTcpStream, TcpTransportInfo, observe_tcp, tcp_stream_info, tcp_transport_info,
};
pub mod relay;
pub use dscp::{Marked, set_dscp};
pub mod interfaces;
pub mod quic;

pub use config_model::{QuicVersion, TargetFamily};
pub use datagram::MAX_SEND_BATCH as MAX_UDP_SEND_BATCH;
pub use datagram::recv_udp;
pub use interfaces::interface_index;

/// Returns whether a socket connect or route probe error indicates the address family is unreachable locally.
pub fn is_route_unavailable(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::NotConnected
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::HostUnreachable
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(
                libc::EAFNOSUPPORT
                    | libc::ENETUNREACH
                    | libc::EHOSTUNREACH
                    | libc::ENETDOWN
                    | libc::EADDRNOTAVAIL
            )
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}
use socket2::SockRef;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU32, NonZeroUsize};
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// QUIC flow-control windows in bytes. Windows are credit limits rather than pre-allocated buffers; the connection receive window bounds memory used by unread peer data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicWindows {
    /// Per-stream receive window. Quinn defaults to only 1.25 MB, which caps a single stream at ~5 MB/s on a 200 ms RTT path.
    pub stream_receive: u32,
    /// Connection-wide receive window shared across unread data on all streams. Must be several times
    /// the per-stream window so a few slow readers cannot starve other streams on the same connection.
    pub receive: u32,
    /// Maximum unacknowledged bytes written across the entire connection.
    pub send: u64,
}

impl Default for QuicWindows {
    fn default() -> Self {
        Self {
            stream_receive: 8 << 20,
            receive: 32 << 20,
            send: 16 << 20,
        }
    }
}

/// QUIC transmit batching settings. Unset fields fall back to protocol defaults, or Quinn defaults (up to 10 datagrams per send and 20 per poll) if unspecified.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuicTransmit {
    /// Maximum datagrams coalesced into a single segmented send; also bounded by socket capabilities and UDP payload size.
    pub segments: Option<usize>,
    /// Maximum datagrams generated per connection driver poll before yielding to process ACKs promptly.
    pub datagrams: Option<usize>,
    /// Toggle for native macOS UDP batch send/receive.
    pub apple_batch: Option<bool>,
    /// Opt into path-adaptive sending instead of fixed batching limits.
    pub adaptive: bool,
}

impl QuicTransmit {
    /// A user-supplied fixed limit takes precedence over the adaptive policy.
    pub fn adaptive_enabled(self) -> bool {
        self.adaptive && self.segments.is_none() && self.datagrams.is_none()
    }

    /// Fills unset fields from `default`.
    pub fn or(self, default: Self) -> Self {
        if self.adaptive_enabled() {
            return Self {
                apple_batch: self.apple_batch.or(default.apple_batch),
                ..self
            };
        }
        Self {
            segments: self.segments.or(default.segments),
            datagrams: self.datagrams.or(default.datagrams),
            apple_batch: self.apple_batch.or(default.apple_batch),
            adaptive: self.adaptive || default.adaptive,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// Egress options for the underlying connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Exit {
    /// Interface index to bind the underlying socket to; uses the system routing table when `None`.
    /// For direct connections, this is the original physical interface to avoid looping back through local TUN; interface-bound outbounds override it.
    pub interface_index: Option<u32>,
    /// Bypass mark written into the on-wire IP header (DSCP); independent of local-only `SO_MARK`.
    pub dscp: Option<u8>,
    /// Unsent-data low-water mark for physical TCP sockets; preserves path-specific defaults when unset.
    pub tcp_not_sent_lowat: Option<u32>,
    pub source_ipv4: Option<std::net::Ipv4Addr>,
    pub source_ipv6: Option<std::net::Ipv6Addr>,
    /// Address-family restriction for direct target resolution (not proxy server dialing).
    pub target_family: Option<config_model::TargetFamily>,
    #[cfg(target_os = "linux")]
    pub mark: Option<u32>,
}

impl Exit {
    /// Creates an exit bound to the given interface index with default values for all other options.
    pub fn bound(interface_index: Option<u32>) -> Self {
        Self {
            interface_index,
            ..Self::default()
        }
    }

    pub fn with_defaults(mut self, defaults: Self) -> Self {
        self.interface_index = self.interface_index.or(defaults.interface_index);
        self.dscp = self.dscp.or(defaults.dscp);
        self.tcp_not_sent_lowat = self.tcp_not_sent_lowat.or(defaults.tcp_not_sent_lowat);
        self.source_ipv4 = self.source_ipv4.or(defaults.source_ipv4);
        self.source_ipv6 = self.source_ipv6.or(defaults.source_ipv6);
        self.target_family = self.target_family.or(defaults.target_family);
        #[cfg(target_os = "linux")]
        {
            self.mark = self.mark.or(defaults.mark);
        }
        self
    }

    pub fn source_address(self, ipv4: bool) -> SocketAddr {
        if ipv4 {
            (
                self.source_ipv4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            )
                .into()
        } else {
            (
                self.source_ipv6.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED),
                0,
            )
                .into()
        }
    }
}

/// Applies exit marks (DSCP and Linux `SO_MARK`) to the underlying transport socket.
pub fn apply_exit(socket: SockRef<'_>, exit: Exit) -> io::Result<()> {
    if let Some(dscp) = exit.dscp {
        set_dscp(&socket, dscp, None)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(mark) = exit.mark {
        socket.set_mark(mark)?;
    }
    let _ = (socket, exit);
    Ok(())
}

/// Optional remote open confirmation signal (such as Cage Cable's `OPEN_OK` / `OPEN_ERROR`).
pub type RemoteConfirm = tokio::sync::oneshot::Receiver<io::Result<()>>;

/// One-way receipt from the actual relay owner. It is independent of a
/// transport's logical FIN and may be published after the stream is dropped.
/// When all external [`ConnectionInfo`] handles drop without calling [`Self::approve`],
/// [`Self::wait`] resolves immediately with `false` so carriers retire without stalling.
#[derive(Default)]
pub struct FlowCompletion {
    approved: std::sync::atomic::AtomicBool,
    abandoned: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}
impl FlowCompletion {
    pub fn approve(&self) {
        self.approved
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_one();
    }
    pub fn abandon(&self) {
        self.abandoned
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_one();
    }
    pub async fn wait(&self) -> bool {
        loop {
            let notified = self.notify.notified();
            if self.approved.load(std::sync::atomic::Ordering::Acquire) {
                return true;
            }
            if self.abandoned.load(std::sync::atomic::Ordering::Acquire) {
                return false;
            }
            notified.await;
        }
    }
}

struct FlowCompletionGuard(Arc<FlowCompletion>);

impl Drop for FlowCompletionGuard {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

/// Effective properties of an outbound connection; clones share asynchronously updated early-data state and optional remote open confirmation.
#[derive(Clone, Default)]
pub struct ConnectionInfo {
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    reused: bool,
    node_rtt: Option<std::time::Duration>,
    initial_upload_consumed: bool,
    relay_buffer_size: Option<NonZeroUsize>,
    early_data_sent: std::sync::Arc<std::sync::atomic::AtomicBool>,
    early_data_accepted: std::sync::Arc<std::sync::atomic::AtomicBool>,
    remote_confirm: std::sync::Arc<std::sync::Mutex<Option<RemoteConfirm>>>,
    flow_completion: Option<Arc<FlowCompletionGuard>>,
}

impl ConnectionInfo {
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }
    pub fn with_peer_addr(mut self, addr: Option<SocketAddr>) -> Self {
        self.peer_addr = addr;
        self
    }

    pub fn with_local_addr(mut self, addr: Option<SocketAddr>) -> Self {
        self.local_addr = addr;
        self
    }
    pub fn new(
        reused: bool,
        early_data_accepted: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            reused,
            early_data_accepted,
            ..Self::default()
        }
    }

    pub fn with_remote_confirm(mut self, confirm: RemoteConfirm) -> Self {
        self.remote_confirm = std::sync::Arc::new(std::sync::Mutex::new(Some(confirm)));
        self
    }

    /// A reusable transport must obtain an explicit receipt from the actual local relay.
    pub fn with_flow_completion(mut self, receipt: Arc<FlowCompletion>) -> Self {
        self.flow_completion = Some(Arc::new(FlowCompletionGuard(receipt)));
        self
    }

    pub fn mark_flow_complete(&self) {
        if let Some(guard) = &self.flow_completion {
            guard.0.approve();
        }
    }

    pub fn take_remote_confirm(&self) -> Option<RemoteConfirm> {
        self.remote_confirm.lock().ok()?.take()
    }

    pub fn with_initial_upload_consumed(mut self, consumed: bool) -> Self {
        self.initial_upload_consumed = consumed;
        self
    }

    pub fn initial_upload_consumed(&self) -> bool {
        self.initial_upload_consumed
    }

    pub fn with_relay_buffer_size(mut self, size: usize) -> Self {
        self.relay_buffer_size = NonZeroUsize::new(size);
        self
    }

    pub fn relay_buffer_size(&self) -> Option<usize> {
        self.relay_buffer_size.map(NonZeroUsize::get)
    }

    pub fn reused(&self) -> bool {
        self.reused
    }

    /// Estimated round-trip time to the node observed by the outbound transport when opening the stream.
    pub fn with_node_rtt(mut self, rtt: Option<std::time::Duration>) -> Self {
        self.node_rtt = rtt;
        self
    }

    pub fn node_rtt(&self) -> Option<std::time::Duration> {
        self.node_rtt
    }

    pub fn zero_rtt(&self) -> bool {
        use std::sync::atomic::Ordering;
        self.early_data_sent.load(Ordering::Acquire)
            && self.early_data_accepted.load(Ordering::Acquire)
    }

    /// Marks early data as sent; call only after actually writing an early command or payload.
    pub fn mark_early_data_sent(&self) {
        self.early_data_sent
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Snapshot observable metadata for closed-session history without retaining active lifecycle guards.
    pub fn without_lifecycle_handles(&self) -> Self {
        Self {
            local_addr: self.local_addr,
            peer_addr: self.peer_addr,
            reused: self.reused,
            node_rtt: self.node_rtt,
            initial_upload_consumed: self.initial_upload_consumed,
            relay_buffer_size: self.relay_buffer_size,
            early_data_sent: self.early_data_sent.clone(),
            early_data_accepted: self.early_data_accepted.clone(),
            remote_confirm: std::sync::Arc::new(std::sync::Mutex::new(None)),
            flow_completion: None,
        }
    }
}

/// Data channel paired with protocol-agnostic connection metadata.
pub struct Connected<T> {
    pub io: T,
    pub info: ConnectionInfo,
}

pub type ConnectingWithInfo<'a, T> =
    Pin<Box<dyn Future<Output = Result<Connected<T>, Error>> + Send + 'a>>;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

pub type BoxStream = Box<dyn Stream>;

/// Unwraps a raw `TcpStream` (e.g. from a direct outbound) for in-kernel forwarding; returns other streams unchanged.
pub fn into_tcp(stream: BoxStream) -> Result<TcpStream, BoxStream> {
    if !(&*stream as &dyn std::any::Any).is::<TcpStream>() {
        return Err(stream);
    }
    let stream: Box<dyn std::any::Any + Send> = stream;
    Ok(*stream.downcast().expect("verified to be TcpStream"))
}
pub type Connecting<'a> = Pin<Box<dyn Future<Output = Result<BoxStream, Error>> + Send + 'a>>;

#[derive(Debug)]
pub enum Error {
    InvalidTarget,
    Connect(io::Error),
    /// Proxy protocol failure (e.g. TLS handshake rejected or server closed the connection).
    Protocol(String),
    /// Requested capability is unsupported by this outbound (e.g. upstream rejects UDP relay).
    Unsupported,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidTarget => f.write_str("invalid target address"),
            Error::Connect(error) => write!(f, "connection failed: {error}"),
            Error::Protocol(message) => f.write_str(message),
            Error::Unsupported => f.write_str("outbound does not support this connection type"),
        }
    }
}

pub type Io<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;
pub type UdpConnecting<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn Datagrams>, Error>> + Send + 'a>>;

/// A bidirectional UDP datagram session over an outbound. Each datagram carries its peer address, allowing one session to communicate with multiple destinations.
///
/// Sends and receives are independent and may run concurrently; `recv_from` must be cancel-safe (dropping the future must not lose datagrams).
/// Returning an error indicates the session is no longer usable; per-datagram errors (such as oversized payloads) should be dropped internally rather than failing the session.
pub trait Datagrams: Send + Sync {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()>;

    /// Whether this outbound supports sending multiple datagrams to the same destination in one call for the given port.
    fn supports_send_batch(&self, _port: u16) -> bool {
        false
    }

    /// Sends a non-empty prefix of `payloads` in order and returns the number sent. On error, no datagrams were processed in this call.
    fn send_batch<'a>(&'a self, target: &'a Target, payloads: &'a [&'a [u8]]) -> Io<'a, usize> {
        Box::pin(async move {
            let Some(payload) = payloads.first() else {
                return Ok(0);
            };
            self.send_to(target, payload).await?;
            Ok(1)
        })
    }

    /// Returns the source address and payload of the next received datagram.
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)>;

    /// Stream-backed associations can shut down the send half independently while continuing to receive replies.
    fn supports_half_close(&self) -> bool { false }
    fn shutdown_send(&self) -> Io<'_, ()> { Box::pin(async { Ok(()) }) }

    /// IP packet MTU carrying datagrams, including IP and UDP headers; `None` if not constrained by a tunnel.
    /// Nested tunnels shrink their inner MTU accordingly so outer packets are not dropped by the upstream tunnel.
    fn mtu(&self) -> Option<usize> {
        None
    }
}

/// A fixed association binds its target at open. A multi-target association
/// carries a destination in each datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpAssociation {
    Fixed,
    Multi,
}

/// A pending transport allows the first send before confirmation. Do not
/// publish association success (or retry a send) while OPEN is unresolved.
pub async fn submit_initial_datagram(
    mut connected: Connected<Box<dyn Datagrams>>,
    target: &Target,
    payload: &[u8],
) -> Result<Connected<Box<dyn Datagrams>>, Error> {
    if let Some(confirm) = connected.info.take_remote_confirm() {
        if !connected.info.initial_upload_consumed() {
            connected
                .io
                .send_to(target, payload)
                .await
                .map_err(Error::Connect)?;
            connected.info = connected.info.with_initial_upload_consumed(true);
        }
        confirm
            .await
            .map_err(|_| Error::Connect(io::ErrorKind::ConnectionAborted.into()))?
            .map_err(Error::Connect)?;
    }
    Ok(connected)
}

pub trait Outbound: Send + Sync {
    /// Returns the concrete member selected for this request by a dynamic outbound; static outbounds return `None`.
    /// DNS pools connections per selected member so group changes do not reuse stale member connections.
    fn selected_outbound(&self) -> Option<Arc<dyn Outbound>> {
        None
    }

    /// Pins the selected member for a specific upstream host before DNS connection pool lookup, so subsequent calls use only that member.
    fn selected_outbound_for(&self, _host: &str) -> Option<Arc<dyn Outbound>> {
        self.selected_outbound()
    }

    /// Tracks per-request load for dynamic DNS outbounds without extending the guard lifetime across pooled connection reuse.
    fn request_guard(&self) -> Option<bandwidth::RequestGuard> {
        None
    }

    /// Opens a TCP connection to `target`. The returned stream has completed the outbound handshake and is ready for application data.
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a>;

    /// Opens a TCP connection along with effective connection metadata; protocols without metadata use the default implementation.
    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            self.connect_tcp(target, exit).await.map(|io| Connected {
                io,
                info: ConnectionInfo::default(),
            })
        })
    }

    /// Opens a TCP connection with initial upload data already available; supporting protocols may coalesce it with the open header (and set `initial_upload_consumed`).
    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        _initial_upload: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.connect_tcp_with_info(target, exit)
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            self.udp_session(exit).await.map(|io| Connected {
                io,
                info: ConnectionInfo::default(),
            })
        })
    }

    /// Establish an association for a target known before the first datagram.
    fn connect_udp_target<'a>(
        &'a self,
        _target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        self.udp_session_with_info(exit)
    }

    /// Even an empty payload represents one datagram. The caller sends it
    /// only if initial_upload_consumed is false.
    /// Keep wrapper policy, address translation and accounting on the send path.
    fn connect_udp_with_initial<'a>(
        &'a self,
        association: UdpAssociation,
        target: &'a Target,
        exit: Exit,
        payload: &'a [u8],
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let connected = confirmation::scope(confirmation::Policy::PipelinedPending, async {
                match association {
                    UdpAssociation::Fixed => self.connect_udp_target(target, exit).await,
                    UdpAssociation::Multi => self.udp_session_with_info(exit).await,
                }
            })
            .await?;
            submit_initial_datagram(connected, target, payload).await
        })
    }

    /// Opens a UDP session. Unsupported by default.
    fn udp_session<'a>(&'a self, _exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async { Err(Error::Unsupported) })
    }

    /// Notify the outbound transport that the host network path changed (e.g., Wi-Fi <-> cellular roam).
    fn notify_network_change<'a>(
        &'a self,
        _exit: Exit,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

/// Direct outbound.
pub struct Direct;

impl Outbound for Direct {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move { Ok(Box::new(dial_tcp(target, exit).await?) as BoxStream) })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            let tcp = dial_tcp(target, exit).await?;
            let info = ConnectionInfo::default()
                .with_local_addr(tcp.local_addr().ok())
                .with_peer_addr(tcp.peer_addr().ok());
            Ok(Connected {
                io: Box::new(tcp) as BoxStream,
                info,
            })
        })
    }

    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let address = if target.host.parse::<IpAddr>().is_ok() {
                resolve_address(target, exit.target_family).await
            } else {
                timing::measure("resolve", resolve_address(target, exit.target_family)).await
            }
            .map_err(Error::Connect)?
            .ok_or(Error::InvalidTarget)?;
            let socket = bind_udp(exit, address.is_ipv6()).map_err(Error::Connect)?;
            #[cfg(target_vendor = "apple")]
            // Darwin defaults to a 9 KiB UDP send buffer. A single datagram must fit.
            SockRef::from(&socket)
                .set_send_buffer_size(64 * 1024)
                .map_err(Error::Connect)?;
            socket.connect(address).await.map_err(Error::Connect)?;
            let info = ConnectionInfo::default().with_peer_addr(Some(address));
            let io = Box::new(ConnectedUdp {
                socket,
                target: target.clone(),
            });
            Ok(Connected {
                io: io as Box<dyn Datagrams>,
                info,
            })
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { Ok(Box::new(DirectUdp::new(exit)) as Box<dyn Datagrams>) })
    }
}

/// Outbound that binds underlying sockets to a specific interface, resolving the service or device name on each connection to override the incoming exit.
/// Fails without falling back to another interface if the configured interface is unavailable.
pub struct Bound {
    inner: Arc<dyn Outbound>,
    interface: String,
}

impl Bound {
    pub fn new(inner: Arc<dyn Outbound>, interface: String) -> Self {
        Self { inner, interface }
    }

    fn exit(&self, mut exit: Exit) -> Result<Exit, Error> {
        let index = interface_index(&self.interface).ok_or_else(|| {
            Error::Connect(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface '{}' is unavailable", self.interface),
            ))
        })?;
        exit.interface_index = Some(index);
        Ok(exit)
    }
}

impl Outbound for Bound {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move { self.inner.connect_tcp(target, self.exit(exit)?).await })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            self.inner
                .connect_tcp_with_info(target, self.exit(exit)?)
                .await
        })
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial_upload: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            self.inner
                .connect_tcp_with_initial(target, self.exit(exit)?, initial_upload)
                .await
        })
    }

    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            self.inner
                .connect_udp_target(target, self.exit(exit)?)
                .await
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { self.inner.udp_session(self.exit(exit)?).await })
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move { self.inner.udp_session_with_info(self.exit(exit)?).await })
    }
}

/// Creates an unconnected UDP socket bound according to `exit`.
pub fn bind_udp(exit: Exit, ipv6: bool) -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        if ipv6 {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if ipv6 {
        socket.set_only_v6(true)?;
    }
    apply_exit(SockRef::from(&socket), exit)?;
    if let Some(index) = exit.interface_index.and_then(NonZeroU32::new) {
        bind_to_interface(SockRef::from(&socket), !ipv6, index)?;
    }
    let local = exit.source_address(!ipv6);
    socket.bind(&local.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

struct ConnectedUdp {
    socket: UdpSocket,
    target: Target,
}

impl Datagrams for ConnectedUdp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if *target != self.target {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            self.socket.send(payload).await?;
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let (payload, _) = recv_udp(&self.socket).await?;
            Ok((self.target.clone(), payload))
        })
    }
}

struct DirectUdp {
    exit: Exit,
    ipv4: tokio::sync::OnceCell<UdpSocket>,
    ipv6: tokio::sync::OnceCell<UdpSocket>,
    bound: tokio::sync::Notify,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gso_disabled: std::sync::atomic::AtomicBool,
}

impl DirectUdp {
    fn new(exit: Exit) -> Self {
        Self {
            exit,
            ipv4: tokio::sync::OnceCell::new(),
            ipv6: tokio::sync::OnceCell::new(),
            bound: tokio::sync::Notify::new(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gso_disabled: std::sync::atomic::AtomicBool::new(false),
        }
    }

    async fn socket(&self, ipv6: bool) -> io::Result<&UdpSocket> {
        let cell = if ipv6 { &self.ipv6 } else { &self.ipv4 };
        let mut newly_bound = false;
        let socket = cell
            .get_or_try_init(|| async {
                let socket = bind_udp(self.exit, ipv6)?;
                newly_bound = true;
                Ok::<_, io::Error>(socket)
            })
            .await?;
        if newly_bound {
            self.bound.notify_waiters();
        }
        Ok(socket)
    }

    fn source_target(source: SocketAddr) -> Target {
        Target {
            host: source.ip().to_string(),
            port: source.port(),
        }
    }
}

impl Datagrams for DirectUdp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let Some(mut address) = resolve_address(target, self.exit.target_family).await? else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid UDP target address",
                ));
            };
            if let SocketAddr::V6(ref mut v6) = address
                && v6.scope_id() == 0
                && v6.ip().is_unicast_link_local()
                && let Some(index) = self.exit.interface_index
            {
                v6.set_scope_id(index);
            }
            // Only report Sent after an actual send succeeds; bind per-family sockets lazily to halve idle handles.
            let socket = self.socket(address.is_ipv6()).await?;
            socket.send_to(payload, address).await?;
            Ok(())
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn supports_send_batch(&self, _port: u16) -> bool {
        !self.gso_disabled.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn send_batch<'a>(&'a self, target: &'a Target, payloads: &'a [&'a [u8]]) -> Io<'a, usize> {
        Box::pin(async move {
            use std::sync::atomic::Ordering;

            let Some(first) = payloads.first() else {
                return Ok(0);
            };
            let count = datagram::segment_count(payloads);
            if count > 1 && self.supports_send_batch(target.port) {
                let Some(address) = resolve_address(target, self.exit.target_family).await? else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid UDP target address",
                    ));
                };
                let socket = self.socket(address.is_ipv6()).await?;
                if datagram::send_segmented(socket, address, &payloads[..count])
                    .await
                    .is_ok()
                {
                    return Ok(count);
                }
                // The kernel, NIC, or path may reject GSO segmentation. Retry the first datagram on the same socket to preserve ordering and error semantics.
                self.gso_disabled.store(true, Ordering::Relaxed);
                socket.send_to(first, address).await?;
            } else {
                self.send_to(target, first).await?;
            }
            Ok(1)
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            loop {
                let notified = self.bound.notified();
                tokio::pin!(notified);
                // Register the notification before checking family slots to avoid missing a concurrent first bind of the other family.
                notified.as_mut().enable();
                let (buffer, source) = match (self.ipv4.get(), self.ipv6.get()) {
                    (Some(v4), Some(v6)) => tokio::select! {
                        received = recv_udp(v4) => received?,
                        received = recv_udp(v6) => received?,
                    },
                    (Some(v4), None) => tokio::select! {
                        received = recv_udp(v4) => received?,
                        _ = &mut notified => continue,
                    },
                    (None, Some(v6)) => tokio::select! {
                        received = recv_udp(v6) => received?,
                        _ = &mut notified => continue,
                    },
                    (None, None) => {
                        notified.await;
                        continue;
                    }
                };
                return Ok((Self::source_target(source), buffer));
            }
        })
    }
}

/// Resolves a target address, preserving resolution errors for protocol-layer reporting.
async fn resolve_address(
    target: &Target,
    family: Option<config_model::TargetFamily>,
) -> io::Result<Option<SocketAddr>> {
    if target.port == 0 {
        return Ok(None);
    }
    if let Ok(address) = target.host.parse::<IpAddr>() {
        return Ok(family
            .is_none_or(|family| family.allows(address))
            .then_some(SocketAddr::new(address, target.port)));
    }
    if target.host.is_empty() {
        return Ok(None);
    }
    tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .map_err(target_resolution_error)?
        .find(|address| family.is_none_or(|family| family.allows(address.ip())))
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "domain resolved to no addresses"))
}

fn target_resolution_error(error: io::Error) -> io::Error {
    let kind = if error.kind() == io::ErrorKind::TimedOut {
        io::ErrorKind::TimedOut
    } else {
        io::ErrorKind::NotFound
    };
    io::Error::new(kind, format!("failed to resolve target: {error}"))
}

/// Preserve DNS preference while alternating address families, preventing a dead
/// first-family route from serially delaying the other family.
pub fn interleave_address_families<T>(items: Vec<T>, ipv6: impl Fn(&T) -> bool) -> Vec<T> {
    let Some(first) = items.first() else {
        return items;
    };
    let prefer_v6 = ipv6(first);
    let (mut preferred, mut alternate): (
        std::collections::VecDeque<T>,
        std::collections::VecDeque<T>,
    ) = items.into_iter().partition(|x| ipv6(x) == prefer_v6);
    let mut out = Vec::with_capacity(preferred.len() + alternate.len());
    while !preferred.is_empty() || !alternate.is_empty() {
        if let Some(item) = preferred.pop_front() {
            out.push(item);
        }
        if let Some(item) = alternate.pop_front() {
            out.push(item);
        }
    }
    out
}

/// Race only connection establishment, never application payload. Failed
/// attempts start the next immediately; otherwise stagger by 250 ms.
pub async fn staggered_connect<C, O, E, F, Fut>(
    candidates: Vec<C>,
    launch: F,
    last: E,
) -> Result<O, E>
where
    C: Send + 'static,
    O: Send + 'static,
    E: Send + 'static,
    F: Fn(C) -> Fut,
    Fut: std::future::Future<Output = Result<O, E>> + Send + 'static,
{
    staggered_connect_with_error(candidates, launch, last, |_, error| error).await
}

async fn staggered_connect_with_error<C, O, E, F, Fut>(
    candidates: Vec<C>,
    launch: F,
    mut last: E,
    select_error: impl Fn(E, E) -> E,
) -> Result<O, E>
where
    C: Send + 'static,
    O: Send + 'static,
    E: Send + 'static,
    F: Fn(C) -> Fut,
    Fut: std::future::Future<Output = Result<O, E>> + Send + 'static,
{
    let mut candidates = candidates.into_iter();
    let Some(first) = candidates.next() else {
        return Err(last);
    };
    let Some(second) = candidates.next() else {
        return launch(first).await;
    };
    let mut pending = std::iter::once(second).chain(candidates).peekable();
    let mut attempts = tokio::task::JoinSet::new();
    attempts.spawn(launch(first));
    let delay = tokio::time::sleep(std::time::Duration::from_millis(250));
    tokio::pin!(delay);
    loop {
        if attempts.is_empty() && pending.peek().is_none() {
            return Err(last);
        }
        tokio::select! {
            biased;
            result = attempts.join_next(), if !attempts.is_empty() => {
                match result {
                    Some(Ok(Ok(connected))) => { attempts.abort_all(); return Ok(connected); }
                    Some(Ok(Err(error))) => last = select_error(last, error),
                    _ => {}
                }
                if let Some(candidate) = pending.next() { attempts.spawn(launch(candidate)); delay.as_mut().reset(tokio::time::Instant::now() + std::time::Duration::from_millis(250)); }
            }
            _ = &mut delay, if pending.peek().is_some() && attempts.len() < 4 => {
                attempts.spawn(launch(pending.next().unwrap()));
                delay.as_mut().reset(tokio::time::Instant::now() + std::time::Duration::from_millis(250));
            }
        }
    }
}

fn prefer_connection_refused(previous: io::Error, error: io::Error) -> io::Error {
    if previous.kind() == io::ErrorKind::ConnectionRefused {
        previous
    } else {
        error
    }
}

/// Establishes a TCP connection to `target`, binding to the exit interface if configured.
pub async fn dial_tcp(target: &Target, exit: Exit) -> Result<TcpStream, Error> {
    let exit = Exit {
        tcp_not_sent_lowat: exit.tcp_not_sent_lowat.or_else(tcp_tuning::current),
        ..exit
    };
    if target.host.is_empty() || target.port == 0 {
        return Err(Error::InvalidTarget);
    }
    let addresses: Vec<SocketAddr> = match target.host.parse::<IpAddr>() {
        Ok(address) => vec![SocketAddr::new(address, target.port)],
        Err(_) => timing::measure(
            "resolve",
            tokio::net::lookup_host((target.host.as_str(), target.port)),
        )
        .await
        .map_err(|error| Error::Connect(target_resolution_error(error)))?
        .collect(),
    };
    let addresses = interleave_address_families(
        addresses
            .into_iter()
            .filter(|address| {
                exit.target_family
                    .is_none_or(|family| family.allows(address.ip()))
            })
            .map(|mut address| {
                if let SocketAddr::V6(ref mut v6) = address
                    && v6.scope_id() == 0
                    && v6.ip().is_unicast_link_local()
                    && let Some(index) = exit.interface_index
                {
                    v6.set_scope_id(index);
                }
                address
            })
            .collect(),
        SocketAddr::is_ipv6,
    );
    let trace = timing::current();
    let (stream, elapsed) = staggered_connect_with_error(
        addresses,
        |address| {
            let trace = trace.clone();
            async move {
                let started = std::time::Instant::now();
                let connect = timing::measure("tcp-connect", connect_address(address, exit));
                let stream = match trace {
                    Some(trace) => trace.scope(connect).await,
                    None => connect.await,
                }?;
                Ok((stream, started.elapsed()))
            }
        },
        io::Error::new(io::ErrorKind::NotFound, "domain resolved to no addresses"),
        prefer_connection_refused,
    )
    .await
    .map_err(Error::Connect)?;
    if let Some(reporter) = observation::quality::current_reporter() {
        let rtt = tcp_transport_info(&stream)
            .and_then(|info| info.rtt)
            .unwrap_or(elapsed);
        reporter.record_rtt(rtt);
    }
    Ok(stream)
}

/// Configures TCP streams with `TCP_NODELAY`, a low unsent-data watermark (to limit multiplexed head-of-line bufferbloat), and kernel keepalive probes.
pub fn configure_tcp(stream: &TcpStream) -> io::Result<()> {
    configure_tcp_with_override(stream, tcp_tuning::current())
}

pub fn configure_tcp_relay(stream: &TcpStream) -> io::Result<()> {
    configure_tcp_relay_with_override(stream, tcp_tuning::current())
}

pub fn configure_tcp_with_override(stream: &TcpStream, lowat: Option<u32>) -> io::Result<()> {
    configure_tcp_with_lowat(stream, lowat, 128 * 1024)
}

pub fn configure_tcp_relay_with_override(stream: &TcpStream, lowat: Option<u32>) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    SockRef::from(stream).set_nosigpipe(true)?;
    configure_tcp_with_lowat(stream, lowat, 256 * 1024)
}

/// Sets the kernel TCP unsent-data low-water mark (0 restores the system default).
pub fn set_tcp_not_sent_lowat(stream: &TcpStream, lowat: u32) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use std::os::fd::AsRawFd;
        #[cfg(target_vendor = "apple")]
        const TCP_NOTSENT_LOWAT: libc::c_int = 0x201;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const TCP_NOTSENT_LOWAT: libc::c_int = 25;
        // Limit unsent queued bytes while preserving kernel send/receive buffer autotuning.
        let result = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                TCP_NOTSENT_LOWAT,
                (&raw const lowat).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let _ = (stream, lowat);
    Ok(())
}

fn configure_tcp_with_lowat(
    stream: &TcpStream,
    lowat: Option<u32>,
    default: u32,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    if lowat.is_some() {
        tcp_tuning::apply_override(stream, lowat)?;
    } else {
        let _ = set_tcp_not_sent_lowat(stream, default);
    }
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(60))
        .with_interval(std::time::Duration::from_secs(15));
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    let keepalive = keepalive.with_retries(4);
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive);
    Ok(())
}

async fn connect_address(address: SocketAddr, exit: Exit) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    apply_exit(SockRef::from(&socket), exit)?;
    if let Some(index) = exit.interface_index.and_then(NonZeroU32::new) {
        bind_to_interface(SockRef::from(&socket), address.is_ipv4(), index)?;
    }
    let source = exit.source_address(address.is_ipv4());
    if !source.ip().is_unspecified() {
        socket.bind(source)?;
    }
    let stream = socket.connect(address).await?;
    configure_tcp_with_override(&stream, exit.tcp_not_sent_lowat)?;
    Ok(stream)
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidUuid;

/// Parses a UUID in `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` format (hyphens optional).
pub fn parse_uuid(text: &str) -> Result<[u8; 16], InvalidUuid> {
    let digits: Vec<u8> = text.bytes().filter(|byte| *byte != b'-').collect();
    let dashes = text.len() - digits.len();
    if digits.len() != 32 || (dashes != 0 && (dashes != 4 || text.len() != 36)) {
        return Err(InvalidUuid);
    }
    let mut uuid = [0u8; 16];
    for (byte, pair) in uuid.iter_mut().zip(digits.chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| InvalidUuid)?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| InvalidUuid)?;
    }
    Ok(uuid)
}

/// Binds a socket to the specified network interface. Requires `CAP_NET_RAW` on Linux.
#[cfg(target_vendor = "apple")]
pub fn bind_to_interface(socket: SockRef<'_>, ipv4: bool, index: NonZeroU32) -> io::Result<()> {
    if ipv4 {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_to_interface(socket: SockRef<'_>, _: bool, index: NonZeroU32) -> io::Result<()> {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: Buffer length is IF_NAMESIZE, meeting the requirement of if_indextoname.
    if unsafe { libc::if_indextoname(index.get(), name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: if_indextoname writes a NUL-terminated string on success.
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
    socket.bind_device(Some(name.to_bytes()))
}

#[cfg(target_os = "windows")]
pub fn bind_to_interface(socket: SockRef<'_>, ipv4: bool, index: NonZeroU32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, WSAGetLastError, setsockopt,
    };
    let value = if ipv4 {
        index.get().to_be()
    } else {
        index.get()
    };
    let (level, option) = if ipv4 {
        (IPPROTO_IP, IP_UNICAST_IF)
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF)
    };
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            (&value as *const u32).cast(),
            4,
        )
    } != 0
    {
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    } else {
        Ok(())
    }
}
#[cfg(not(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    target_os = "windows"
)))]
pub fn bind_to_interface(_: SockRef<'_>, _: bool, _: NonZeroU32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "binding to an egress interface is not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_not_sent_lowat_preserves_defaults_and_accepts_overrides() {
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let read_lowat = || {
            let mut value = 0u32;
            let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        tcp.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        25,
                        (&mut value as *mut u32).cast(),
                        &mut len,
                    )
                },
                0
            );
            value
        };
        configure_tcp(&tcp).unwrap();
        assert_eq!(read_lowat(), 128 * 1024);
        configure_tcp_relay(&tcp).unwrap();
        assert_eq!(read_lowat(), 256 * 1024);
        for bytes in [0, 16 * 1024, 256 * 1024] {
            set_tcp_not_sent_lowat(&tcp, bytes).unwrap();
            assert_eq!(read_lowat(), bytes);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_tuning_isolated_between_outbound_configurations() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target(listener.local_addr().unwrap().port());
        let first = tcp_tuning::Tuned::wrap(Arc::new(Direct), Some(0));
        let second = tcp_tuning::Tuned::wrap(Arc::new(Direct), Some(512 * 1024));
        let (a, b, c) = tokio::join!(
            first.connect_tcp(&target, Exit::default()),
            second.connect_tcp(&target, Exit::default()),
            Direct.connect_tcp(&target, Exit::default()),
        );
        for (stream, expected) in [(a, 0), (b, 512 * 1024), (c, 128 * 1024)] {
            let stream = stream.unwrap();
            let tcp = (&*stream as &dyn std::any::Any)
                .downcast_ref::<TcpStream>()
                .unwrap();
            let mut value = 0u32;
            let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        tcp.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        25,
                        (&mut value as *mut u32).cast(),
                        &mut len,
                    )
                },
                0
            );
            assert_eq!(value, expected);
        }
    }

    fn target(port: u16) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port,
        }
    }

    async fn echo_listener() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    while let Ok(count) = stream.read(&mut buffer).await {
                        if count == 0 || stream.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    async fn round_trip(stream: &mut BoxStream) {
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
    }

    #[test]
    fn parses_uuids() {
        let expected = [
            0xf8, 0x1c, 0x4f, 0x7a, 0x3b, 0x5d, 0x4e, 0x9a, 0x8c, 0x21, 0x0a, 0xbc, 0xde, 0xf0,
            0x12, 0x34,
        ];
        assert_eq!(
            parse_uuid("f81c4f7a-3b5d-4e9a-8c21-0abcdef01234"),
            Ok(expected)
        );
        assert_eq!(parse_uuid("F81C4F7A3B5D4E9A8C210ABCDEF01234"), Ok(expected));
        for invalid in [
            "",
            "f81c4f7a-3b5d-4e9a-8c21-0abcdef0123",
            "f81c4f7a-3b5d-4e9a-8c21-0abcdef0123g",
            "f81c4f7a3b5d-4e9a-8c21-0abcdef01234",
        ] {
            assert_eq!(parse_uuid(invalid), Err(InvalidUuid), "{invalid}");
        }
    }

    #[tokio::test]
    async fn direct_connects_and_rejects_invalid_targets() {
        let port = echo_listener().await;
        round_trip(
            &mut Direct
                .connect_tcp(&target(port), Exit::default())
                .await
                .unwrap(),
        )
        .await;
        for invalid in [
            Target {
                host: String::new(),
                port: 80,
            },
            target(0),
        ] {
            let result = Direct.connect_tcp(&invalid, Exit::default()).await;
            assert!(matches!(result, Err(Error::InvalidTarget)));
        }
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn direct_binds_to_the_given_interface() {
        let port = echo_listener().await;
        // SAFETY: The name is a valid NUL-terminated string.
        let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        assert_ne!(index, 0);
        let exit = Exit {
            interface_index: Some(index),
            ..Exit::default()
        };
        round_trip(&mut Direct.connect_tcp(&target(port), exit).await.unwrap()).await;
        // Binding to loopback makes non-loopback networks unreachable, proving the bind took effect.
        let elsewhere = Target {
            host: "198.51.100.1".into(),
            port: 9,
        };
        assert!(matches!(
            Direct.connect_tcp(&elsewhere, exit).await,
            Err(Error::Connect(_))
        ));
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn bound_overrides_the_original_exit() {
        let port = echo_listener().await;
        let bound = Bound::new(Arc::new(Direct), "lo0".into());
        // Even with a nonexistent original exit interface index, the connection succeeds via the bound interface.
        let exit = Exit {
            interface_index: Some(u32::MAX),
            ..Exit::default()
        };
        round_trip(&mut bound.connect_tcp(&target(port), exit).await.unwrap()).await;
        let elsewhere = Target {
            host: "198.51.100.1".into(),
            port: 9,
        };
        assert!(matches!(
            bound.connect_tcp(&elsewhere, Exit::default()).await,
            Err(Error::Connect(_))
        ));
    }

    #[tokio::test]
    async fn bound_fails_without_falling_back_when_the_interface_is_missing() {
        let port = echo_listener().await;
        let bound = Bound::new(Arc::new(Direct), "pxmissing0".into());
        assert!(matches!(
            bound.connect_tcp(&target(port), Exit::default()).await,
            Err(Error::Connect(_))
        ));
        assert!(matches!(
            bound.udp_session(Exit::default()).await,
            Err(Error::Connect(_))
        ));
    }

    async fn udp_echo() -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((count, peer)) = socket.recv_from(&mut buffer).await {
                let _ = socket.send_to(&buffer[..count], peer).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn direct_udp_echoes_and_reports_the_source() {
        let port = udp_echo().await;
        let session = Direct.udp_session(Exit::default()).await.unwrap();
        session.send_to(&target(port), b"ping").await.unwrap();
        let (source, payload) = session.recv_from().await.unwrap();
        assert_eq!(payload, b"ping");
        assert_eq!(source, target(port));
        // An invalid target returns a clear error while leaving the session usable.
        assert_eq!(
            session.send_to(&target(0), b"x").await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        session.send_to(&target(port), b"pong").await.unwrap();
        assert_eq!(session.recv_from().await.unwrap().1, b"pong");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn direct_udp_batch_preserves_order_boundaries_and_single_send_fallback() {
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let payloads: &[&[u8]] = &[b"first", b"other", b"shorter?", b"", b"", b"tail"];
        for (host, port) in [("127.0.0.1", 0), ("::1", 0)] {
            let receiver = UdpSocket::bind((host, port)).await.unwrap();
            let target = Target {
                host: host.into(),
                port: receiver.local_addr().unwrap().port(),
            };
            let session = DirectUdp::new(Exit::default());
            for fallback in [false, true] {
                if fallback {
                    session.gso_disabled.store(true, Ordering::Relaxed);
                }
                let mut offset = 0;
                while offset < payloads.len() {
                    let sent = session
                        .send_batch(&target, &payloads[offset..])
                        .await
                        .unwrap();
                    assert!((1..=datagram::segment_count(&payloads[offset..])).contains(&sent));
                    if fallback {
                        assert_eq!(sent, 1);
                    }
                    offset += sent;
                }
                for expected in payloads {
                    let (received, _) =
                        tokio::time::timeout(Duration::from_secs(2), recv_udp(&receiver))
                            .await
                            .unwrap()
                            .unwrap();
                    assert_eq!(&received, expected);
                }
            }
        }
    }

    #[tokio::test]
    async fn direct_udp_uses_both_ip_families_in_one_session() {
        let ipv4_port = udp_echo().await;
        let ipv6_echo = UdpSocket::bind("[::1]:0").await.unwrap();
        let ipv6_port = ipv6_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((count, peer)) = ipv6_echo.recv_from(&mut buffer).await {
                let _ = ipv6_echo.send_to(&buffer[..count], peer).await;
            }
        });
        let session = Direct.udp_session(Exit::default()).await.unwrap();
        let ipv6_target = Target {
            host: "::1".into(),
            port: ipv6_port,
        };
        session.send_to(&ipv6_target, b"v6").await.unwrap();
        assert_eq!(
            session.recv_from().await.unwrap(),
            (ipv6_target, b"v6".to_vec())
        );
        session.send_to(&target(ipv4_port), b"v4").await.unwrap();
        assert_eq!(
            session.recv_from().await.unwrap(),
            (target(ipv4_port), b"v4".to_vec())
        );
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn direct_udp_binds_to_the_given_interface() {
        let port = udp_echo().await;
        // SAFETY: The name is a valid NUL-terminated string.
        let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        assert_ne!(index, 0);
        let session = Direct
            .udp_session(Exit {
                interface_index: Some(index),
                ..Exit::default()
            })
            .await
            .unwrap();
        session.send_to(&target(port), b"ping").await.unwrap();
        assert_eq!(session.recv_from().await.unwrap().1, b"ping");
    }
}

pub mod rate_limit;

#[cfg(test)]
mod happy_eyeballs_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn alternate_address_starts_without_waiting_for_first_timeout() {
        let started = tokio::time::Instant::now();
        let result = staggered_connect(
            vec![0, 1],
            |candidate| async move {
                if candidate == 0 {
                    std::future::pending::<io::Result<u8>>().await
                } else {
                    Ok(candidate)
                }
            },
            io::Error::from(io::ErrorKind::TimedOut),
        )
        .await
        .unwrap();
        assert_eq!(result, 1);
        assert_eq!(started.elapsed(), std::time::Duration::from_millis(250));
    }

    #[test]
    fn preserves_preferred_family_and_interleaves() {
        assert_eq!(
            interleave_address_families(vec![0, 2, 4, 1, 3], |v| *v % 2 == 1),
            vec![0, 1, 2, 3, 4]
        );
    }

    #[tokio::test]
    async fn tcp_race_reports_connection_refused_over_unreachable() {
        let error = staggered_connect_with_error(
            vec![
                io::ErrorKind::ConnectionRefused,
                io::ErrorKind::HostUnreachable,
            ],
            |kind| async move { Err::<(), _>(io::Error::from(kind)) },
            io::Error::from(io::ErrorKind::NotFound),
            prefer_connection_refused,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }
}
