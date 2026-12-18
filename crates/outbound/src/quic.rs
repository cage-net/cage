//! Adapts an upstream `Datagrams` session into a Quinn `AsyncUdpSocket`; uses bounded queues and aborts I/O tasks on drop.
use crate::{Datagrams, Exit, Target, apply_exit, bind_to_interface};
use quinn::{
    AsyncUdpSocket, ConnectionStats, SendStream, StoppedError, StreamId, UdpPoller, VarInt,
    udp::{RecvMeta, Transmit},
};
use socket2::{Domain, Protocol, SockRef, Type};
use std::{
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    num::NonZeroU32,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task::AbortHandle};

mod driver;
pub use driver::ClientRuntime;

/// Public-internet Ethernet UDP payload ceiling (IPv6 1500 - 48 = 1452; IPv4 1500 - 28 = 1472).
/// Never auto-probes jumbo frames (> 1500 IP MTU) on public paths even on cloud 9000-MTU NICs.
pub const ETHERNET_UDP_PAYLOAD_CEILING: u16 = 1452;
pub const ETHERNET_IPV4_UDP_PAYLOAD_CEILING: u16 = 1472;

/// Explicit MTU probing policy for Cage QUIC endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicMtuPolicy {
    /// Hard UDP payload search ceiling; public internet defaults to standard Ethernet (`1452`).
    pub upper_bound: u16,
    /// Optional fail-safe cached path MTU hint used only for the first optimistic probe.
    pub initial_probe_hint: Option<u16>,
    /// Enable optimistic real-data probing (0 dummy padded probes, 1 RTT clean convergence).
    pub optimistic_data_probe: bool,
    /// Enable size-bucketed black hole detection (resistant to high random loss).
    pub bucketed_black_hole_detection: bool,
}

impl QuicMtuPolicy {
    /// Default public-internet Ethernet ceiling (`1452 B`).
    pub fn public_default() -> Self {
        Self {
            upper_bound: ETHERNET_UDP_PAYLOAD_CEILING,
            initial_probe_hint: None,
            optimistic_data_probe: false,
            bucketed_black_hole_detection: false,
        }
    }

    /// Explicit opt-in policy for private LAN / leased-line jumbo paths (`upper_bound` clamped to
    /// valid UDP payload range). Never enabled automatically on public paths.
    pub fn explicit_jumbo(upper_bound: u16) -> Self {
        Self {
            upper_bound: upper_bound.max(1200),
            initial_probe_hint: None,
            optimistic_data_probe: true,
            bucketed_black_hole_detection: true,
        }
    }

    pub fn apply(self, config: &mut quinn::TransportConfig) {
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery
            .upper_bound(self.upper_bound)
            .optimistic_data_probe(self.optimistic_data_probe)
            .initial_probe_hint(self.initial_probe_hint)
            .bucketed_black_hole_detection(self.bucketed_black_hole_detection);
        config.mtu_discovery_config(Some(discovery));
    }
}

/// Base transport configuration shared by Cage protocol endpoints.
pub fn transport_config() -> quinn::TransportConfig {
    quinn::TransportConfig::default()
}

pub fn apply_windows(transport: &mut quinn::TransportConfig, windows: crate::QuicWindows) {
    transport
        .stream_receive_window(windows.stream_receive.into())
        .receive_window(windows.receive.into())
        .send_window(windows.send);
}

pub fn apply_transmit(transport: &mut quinn::TransportConfig, transmit: crate::QuicTransmit) {
    transport.adaptive_transmit_budget(transmit.adaptive_enabled());
    if let Some(segments) = transmit.segments {
        transport.max_transmit_segments(segments);
    }
    if let Some(datagrams) = transmit.datagrams {
        transport.max_transmit_datagrams(datagrams);
    }
}

/// Runtime toggle for macOS UDP batch send/receive, effective for sockets created afterward; no-op on other platforms.
pub fn set_apple_batch(enabled: bool) {
    quinn::udp::set_apple_batch(enabled);
}

/// When marked, delegates DSCP to Quinn's native sender so each datagram's TOS/TCLASS combines
/// DSCP with its per-packet ECN value while preserving GSO segmentation and batch sends.
pub fn wrap_socket(
    socket: std::net::UdpSocket,
    dscp: Option<u8>,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    use quinn::Runtime;
    let Some(dscp) = dscp else {
        return quinn::TokioRuntime.wrap_udp_socket(socket);
    };
    let socket = quinn::TokioRuntime.wrap_udp_socket_with_dscp(socket, dscp)?;
    tracing::debug!(
        dscp,
        max_segments = socket.max_transmit_segments(),
        "enabled DSCP marking on QUIC outbound socket"
    );
    Ok(socket)
}

/// Upper bound on probe timeout (PTO) backoff. Quinn backs off exponentially without limit, quickly exceeding ten seconds after a brief stall and delaying recovery until the next probe.
pub const MAX_PTO_BACKOFF: Duration = Duration::from_secs(2);

/// Target send/receive socket buffer size for QUIC sockets, matching quic-go. OS defaults (~200 KiB) cannot absorb a single congestion-window burst,
/// causing heavy receive drops at high bandwidth; actual size is capped by OS limits.
const SOCKET_BUFFER: usize = 7 << 20;

/// Enlarges QUIC socket send/receive buffers. Uses `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` on Linux when `CAP_NET_ADMIN` is available to exceed `rmem_max`/`wmem_max`;
/// falls back to OS defaults on failure without affecting I/O.
pub fn enlarge_buffers(socket: &socket2::Socket) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let value = SOCKET_BUFFER as libc::c_int;
        let forced = [libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE]
            .into_iter()
            .all(|name| {
                // SAFETY: `value` is a valid integer and the length matches its type.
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
            tracing::debug!(%error, "failed to set QUIC socket buffer size");
        }
    }
}

/// Creates a direct UDP socket to the server using an OS-assigned ephemeral port. Shared by initial dial and in-place path migration.
pub fn direct_udp_socket(address: SocketAddr, exit: Exit) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let socket = socket2::Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    apply_exit(SockRef::from(&socket), exit)?;
    if let Some(index) = exit.interface_index.and_then(NonZeroU32::new) {
        bind_to_interface(SockRef::from(&socket), address.is_ipv4(), index)?;
    }
    let local = exit.source_address(address.is_ipv4());
    enlarge_buffers(&socket);
    socket.bind(&local.into())?;
    socket.set_nonblocking(true)?;
    wrap_socket(socket.into(), exit.dscp)
}

/// Construct a native listener with the selected server pacing policy.
pub fn server_endpoint(
    config: quinn::EndpointConfig,
    server: quinn::ServerConfig,
    socket: std::net::UdpSocket,
) -> io::Result<quinn::Endpoint> {
    server_endpoint_with_transmit(config, server, socket, crate::QuicTransmit::default())
}

/// Let a listener use its own socket settings before its configuration is published.
pub fn server_endpoint_with_transmit(
    config: quinn::EndpointConfig,
    server: quinn::ServerConfig,
    socket: std::net::UdpSocket,
    transmit: crate::QuicTransmit,
) -> io::Result<quinn::Endpoint> {
    let runtime = Arc::new(quinn::TokioRuntime);
    #[cfg(target_os = "macos")]
    if let Some(enabled) = transmit.apple_batch {
        let socket = runtime.wrap_udp_socket_with_apple_batch(socket, enabled)?;
        return quinn::Endpoint::new_with_abstract_socket(config, Some(server), socket, runtime);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = transmit;
    #[cfg(target_os = "linux")]
    if std::env::var_os("CAGE_QUIC_KERNEL_PACING").as_deref() == Some(std::ffi::OsStr::new("1")) {
        let socket = runtime.wrap_udp_socket_with_kernel_pacing(socket)?;
        return quinn::Endpoint::new_with_abstract_socket(config, Some(server), socket, runtime);
    }
    quinn::Endpoint::new(config, Some(server), socket, runtime)
}

/// Creates a server UDP socket with enlarged send/receive buffers (see [`enlarge_buffers`]).
pub fn server_udp_socket(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = socket2::Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    enlarge_buffers(&socket);
    socket.bind(&address.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Incremental packet-loss sampler for a multiplexed QUIC connection: deduplicates via atomic high-water marks so concurrent streams do not double-count the same packets.
#[derive(Default)]
pub struct QuicQualityProbe {
    last_sent: AtomicU64,
    last_lost: AtomicU64,
}

impl QuicQualityProbe {
    pub fn sample(&self, conn: &quinn::Connection, reporter: &observation::quality::PathReporter) {
        let path = conn.stats().path;
        let sent_delta = advance_watermark(&self.last_sent, path.sent_packets);
        let lost_delta = advance_watermark(&self.last_lost, path.lost_packets);
        if sent_delta > 0 {
            reporter.record_loss(sent_delta, lost_delta);
        }
    }
}

fn advance_watermark(slot: &AtomicU64, current: u64) -> u64 {
    let mut prev = slot.load(Ordering::Relaxed);
    while current > prev {
        match slot.compare_exchange_weak(prev, current, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return current - prev,
            Err(actual) => prev = actual,
        }
    }
    0
}

type Stopped = Pin<Box<dyn Future<Output = Result<Option<VarInt>, StoppedError>> + Send + Sync>>;

/// Monitors peer `STOP_SENDING` while writes are pending.
/// When connection-level flow control is exhausted, Quinn returns `Pending` without checking whether the stream was stopped, so the writer sees no error and never resets the stream;
/// the peer needs a reset to finalize the stream size and reclaim connection credit, otherwise leaks accumulate and stall the entire connection in that direction.
#[derive(Default)]
pub struct StopWatch(Option<(StreamId, Option<Stopped>)>);

impl StopWatch {
    /// Polls while a write is pending. Returns an error once the peer stops receiving so the caller ends the relay and `Drop` resets the stream.
    pub fn poll(&mut self, cx: &mut Context<'_>, send: &SendStream) -> Poll<io::Error> {
        if self.0.as_ref().is_none_or(|(id, _)| *id != send.id()) {
            self.0 = Some((send.id(), Some(Box::pin(send.stopped()))));
        }
        let Some((_, Some(stopped))) = self.0.as_mut() else {
            return Poll::Pending;
        };
        let result = std::task::ready!(stopped.as_mut().poll(cx));
        self.0.as_mut().unwrap().1 = None;
        match result {
            Ok(Some(_)) => Poll::Ready(io::Error::new(io::ErrorKind::BrokenPipe, "peer stopped receiving")),
            // Stream finished or connection closed; the write operation itself will report the error.
            _ => Poll::Pending,
        }
    }
}

const STALE_AFTER: Duration = Duration::from_secs(10);
const STALL_RTTS: u32 = 3;
const STALL_MIN: Duration = Duration::from_millis(500);
const LOSS_WINDOW: Duration = Duration::from_secs(5);
const LOSS_MIN_SENT: u64 = 100;
const LOSS_PERCENT: u64 = 10;
const RTT_FACTOR: u32 = 4;
const RTT_MARGIN: Duration = Duration::from_millis(500);

/// Path health checkpoint. Checked only when assigning requests; cumulative counters cover all traffic between checks, avoiding background polling.
pub struct Probe {
    received: u64,
    received_at: Instant,
    window: Instant,
    sent: u64,
    lost: u64,
}

impl Probe {
    pub fn new(now: Instant) -> Self {
        Self {
            received: 0,
            received_at: now,
            window: now,
            sent: 0,
            lost: 0,
        }
    }

    /// Returns the degradation reason if the path is dead or severely degraded. Starts a new loss window once the current one elapses.
    pub fn assess(
        &mut self,
        stats: &ConnectionStats,
        unacknowledged_since: Option<Instant>,
        now: Instant,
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
pub enum Degradation {
    /// No datagrams received for an extended period.
    Silent,
    /// Unacknowledged packets remained unacknowledged for too long.
    Unacknowledged,
    Rtt,
    Loss,
}

impl Degradation {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Silent => "no data received for too long",
            Self::Unacknowledged => "no acknowledgments received for too long",
            Self::Rtt => "RTT increased significantly",
            Self::Loss => "packet loss rate too high",
        }
    }

    /// Path is stalled rather than merely congested; migrating to a fresh source port may bypass it.
    pub fn stalled(self) -> bool {
        matches!(self, Self::Silent | Self::Unacknowledged)
    }
}

type Packet = io::Result<Vec<u8>>;

#[cfg(test)]
mod marked_send_tests {
    use super::*;

    #[tokio::test]
    async fn oversized_datagram_does_not_break_following_sends() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let target = receiver.local_addr().unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.set_nonblocking(true).unwrap();
        let socket = wrap_socket(sender, Some(63)).unwrap();
        let mut poller = socket.clone().create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        assert!(
            socket
                .try_send(&Transmit {
                    destination: target,
                    ecn: None,
                    contents: &vec![0; 65_508],
                    segment_size: None,
                    src_ip: None,
                })
                .is_ok()
        );
        socket
            .try_send(&Transmit {
                destination: target,
                ecn: None,
                contents: b"healthy",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let mut bytes = [0; 32];
        let (count, _) = receiver.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..count], b"healthy");
    }
}

#[cfg(all(test, unix))]
mod marked_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn recv_class(socket: std::net::UdpSocket) -> io::Result<(Vec<u8>, u8)> {
        let mut payload = [0u8; 2048];
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        // Array of cmsghdr ensures proper alignment for the control message buffer.
        let mut control: [libc::cmsghdr; 8] = unsafe { std::mem::zeroed() };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: All buffers are valid and the socket stays open; returned control messages are filled by the kernel.
        let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&message);
            while !header.is_null() {
                let h = &*header;
                if (h.cmsg_level == libc::IPPROTO_IP
                    && (h.cmsg_type == libc::IP_TOS || h.cmsg_type == libc::IP_RECVTOS))
                    || (h.cmsg_level == libc::IPPROTO_IPV6 && h.cmsg_type == libc::IPV6_TCLASS)
                {
                    let data = libc::CMSG_DATA(header);
                    let length = h.cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    let value = if length >= 4 {
                        std::ptr::read_unaligned(data.cast::<i32>()) as u8
                    } else {
                        *data
                    };
                    return Ok((payload[..count as usize].to_vec(), value));
                }
                header = libc::CMSG_NXTHDR(&message, header);
            }
        }
        Err(io::Error::other("did not receive TOS/TCLASS"))
    }

    /// Marked sockets must preserve native GSO segmentation, with every datagram carrying DSCP and that send's ECN.
    #[tokio::test]
    async fn marked_socket_keeps_native_segmentation() {
        use quinn::{Runtime, udp::EcnCodepoint};
        use socket2::SockRef;
        for ipv4 in [true, false] {
            let local = if ipv4 { "127.0.0.1:0" } else { "[::1]:0" };
            let receiver = std::net::UdpSocket::bind(local).unwrap();
            receiver
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            if ipv4 {
                SockRef::from(&receiver).set_recv_tos_v4(true).unwrap();
            } else {
                SockRef::from(&receiver).set_recv_tclass_v6(true).unwrap();
            }
            let destination = receiver.local_addr().unwrap();
            let unmarked = quinn::TokioRuntime
                .wrap_udp_socket(std::net::UdpSocket::bind(local).unwrap())
                .unwrap();
            let sender = wrap_socket(std::net::UdpSocket::bind(local).unwrap(), Some(46)).unwrap();
            assert_eq!(
                sender.max_transmit_segments(),
                unmarked.max_transmit_segments()
            );
            let segments = sender.max_transmit_segments().min(3);
            let mut poller = sender.clone().create_io_poller();
            for ecn in [Some(EcnCodepoint::Ect0), None] {
                // Final segment is shorter than the segment size.
                let contents: Vec<u8> = (0..segments)
                    .flat_map(|i| {
                        std::iter::repeat_n(i as u8, if i + 1 == segments { 9 } else { 1200 })
                    })
                    .collect();
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .unwrap();
                sender
                    .try_send(&Transmit {
                        destination,
                        ecn,
                        contents: &contents,
                        segment_size: (segments > 1).then_some(1200),
                        src_ip: None,
                    })
                    .unwrap();
                for chunk in contents.chunks(1200) {
                    let socket = receiver.try_clone().unwrap();
                    let (payload, class) = tokio::task::spawn_blocking(move || recv_class(socket))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(payload, chunk);
                    assert_eq!(class, (46 << 2) | ecn.map_or(0, |e| e as u8));
                }
            }
        }
    }
}

pub struct Socket {
    peer: SocketAddr,
    send: mpsc::Sender<Vec<u8>>,
    recv: Mutex<mpsc::Receiver<Packet>>,
    tasks: [AbortHandle; 2],
}
impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialerSocket")
            .field("peer", &self.peer)
            .finish()
    }
}
impl Drop for Socket {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Socket {
    pub fn new(transport: Box<dyn Datagrams>, peer: SocketAddr, target: Target) -> Arc<Self> {
        let transport: Arc<dyn Datagrams> = Arc::from(transport);
        let (send, mut outgoing) = mpsc::channel::<Vec<u8>>(64);
        let (incoming, recv) = mpsc::channel(64);
        let writer = transport.clone();
        let errors = incoming.clone();
        let write = tokio::spawn(async move {
            while let Some(packet) = outgoing.recv().await {
                if let Err(error) = writer.send_to(&target, &packet).await {
                    let _ = errors.send(Err(error)).await;
                    return;
                }
            }
        });
        let read = tokio::spawn(async move {
            loop {
                match transport.recv_from().await {
                    Ok((source, packet)) if source.port == peer.port() => {
                        if source.host.parse::<std::net::IpAddr>().ok() != Some(peer.ip()) {
                            continue;
                        }
                        if incoming.send(Ok(packet)).await.is_err() {
                            return;
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        let _ = incoming.send(Err(error)).await;
                        return;
                    }
                }
            }
        });
        Arc::new(Self {
            peer,
            send,
            recv: Mutex::new(recv),
            tasks: [write.abort_handle(), read.abort_handle()],
        })
    }
}
struct Poller {
    send: mpsc::Sender<Vec<u8>>,
    ready: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}
impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DialerPoller")
    }
}
impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ready.is_none() {
            let send = self.send.clone();
            self.ready = Some(Box::pin(async move {
                let permit = send
                    .reserve_owned()
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                drop(permit);
                Ok(())
            }));
        }
        let result = self.ready.as_mut().unwrap().as_mut().poll(cx);
        if result.is_ready() {
            self.ready = None;
        }
        result
    }
}
impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller {
            send: self.send.clone(),
            ready: None,
        })
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<usize> {
        if transmit.destination != self.peer || transmit.segment_size.is_some() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.send
            .try_send(transmit.contents.to_vec())
            .map(|()| transmit.contents.len())
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
            })
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut recv = self.recv.lock().unwrap();
        loop {
            match recv.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(error)),
                Poll::Ready(Some(Ok(packet))) => {
                    if packet.len() > bufs[0].len() {
                        continue;
                    }
                    bufs[0][..packet.len()].copy_from_slice(&packet);
                    meta[0] = RecvMeta {
                        addr: self.peer,
                        len: packet.len(),
                        stride: packet.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(if self.peer.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        })
    }
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    fn stats(received: u64, sent: u64, lost: u64, rtt_ms: u64) -> ConnectionStats {
        let mut stats = ConnectionStats::default();
        stats.udp_rx.datagrams = received;
        stats.path.sent_packets = sent;
        stats.path.lost_packets = lost;
        stats.path.rtt = Duration::from_millis(rtt_ms);
        stats.path.min_rtt = Duration::from_millis(100);
        stats
    }

    #[test]
    fn throttled_path_is_detected_by_loss_within_window() {
        let start = Instant::now();
        let mut probe = Probe::new(start);
        assert_eq!(probe.assess(&stats(10, 1000, 300, 120), None, start), None);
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
        assert_eq!(
            probe.assess(&stats(2, 10, 0, 600), None, start),
            Some(Degradation::Rtt)
        );
        let sent = start - STALL_MIN + Duration::from_millis(1);
        assert_eq!(probe.assess(&stats(2, 10, 0, 120), Some(sent), start), None);
        assert_eq!(
            probe.assess(&stats(2, 10, 0, 120), Some(start - STALL_MIN), start),
            Some(Degradation::Unacknowledged)
        );
        assert_eq!(
            probe.assess(&stats(2, 10, 0, 300), Some(start - STALL_MIN), start),
            None
        );
        let later = start + STALE_AFTER;
        assert_eq!(
            probe.assess(&stats(2, 10, 0, 120), None, later),
            Some(Degradation::Silent)
        );
    }

    #[test]
    fn mtu_policy_caps_public_default_at_ethernet_and_requires_explicit_jumbo() {
        let public = QuicMtuPolicy::public_default();
        assert!(public.upper_bound <= ETHERNET_UDP_PAYLOAD_CEILING);
        let jumbo = QuicMtuPolicy::explicit_jumbo(8952);
        assert_eq!(jumbo.upper_bound, 8952);
        assert!(jumbo.optimistic_data_probe);
        assert!(jumbo.bucketed_black_hole_detection);
    }
}
