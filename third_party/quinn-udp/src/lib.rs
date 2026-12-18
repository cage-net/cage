//! Uniform interface to send and receive UDP packets with advanced features useful for QUIC
//!
//! This crate exposes kernel UDP stack features available on most modern systems which are required
//! for an efficient and conformant QUIC implementation. As of this writing, these are not available
//! in std or major async runtimes, and their niche character and complexity are a barrier to adding
//! them. Hence, a dedicated crate.
//!
//! Exposed features include:
//!
//! - Segmentation offload for bulk send and receive operations, reducing CPU load.
//! - Reporting the exact destination address of received packets and specifying explicit source
//!   addresses for sent packets, allowing responses to be sent from the address that the peer
//!   expects when there are multiple possibilities. This is common when bound to a wildcard address
//!   in IPv6 due to [RFC 8981] temporary addresses.
//! - [Explicit Congestion Notification], which is required by QUIC to prevent packet loss and reduce
//!   latency on congested links when supported by the network path.
//! - Disabled IP-layer fragmentation, which allows the true physical MTU to be detected and reduces
//!   risk of QUIC packet loss.
//!
//! Some features are unavailable in some environments. This can be due to an outdated operating
//! system or drivers. Some operating systems may not implement desired features at all, or may not
//! yet be supported by the crate. When support is unavailable, functionality will gracefully
//! degrade.
//!
//! [RFC 8981]: https://www.rfc-editor.org/rfc/rfc8981.html
//! [Explicit Congestion Notification]: https://www.rfc-editor.org/rfc/rfc3168.html
#![warn(unreachable_pub)]
#![warn(clippy::use_self)]

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::io::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsSocket;
#[cfg(not(wasm_browser))]
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

#[cfg(any(unix, windows))]
mod cmsg;

#[cfg(unix)]
#[path = "unix.rs"]
mod imp;

#[cfg(windows)]
#[path = "windows.rs"]
mod imp;

// No ECN support
#[cfg(not(any(wasm_browser, unix, windows)))]
#[path = "fallback.rs"]
mod imp;

#[allow(unused_imports, unused_macros)]
mod log {
    #[cfg(all(feature = "direct-log", not(feature = "tracing")))]
    pub(crate) use log::{debug, error, info, trace, warn};

    #[cfg(feature = "tracing")]
    pub(crate) use tracing::{debug, error, info, trace, warn};

    #[cfg(not(any(feature = "direct-log", feature = "tracing")))]
    mod no_op {
        macro_rules! trace    ( ($($tt:tt)*) => {{}} );
        macro_rules! debug    ( ($($tt:tt)*) => {{}} );
        macro_rules! info     ( ($($tt:tt)*) => {{}} );
        macro_rules! log_warn ( ($($tt:tt)*) => {{}} );
        macro_rules! error    ( ($($tt:tt)*) => {{}} );

        pub(crate) use {debug, error, info, log_warn as warn, trace};
    }

    #[cfg(not(any(feature = "direct-log", feature = "tracing")))]
    pub(crate) use no_op::*;
}

#[cfg(not(wasm_browser))]
pub use imp::UdpSocketState;

/// Selects `sendmsg_x`/`recvmsg_x` batching for sockets created afterwards
///
/// Only effective on Apple platforms with the `fast-apple-datapath` feature, where batching is
/// enabled by default and falls back to `sendmsg`/`recvmsg` if the system lacks these calls.
#[cfg(apple_fast)]
pub use imp::set_apple_batch;

/// Selects `sendmsg_x`/`recvmsg_x` batching for sockets created afterwards
///
/// Only effective on Apple platforms with the `fast-apple-datapath` feature, where batching is
/// enabled by default and falls back to `sendmsg`/`recvmsg` if the system lacks these calls.
#[cfg(not(apple_fast))]
pub fn set_apple_batch(_enabled: bool) {}

/// Number of UDP packets to send/receive at a time
#[cfg(not(wasm_browser))]
pub const BATCH_SIZE: usize = imp::BATCH_SIZE;
/// Number of UDP packets to send/receive at a time
#[cfg(wasm_browser)]
pub const BATCH_SIZE: usize = 1;

/// Metadata for a single buffer filled with bytes received from the network
///
/// This associated buffer can contain one or more datagrams, see [`stride`].
///
/// [`stride`]: RecvMeta::stride
#[derive(Debug, Copy, Clone)]
pub struct RecvMeta {
    /// The source address of the datagram(s) contained in the buffer
    pub addr: SocketAddr,
    /// The number of bytes the associated buffer has
    pub len: usize,
    /// The size of a single datagram in the associated buffer
    ///
    /// When GRO (Generic Receive Offload) is used this indicates the size of a single
    /// datagram inside the buffer. If the buffer is larger, that is if [`len`] is greater
    /// then this value, then the individual datagrams contained have their boundaries at
    /// `stride` increments from the start. The last datagram could be smaller than
    /// `stride`.
    ///
    /// [`len`]: RecvMeta::len
    pub stride: usize,
    /// The Explicit Congestion Notification bits for the datagram(s) in the buffer
    pub ecn: Option<EcnCodepoint>,
    /// The destination IP address which was encoded in this datagram
    ///
    /// Populated on platforms: Windows, Linux, Android (API level > 25),
    /// FreeBSD, OpenBSD, NetBSD, macOS, and iOS.
    pub dst_ip: Option<IpAddr>,
}

impl Default for RecvMeta {
    /// Constructs a value with arbitrary fields, intended to be overwritten
    fn default() -> Self {
        Self {
            addr: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        }
    }
}

/// An outgoing packet
#[derive(Debug, Clone)]
pub struct Transmit<'a> {
    /// The socket this datagram should be sent to
    pub destination: SocketAddr,
    /// Explicit congestion notification bits to set on the packet
    pub ecn: Option<EcnCodepoint>,
    /// Contents of the datagram
    pub contents: &'a [u8],
    /// The segment size if this transmission contains multiple datagrams.
    /// This is `None` if the transmit only contains a single datagram
    pub segment_size: Option<usize>,
    /// Optional source IP address for the datagram
    pub src_ip: Option<IpAddr>,
}

/// Kernel/router Path MTU hint extracted from `EMSGSIZE` or Linux `IP_RECVERR` (`MSG_ERRQUEUE`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct PtbHint {
    /// Destination peer address associated with the oversized packet.
    pub destination: SocketAddr,
    /// Reported UDP payload size upper bound (IP MTU minus IP and UDP headers), if known.
    pub udp_payload_mtu: Option<u16>,
    /// Size of the rejected UDP datagram payload when triggered locally by `EMSGSIZE`.
    pub rejected_payload_len: Option<u16>,
}

/// Convert an IP-layer MTU into the maximum UDP payload size (subtracting fixed IP + UDP headers).
pub fn ip_mtu_to_udp_payload(ip_mtu: u32, is_ipv6: bool) -> Option<u16> {
    let header_bytes = if is_ipv6 { 48 } else { 28 };
    let payload = ip_mtu.checked_sub(header_bytes)?;
    let payload = u16::try_from(payload).ok()?;
    (payload > 0).then_some(payload)
}

/// Bounded lock-guarded queue for rare `EMSGSIZE` / ICMP PTB hints with a lock-free empty fast path.
#[cfg(any(unix, windows))]
#[derive(Debug, Default)]
pub(crate) struct PtbQueue {
    non_empty: std::sync::atomic::AtomicBool,
    entries: Mutex<std::collections::VecDeque<PtbHint>>,
}

#[cfg(any(unix, windows))]
impl PtbQueue {
    const MAX_ENTRIES: usize = 64;

    pub(crate) fn push(&self, hint: PtbHint) {
        let mut queue = self.entries.lock().unwrap();
        if queue.len() >= Self::MAX_ENTRIES {
            queue.pop_front();
        }
        queue.push_back(hint);
        self.non_empty
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn drain_into(&self, out: &mut Vec<PtbHint>) {
        if !self.non_empty.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut queue = self.entries.lock().unwrap();
        out.extend(queue.drain(..));
        self.non_empty
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Send statistics of a [`UdpSocketState`]
///
/// Lets callers verify that segmentation offload or batching is actually used rather than
/// silently degrading to one datagram per system call, and distinguish local send backpressure
/// (`would_block`, `enobufs`, `emsgsize`) from remote network loss.
#[cfg(any(unix, windows))]
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq)]
pub struct SendStats {
    /// Successful send system calls
    pub calls: u64,
    /// Datagrams accepted by the kernel across those calls
    pub datagrams: u64,
    /// Calls that accepted only part of a batch; callers must retry the remaining suffix
    pub partial: u64,
    /// Send attempts rejected with `WouldBlock` / `EAGAIN` (local socket queue full)
    pub would_block: u64,
    /// Send attempts failed with `ENOBUFS` / `ENOMEM` (local kernel buffer/qdisc exhaustion)
    pub enobufs: u64,
    /// Send attempts rejected with `EMSGSIZE` (local/route MTU or a pending asynchronous PTB).
    pub emsgsize: u64,
}

#[cfg(any(unix, windows))]
#[derive(Debug, Default)]
struct SendCounters {
    calls: std::sync::atomic::AtomicU64,
    datagrams: std::sync::atomic::AtomicU64,
    partial: std::sync::atomic::AtomicU64,
    would_block: std::sync::atomic::AtomicU64,
    enobufs: std::sync::atomic::AtomicU64,
    emsgsize: std::sync::atomic::AtomicU64,
}

#[cfg(any(unix, windows))]
impl SendCounters {
    fn record(&self, transmit: &Transmit<'_>, sent: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        self.calls.fetch_add(1, Relaxed);
        self.datagrams.fetch_add(sent as u64, Relaxed);
        if sent < transmit_datagrams(transmit) {
            self.partial.fetch_add(1, Relaxed);
        }
    }

    fn record_would_block(&self) {
        self.would_block
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn record_enobufs(&self) {
        self.enobufs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn record_emsgsize(&self) {
        self.emsgsize
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn get(&self) -> SendStats {
        use std::sync::atomic::Ordering::Relaxed;
        SendStats {
            calls: self.calls.load(Relaxed),
            datagrams: self.datagrams.load(Relaxed),
            partial: self.partial.load(Relaxed),
            would_block: self.would_block.load(Relaxed),
            enobufs: self.enobufs.load(Relaxed),
            emsgsize: self.emsgsize.load(Relaxed),
        }
    }
}

/// Number of datagrams described by `transmit`
#[cfg(any(unix, windows))]
fn transmit_datagrams(transmit: &Transmit<'_>) -> usize {
    match transmit.segment_size {
        Some(size) if size > 0 => transmit.contents.len().div_ceil(size).max(1),
        _ => 1,
    }
}

/// Convert an accepted datagram prefix into a payload offset, including a short final segment.
#[cfg(any(unix, windows))]
fn sent_bytes(transmit: &Transmit<'_>, datagrams: usize) -> usize {
    datagrams
        .saturating_mul(transmit.segment_size.unwrap_or(transmit.contents.len()))
        .min(transmit.contents.len())
}

/// Logs the send summary of a socket being dropped
#[cfg(any(unix, windows))]
fn log_send_summary(_stats: SendStats, _max_segments: usize, _dscp: u8) {
    if _stats.calls > 0 {
        log::debug!(
            "UDP send summary: {} datagrams in {} calls, {} partial; up to {} segments per send, DSCP {}",
            _stats.datagrams,
            _stats.calls,
            _stats.partial,
            _max_segments,
            _dscp
        );
    }
}

/// Log at most 1 IO error per minute
#[cfg(not(wasm_browser))]
const IO_ERROR_LOG_INTERVAL: Duration = std::time::Duration::from_secs(60);

/// Logs a warning message when sendmsg fails
///
/// Logging will only be performed if at least [`IO_ERROR_LOG_INTERVAL`]
/// has elapsed since the last error was logged.
#[cfg(all(not(wasm_browser), any(feature = "tracing", feature = "direct-log")))]
fn log_sendmsg_error(
    last_send_error: &Mutex<Instant>,
    err: impl core::fmt::Debug,
    transmit: &Transmit,
) {
    let now = Instant::now();
    let last_send_error = &mut *last_send_error.lock().expect("poisend lock");
    if now.saturating_duration_since(*last_send_error) > IO_ERROR_LOG_INTERVAL {
        *last_send_error = now;
        log::warn!(
            "sendmsg error: {:?}, Transmit: {{ destination: {:?}, src_ip: {:?}, ecn: {:?}, len: {:?}, segment_size: {:?} }}",
            err,
            transmit.destination,
            transmit.src_ip,
            transmit.ecn,
            transmit.contents.len(),
            transmit.segment_size
        );
    }
}

// No-op
#[cfg(not(any(wasm_browser, feature = "tracing", feature = "direct-log")))]
fn log_sendmsg_error(_: &Mutex<Instant>, _: impl core::fmt::Debug, _: &Transmit) {}

/// A borrowed UDP socket
///
/// On Unix, constructible via `From<T: AsFd>`. On Windows, constructible via `From<T:
/// AsSocket>`.
// Wrapper around socket2 to avoid making it a public dependency and incurring stability risk
#[cfg(not(wasm_browser))]
pub struct UdpSockRef<'a>(socket2::SockRef<'a>);

#[cfg(unix)]
impl<'s, S> From<&'s S> for UdpSockRef<'s>
where
    S: AsFd,
{
    fn from(socket: &'s S) -> Self {
        Self(socket.into())
    }
}

#[cfg(windows)]
impl<'s, S> From<&'s S> for UdpSockRef<'s>
where
    S: AsSocket,
{
    fn from(socket: &'s S) -> Self {
        Self(socket.into())
    }
}

/// Explicit congestion notification codepoint
#[repr(u8)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum EcnCodepoint {
    /// The ECT(0) codepoint, indicating that an endpoint is ECN-capable
    Ect0 = 0b10,
    /// The ECT(1) codepoint, indicating that an endpoint is ECN-capable
    Ect1 = 0b01,
    /// The CE codepoint, signalling that congestion was experienced
    Ce = 0b11,
}

impl EcnCodepoint {
    /// Create new object from the given bits
    pub fn from_bits(x: u8) -> Option<Self> {
        use EcnCodepoint::*;
        Some(match x & 0b11 {
            0b10 => Ect0,
            0b01 => Ect1,
            0b11 => Ce,
            _ => {
                return None;
            }
        })
    }
}
