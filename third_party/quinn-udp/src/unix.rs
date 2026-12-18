#[cfg(not(any(apple, target_os = "openbsd", solarish)))]
use std::ptr;
use std::{
    io::{self, IoSliceMut},
    mem::{self, MaybeUninit},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::unix::io::AsRawFd,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    time::Instant,
};

use socket2::SockRef;

#[cfg(any(test, target_os = "linux", target_os = "android"))]
use super::ip_mtu_to_udp_payload;
use super::{
    EcnCodepoint, IO_ERROR_LOG_INTERVAL, PtbHint, PtbQueue, RecvMeta, SendCounters, SendStats,
    Transmit, UdpSockRef, cmsg, log_send_summary, log_sendmsg_error,
};

// Adapted from https://github.com/apple-oss-distributions/xnu/blob/8d741a5de7ff4191bf97d57b9f54c2f6d4a15585/bsd/sys/socket_private.h
#[cfg(apple_fast)]
#[repr(C)]
#[allow(non_camel_case_types)]
pub(crate) struct msghdr_x {
    pub msg_name: *mut libc::c_void,
    pub msg_namelen: libc::socklen_t,
    pub msg_iov: *mut libc::iovec,
    pub msg_iovlen: libc::c_int,
    pub msg_control: *mut libc::c_void,
    pub msg_controllen: libc::socklen_t,
    pub msg_flags: libc::c_int,
    pub msg_datalen: usize,
}

#[cfg(apple_fast)]
impl msghdr_x {
    fn from_msghdr(hdr: &libc::msghdr, datalen: usize) -> Self {
        Self {
            msg_name: hdr.msg_name,
            msg_namelen: hdr.msg_namelen,
            msg_iov: hdr.msg_iov,
            msg_iovlen: hdr.msg_iovlen,
            msg_control: hdr.msg_control,
            msg_controllen: hdr.msg_controllen,
            msg_flags: hdr.msg_flags,
            msg_datalen: datalen,
        }
    }

    /// View of the received message for control message decoding
    fn to_msghdr(&self) -> libc::msghdr {
        libc::msghdr {
            msg_name: self.msg_name,
            msg_namelen: self.msg_namelen,
            msg_iov: self.msg_iov,
            msg_iovlen: self.msg_iovlen,
            msg_control: self.msg_control,
            msg_controllen: self.msg_controllen,
            msg_flags: self.msg_flags,
        }
    }
}

#[cfg(apple_fast)]
type SendmsgX =
    unsafe extern "C" fn(libc::c_int, *const msghdr_x, libc::c_uint, libc::c_int) -> isize;
#[cfg(apple_fast)]
type RecvmsgX =
    unsafe extern "C" fn(libc::c_int, *mut msghdr_x, libc::c_uint, libc::c_int) -> isize;

/// The private batch calls `sendmsg_x` and `recvmsg_x`, resolved at runtime so that a system
/// without them falls back to `sendmsg`/`recvmsg` instead of failing to load.
#[cfg(apple_fast)]
#[derive(Clone, Copy)]
pub(crate) struct MsgX {
    send: SendmsgX,
    recv: RecvmsgX,
}

#[cfg(apple_fast)]
impl std::fmt::Debug for MsgX {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MsgX")
    }
}

#[cfg(apple_fast)]
static APPLE_BATCH: AtomicBool = AtomicBool::new(true);

/// Selects batched I/O for sockets created afterwards; enabled by default
#[cfg(apple_fast)]
pub fn set_apple_batch(enabled: bool) {
    APPLE_BATCH.store(enabled, Ordering::Relaxed);
}

#[cfg(apple_fast)]
impl MsgX {
    /// `None` if not provided by the system
    fn get() -> Option<Self> {
        static RESOLVED: std::sync::OnceLock<Option<MsgX>> = std::sync::OnceLock::new();
        *RESOLVED.get_or_init(|| {
            let send = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"sendmsg_x".as_ptr()) };
            let recv = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"recvmsg_x".as_ptr()) };
            if send.is_null() || recv.is_null() {
                crate::log::warn!("`sendmsg_x`/`recvmsg_x` unavailable; using `sendmsg`/`recvmsg`");
                return None;
            }
            // SAFETY: both symbols have these signatures in xnu's socket_private.h
            Some(unsafe {
                Self {
                    send: mem::transmute::<*mut libc::c_void, SendmsgX>(send),
                    recv: mem::transmute::<*mut libc::c_void, RecvmsgX>(recv),
                }
            })
        })
    }
}

// Defined in netinet6/in6.h on OpenBSD, this is not yet exported by the libc crate
// directly.  See https://github.com/rust-lang/libc/issues/3704 for when we might be able to
// rely on this from the libc crate.
#[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
const IPV6_DONTFRAG: libc::c_int = 62;
#[cfg(not(any(target_os = "openbsd", target_os = "netbsd")))]
const IPV6_DONTFRAG: libc::c_int = libc::IPV6_DONTFRAG;

#[cfg(target_os = "freebsd")]
type IpTosTy = libc::c_uchar;
#[cfg(not(any(target_os = "freebsd", target_os = "netbsd")))]
type IpTosTy = libc::c_int;

/// Tokio-compatible UDP socket with some useful specializations.
///
/// Unlike a standard tokio UDP socket, this allows ECN bits to be read and written on some
/// platforms.
#[derive(Debug)]
pub struct UdpSocketState {
    last_send_error: Mutex<Instant>,
    max_gso_segments: AtomicUsize,
    gro_segments: usize,
    may_fragment: bool,

    /// True if we have received EINVAL error from `sendmsg` system call at least once.
    ///
    /// If enabled, we assume that old kernel is used and switch to fallback mode.
    /// In particular, we do not use IP_TOS cmsg_type in this case,
    /// which is not supported on Linux <3.13 and results in not sending the UDP packet at all.
    sendmsg_einval: AtomicBool,

    /// DSCP written into the upper six bits of every datagram's traffic class, combined with the
    /// transmit's ECN bits. Zero leaves the upstream behaviour unchanged.
    dscp: AtomicU8,
    stats: SendCounters,
    ptb_hints: PtbQueue,
    #[cfg(apple_fast)]
    msg_x: Option<MsgX>,
    /// Set by every send, cleared by the next `recvmsg_x`; see [`BATCH_RECV_AFTER_SEND_MIN`]
    #[cfg(apple_fast)]
    sent_since_batch_recv: AtomicBool,
}

impl UdpSocketState {
    pub fn new(sock: UdpSockRef<'_>) -> io::Result<Self> {
        Self::new_with_apple_batch(sock, None)
    }

    /// Override the process default for this socket when the Apple fast path is available.
    pub fn new_with_apple_batch(sock: UdpSockRef<'_>, apple_batch: Option<bool>) -> io::Result<Self> {
        #[cfg(not(apple_fast))]
        let _ = apple_batch;
        let io = sock.0;
        let mut cmsg_platform_space = 0;
        if cfg!(target_os = "linux")
            || cfg!(bsd)
            || cfg!(apple)
            || cfg!(target_os = "android")
            || cfg!(solarish)
        {
            cmsg_platform_space +=
                unsafe { libc::CMSG_SPACE(mem::size_of::<libc::in6_pktinfo>() as _) as usize };
        }

        assert!(
            CMSG_LEN
                >= unsafe { libc::CMSG_SPACE(mem::size_of::<libc::c_int>() as _) as usize }
                    + cmsg_platform_space
        );
        assert!(
            mem::align_of::<libc::cmsghdr>() <= mem::align_of::<cmsg::Aligned<[u8; 0]>>(),
            "control message buffers will be misaligned"
        );

        io.set_nonblocking(true)?;

        let addr = io.local_addr()?;
        let is_ipv4 = addr.family() == libc::AF_INET as libc::sa_family_t;

        // mac and ios do not support IP_RECVTOS on dual-stack sockets :(
        // older macos versions also don't have the flag and will error out if we don't ignore it
        #[cfg(not(any(target_os = "openbsd", target_os = "netbsd", solarish)))]
        if is_ipv4 || !io.only_v6()? {
            if let Err(_err) =
                set_socket_option(&*io, libc::IPPROTO_IP, libc::IP_RECVTOS, OPTION_ON)
            {
                crate::log::debug!("Ignoring error setting IP_RECVTOS on socket: {_err:?}");
            }
        }

        let mut may_fragment = false;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // opportunistically try to enable GRO. See gro::gro_segments().
            let _ = set_socket_option(&*io, libc::SOL_UDP, gro::UDP_GRO, OPTION_ON);

            // Forbid IPv4 fragmentation. Set even for IPv6 to account for IPv6 mapped IPv4 addresses.
            // Set `may_fragment` to `true` if this option is not supported on the platform.
            may_fragment |= !set_socket_option_supported(
                &*io,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_PROBE,
            )?;

            if is_ipv4 {
                set_socket_option(&*io, libc::IPPROTO_IP, libc::IP_PKTINFO, OPTION_ON)?;
            } else {
                // Set `may_fragment` to `true` if this option is not supported on the platform.
                may_fragment |= !set_socket_option_supported(
                    &*io,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    libc::IPV6_PMTUDISC_PROBE,
                )?;
            }

            // Best-effort enable Linux extended error queue so ICMP Packet Too Big hints can be
            // extracted without root privileges.
            if is_ipv4 || !io.only_v6()? {
                let _ = set_socket_option(&*io, libc::IPPROTO_IP, libc::IP_RECVERR, OPTION_ON);
            }
            if !is_ipv4 {
                let _ = set_socket_option(&*io, libc::IPPROTO_IPV6, libc::IPV6_RECVERR, OPTION_ON);
            }
        }
        #[cfg(any(target_os = "freebsd", apple))]
        {
            if is_ipv4 {
                // Set `may_fragment` to `true` if this option is not supported on the platform.
                may_fragment |= !set_socket_option_supported(
                    &*io,
                    libc::IPPROTO_IP,
                    libc::IP_DONTFRAG,
                    OPTION_ON,
                )?;
            }
        }
        #[cfg(any(bsd, apple, solarish))]
        // IP_RECVDSTADDR == IP_SENDSRCADDR on FreeBSD
        // macOS uses only IP_RECVDSTADDR, no IP_SENDSRCADDR on macOS (the same on Solaris)
        // macOS also supports IP_PKTINFO
        {
            if is_ipv4 {
                set_socket_option(&*io, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, OPTION_ON)?;
            }
        }

        // Options standardized in RFC 3542
        if !is_ipv4 {
            set_socket_option(&*io, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, OPTION_ON)?;
            set_socket_option(&*io, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, OPTION_ON)?;
            // Linux's IP_PMTUDISC_PROBE allows us to operate under interface MTU rather than the
            // kernel's path MTU guess, but actually disabling fragmentation requires this too. See
            // __ip6_append_data in ip6_output.c.
            // Set `may_fragment` to `true` if this option is not supported on the platform.
            may_fragment |=
                !set_socket_option_supported(&*io, libc::IPPROTO_IPV6, IPV6_DONTFRAG, OPTION_ON)?;
        }

        #[cfg(apple_fast)]
        let msg_x = apple_batch
            .unwrap_or_else(|| APPLE_BATCH.load(Ordering::Relaxed))
            .then(MsgX::get)
            .flatten();
        #[cfg(apple_fast)]
        let max_gso_segments = if msg_x.is_some() { BATCH_SIZE } else { 1 };
        #[cfg(not(apple_fast))]
        let max_gso_segments = gso::max_gso_segments();

        let now = Instant::now();
        Ok(Self {
            last_send_error: Mutex::new(now.checked_sub(2 * IO_ERROR_LOG_INTERVAL).unwrap_or(now)),
            max_gso_segments: AtomicUsize::new(max_gso_segments),
            gro_segments: gro::gro_segments(),
            may_fragment,
            sendmsg_einval: AtomicBool::new(false),
            dscp: AtomicU8::new(0),
            stats: SendCounters::default(),
            ptb_hints: PtbQueue::default(),
            #[cfg(apple_fast)]
            msg_x,
            #[cfg(apple_fast)]
            sent_since_batch_recv: AtomicBool::new(false),
        })
    }

    /// Marks every subsequently sent datagram with `dscp`
    ///
    /// Each message carries the full traffic class `(dscp << 2) | ecn` as ancillary data, so
    /// segmentation offload, batching and source address selection stay available. The socket
    /// option is set as well, covering paths that cannot carry the per-message value.
    pub fn set_dscp(&self, sock: UdpSockRef<'_>, dscp: u8) -> io::Result<()> {
        if dscp > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DSCP must be in 0..=63",
            ));
        }
        let io = sock.0;
        let class = libc::c_int::from(dscp) << 2;
        if io.local_addr()?.family() == libc::AF_INET as libc::sa_family_t {
            set_socket_option(&*io, libc::IPPROTO_IP, libc::IP_TOS, class)?;
        } else {
            set_socket_option(&*io, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, class)?;
            // IPv4 peers of a dual-stack socket
            if !io.only_v6()? {
                let _ = set_socket_option(&*io, libc::IPPROTO_IP, libc::IP_TOS, class);
            }
        }
        self.dscp.store(dscp, Ordering::Relaxed);
        crate::log::debug!(
            "DSCP {dscp} set on native UDP send path; up to {} segments per send",
            self.max_gso_segments()
        );
        Ok(())
    }

    /// Send statistics accumulated since creation
    pub fn send_stats(&self) -> SendStats {
        self.stats.get()
    }

    /// Drain any queued kernel/router Path MTU hints into `out`.
    ///
    /// Uses a lock-free empty fast path so steady-state callers pay a single relaxed atomic load.
    pub fn drain_ptb_hints(&self, out: &mut Vec<PtbHint>) {
        self.ptb_hints.drain_into(out);
    }

    /// Sends a [`Transmit`] and returns the number of payload bytes consumed.
    /// Retry only the remaining suffix after a partial send.
    ///
    /// This function will only ever return errors of kind [`io::ErrorKind::WouldBlock`].
    /// All other errors are suppressed and consume the entire transmit, as for UDP loss.
    ///
    /// UDP transmission errors are considered non-fatal because higher-level protocols must
    /// employ retransmits and timeouts anyway in order to deal with UDP's unreliable nature.
    /// Thus, logging is most likely the only thing you can do with these errors.
    ///
    /// If you would like to handle these errors yourself, use [`UdpSocketState::try_send`]
    /// instead.
    pub fn send(&self, socket: UdpSockRef<'_>, transmit: &Transmit<'_>) -> io::Result<usize> {
        let sock = socket.0;
        let result = self.send_with_ptb_recovery(&sock, transmit, || {
            send(self, SockRef::from(&*sock), transmit)
        });
        self.send_result(sock, transmit, result)
    }

    fn send_with_ptb_recovery(
        &self,
        socket: &SockRef<'_>,
        transmit: &Transmit<'_>,
        attempt: impl FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        retry_emsgsize_once(attempt, || self.record_emsgsize(socket, transmit))
    }

    fn send_result(
        &self,
        #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(unused_variables))]
        socket: SockRef<'_>,
        transmit: &Transmit<'_>,
        result: io::Result<usize>,
    ) -> io::Result<usize> {
        match result {
            Ok(sent) => {
                self.stats.record(transmit, sent);
                Ok(super::sent_bytes(transmit, sent))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.stats.record_would_block();
                Err(e)
            }
            // EMSGSIZE is expected for MTU probes. The attempt and hints have
            // already been recorded, including any bounded recovery retry.
            Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => Ok(transmit.contents.len()),
            Err(e) => {
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOBUFS) | Some(libc::ENOMEM)
                ) {
                    self.stats.record_enobufs();
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let _ = drain_errqueue(&socket, &self.ptb_hints, None);
                log_sendmsg_error(&self.last_send_error, e, transmit);

                Ok(transmit.contents.len())
            }
        }
    }

    /// Record the failed attempt and return whether a matching queued PTB
    /// indicates that the current transmit already fits the reported MTU.
    fn record_emsgsize(&self, socket: &SockRef<'_>, transmit: &Transmit<'_>) -> bool {
        self.stats.record_emsgsize();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (extracted, matching_mtu) =
            drain_errqueue(socket, &self.ptb_hints, Some(transmit.destination));
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let (extracted, matching_mtu) = (0usize, None::<u16>);

        if extracted == 0 {
            let rejected = transmit
                .segment_size
                .unwrap_or(transmit.contents.len())
                .min(u16::MAX as usize) as u16;
            let udp_payload_mtu = query_socket_mtu(socket, transmit.destination.is_ipv6());
            self.ptb_hints.push(PtbHint {
                destination: transmit.destination,
                udp_payload_mtu,
                rejected_payload_len: Some(rejected),
            });
        }
        transmit_fits_reported_mtu(transmit, matching_mtu)
    }

    /// Like [`Self::send`], without suppressing non-WouldBlock errors.
    pub fn try_send(&self, socket: UdpSockRef<'_>, transmit: &Transmit<'_>) -> io::Result<usize> {
        let sock = socket.0;
        match self.send_with_ptb_recovery(&sock, transmit, || {
            send(self, SockRef::from(&*sock), transmit)
        }) {
            Ok(sent) => {
                self.stats.record(transmit, sent);
                Ok(super::sent_bytes(transmit, sent))
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::WouldBlock {
                    self.stats.record_would_block();
                } else if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOBUFS) | Some(libc::ENOMEM)
                ) {
                    self.stats.record_enobufs();
                }
                Err(e)
            }
        }
    }

    /// Enable absolute CLOCK_MONOTONIC transmit times on this Linux socket.
    #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
    pub fn enable_tx_time(socket: UdpSockRef<'_>) -> io::Result<()> {
        let option = libc::sock_txtime {
            clockid: libc::CLOCK_MONOTONIC,
            flags: 0,
        };
        // SAFETY: option is the initialized structure expected by SO_TXTIME.
        let result = unsafe {
            libc::setsockopt(
                socket.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TXTIME,
                (&raw const option).cast(),
                mem::size_of_val(&option) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Submit a UDP datagram or GSO batch with an earliest departure time.
    #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
    pub fn send_at(
        &self,
        socket: UdpSockRef<'_>,
        transmit: &Transmit<'_>,
        at: std::time::Instant,
    ) -> io::Result<usize> {
        let tx_time = monotonic_nanos(at)?;
        let sock = socket.0;
        let result = self.send_with_ptb_recovery(&sock, transmit, || {
            send_with_tx_time(self, SockRef::from(&*sock), transmit, Some(tx_time))
        });
        self.send_result(sock, transmit, result)
    }

    pub fn recv(
        &self,
        socket: UdpSockRef<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        #[cfg(apple_fast)]
        if let Some(msg_x) = self.msg_x {
            if !self.sent_since_batch_recv.load(Ordering::Relaxed)
                || queued_datagrams(&socket.0).is_none_or(|n| n >= BATCH_RECV_AFTER_SEND_MIN)
            {
                self.sent_since_batch_recv.store(false, Ordering::Relaxed);
                return recv_x(msg_x, socket.0, bufs, meta);
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            for _ in 0..2 {
                match recv(SockRef::from(&*socket.0), bufs, meta) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                    Err(e) => {
                        if drain_errqueue(&SockRef::from(&*socket.0), &self.ptb_hints, None).0 == 0 {
                            return Err(e);
                        }
                    }
                }
            }
        }
        recv(socket.0, bufs, meta)
    }

    /// The maximum amount of segments which can be transmitted if a platform
    /// supports Generic Send Offload (GSO).
    ///
    /// This is 1 if the platform doesn't support GSO. Subject to change if errors are detected
    /// while using GSO.
    #[inline]
    pub fn max_gso_segments(&self) -> usize {
        self.max_gso_segments.load(Ordering::Relaxed)
    }

    /// The number of segments to read when GRO is enabled. Used as a factor to
    /// compute the receive buffer size.
    ///
    /// Returns 1 if the platform doesn't support GRO.
    #[inline]
    pub fn gro_segments(&self) -> usize {
        self.gro_segments
    }

    /// Resize the send buffer of `socket` to `bytes`
    #[inline]
    pub fn set_send_buffer_size(&self, socket: UdpSockRef<'_>, bytes: usize) -> io::Result<()> {
        socket.0.set_send_buffer_size(bytes)
    }

    /// Resize the receive buffer of `socket` to `bytes`
    #[inline]
    pub fn set_recv_buffer_size(&self, socket: UdpSockRef<'_>, bytes: usize) -> io::Result<()> {
        socket.0.set_recv_buffer_size(bytes)
    }

    /// Get the size of the `socket` send buffer
    #[inline]
    pub fn send_buffer_size(&self, socket: UdpSockRef<'_>) -> io::Result<usize> {
        socket.0.send_buffer_size()
    }

    /// Get the size of the `socket` receive buffer
    #[inline]
    pub fn recv_buffer_size(&self, socket: UdpSockRef<'_>) -> io::Result<usize> {
        socket.0.recv_buffer_size()
    }

    /// Whether transmitted datagrams might get fragmented by the IP layer
    ///
    /// Returns `false` on targets which employ e.g. the `IPV6_DONTFRAG` socket option.
    #[inline]
    pub fn may_fragment(&self) -> bool {
        self.may_fragment
    }

    /// Returns true if we previously got an EINVAL error from `sendmsg` syscall.
    fn sendmsg_einval(&self) -> bool {
        self.sendmsg_einval.load(Ordering::Relaxed)
    }

    /// Sets the flag indicating we got EINVAL error from `sendmsg` syscall.
    #[cfg(not(any(apple, target_os = "openbsd", target_os = "netbsd")))]
    fn set_sendmsg_einval(&self) {
        self.sendmsg_einval.store(true, Ordering::Relaxed)
    }

    fn dscp(&self) -> u8 {
        self.dscp.load(Ordering::Relaxed)
    }
}

#[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
fn monotonic_nanos(at: std::time::Instant) -> io::Result<u64> {
    // Use one offset so identical deadlines always produce identical kernel timestamps.
    static ANCHOR: std::sync::OnceLock<(std::time::Instant, u64)> = std::sync::OnceLock::new();
    let &(instant, nanos) = if let Some(anchor) = ANCHOR.get() {
        anchor
    } else {
        let instant = std::time::Instant::now();
        let mut now = MaybeUninit::<libc::timespec>::uninit();
        // SAFETY: clock_gettime initializes the timespec on success.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, now.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let now = unsafe { now.assume_init() };
        let nanos = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
        ANCHOR.get_or_init(|| (instant, nanos))
    };
    Ok(match at.checked_duration_since(instant) {
        Some(after) => nanos.saturating_add(u64::try_from(after.as_nanos()).unwrap_or(u64::MAX)),
        None => nanos.saturating_sub(u64::try_from((instant - at).as_nanos()).unwrap_or(u64::MAX)),
    })
}

impl Drop for UdpSocketState {
    fn drop(&mut self) {
        log_send_summary(self.send_stats(), self.max_gso_segments(), self.dscp());
    }
}

#[cfg(not(any(apple, target_os = "openbsd", target_os = "netbsd")))]
fn send(state: &UdpSocketState, io: SockRef<'_>, transmit: &Transmit<'_>) -> io::Result<usize> {
    send_with_tx_time(state, io, transmit, None)
}

#[cfg(not(any(apple, target_os = "openbsd", target_os = "netbsd")))]
fn send_with_tx_time(
    #[allow(unused_variables)] // only used on Linux
    state: &UdpSocketState,
    io: SockRef<'_>,
    transmit: &Transmit<'_>,
    tx_time: Option<u64>,
) -> io::Result<usize> {
    #[allow(unused_mut)] // only mutable on FreeBSD
    let mut encode_src_ip = true;
    #[cfg(target_os = "freebsd")]
    {
        let addr = io.local_addr()?;
        let is_ipv4 = addr.family() == libc::AF_INET as libc::sa_family_t;
        if is_ipv4 {
            if let Some(socket) = addr.as_socket_ipv4() {
                encode_src_ip = socket.ip() == &Ipv4Addr::UNSPECIFIED;
            }
        }
    }
    let mut msg_hdr: libc::msghdr = unsafe { mem::zeroed() };
    let mut iovec: libc::iovec = unsafe { mem::zeroed() };
    let mut cmsgs = cmsg::Aligned([0u8; CMSG_LEN]);
    let dst_addr = socket2::SockAddr::from(transmit.destination);
    prepare_msg(
        transmit,
        &dst_addr,
        &mut msg_hdr,
        &mut iovec,
        &mut cmsgs,
        encode_src_ip,
        state.sendmsg_einval(),
        state.dscp(),
        tx_time,
    );

    loop {
        let n = unsafe { libc::sendmsg(io.as_raw_fd(), &msg_hdr, 0) };

        if n >= 0 {
            // UDP sends are atomic: the whole GSO buffer is accepted or the call fails
            return Ok(crate::transmit_datagrams(transmit));
        }

        let e = io::Error::last_os_error();
        match e.kind() {
            // Retry the transmission
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => return Err(e),
            _ => {
                // Some network adapters and drivers do not support GSO. Unfortunately, Linux
                // offers no easy way for us to detect this short of an EIO or sometimes EINVAL
                // when we try to actually send datagrams using it.
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if let Some(libc::EIO) | Some(libc::EINVAL) = e.raw_os_error() {
                    // Prevent new transmits from being scheduled using GSO. Existing GSO transmits
                    // may already be in the pipeline, so we need to tolerate additional failures.
                    if state.max_gso_segments() > 1 {
                        crate::log::info!(
                            "`libc::sendmsg` failed with {e}; halting segmentation offload"
                        );
                        state
                            .max_gso_segments
                            .store(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }

                // Some arguments to `sendmsg` are not supported. Switch to
                // fallback mode and retry if we haven't already.
                if e.raw_os_error() == Some(libc::EINVAL) && !state.sendmsg_einval() {
                    state.set_sendmsg_einval();
                    crate::log::debug!(
                        "`libc::sendmsg` failed with {e}; no longer sending IPv4 IP_TOS ancillary data, so ECN is not set per packet and DSCP {} relies on the socket option",
                        state.dscp()
                    );
                    prepare_msg(
                        transmit,
                        &dst_addr,
                        &mut msg_hdr,
                        &mut iovec,
                        &mut cmsgs,
                        encode_src_ip,
                        state.sendmsg_einval(),
                        state.dscp(),
                        tx_time,
                    );
                    continue;
                }

                return Err(e);
            }
        }
    }
}

#[cfg(apple_fast)]
fn send_x(
    state: &UdpSocketState,
    msg_x: MsgX,
    io: SockRef<'_>,
    transmit: &Transmit<'_>,
) -> io::Result<usize> {
    send_with(state, transmit, |headers| {
        let n = unsafe { (msg_x.send)(io.as_raw_fd(), headers.as_ptr(), headers.len() as u32, 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else if n == 0 {
            Err(io::ErrorKind::WouldBlock.into())
        } else {
            Ok(n as usize)
        }
    })
}

#[cfg(apple_fast)]
fn send_with(
    state: &UdpSocketState,
    transmit: &Transmit<'_>,
    mut send_batch: impl FnMut(&[msghdr_x]) -> io::Result<usize>,
) -> io::Result<usize> {
    let mut hdrs = unsafe { mem::zeroed::<[msghdr_x; BATCH_SIZE]>() };
    let mut iovs = unsafe { mem::zeroed::<[libc::iovec; BATCH_SIZE]>() };
    let mut ctrls = [cmsg::Aligned([0u8; CMSG_LEN]); BATCH_SIZE];
    let addr = socket2::SockAddr::from(transmit.destination);
    let segment_size = transmit
        .segment_size
        .unwrap_or(transmit.contents.len().max(1));
    if segment_size == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut cnt = 0;
    debug_assert!(transmit.contents.len().div_ceil(segment_size) <= BATCH_SIZE);
    for (i, chunk) in transmit
        .contents
        .chunks(segment_size)
        .chain(transmit.contents.is_empty().then_some(&[][..]))
        .enumerate()
        .take(BATCH_SIZE)
    {
        let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
        prepare_msg(
            &Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: chunk,
                segment_size: Some(chunk.len()),
                src_ip: transmit.src_ip,
            },
            &addr,
            &mut hdr,
            &mut iovs[i],
            &mut ctrls[i],
            true,
            state.sendmsg_einval(),
            state.dscp(),
            None,
        );
        hdrs[i] = msghdr_x::from_msghdr(&hdr, chunk.len());
        cnt += 1;
    }
    loop {
        match send_batch(&hdrs[..cnt]) {
            // Report the accepted prefix so the caller retains the remaining datagrams.
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(any(target_os = "openbsd", target_os = "netbsd", apple))]
fn send(state: &UdpSocketState, io: SockRef<'_>, transmit: &Transmit<'_>) -> io::Result<usize> {
    #[cfg(apple_fast)]
    if let Some(msg_x) = state.msg_x {
        state.sent_since_batch_recv.store(true, Ordering::Relaxed);
        return send_x(state, msg_x, io, transmit);
    }
    let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
    let mut iov: libc::iovec = unsafe { mem::zeroed() };
    let mut ctrl = cmsg::Aligned([0u8; CMSG_LEN]);
    let addr = socket2::SockAddr::from(transmit.destination);
    prepare_msg(
        transmit,
        &addr,
        &mut hdr,
        &mut iov,
        &mut ctrl,
        cfg!(apple) || cfg!(target_os = "openbsd") || cfg!(target_os = "netbsd"),
        state.sendmsg_einval(),
        state.dscp(),
        None,
    );
    loop {
        let n = unsafe { libc::sendmsg(io.as_raw_fd(), &hdr, 0) };

        if n >= 0 {
            return Ok(1);
        }

        let e = io::Error::last_os_error();
        match e.kind() {
            // Retry the transmission
            io::ErrorKind::Interrupted => continue,
            _ => return Err(e),
        }
    }
}

#[cfg(not(any(apple, target_os = "openbsd", target_os = "netbsd", solarish)))]
fn recv(io: SockRef<'_>, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> io::Result<usize> {
    let mut names = [MaybeUninit::<libc::sockaddr_storage>::uninit(); BATCH_SIZE];
    let mut ctrls = [cmsg::Aligned(MaybeUninit::<[u8; CMSG_LEN]>::uninit()); BATCH_SIZE];
    let mut hdrs = unsafe { mem::zeroed::<[libc::mmsghdr; BATCH_SIZE]>() };
    let max_msg_count = bufs.len().min(BATCH_SIZE);
    for i in 0..max_msg_count {
        prepare_recv(
            &mut bufs[i],
            &mut names[i],
            &mut ctrls[i],
            &mut hdrs[i].msg_hdr,
        );
    }
    let msg_count = loop {
        let n = unsafe {
            libc::recvmmsg(
                io.as_raw_fd(),
                hdrs.as_mut_ptr(),
                bufs.len().min(BATCH_SIZE) as _,
                0,
                ptr::null_mut::<libc::timespec>(),
            )
        };

        if n >= 0 {
            break n;
        }

        let e = io::Error::last_os_error();
        match e.kind() {
            // Retry receiving
            io::ErrorKind::Interrupted => continue,
            _ => return Err(e),
        }
    };
    for i in 0..(msg_count as usize) {
        meta[i] = decode_recv(&names[i], &hdrs[i].msg_hdr, hdrs[i].msg_len as usize);
    }
    Ok(msg_count as usize)
}

/// On a socket bound to a wildcard address, the first successful `recvmsg_x` after a send costs
/// about 12 µs of extra CPU, whatever the number of messages; a `recvmsg` neither pays it nor
/// clears it. After a send, read a short queue with `recvmsg` and batch only from this many
/// queued datagrams, around the break-even point measured on macOS 15.
#[cfg(apple_fast)]
const BATCH_RECV_AFTER_SEND_MIN: usize = 8;

/// Datagrams in the receive buffer, `None` if unknown
#[cfg(apple_fast)]
fn queued_datagrams(io: &SockRef<'_>) -> Option<usize> {
    // `SO_NUMRCVPKT` from <sys/socket.h>, not yet exported by the libc crate
    const SO_NUMRCVPKT: libc::c_int = 0x1112;
    let mut n: libc::c_int = 0;
    let mut len = mem::size_of_val(&n) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            io.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NUMRCVPKT,
            &mut n as *mut _ as _,
            &mut len,
        )
    };
    (rc == 0).then_some(n as usize)
}

#[cfg(apple_fast)]
fn recv_x(
    msg_x: MsgX,
    io: SockRef<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> io::Result<usize> {
    let mut names = [MaybeUninit::<libc::sockaddr_storage>::uninit(); BATCH_SIZE];
    // MacOS 10.15 `recvmsg_x` does not override the `msghdr_x`
    // `msg_controllen`. Thus, after the call to `recvmsg_x`, one does not know
    // which control messages have been written to. To prevent reading
    // uninitialized memory, do not use `MaybeUninit` for `ctrls`, instead
    // initialize `ctrls` with `0`s. A control message of all `0`s is
    // automatically skipped by `libc::CMSG_NXTHDR`.
    let mut ctrls = [cmsg::Aligned([0u8; CMSG_LEN]); BATCH_SIZE];
    let mut hdrs = unsafe { mem::zeroed::<[msghdr_x; BATCH_SIZE]>() };
    let max_msg_count = bufs.len().min(BATCH_SIZE);
    for i in 0..max_msg_count {
        prepare_recv_x(&mut bufs[i], &mut names[i], &mut ctrls[i], &mut hdrs[i]);
    }
    let msg_count = loop {
        let n = unsafe { (msg_x.recv)(io.as_raw_fd(), hdrs.as_mut_ptr(), max_msg_count as _, 0) };

        if n >= 0 {
            break n;
        }

        let e = io::Error::last_os_error();
        match e.kind() {
            // Retry receiving
            io::ErrorKind::Interrupted => continue,
            _ => return Err(e),
        }
    };
    for i in 0..(msg_count as usize) {
        meta[i] = decode_recv(
            &names[i],
            &hdrs[i].to_msghdr(),
            hdrs[i].msg_datalen as usize,
        );
    }
    Ok(msg_count as usize)
}

#[cfg(any(target_os = "openbsd", target_os = "netbsd", solarish, apple))]
fn recv(io: SockRef<'_>, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> io::Result<usize> {
    recv_single(io, bufs, meta)
}

#[cfg(any(
    all(test, not(apple_fast)),
    target_os = "openbsd",
    target_os = "netbsd",
    solarish,
    apple
))]
fn recv_single(
    io: SockRef<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> io::Result<usize> {
    let mut name = MaybeUninit::<libc::sockaddr_storage>::uninit();
    let mut ctrl = cmsg::Aligned(MaybeUninit::<[u8; CMSG_LEN]>::uninit());
    let mut hdr = unsafe { mem::zeroed::<libc::msghdr>() };
    let n = loop {
        prepare_recv(&mut bufs[0], &mut name, &mut ctrl, &mut hdr);
        let n = unsafe { libc::recvmsg(io.as_raw_fd(), &mut hdr, 0) };

        if n >= 0 {
            if hdr.msg_flags & libc::MSG_TRUNC != 0 {
                continue;
            }
            break n;
        }

        let e = io::Error::last_os_error();
        match e.kind() {
            // Retry receiving
            io::ErrorKind::Interrupted => continue,
            _ => return Err(e),
        }
    };
    meta[0] = decode_recv(&name, &hdr, n as usize);
    Ok(1)
}

const CMSG_LEN: usize = if cfg!(all(target_os = "linux", feature = "kernel-pacing")) { 112 } else { 88 };

#[allow(clippy::too_many_arguments)]
fn prepare_msg(
    transmit: &Transmit<'_>,
    dst_addr: &socket2::SockAddr,
    hdr: &mut libc::msghdr,
    iov: &mut libc::iovec,
    ctrl: &mut cmsg::Aligned<[u8; CMSG_LEN]>,
    #[allow(unused_variables)] // only used on FreeBSD & macOS
    encode_src_ip: bool,
    sendmsg_einval: bool,
    dscp: u8,
    #[cfg_attr(not(all(target_os = "linux", feature = "kernel-pacing")), allow(unused_variables))] tx_time: Option<u64>,
) {
    iov.iov_base = transmit.contents.as_ptr() as *const _ as *mut _;
    iov.iov_len = transmit.contents.len();

    // SAFETY: Casting the pointer to a mutable one is legal,
    // as sendmsg is guaranteed to not alter the mutable pointer
    // as per the POSIX spec. See the section on the sys/socket.h
    // header for details. The type is only mutable in the first
    // place because it is reused by recvmsg as well.
    let name = dst_addr.as_ptr() as *mut libc::c_void;
    let namelen = dst_addr.len();
    hdr.msg_name = name as *mut _;
    hdr.msg_namelen = namelen;
    hdr.msg_iov = iov;
    hdr.msg_iovlen = 1;

    hdr.msg_control = ctrl.0.as_mut_ptr() as _;
    hdr.msg_controllen = CMSG_LEN as _;
    let mut encoder = unsafe { cmsg::Encoder::new(hdr) };
    // Full traffic class: DSCP in the upper six bits, ECN in the lower two
    let ecn = (libc::c_int::from(dscp) << 2) | transmit.ecn.map_or(0, |x| x as libc::c_int);
    // True for IPv4 or IPv4-Mapped IPv6
    let is_ipv4 = transmit.destination.is_ipv4()
        || matches!(transmit.destination.ip(), IpAddr::V6(addr) if addr.to_ipv4_mapped().is_some());
    if is_ipv4 {
        if !sendmsg_einval {
            #[cfg(not(target_os = "netbsd"))]
            {
                encoder.push(libc::IPPROTO_IP, libc::IP_TOS, ecn as IpTosTy);
            }
        }
    } else {
        encoder.push(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, ecn);
    }

    // Only set the segment size if it is less than the size of the contents.
    // Some network drivers don't like being told to do GSO even if there is effectively only a single segment (i.e. `segment_size == transmit.contents.len()`)
    // Additionally, a `segment_size` that is greater than the content also means there is effectively only a single segment.
    // This case is actually quite common when splitting up a prepared GSO batch again after GSO has been disabled because the last datagram in a GSO batch is allowed to be smaller than the segment size.
    if let Some(segment_size) = transmit
        .segment_size
        .filter(|segment_size| *segment_size < transmit.contents.len())
    {
        gso::set_segment_size(&mut encoder, segment_size as u16);
    }

    if let Some(ip) = &transmit.src_ip {
        match ip {
            IpAddr::V4(v4) => {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    let pktinfo = libc::in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: libc::in_addr {
                            s_addr: u32::from_ne_bytes(v4.octets()),
                        },
                        ipi_addr: libc::in_addr { s_addr: 0 },
                    };
                    encoder.push(libc::IPPROTO_IP, libc::IP_PKTINFO, pktinfo);
                }
                #[cfg(any(bsd, apple, solarish))]
                {
                    if encode_src_ip {
                        let addr = libc::in_addr {
                            s_addr: u32::from_ne_bytes(v4.octets()),
                        };
                        encoder.push(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, addr);
                    }
                }
            }
            IpAddr::V6(v6) => {
                let pktinfo = libc::in6_pktinfo {
                    ipi6_ifindex: 0,
                    ipi6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                };
                encoder.push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, pktinfo);
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
    if let Some(at) = tx_time {
        encoder.push(libc::SOL_SOCKET, libc::SCM_TXTIME, at);
    }
    encoder.finish();
}

fn prepare_recv(
    buf: &mut IoSliceMut,
    name: &mut MaybeUninit<libc::sockaddr_storage>,
    ctrl: &mut cmsg::Aligned<MaybeUninit<[u8; CMSG_LEN]>>,
    hdr: &mut libc::msghdr,
) {
    hdr.msg_name = name.as_mut_ptr() as _;
    hdr.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
    hdr.msg_iov = buf as *mut IoSliceMut as *mut libc::iovec;
    hdr.msg_iovlen = 1;
    hdr.msg_control = ctrl.0.as_mut_ptr() as _;
    hdr.msg_controllen = CMSG_LEN as _;
    hdr.msg_flags = 0;
}

#[cfg(apple_fast)]
fn prepare_recv_x(
    buf: &mut IoSliceMut,
    name: &mut MaybeUninit<libc::sockaddr_storage>,
    ctrl: &mut cmsg::Aligned<[u8; CMSG_LEN]>,
    hdr: &mut msghdr_x,
) {
    hdr.msg_name = name.as_mut_ptr() as _;
    hdr.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
    hdr.msg_iov = buf as *mut IoSliceMut as *mut libc::iovec;
    hdr.msg_iovlen = 1;
    hdr.msg_control = ctrl.0.as_mut_ptr() as _;
    hdr.msg_controllen = CMSG_LEN as _;
    hdr.msg_flags = 0;
    hdr.msg_datalen = buf.len();
}

fn decode_recv(
    name: &MaybeUninit<libc::sockaddr_storage>,
    hdr: &libc::msghdr,
    len: usize,
) -> RecvMeta {
    let name = unsafe { name.assume_init() };
    let mut ecn_bits = 0;
    let mut dst_ip = None;
    #[allow(unused_mut)] // only mutable on Linux
    let mut stride = len;

    let cmsg_iter = unsafe { cmsg::Iter::new(hdr) };
    for cmsg in cmsg_iter {
        match (cmsg.cmsg_level, cmsg.cmsg_type) {
            (libc::IPPROTO_IP, libc::IP_TOS) => unsafe {
                ecn_bits = cmsg::decode::<u8, libc::cmsghdr>(cmsg);
            },
            // FreeBSD uses IP_RECVTOS here, and we can be liberal because cmsgs are opt-in.
            #[cfg(not(any(target_os = "openbsd", target_os = "netbsd", solarish)))]
            (libc::IPPROTO_IP, libc::IP_RECVTOS) => unsafe {
                ecn_bits = cmsg::decode::<u8, libc::cmsghdr>(cmsg);
            },
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => unsafe {
                // Temporary hack around broken macos ABI. Remove once upstream fixes it.
                // https://bugreport.apple.com/web/?problemID=48761855
                #[allow(clippy::unnecessary_cast)] // cmsg.cmsg_len defined as size_t
                if cfg!(apple)
                    && cmsg.cmsg_len as usize == libc::CMSG_LEN(mem::size_of::<u8>() as _) as usize
                {
                    ecn_bits = cmsg::decode::<u8, libc::cmsghdr>(cmsg);
                } else {
                    ecn_bits = cmsg::decode::<libc::c_int, libc::cmsghdr>(cmsg) as u8;
                }
            },
            #[cfg(any(target_os = "linux", target_os = "android"))]
            (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                let pktinfo = unsafe { cmsg::decode::<libc::in_pktinfo, libc::cmsghdr>(cmsg) };
                dst_ip = Some(IpAddr::V4(Ipv4Addr::from(
                    pktinfo.ipi_addr.s_addr.to_ne_bytes(),
                )));
            }
            #[cfg(any(bsd, apple))]
            (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) => {
                let in_addr = unsafe { cmsg::decode::<libc::in_addr, libc::cmsghdr>(cmsg) };
                dst_ip = Some(IpAddr::V4(Ipv4Addr::from(in_addr.s_addr.to_ne_bytes())));
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                let pktinfo = unsafe { cmsg::decode::<libc::in6_pktinfo, libc::cmsghdr>(cmsg) };
                dst_ip = Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            (libc::SOL_UDP, gro::UDP_GRO) => unsafe {
                stride = cmsg::decode::<libc::c_int, libc::cmsghdr>(cmsg) as usize;
            },
            _ => {}
        }
    }

    let addr = match libc::c_int::from(name.ss_family) {
        libc::AF_INET => {
            // Safety: if the ss_family field is AF_INET then storage must be a sockaddr_in.
            let addr: &libc::sockaddr_in =
                unsafe { &*(&name as *const _ as *const libc::sockaddr_in) };
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(addr.sin_port),
            ))
        }
        libc::AF_INET6 => {
            // Safety: if the ss_family field is AF_INET6 then storage must be a sockaddr_in6.
            let addr: &libc::sockaddr_in6 =
                unsafe { &*(&name as *const _ as *const libc::sockaddr_in6) };
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            ))
        }
        _ => unreachable!(),
    };

    RecvMeta {
        len,
        stride,
        addr,
        ecn: EcnCodepoint::from_bits(ecn_bits),
        dst_ip,
    }
}

#[cfg(not(apple_slow))]
// Chosen somewhat arbitrarily; might benefit from additional tuning.
pub(crate) const BATCH_SIZE: usize = 32;

#[cfg(apple_slow)]
pub(crate) const BATCH_SIZE: usize = 1;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod gso {
    use super::*;
    use std::{ffi::CStr, mem, str::FromStr, sync::OnceLock};

    #[cfg(not(target_os = "android"))]
    const UDP_SEGMENT: libc::c_int = libc::UDP_SEGMENT;
    #[cfg(target_os = "android")]
    // TODO: Add this to libc
    const UDP_SEGMENT: libc::c_int = 103;

    // Support for UDP GSO has been added to linux kernel in version 4.18
    // https://github.com/torvalds/linux/commit/cb586c63e3fc5b227c51fd8c4cb40b34d3750645
    const SUPPORTED_SINCE: KernelVersion = KernelVersion {
        version: 4,
        major_revision: 18,
    };

    /// Checks whether GSO support is available by checking the kernel version followed by setting
    /// the UDP_SEGMENT option on a socket
    pub(crate) fn max_gso_segments() -> usize {
        const GSO_SIZE: libc::c_int = 1500;

        if !SUPPORTED_BY_CURRENT_KERNEL.get_or_init(supported_by_current_kernel) {
            return 1;
        }

        let socket = match std::net::UdpSocket::bind("[::]:0")
            .or_else(|_| std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
        {
            Ok(socket) => socket,
            Err(_) => return 1,
        };

        // As defined in linux/udp.h
        // #define UDP_MAX_SEGMENTS        (1 << 6UL)
        match set_socket_option(&socket, libc::SOL_UDP, UDP_SEGMENT, GSO_SIZE) {
            Ok(()) => 64,
            Err(_e) => {
                crate::log::debug!(
                    "failed to set `UDP_SEGMENT` socket option ({_e}); setting `max_gso_segments = 1`"
                );

                1
            }
        }
    }

    pub(crate) fn set_segment_size(encoder: &mut cmsg::Encoder<libc::msghdr>, segment_size: u16) {
        encoder.push(libc::SOL_UDP, UDP_SEGMENT, segment_size);
    }

    // Avoid calling `supported_by_current_kernel` for each socket by using `OnceLock`.
    static SUPPORTED_BY_CURRENT_KERNEL: OnceLock<bool> = OnceLock::new();

    fn supported_by_current_kernel() -> bool {
        let kernel_version_string = match kernel_version_string() {
            Ok(kernel_version_string) => kernel_version_string,
            Err(_e) => {
                crate::log::warn!("GSO disabled: uname returned {_e}");
                return false;
            }
        };

        let Some(kernel_version) = KernelVersion::from_str(&kernel_version_string) else {
            crate::log::warn!(
                "GSO disabled: failed to parse kernel version ({kernel_version_string})"
            );
            return false;
        };

        if kernel_version < SUPPORTED_SINCE {
            crate::log::info!("GSO disabled: kernel too old ({kernel_version_string}); need 4.18+",);
            return false;
        }

        true
    }

    fn kernel_version_string() -> io::Result<String> {
        let mut n = unsafe { mem::zeroed() };
        let r = unsafe { libc::uname(&mut n) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe {
            CStr::from_ptr(n.release[..].as_ptr())
                .to_string_lossy()
                .into_owned()
        })
    }

    // https://www.linfo.org/kernel_version_numbering.html
    #[derive(Eq, PartialEq, Ord, PartialOrd, Debug)]
    struct KernelVersion {
        version: u8,
        major_revision: u8,
    }

    impl KernelVersion {
        fn from_str(release: &str) -> Option<Self> {
            let mut split = release
                .split_once('-')
                .map(|pair| pair.0)
                .unwrap_or(release)
                .split('.');

            let version = u8::from_str(split.next()?).ok()?;
            let major_revision = u8::from_str(split.next()?).ok()?;

            Some(Self {
                version,
                major_revision,
            })
        }
    }

    #[cfg(test)]
    mod test {
        use super::*;

        #[test]
        fn parse_current_kernel_version_release_string() {
            let release = kernel_version_string().unwrap();
            KernelVersion::from_str(&release).unwrap();
        }

        #[test]
        fn parse_kernel_version_release_string() {
            // These are made up for the test
            assert_eq!(
                KernelVersion::from_str("4.14"),
                Some(KernelVersion {
                    version: 4,
                    major_revision: 14
                })
            );
            assert_eq!(
                KernelVersion::from_str("4.18"),
                Some(KernelVersion {
                    version: 4,
                    major_revision: 18
                })
            );
            // These were seen in the wild
            assert_eq!(
                KernelVersion::from_str("4.14.186-27095505"),
                Some(KernelVersion {
                    version: 4,
                    major_revision: 14
                })
            );
            assert_eq!(
                KernelVersion::from_str("6.8.0-59-generic"),
                Some(KernelVersion {
                    version: 6,
                    major_revision: 8
                })
            );
        }
    }
}

// On Apple platforms using the `sendmsg_x` call, UDP datagram segmentation is not
// offloaded to the NIC or even the kernel, but instead done here in user space in
// [`send`]) and then passed to the OS as individual `iovec`s (up to `BATCH_SIZE`).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod gso {
    use super::*;

    #[cfg_attr(apple_fast, allow(dead_code))]
    pub(super) fn max_gso_segments() -> usize {
        1
    }

    pub(super) fn set_segment_size(_encoder: &mut cmsg::Encoder<libc::msghdr>, _segment_size: u16) {
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod gro {
    use super::*;

    #[cfg(not(target_os = "android"))]
    pub(crate) const UDP_GRO: libc::c_int = libc::UDP_GRO;
    #[cfg(target_os = "android")]
    // TODO: Add this to libc
    pub(crate) const UDP_GRO: libc::c_int = 104;

    pub(crate) fn gro_segments() -> usize {
        let socket = match std::net::UdpSocket::bind("[::]:0")
            .or_else(|_| std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
        {
            Ok(socket) => socket,
            Err(_) => return 1,
        };

        // As defined in net/ipv4/udp_offload.c
        // #define UDP_GRO_CNT_MAX 64
        //
        // NOTE: this MUST be set to UDP_GRO_CNT_MAX to ensure that the receive buffer size
        // (get_max_udp_payload_size() * gro_segments()) is large enough to hold the largest GRO
        // list the kernel might potentially produce. See
        // https://github.com/quinn-rs/quinn/pull/1354.
        match set_socket_option(&socket, libc::SOL_UDP, UDP_GRO, OPTION_ON) {
            Ok(()) => 64,
            Err(_) => 1,
        }
    }
}

/// Returns whether the given socket option is supported on the current platform
///
/// Yields `Ok(true)` if the option was set successfully, `Ok(false)` if setting
/// the option raised an `ENOPROTOOPT` or `EOPNOTSUPP` error, and `Err` for any other error.
fn set_socket_option_supported(
    socket: &impl AsRawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<bool> {
    match set_socket_option(socket, level, name, value) {
        Ok(()) => Ok(true),
        Err(err) if err.raw_os_error() == Some(libc::ENOPROTOOPT) => Ok(false),
        Err(err) if err.raw_os_error() == Some(libc::EOPNOTSUPP) => Ok(false),
        Err(err) => Err(err),
    }
}

fn set_socket_option(
    socket: &impl AsRawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            &value as *const _ as _,
            mem::size_of_val(&value) as _,
        )
    };

    match rc == 0 {
        true => Ok(()),
        false => Err(io::Error::last_os_error()),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn query_socket_mtu(socket: &SockRef<'_>, is_ipv6: bool) -> Option<u16> {
    let (level, opt) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU)
    };
    let mut mtu: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            opt,
            (&mut mtu as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc == 0 && mtu > 0 {
        ip_mtu_to_udp_payload(mtu as u32, is_ipv6)
    } else {
        None
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn query_socket_mtu(_socket: &SockRef<'_>, _is_ipv6: bool) -> Option<u16> {
    None
}

fn transmit_fits_reported_mtu(transmit: &Transmit<'_>, mtu: Option<u16>) -> bool {
    let datagram_len = transmit
        .segment_size
        .unwrap_or(transmit.contents.len())
        .min(transmit.contents.len());
    mtu.is_some_and(|mtu| datagram_len <= usize::from(mtu))
}

fn retry_emsgsize_once(
    mut attempt: impl FnMut() -> io::Result<usize>,
    mut record: impl FnMut() -> bool,
) -> io::Result<usize> {
    let result = attempt();
    if !matches!(&result, Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE)) || !record() {
        return result;
    }

    // Linux may surface an earlier asynchronous PTB as an error for the
    // current atomic send, even though every datagram in it fits. The
    // matching error has been drained; retry this unchanged send once.
    let result = attempt();
    if matches!(&result, Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE)) {
        record();
    }
    result
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sockaddr_from_storage(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET => {
            let addr: &libc::sockaddr_in = unsafe { &*(storage as *const _ as *const _) };
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(addr.sin_port),
            )))
        }
        libc::AF_INET6 => {
            let addr: &libc::sockaddr_in6 = unsafe { &*(storage as *const _ as *const _) };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Drain pending Linux `MSG_ERRQUEUE` entries, pushing any ICMP Packet Too Big (`EMSGSIZE`) hints
/// into `ptb_hints`. Returns the number of PTB hints extracted and the
/// smallest MTU reported for the optional matching destination.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn drain_errqueue(
    socket: &SockRef<'_>,
    ptb_hints: &PtbQueue,
    matching_destination: Option<SocketAddr>,
) -> (usize, Option<u16>) {
    const MAX_ERRQUEUE_DRAIN: usize = 16;
    let mut extracted = 0;
    let mut matching_mtu: Option<u16> = None;

    for _ in 0..MAX_ERRQUEUE_DRAIN {
        let mut name = MaybeUninit::<libc::sockaddr_storage>::zeroed();
        let mut payload = [0u8; 64];
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut ctrl = cmsg::Aligned([0u8; 512]);
        let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
        hdr.msg_name = name.as_mut_ptr().cast();
        hdr.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = ctrl.0.as_mut_ptr().cast();
        hdr.msg_controllen = ctrl.0.len() as _;

        let rc = unsafe {
            libc::recvmsg(
                socket.as_raw_fd(),
                &mut hdr,
                libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
            )
        };
        if rc < 0 {
            break;
        }
        if hdr.msg_flags & libc::MSG_CTRUNC != 0 {
            continue;
        }
        let Some(destination) = (if hdr.msg_namelen > 0 {
            sockaddr_from_storage(unsafe { &name.assume_init() })
        } else {
            None
        }) else {
            continue;
        };

        let cmsg_iter = unsafe { cmsg::Iter::new(&hdr) };
        for cmsg in cmsg_iter {
            let is_recverr = (cmsg.cmsg_level == libc::IPPROTO_IP
                && cmsg.cmsg_type == libc::IP_RECVERR)
                || (cmsg.cmsg_level == libc::IPPROTO_IPV6 && cmsg.cmsg_type == libc::IPV6_RECVERR);
            if !is_recverr {
                continue;
            }
            // Linux may append the offender's sockaddr after sock_extended_err.
            // Decode only the fixed prefix, retaining strict lengths for ordinary cmsgs.
            let Some(err) =
                (unsafe { cmsg::decode_prefix::<libc::sock_extended_err, libc::cmsghdr>(cmsg) })
            else {
                continue;
            };
            let is_icmp_ptb = (err.ee_origin == libc::SO_EE_ORIGIN_ICMP
                || err.ee_origin == libc::SO_EE_ORIGIN_ICMP6)
                && err.ee_errno as libc::c_int == libc::EMSGSIZE;
            if is_icmp_ptb {
                let is_ipv6 = err.ee_origin == libc::SO_EE_ORIGIN_ICMP6 || destination.is_ipv6();
                let udp_payload_mtu = ip_mtu_to_udp_payload(err.ee_info, is_ipv6);
                if Some(destination) == matching_destination {
                    if let Some(mtu) = udp_payload_mtu {
                        matching_mtu = Some(matching_mtu.map_or(mtu, |previous| previous.min(mtu)));
                    }
                }
                ptb_hints.push(PtbHint {
                    destination,
                    udp_payload_mtu,
                    rejected_payload_len: None,
                });
                extracted += 1;
            }
        }
    }

    (extracted, matching_mtu)
}

const OPTION_ON: libc::c_int = 1;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod gro {
    pub(super) fn gro_segments() -> usize {
        1
    }
}

#[cfg(all(test, apple_fast))]
mod partial_send_tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;

    #[test]
    fn apple_partial_prefix_reports_bytes_and_suffix_is_sent_once() {
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let state = UdpSocketState::new((&sender).into()).unwrap();
        let msg_x = state.msg_x.unwrap();
        let transmit = Transmit {
            destination: receiver.local_addr().unwrap(),
            contents: b"aaabbbcc",
            segment_size: Some(3),
            ecn: Some(EcnCodepoint::Ect0),
            src_ip: None,
        };
        let mut interrupted = false;
        let sent = send_with(&state, &transmit, |headers| {
            assert_eq!(headers.len(), 3);
            if !interrupted {
                interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            // Exercise the real syscall with a deliberately restricted accepted prefix.
            let n = unsafe { (msg_x.send)(sender.as_raw_fd(), headers.as_ptr(), 1, 0) };
            assert_eq!(n, 1);
            Ok(n as usize)
        })
        .unwrap();
        state.stats.record(&transmit, sent);
        let offset = crate::sent_bytes(&transmit, sent);
        assert_eq!(offset, 3);
        assert_eq!(state.send_stats().partial, 1);
        let suffix = Transmit {
            contents: &transmit.contents[offset..],
            ..transmit.clone()
        };
        assert_eq!(state.try_send((&sender).into(), &suffix).unwrap(), 5);
        assert_eq!(
            state.send_stats(),
            SendStats {
                calls: 2,
                datagrams: 3,
                partial: 1,
                ..SendStats::default()
            }
        );
        let mut bytes = [0; 16];
        for expected in [b"aaa".as_slice(), b"bbb".as_slice(), b"cc".as_slice()] {
            let n = receiver.recv(&mut bytes).unwrap();
            assert_eq!(&bytes[..n], expected);
        }
        receiver.set_nonblocking(true).unwrap();
        assert_eq!(
            receiver.recv(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// After a send, a short queue is read with `recvmsg` and a long one still in one batch;
    /// contents, source, destination and ECN decode the same either way.
    #[test]
    fn apple_recv_after_send_batches_only_long_queues() {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let state = UdpSocketState::new((&socket).into()).unwrap();
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port()));
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer_state = UdpSocketState::new((&peer).into()).unwrap();
        let mut storage = [[0u8; 8]; BATCH_SIZE];
        let mut meta = [RecvMeta::default(); BATCH_SIZE];
        for count in [2, BATCH_RECV_AFTER_SEND_MIN] {
            let reply = Transmit {
                destination: peer.local_addr().unwrap(),
                ecn: None,
                contents: b"x",
                segment_size: None,
                src_ip: None,
            };
            state.try_send((&socket).into(), &reply).unwrap();
            for i in 0..count {
                let transmit = Transmit {
                    destination: local,
                    ecn: Some(EcnCodepoint::Ect1),
                    contents: &[i as u8],
                    segment_size: None,
                    src_ip: None,
                };
                peer_state.try_send((&peer).into(), &transmit).unwrap();
            }
            let deadline = Instant::now() + Duration::from_secs(1);
            while queued_datagrams(&SockRef::from(&socket)).unwrap() < count {
                assert!(Instant::now() < deadline, "datagrams missing");
                std::thread::yield_now();
            }
            let mut received = Vec::new();
            let mut calls = Vec::new();
            while received.len() < count {
                let mut bufs = storage.each_mut().map(|b| IoSliceMut::new(b));
                let n = state.recv((&socket).into(), &mut bufs, &mut meta).unwrap();
                calls.push(n);
                for (meta, buf) in meta.iter().zip(&bufs).take(n) {
                    assert_eq!(meta.addr, peer.local_addr().unwrap());
                    assert_eq!(meta.dst_ip, Some(Ipv4Addr::LOCALHOST.into()));
                    assert_eq!(meta.ecn, Some(EcnCodepoint::Ect1));
                    received.push(buf[..meta.len].to_vec());
                }
            }
            assert_eq!(
                received,
                (0..count as u8).map(|i| vec![i]).collect::<Vec<_>>()
            );
            if count < BATCH_RECV_AFTER_SEND_MIN {
                assert_eq!(calls, vec![1; count]);
            } else {
                assert_eq!(calls, [count]);
            }
            peer.set_nonblocking(true).unwrap();
            while peer.recv(&mut [0; 8]).is_ok() {}
        }
    }

    #[test]
    fn apple_empty_datagram_is_sent() {
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let state = UdpSocketState::new((&sender).into()).unwrap();
        let transmit = Transmit {
            destination: receiver.local_addr().unwrap(),
            contents: &[],
            segment_size: None,
            ecn: None,
            src_ip: None,
        };
        assert_eq!(state.try_send((&sender).into(), &transmit).unwrap(), 0);
        assert_eq!(receiver.recv(&mut [0; 1]).unwrap(), 0);
        assert_eq!(state.send_stats().datagrams, 1);
    }
}

#[cfg(test)]
mod ptb_and_stats_tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;

    #[test]
    fn ip_mtu_to_udp_payload_converts_v4_and_v6() {
        assert_eq!(ip_mtu_to_udp_payload(1500, false), Some(1472));
        assert_eq!(ip_mtu_to_udp_payload(1400, false), Some(1372));
        assert_eq!(ip_mtu_to_udp_payload(1280, false), Some(1252));
        assert_eq!(ip_mtu_to_udp_payload(1500, true), Some(1452));
        assert_eq!(ip_mtu_to_udp_payload(1400, true), Some(1352));
        assert_eq!(ip_mtu_to_udp_payload(1280, true), Some(1232));
        assert_eq!(ip_mtu_to_udp_payload(28, false), None);
        assert_eq!(ip_mtu_to_udp_payload(48, true), None);
        assert_eq!(ip_mtu_to_udp_payload(0, false), None);
    }

    #[test]
    fn recovery_uses_udp_datagram_size_not_gso_batch_size() {
        let contents = [0u8; 1372 * 3];
        let mut transmit = Transmit {
            destination: "127.0.0.1:443".parse().unwrap(),
            ecn: None,
            contents: &contents,
            segment_size: Some(1372),
            src_ip: None,
        };
        assert!(transmit_fits_reported_mtu(&transmit, Some(1372)));
        assert!(!transmit_fits_reported_mtu(&transmit, Some(1371)));
        assert!(!transmit_fits_reported_mtu(&transmit, None));
        transmit.segment_size = None;
        assert!(!transmit_fits_reported_mtu(&transmit, Some(1372)));
        transmit.contents = &contents[..1200];
        assert!(transmit_fits_reported_mtu(&transmit, Some(1372)));
    }

    #[test]
    fn recovery_retries_only_one_failed_emsgsize_attempt() {
        let mut attempts = 0;
        let mut failures = 0;
        let result = retry_emsgsize_once(
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(io::Error::from_raw_os_error(libc::EMSGSIZE))
                } else {
                    Ok(3)
                }
            },
            || {
                failures += 1;
                true
            },
        );
        assert_eq!(result.unwrap(), 3);
        assert_eq!((attempts, failures), (2, 1));

        let mut attempts = 0;
        let mut failures = 0;
        let result = retry_emsgsize_once(
            || {
                attempts += 1;
                Err(io::Error::from_raw_os_error(libc::EMSGSIZE))
            },
            || {
                failures += 1;
                true
            },
        );
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EMSGSIZE));
        assert_eq!((attempts, failures), (2, 2));

        let mut attempts = 0;
        let result = retry_emsgsize_once(
            || {
                attempts += 1;
                Err(io::Error::from_raw_os_error(libc::EMSGSIZE))
            },
            || false,
        );
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EMSGSIZE));
        assert_eq!(attempts, 1);

        let result = retry_emsgsize_once(
            || Err(io::ErrorKind::WouldBlock.into()),
            || panic!("non-EMSGSIZE error must not trigger recovery"),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn ptb_queue_is_bounded_and_drains_cleanly() {
        let queue = PtbQueue::default();
        let mut out = Vec::new();
        queue.drain_into(&mut out);
        assert!(out.is_empty());

        let dst: SocketAddr = "127.0.0.1:443".parse().unwrap();
        for i in 0..80u16 {
            queue.push(PtbHint {
                destination: dst,
                udp_payload_mtu: Some(1200 + i),
                rejected_payload_len: Some(1452),
            });
        }
        queue.drain_into(&mut out);
        assert_eq!(out.len(), PtbQueue::MAX_ENTRIES);
        assert_eq!(out.first().unwrap().udp_payload_mtu, Some(1216));
        assert_eq!(out.last().unwrap().udp_payload_mtu, Some(1279));

        out.clear();
        queue.drain_into(&mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn oversized_send_records_emsgsize_and_ptb_hint_without_breaking_socket() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let destination = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let state = UdpSocketState::new((&sender).into()).unwrap();

        // 65_508 exceeds the IPv4 UDP maximum payload (65_507) so the kernel returns EMSGSIZE.
        let oversized = vec![0u8; 65_508];
        let transmit = Transmit {
            destination,
            ecn: None,
            contents: &oversized,
            segment_size: None,
            src_ip: None,
        };
        assert_eq!(state.send((&sender).into(), &transmit).unwrap(), oversized.len());
        let stats = state.send_stats();
        assert_eq!(stats.emsgsize, 1);
        assert_eq!(stats.datagrams, 0);

        let mut hints = Vec::new();
        state.drain_ptb_hints(&mut hints);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].destination, destination);
        if let Some(mtu) = hints[0].udp_payload_mtu {
            // Linux loopback may report the precise maximum through MSG_ERRQUEUE,
            // rather than a fallback hint containing the attempted payload length.
            assert!((1..=65_507).contains(&mtu));
        } else {
            assert_eq!(hints[0].rejected_payload_len, Some(65_508));
        }

        // Healthy follow-up datagram still succeeds on the same socket.
        let ok_transmit = Transmit {
            destination,
            ecn: None,
            contents: b"healthy",
            segment_size: None,
            src_ip: None,
        };
        assert_eq!(state.send((&sender).into(), &ok_transmit).unwrap(), 7);
        let mut buf = [0u8; 32];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"healthy");
        assert_eq!(state.send_stats().datagrams, 1);
        assert_eq!(state.send_stats().emsgsize, 1);
    }

    #[test]
    fn send_counters_track_backpressure_errors() {
        let counters = SendCounters::default();
        counters.record_would_block();
        counters.record_would_block();
        counters.record_enobufs();
        counters.record_emsgsize();
        assert_eq!(
            counters.get(),
            SendStats {
                calls: 0,
                datagrams: 0,
                partial: 0,
                would_block: 2,
                enobufs: 1,
                emsgsize: 1,
            }
        );
    }
}

#[cfg(all(test, not(apple_fast)))]
mod tests {
    use std::{net::UdpSocket, sync::mpsc, thread, time::Duration};

    use super::*;

    #[test]
    fn recv_single_after_truncation_returns_would_block_instead_of_spin() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let address = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sender.send_to(&[0; 16], address).unwrap();

        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut buffer = [0; 8];
            let result = recv_single(
                SockRef::from(&receiver),
                &mut [IoSliceMut::new(&mut buffer)],
                &mut [RecvMeta::default()],
            );
            done_tx.send(result).unwrap();
        });
        let result = done_rx.recv_timeout(Duration::from_secs(1));
        if result.is_err() {
            // Release a regressed receive loop before failing the test.
            sender.send_to(b"ok", address).unwrap();
            done_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .unwrap();
        }
        worker.join().unwrap();
        assert!(matches!(result, Ok(Err(error)) if error.kind() == io::ErrorKind::WouldBlock));
    }

    #[test]
    fn recv_single_skips_truncated_datagrams() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = receiver.local_addr().unwrap();
        sender.send_to(&[0; 16], address).unwrap();
        sender.send_to(b"ok", address).unwrap();

        let mut buffer = [0; 8];
        let mut meta = [RecvMeta::default()];
        assert_eq!(
            recv_single(
                SockRef::from(&receiver),
                &mut [IoSliceMut::new(&mut buffer)],
                &mut meta,
            )
            .unwrap(),
            1
        );
        assert_eq!(&buffer[..meta[0].len], b"ok");
        assert_eq!(meta[0].addr, sender.local_addr().unwrap());
    }
}
