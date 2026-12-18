//! Tokio driver: bounded IP packet channels, async TCP streams, and UDP datagram sockets.
//! Waiters are woken only on connection events, and egress acquires channel capacity before advancing protocol state.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::poll_fn,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, mpsc},
    time::Instant,
};

use crate::{
    ip, packet,
    packet_pool::{Lease, PacketPool},
    table::{self, Changes, ConnectionId, IdMap, Limits, TcpTable},
    tcp::{self, State},
    udp::{self, Datagram, SocketId, UdpTable},
};

mod single;

pub use single::{Stack, TcpStream};

#[derive(Debug, Clone)]
pub struct Config {
    pub tcp: tcp::Config,
    pub limits: Limits,
    pub ip: ip::Limits,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// Caller-known IPv4 interface prefixes for directed-broadcast detection; at most 64 entries (/31 and /32 have no broadcast).
    pub ipv4_prefixes: Vec<(Ipv4Addr, u8)>,
    pub packet_queue: usize,
    /// Maximum number of cached raw packet allocations across this stack.
    /// Zero disables the cache. This is separate from live channel quotas.
    pub packet_pool_capacity: usize,
    pub udp_sockets: usize,
    pub udp_packets_per_socket: usize,
    pub udp_bytes_per_socket: usize,
    pub udp_receive_bytes: usize,
    pub udp_send_packets: usize,
    pub udp_send_bytes: usize,
    /// Maximum number of paths tracked for UDP transmit receipts and PMTU caching; zero disables tracking.
    pub udp_path_flows: usize,
    /// Transparent session proxies accept any destination IP; endpoints accept packets only for configured addresses.
    pub transparent: bool,
    /// Forward UDP datagrams not matching any bound socket to the upper layer for transparent session demuxing.
    pub capture_udp: bool,
    pub icmp_echo: bool,
    pub icmp_errors: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tcp: tcp::Config::default(),
            limits: Limits::default(),
            ip: ip::Limits::default(),
            ipv4: None,
            ipv6: None,
            ipv4_prefixes: Vec::new(),
            packet_queue: 256,
            packet_pool_capacity: 0,
            udp_sockets: 4096,
            udp_packets_per_socket: 64,
            udp_bytes_per_socket: 64 << 10,
            udp_receive_bytes: 32 << 20,
            udp_send_packets: 256,
            udp_send_bytes: 1 << 20,
            udp_path_flows: 4096,
            transparent: false,
            capture_udp: false,
            icmp_echo: true,
            icmp_errors: true,
        }
    }
}

impl Config {
    fn directed_broadcast(&self, address: Ipv4Addr) -> bool {
        self.ipv4_prefixes.iter().any(|&(network, prefix)| {
            prefix < 31 && u32::from(address) == (u32::from(network) | (u32::MAX >> prefix))
        })
    }
}

pub struct PacketIo {
    pub incoming: mpsc::Sender<Vec<u8>>,
    pub outgoing: mpsc::Receiver<Vec<u8>>,
    pub datagrams: Option<mpsc::Receiver<Datagram>>,
}

#[derive(Default)]
struct Waiters {
    read: Option<Waker>,
    write: Option<Waker>,
    error: Arc<Notify>,
}

struct Inner {
    tcp: TcpTable,
    ip: ip::Reassembler,
    tcp_waiters: IdMap<Waiters>,
    budget_waiters: IdMap<Waker>,
    udp: UdpTable,
    udp_bindings: HashMap<SocketId, SocketAddr>,
    udp_waiters: HashMap<SocketId, Arc<Notify>>,
    udp_out: VecDeque<(Option<SocketId>, Vec<u8>)>,
    udp_out_bytes: usize,
    udp_paths: crate::udp_path::Paths,
    udp_errors: HashMap<SocketId, crate::icmp::Feedback>,
    next_port: u16,
    next_identification: u32,
    stopped: bool,
}

impl Inner {
    fn queue_icmp_error(
        &mut self,
        original: &[u8],
        kind: crate::icmp::ErrorKind,
        config: &Config,
        count: &mut u32,
    ) {
        if !config.icmp_errors || *count >= 64 || self.udp_out.len() >= config.udp_send_packets {
            return;
        }
        if original.first().is_some_and(|byte| byte >> 4 == 4)
            && let Some(addresses) = original.get(12..20)
            && addresses
                .as_chunks::<4>()
                .0
                .iter()
                .any(|address| config.directed_broadcast(Ipv4Addr::from(*address)))
        {
            return;
        }
        // Count suppressed or over-budget attempts too so unresponsive inputs do not repeatedly allocate error replies.
        *count += 1;
        let Ok(Some(reply)) =
            crate::icmp::error_reply(original, kind, config.tcp.mtu, config.ipv6.map(IpAddr::V6))
        else {
            return;
        };
        if reply.len() > config.udp_send_bytes - self.udp_out_bytes {
            return;
        }
        self.udp_out_bytes += reply.len();
        self.udp_out.push_back((None, reply));
    }

    fn port(&mut self) -> u16 {
        let port = self.next_port;
        self.next_port = if port == u16::MAX { 49152 } else { port + 1 };
        port
    }

    fn check(&self) -> io::Result<()> {
        if self.stopped { Err(closed()) } else { Ok(()) }
    }

    fn changes(&mut self, wakers: &mut Vec<Waker>, notifies: &mut Vec<Arc<Notify>>) {
        while let Some((id, changes)) = self.tcp.take_changes() {
            if changes & Changes::STATUS != 0 {
                // Global budget waiters must also observe this connection's own reset, timeout, or close.
                wakers.extend(self.budget_waiters.remove(&id));
            }
            if let Some(waiters) = self.tcp_waiters.get_mut(&id) {
                if changes & (Changes::READ | Changes::STATUS) != 0 {
                    wakers.extend(waiters.read.take());
                }
                if changes & (Changes::WRITE | Changes::STATUS) != 0 {
                    wakers.extend(waiters.write.take());
                }
                if changes & Changes::STATUS != 0 {
                    notifies.push(waiters.error.clone());
                }
            }
        }
    }

    fn release_budget(&mut self, before: usize, wakers: &mut Vec<Waker>) {
        if self.tcp.buffered_bytes() < before {
            wakers.extend(self.budget_waiters.drain().map(|(_, w)| w));
        }
    }
}

struct Shared {
    inner: Mutex<Inner>,
    config: Config,
    broadcasts: HashSet<Ipv4Addr>,
    epoch: Instant,
    notify: Arc<Notify>,
    udp_write: Notify,
    packet_pool: Option<PacketPool>,
    accept: Notify,
}

impl Shared {
    fn new(config: Config, epoch: Instant, packet_pool: Option<PacketPool>) -> io::Result<Self> {
        let mut tcp = TcpTable::new(config.tcp.clone(), config.limits.clone());
        tcp.set_transparent(config.transparent);
        let udp = UdpTable::new(
            config.udp_sockets,
            config.udp_packets_per_socket,
            config.udp_bytes_per_socket,
        )
        .with_global_limit(config.udp_receive_bytes);
        let inner = Inner {
            tcp,
            ip: ip::Reassembler::new(config.ip.clone()),
            tcp_waiters: IdMap::default(),
            budget_waiters: IdMap::default(),
            udp,
            udp_bindings: HashMap::new(),
            udp_waiters: HashMap::new(),
            udp_out: VecDeque::new(),
            udp_out_bytes: 0,
            udp_paths: crate::udp_path::Paths::new(config.udp_path_flows),
            udp_errors: HashMap::new(),
            next_port: 49152 + (random()? % 16384) as u16,
            next_identification: random()?,
            stopped: false,
        };
        Ok(Self {
            inner: Mutex::new(inner),
            broadcasts: config
                .ipv4_prefixes
                .iter()
                .filter(|(_, prefix)| *prefix < 31)
                .map(|&(network, prefix)| Ipv4Addr::from(u32::from(network) | (u32::MAX >> prefix)))
                .collect(),
            packet_pool,
            accept: Notify::new(),
            config,
            epoch,
            notify: Arc::new(Notify::new()),
            udp_write: Notify::new(),
        })
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "stack closed")
}

fn tcp_error(error: table::Error) -> io::Error {
    let kind = match error {
        table::Error::BufferLimit | table::Error::Tcp(tcp::Error::WouldBlock) => {
            io::ErrorKind::WouldBlock
        }
        table::Error::AddressInUse => io::ErrorKind::AddrInUse,
        table::Error::ConnectionLimit => io::ErrorKind::OutOfMemory,
        table::Error::Tcp(tcp::Error::Reset) => io::ErrorKind::ConnectionReset,
        table::Error::Tcp(tcp::Error::TimedOut) => io::ErrorKind::TimedOut,
        table::Error::Tcp(tcp::Error::ConnectionRefused) => io::ErrorKind::ConnectionRefused,
        table::Error::Tcp(tcp::Error::WriteClosed) => io::ErrorKind::BrokenPipe,
        table::Error::Tcp(tcp::Error::NotConnected) => io::ErrorKind::NotConnected,
        _ => io::ErrorKind::InvalidInput,
    };
    io::Error::new(kind, format!("{error:?}"))
}

fn udp_error(error: udp::UdpError) -> io::Error {
    let kind = match error {
        udp::UdpError::AddressInUse => io::ErrorKind::AddrInUse,
        udp::UdpError::SocketLimit => io::ErrorKind::OutOfMemory,
        udp::UdpError::QueueFull => io::ErrorKind::WouldBlock,
        _ => io::ErrorKind::InvalidInput,
    };
    io::Error::new(kind, format!("{error:?}"))
}

fn random() -> io::Result<u32> {
    let mut bytes = [0; 4];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(format!("system randomness unavailable: {e}")))?;
    Ok(u32::from_ne_bytes(bytes))
}

fn register(slot: &mut Option<Waker>, waker: &Waker) {
    if slot.as_ref().is_none_or(|old| !old.will_wake(waker)) {
        *slot = Some(waker.clone());
    }
}

fn wake(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

impl Stack {
    pub fn new(config: Config) -> io::Result<(Self, PacketIo)> {
        let executor = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        if config.packet_queue == 0
            || config.ipv4_prefixes.len() > 64
            || config.ipv4_prefixes.iter().any(|&(_, prefix)| prefix > 32)
            || config.limits.transmission_records == 0
            || config.udp_send_packets == 0
            || config.udp_send_bytes == 0
            || (!config.transparent && config.ipv4.is_none() && config.ipv6.is_none())
            || config
                .ipv4
                .is_some_and(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
            || config
                .ipv6
                .is_some_and(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid stack configuration",
            ));
        }
        // Validate TCP config at construction time rather than deferring errors until the first external packet.
        tcp::Connection::connect(
            "192.0.2.1:1".parse().unwrap(),
            "192.0.2.2:1".parse().unwrap(),
            config.tcp.clone(),
            Duration::ZERO,
            0,
        )
        .map_err(|e| tcp_error(e.into()))?;
        let pool = (config.packet_pool_capacity != 0)
            .then(|| PacketPool::new(config.tcp.mtu, config.packet_pool_capacity));
        Self::start(config, executor, pool)
    }

    pub fn mtu(&self) -> usize {
        self.shared.config.tcp.mtu
    }
    /// Device adapters may allocate input and recycle output using this handle.
    /// Existing Vec channels remain fully compatible; dropping a vector is safe.
    pub fn packet_pool(&self) -> Option<PacketPool> {
        self.shared.packet_pool.clone()
    }
    fn local_ip(&self, v6: bool) -> io::Result<IpAddr> {
        if v6 {
            self.shared.config.ipv6.map(IpAddr::V6)
        } else {
            self.shared.config.ipv4.map(IpAddr::V4)
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "address family not configured"))
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        self.shared.config.transparent
            || match ip {
                IpAddr::V4(ip) => Some(ip) == self.shared.config.ipv4,
                IpAddr::V6(ip) => Some(ip) == self.shared.config.ipv6,
            }
    }

    pub async fn connect(&self, remote: SocketAddr) -> io::Result<TcpStream> {
        if matches!(remote.ip(), IpAddr::V4(ip) if self.shared.broadcasts.contains(&ip)) {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let ip = self.local_ip(remote.is_ipv6())?;
        // Cancelling the future also synchronously releases the SYN-SENT entry in the owning table.
        let stream = self.start_connect(ip, remote)?;
        let id = stream.id;
        self.shared.notify.notify_one();
        let connected = poll_fn(|cx| {
            let mut inner = self.shared.inner.lock().unwrap();
            inner.check()?;
            let connection = inner.tcp.get(id).map_err(tcp_error)?;
            if let Some(error) = connection.error() {
                return Poll::Ready(Err(if error == tcp::Error::Reset {
                    io::Error::from(io::ErrorKind::ConnectionRefused)
                } else {
                    tcp_error(error.into())
                }));
            }
            if matches!(connection.state(), State::SynSent | State::SynReceived) {
                register(
                    &mut inner.tcp_waiters.get_mut(&id).unwrap().write,
                    cx.waker(),
                );
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        });
        tokio::time::timeout(self.shared.config.tcp.connect_timeout, connected)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(stream)
    }

    pub fn ip_diagnostics(&self) -> ip::Diagnostics {
        self.shared.inner.lock().unwrap().ip.diagnostics()
    }

    pub fn bind_udp(&self, local: SocketAddr) -> io::Result<UdpSocket> {
        if !local.ip().is_unspecified() && !self.allowed(local.ip()) {
            return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
        }
        let mut inner = self.shared.inner.lock().unwrap();
        inner.check()?;
        let (id, local) = bind_udp(&mut inner, local)?;
        let notify = Arc::new(Notify::new());
        inner.udp_waiters.insert(id, notify.clone());
        Ok(UdpSocket {
            stack: self.clone(),
            bindings: vec![(id, local)],
            notify,
        })
    }

    /// Binds one logical socket to the same ephemeral port across both configured address families.
    pub fn udp_socket(&self) -> io::Result<UdpSocket> {
        let ips: Vec<IpAddr> = self
            .shared
            .config
            .ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(self.shared.config.ipv6.map(IpAddr::V6))
            .collect();
        if ips.is_empty() {
            return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
        }
        let mut inner = self.shared.inner.lock().unwrap();
        inner.check()?;
        for _ in 0..16384 {
            let port = inner.port();
            let mut bindings = Vec::new();
            let mut error = None;
            for &ip in &ips {
                match bind_udp(&mut inner, SocketAddr::new(ip, port)) {
                    Ok(binding) => bindings.push(binding),
                    Err(e) => {
                        error = Some(e);
                        break;
                    }
                }
            }
            if let Some(error) = error {
                for (id, _) in bindings {
                    let _ = inner.udp.close(id);
                    inner.udp_bindings.remove(&id);
                }
                if error.kind() != io::ErrorKind::AddrInUse {
                    return Err(error);
                }
            } else {
                let notify = Arc::new(Notify::new());
                for &(id, _) in &bindings {
                    inner.udp_waiters.insert(id, notify.clone());
                }
                return Ok(UdpSocket {
                    stack: self.clone(),
                    bindings,
                    notify,
                });
            }
        }
        Err(io::Error::from(io::ErrorKind::AddrInUse))
    }

    /// Transparent UDP session reply sender; source address comes from the session target without requiring a local port bind.
    pub fn datagram_sender(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> io::Result<DatagramSender> {
        if !self.shared.config.transparent
            || source.ip().is_unspecified()
            || source.ip().is_multicast()
            || destination.ip().is_unspecified()
            || destination.ip().is_multicast()
            || matches!(source.ip(), IpAddr::V4(ip) if ip.is_broadcast() || self.shared.broadcasts.contains(&ip))
            || matches!(destination.ip(), IpAddr::V4(ip) if ip.is_broadcast() || self.shared.broadcasts.contains(&ip))
        {
            return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
        }
        let mut inner = self.shared.inner.lock().unwrap();
        inner.check()?;
        let id = inner.udp.sender(source, destination).map_err(udp_error)?;
        let notify = Arc::new(Notify::new());
        inner.udp_bindings.insert(id, source);
        inner.udp_waiters.insert(id, notify.clone());
        Ok(DatagramSender {
            socket: UdpSocket {
                stack: self.clone(),
                bindings: vec![(id, source)],
                notify,
            },
            destination,
        })
    }

    /// Transparent reply without a session owner; use `datagram_sender` when independent error notifications are needed.
    pub async fn send_datagram(&self, datagram: &Datagram) -> io::Result<()> {
        if !self.allowed(datagram.source.ip()) {
            return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
        }
        self.send_udp(
            None,
            datagram.source,
            datagram.destination,
            &datagram.payload,
        )
        .await
    }

    async fn send_udp(
        &self,
        id: Option<SocketId>,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        if source.is_ipv4() != destination.is_ipv4() || destination.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid datagram address or length",
            ));
        }
        loop {
            let notified = self.shared.udp_write.notified();
            tokio::pin!(notified);
            {
                let mut inner = self.shared.inner.lock().unwrap();
                inner.check()?;
                if id.is_some_and(|id| !inner.udp_bindings.contains_key(&id)) {
                    return Err(closed());
                }
                // PMTU feedback may arrive while waiting; recompute the packet layout before each quota acquisition.
                let mtu = inner.udp_paths.mtu(
                    source,
                    destination,
                    self.shared.epoch.elapsed(),
                    self.mtu(),
                );
                let layout =
                    udp::send_layout(payload.len(), source.is_ipv6(), mtu).map_err(udp_error)?;
                if layout.packets > self.shared.config.udp_send_packets
                    || layout.bytes > self.shared.config.udp_send_bytes
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "datagram exceeds queue limit",
                    ));
                }
                if layout.packets <= self.shared.config.udp_send_packets - inner.udp_out.len()
                    && layout.bytes <= self.shared.config.udp_send_bytes - inner.udp_out_bytes
                {
                    if layout.packets == 1 {
                        // Known unfragmented; skip re-parsing the encoded packet or allocating a fragment list.
                        let packet = udp::encode_slice_pooled(
                            source,
                            destination,
                            payload,
                            mtu,
                            self.shared.packet_pool.as_ref(),
                        )
                        .map_err(udp_error)?;
                        debug_assert_eq!(packet.len(), layout.bytes);
                        inner.udp_out.push_back((id, packet));
                    } else {
                        let packets = udp::encode_fragments_slice_pooled(
                            source,
                            destination,
                            payload,
                            mtu,
                            inner.next_identification,
                            self.shared.packet_pool.as_ref(),
                        )
                        .map_err(udp_error)?;
                        debug_assert_eq!(packets.len(), layout.packets);
                        debug_assert_eq!(packets.iter().map(Vec::len).sum::<usize>(), layout.bytes);
                        for packet in packets {
                            inner.udp_out.push_back((id, packet));
                        }
                    }
                    inner.next_identification = inner.next_identification.wrapping_add(1);
                    inner.udp_out_bytes += layout.bytes;
                    self.shared.notify.notify_one();
                    return Ok(());
                }
                // Register the waiter only when actually blocking; holding the lock prevents capacity release from racing past this check.
                notified.as_mut().enable();
            }
            notified.await;
        }
    }
}

fn bind_udp(inner: &mut Inner, mut local: SocketAddr) -> io::Result<(SocketId, SocketAddr)> {
    let ephemeral = local.port() == 0;
    for _ in 0..if ephemeral { 16384 } else { 1 } {
        if ephemeral {
            local.set_port(inner.port());
        }
        match inner.udp.bind(local) {
            Ok(id) => {
                inner.udp_bindings.insert(id, local);
                return Ok((id, local));
            }
            Err(udp::UdpError::AddressInUse) if ephemeral => (),
            Err(error) => return Err(udp_error(error)),
        }
    }
    Err(io::Error::from(io::ErrorKind::AddrInUse))
}

impl TcpStream {
    /// Takes an ICMP soft error verified against active transmit records without terminating the stream or altering retransmissions.
    pub fn take_error(&self) -> io::Result<Option<crate::icmp::Feedback>> {
        let mut inner = self.stack.shared.inner.lock().unwrap();
        inner.check()?;
        inner.tcp.take_soft_error(self.id).map_err(tcp_error)
    }

    /// Error notifications are independent of byte-stream I/O; cancelling a wait does not consume a pending error.
    pub async fn recv_error(&self) -> io::Result<crate::icmp::Feedback> {
        let notify = {
            let inner = self.stack.shared.inner.lock().unwrap();
            inner.check()?;
            inner
                .tcp_waiters
                .get(&self.id)
                .ok_or_else(closed)?
                .error
                .clone()
        };
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            {
                let mut inner = self.stack.shared.inner.lock().unwrap();
                inner.check()?;
                if let Some(error) = inner.tcp.take_soft_error(self.id).map_err(tcp_error)? {
                    return Ok(error);
                }
                let connection = inner.tcp.get(self.id).map_err(tcp_error)?;
                if let Some(error) = connection.error() {
                    return Err(tcp_error(error.into()));
                }
                if matches!(connection.state(), State::Closed | State::TimeWait) {
                    return Err(closed());
                }
                notified.as_mut().enable();
            }
            notified.await;
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stack
            .shared
            .inner
            .lock()
            .unwrap()
            .tcp
            .get(self.id)
            .map(|c| c.local_addr())
            .map_err(tcp_error)
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stack
            .shared
            .inner
            .lock()
            .unwrap()
            .tcp
            .get(self.id)
            .map(|c| c.peer_addr())
            .map_err(tcp_error)
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut wakers = Vec::new();
        let result = {
            let mut inner = self.stack.shared.inner.lock().unwrap();
            inner.check()?;
            let before = inner.tcp.buffered_bytes();
            match inner.tcp.read(self.id, output.initialize_unfilled()) {
                Ok(n) => {
                    output.advance(n);
                    inner.release_budget(before, &mut wakers);
                    Poll::Ready(Ok(inner.tcp.has_ready()))
                }
                Err(table::Error::Tcp(tcp::Error::WouldBlock)) => {
                    register(
                        &mut inner.tcp_waiters.get_mut(&self.id).unwrap().read,
                        cx.waker(),
                    );
                    Poll::Pending
                }
                Err(error) => Poll::Ready(Err(tcp_error(error))),
            }
        };
        wake(wakers);
        match result {
            Poll::Ready(Ok(ready)) => {
                if ready {
                    self.stack.shared.notify.notify_one();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.stack.shared.notify.notify_one();
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut wake_driver = false;
        let result = {
            let mut inner = self.stack.shared.inner.lock().unwrap();
            inner.check()?;
            match inner.tcp.write(self.id, data) {
                Ok(n) => {
                    wake_driver = inner.tcp.has_ready();
                    Poll::Ready(Ok(n))
                }
                Err(table::Error::BufferLimit) => {
                    inner.budget_waiters.insert(self.id, cx.waker().clone());
                    Poll::Pending
                }
                Err(table::Error::Tcp(tcp::Error::WouldBlock)) => {
                    register(
                        &mut inner.tcp_waiters.get_mut(&self.id).unwrap().write,
                        cx.waker(),
                    );
                    Poll::Pending
                }
                Err(error) => Poll::Ready(Err(tcp_error(error))),
            }
        };
        if wake_driver {
            self.stack.shared.notify.notify_one();
        }
        result
    }

    /// Matches TCP semantics by only ensuring data is queued into the stack; `shutdown` commits half-close and the driver reliably transmits FIN.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = self.stack.shared.inner.lock().unwrap();
        inner.check()?;
        if let Some(error) = inner.tcp.get(self.id).map_err(tcp_error)?.error() {
            return Poll::Ready(Err(tcp_error(error.into())));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = {
            let mut inner = self.stack.shared.inner.lock().unwrap();
            inner.check()?;
            inner.tcp.shutdown(self.id).map_err(tcp_error)
        };
        self.stack.shared.notify.notify_one();
        Poll::Ready(result)
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut wakers = Vec::new();
        let mut inner = self.stack.shared.inner.lock().unwrap();
        let before = inner.tcp.buffered_bytes();
        let _ = inner.tcp.release(self.id);
        inner.tcp_waiters.remove(&self.id);
        inner.budget_waiters.remove(&self.id);
        inner.release_budget(before, &mut wakers);
        drop(inner);
        wake(wakers);
        self.stack.shared.notify.notify_one();
    }
}

pub struct UdpSocket {
    stack: Stack,
    bindings: Vec<(SocketId, SocketAddr)>,
    notify: Arc<Notify>,
}

/// Transparent UDP reply handle with its own error slot and lifetime; dropping reclaims path state, receipts, and queued packets.
pub struct DatagramSender {
    socket: UdpSocket,
    destination: SocketAddr,
}

impl DatagramSender {
    pub async fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.socket.send_to(payload, self.destination).await
    }
    pub fn take_error(&self) -> io::Result<Option<crate::icmp::Feedback>> {
        self.socket.take_error()
    }
    pub async fn recv_error(&self) -> io::Result<crate::icmp::Feedback> {
        self.socket.recv_error().await
    }
    pub fn path_mtu(&self) -> io::Result<usize> {
        self.socket.path_mtu(self.destination)
    }
}

impl UdpSocket {
    pub fn local_addrs(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.bindings.iter().map(|(_, addr)| *addr)
    }

    /// Pops one verified ICMP error; each address-family binding retains at most one error, keeping the earliest when full.
    /// Errors are independent of the data queue and do not fail `recv_from` or subsequent `send_to`; UDP does not retransmit automatically.
    pub fn take_error(&self) -> io::Result<Option<crate::icmp::Feedback>> {
        let mut inner = self.stack.shared.inner.lock().unwrap();
        inner.check()?;
        Ok(self
            .bindings
            .iter()
            .find_map(|(id, _)| inner.udp_errors.remove(id)))
    }

    /// Waits for a verified ICMP error; cancelling the wait does not consume the error.
    pub async fn recv_error(&self) -> io::Result<crate::icmp::Feedback> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            {
                let mut inner = self.stack.shared.inner.lock().unwrap();
                inner.check()?;
                if let Some(error) = self
                    .bindings
                    .iter()
                    .find_map(|(id, _)| inner.udp_errors.remove(id))
                {
                    return Ok(error);
                }
                notified.as_mut().enable();
            }
            notified.await;
        }
    }

    /// Current transmit MTU for the target path; returns the device ceiling if absent or expired.
    pub fn path_mtu(&self, target: SocketAddr) -> io::Result<usize> {
        let &(_, mut local) = self
            .bindings
            .iter()
            .find(|(_, addr)| addr.is_ipv4() == target.is_ipv4())
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
        if local.ip().is_unspecified() {
            local.set_ip(self.stack.local_ip(target.is_ipv6())?);
        }
        let inner = self.stack.shared.inner.lock().unwrap();
        inner.check()?;
        Ok(inner.udp_paths.mtu(
            local,
            target,
            self.stack.shared.epoch.elapsed(),
            self.stack.mtu(),
        ))
    }

    pub async fn send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<()> {
        let &(id, mut local) = self
            .bindings
            .iter()
            .find(|(_, addr)| addr.is_ipv4() == target.is_ipv4())
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
        if local.ip().is_unspecified() {
            local.set_ip(self.stack.local_ip(target.is_ipv6())?);
        }
        self.stack.send_udp(Some(id), local, target, data).await
    }

    /// Does not consume a datagram unless ready; if the future is cancelled, queued data remains available to the next call.
    pub async fn recv_from(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            {
                let mut inner = self.stack.shared.inner.lock().unwrap();
                inner.check()?;
                for &(id, _) in &self.bindings {
                    if let Some(datagram) = inner.udp.recv(id).map_err(udp_error)? {
                        return Ok((datagram.payload.into(), datagram.source));
                    }
                }
                // Both queued data and stopped state are guarded by this lock; registering before unlocking prevents missed wakeups.
                notified.as_mut().enable();
            }
            notified.await;
        }
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        let mut inner = self.stack.shared.inner.lock().unwrap();
        for &(id, _) in &self.bindings {
            let _ = inner.udp.close(id);
            inner.udp_bindings.remove(&id);
            inner.udp_waiters.remove(&id);
            inner.udp_paths.close(id);
            inner.udp_errors.remove(&id);
            inner.udp_out.retain(|(owner, _)| *owner != Some(id));
        }
        inner.udp_out_bytes = inner.udp_out.iter().map(|(_, data)| data.len()).sum();
        drop(inner);
        self.stack.shared.udp_write.notify_waiters();
        self.stack.shared.notify.notify_one();
    }
}

fn stop(shared: &Shared) {
    let (wakers, notifies) = {
        let mut inner = shared.inner.lock().unwrap();
        inner.stopped = true;
        let mut wakers = Vec::new();
        let mut notifies = Vec::new();
        for (_, waiter) in inner.tcp_waiters.drain() {
            wakers.extend(waiter.read);
            wakers.extend(waiter.write);
            notifies.push(waiter.error);
        }
        wakers.extend(inner.budget_waiters.drain().map(|(_, w)| w));
        notifies.extend(inner.udp_waiters.drain().map(|(_, notify)| notify));
        inner.tcp = TcpTable::new(shared.config.tcp.clone(), shared.config.limits.clone());
        inner.ip = ip::Reassembler::new(shared.config.ip.clone());
        inner.udp = UdpTable::new(0, 0, 0);
        inner.udp_bindings.clear();
        inner.udp_out.clear();
        inner.udp_out_bytes = 0;
        inner.udp_paths = crate::udp_path::Paths::new(shared.config.udp_path_flows);
        inner.udp_errors.clear();
        (wakers, notifies)
    };
    shared.udp_write.notify_waiters();
    shared.accept.notify_waiters();
    for notify in notifies {
        notify.notify_waiters();
    }
    wake(wakers);
}

/// Maximum consecutive data segments emitted by a single connection in one poll.
const TCP_BURST: usize = 32;
/// Maximum ingress packets processed and egress packets submitted per locked driver turn.
const DRIVER_BATCH: usize = 64;

fn receive_tcp(
    tcp: &mut TcpTable,
    now: Duration,
    packet: &packet::TcpPacketData<&[u8]>,
    output: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
    pool: Option<&PacketPool>,
) -> io::Result<()> {
    let isn = if packet.segment.control == packet::Control::Syn
        && packet.segment.acknowledgement.is_none()
    {
        random()?
    } else {
        0
    };
    match tcp.receive_ack_due(now, packet, isn) {
        Ok(Some((id, true))) => {
            // Submit out-of-order and similar feedback per segment; if output is full, leave the ACK to normal connection scheduling.
            if let Ok(permit) = output.try_reserve()
                && let Some(reply) = tcp.poll_ack(id, now)
            {
                let raw = packet::encode_tcp_pooled(&reply, mtu, pool)
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                permit.send(raw);
            }
        }
        Ok(_) | Err(table::Error::Tcp(tcp::Error::InvalidConfig | tcp::Error::InvalidSyn)) => (),
        Err(error) => return Err(tcp_error(error)),
    }
    Ok(())
}

struct Driver {
    shared: Weak<Shared>,
}

impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(owner) = self.shared.upgrade() {
            stop(&owner);
        }
    }
}

struct Output<'a> {
    channel: &'a mpsc::Sender<Vec<u8>>,
    tcp_out: VecDeque<Result<Vec<u8>, packet::PacketError>>,
    prefer_udp: bool,
}

async fn driver(
    driver: Driver,
    notify: Arc<Notify>,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Vec<u8>>,
    capture: Option<mpsc::Sender<Datagram>>,
) {
    let mut pending = None;
    let mut batch = Vec::with_capacity(DRIVER_BATCH);
    let mut egress = Output {
        channel: &output,
        tcp_out: VecDeque::with_capacity(TCP_BURST),
        prefer_udp: false,
    };
    let mut echo_second = 0;
    let mut echoes = 0;
    let mut error_second = 0;
    let mut errors = 0;
    loop {
        let mut wakers = Vec::new();
        let mut udp_notifies = Vec::new();
        let (deadline, epoch, blocked, udp_freed, accepted) = {
            let Some(owner) = driver.shared.upgrade() else {
                return;
            };
            let shared = owner.as_ref();
            let mut inner = shared.inner.lock().unwrap();
            if inner.stopped {
                return;
            }
            let now = shared.epoch.elapsed();
            if error_second != now.as_secs() {
                error_second = now.as_secs();
                errors = 0;
            }
            let before = inner.tcp.buffered_bytes();
            if inner.tcp.expire_connections(now).is_err() {
                return;
            }
            loop {
                let expired = match inner.ip.expire_one(now) {
                    Ok(Some(expired)) => expired,
                    Ok(None) => break,
                    Err(_) => return,
                };
                // Check rate limit and output budget first to avoid assembling the first-fragment payload when dropping.
                if shared.config.icmp_errors
                    && errors < 64
                    && inner.udp_out.len() < shared.config.udp_send_packets
                    && inner.udp_out_bytes < shared.config.udp_send_bytes
                {
                    inner.queue_icmp_error(
                        &expired.into_packet(),
                        crate::icmp::ErrorKind::ReassemblyTimeExceeded,
                        &shared.config,
                        &mut errors,
                    );
                }
            }
            batch.extend(pending.take());
            // Dequeue a full batch and return channel permits once, avoiding per-packet lock acquisition.
            let room = DRIVER_BATCH - batch.len();
            if room > 0
                && input.poll_recv_many(&mut Context::from_waker(Waker::noop()), &mut batch, room)
                    == Poll::Ready(0)
                && batch.is_empty()
            {
                return;
            }
            for raw_packet in batch.drain(..) {
                let raw_packet = Lease::new(raw_packet, shared.packet_pool.as_ref());
                if raw_packet.len() > u16::MAX as usize + 40 {
                    continue;
                }
                let Ok(destination) = ip::destination(&raw_packet) else {
                    continue;
                };
                let broadcast = matches!(destination, IpAddr::V4(ip) if ip.is_broadcast() || shared.broadcasts.contains(&ip));
                if destination.is_ipv4() {
                    if let Some(source) = raw_packet.get(12..16) {
                        let source = Ipv4Addr::from(<[u8; 4]>::try_from(source).unwrap());
                        if source.is_broadcast() || shared.broadcasts.contains(&source) {
                            continue;
                        }
                    }
                    // Broadcast packets are delivered only to UDP and never elicit TCP, Echo, or error replies.
                    if broadcast && raw_packet.get(9) != Some(&17) {
                        continue;
                    }
                }
                let multicast_probe = destination.is_ipv6()
                    && destination.is_multicast()
                    && shared.config.ipv6.is_some();
                if !shared.config.transparent
                    && !broadcast
                    && !multicast_probe
                    && !match destination {
                        IpAddr::V4(ip) => Some(ip) == shared.config.ipv4,
                        IpAddr::V6(ip) => Some(ip) == shared.config.ipv6,
                    }
                {
                    continue;
                }
                let packet = match inner.ip.ingest(now, &raw_packet) {
                    Ok(Some(packet)) => packet,
                    Err(ip::Error::ParameterProblem {
                        code,
                        pointer,
                        allow_multicast,
                    }) => {
                        inner.queue_icmp_error(
                            &raw_packet,
                            crate::icmp::ErrorKind::ParameterProblem {
                                code,
                                pointer,
                                allow_multicast,
                            },
                            &shared.config,
                            &mut errors,
                        );
                        continue;
                    }
                    _ => continue,
                };
                // Not joined to any multicast group; only ICMPv6 parse-error exceptions may send replies.
                if multicast_probe && !shared.config.transparent {
                    continue;
                }
                // Only selects the parser here; full length, version, protocol, and checksum checks still run in each parser.
                let protocol = match packet.first().map(|b| b >> 4) {
                    Some(4) => packet.get(9),
                    Some(6) => packet.get(6),
                    _ => None,
                }
                .copied();
                let icmp_offset = if destination.is_ipv6() {
                    40
                } else {
                    usize::from(packet[0] & 15) * 4
                };
                let error_message = packet.get(icmp_offset).is_some_and(|&ty| {
                    if destination.is_ipv6() {
                        ty < 128
                    } else {
                        matches!(ty, 3 | 11 | 12)
                    }
                });
                if protocol == Some(if destination.is_ipv6() { 58 } else { 1 })
                    && error_message
                    && let Ok(Some(feedback)) = crate::icmp::decode_error(&packet)
                {
                    if inner.tcp.receive_feedback(now, &feedback).is_err() {
                        return;
                    }
                    if let Some(owner) =
                        inner
                            .udp_paths
                            .receive(&feedback, now, shared.config.tcp.mtu)
                    {
                        if let Some(id) = owner {
                            inner.udp_errors.entry(id).or_insert(feedback);
                            if let Some(notify) = inner.udp_waiters.get(&id) {
                                udp_notifies.push(notify.clone());
                            }
                        }
                        // A PMTU change may increase fragment count; wake senders to recalculate queue requirements.
                        shared.udp_write.notify_waiters();
                    }
                    continue;
                }
                if protocol == Some(6) {
                    // The TCP receive buffer copies the payload synchronously, so returning the raw buffer needs no `Bytes` ownership or second copy.
                    let Ok(packet) = packet::decode_tcp_ingested(&packet) else {
                        continue;
                    };
                    if !shared.config.transparent
                        && !match packet.destination.ip() {
                            IpAddr::V4(ip) => Some(ip) == shared.config.ipv4,
                            IpAddr::V6(ip) => Some(ip) == shared.config.ipv6,
                        }
                    {
                        continue;
                    }
                    if receive_tcp(
                        &mut inner.tcp,
                        now,
                        &packet,
                        &output,
                        shared.config.tcp.mtu,
                        shared.packet_pool.as_ref(),
                    )
                    .is_err()
                    {
                        return;
                    }
                } else if protocol == Some(17) {
                    let decoded = match packet {
                        std::borrow::Cow::Borrowed(_) => {
                            udp::decode_with_quote(raw_packet.into_vec())
                        }
                        std::borrow::Cow::Owned(packet) => udp::decode_owned(packet)
                            .map(|datagram| (datagram, bytes::Bytes::from(raw_packet.into_vec()))),
                    };
                    let Ok((datagram, original)) = decoded else {
                        continue;
                    };
                    if !shared.config.transparent
                        && !broadcast
                        && !match datagram.destination.ip() {
                            IpAddr::V4(ip) => Some(ip) == shared.config.ipv4,
                            IpAddr::V6(ip) => Some(ip) == shared.config.ipv6,
                        }
                    {
                        continue;
                    }
                    match inner.udp.deliver_or_return(datagram) {
                        Ok(id) => {
                            if let Some(notify) = inner.udp_waiters.get(&id) {
                                udp_notifies.push(notify.clone());
                            }
                        }
                        Err((udp::UdpError::NoSocket, datagram)) => {
                            if let Some(capture) = &capture {
                                let _ = capture.try_send(datagram);
                            } else {
                                inner.queue_icmp_error(
                                    &original,
                                    crate::icmp::ErrorKind::PortUnreachable,
                                    &shared.config,
                                    &mut errors,
                                );
                            }
                        }
                        _ => (),
                    }
                } else if protocol == Some(if destination.is_ipv6() { 58 } else { 1 })
                    && shared.config.icmp_echo
                {
                    if echo_second != now.as_secs() {
                        echo_second = now.as_secs();
                        echoes = 0;
                    }
                    if echoes < 64
                        && inner.udp_out.len() < shared.config.udp_send_packets
                        && let Ok(Some((source, mut reply))) =
                            crate::icmp::echo_reply(&packet, 65575)
                        && (shared.config.transparent
                            || match source {
                                IpAddr::V4(ip) => Some(ip) == shared.config.ipv4,
                                IpAddr::V6(ip) => Some(ip) == shared.config.ipv6,
                            })
                        && let Ok(layout) = ip::send_layout(
                            reply.len() - if source.is_ipv4() { 20 } else { 40 },
                            source.is_ipv6(),
                            shared.config.tcp.mtu,
                        )
                        && layout.packets <= shared.config.udp_send_packets - inner.udp_out.len()
                        && layout.bytes <= shared.config.udp_send_bytes - inner.udp_out_bytes
                    {
                        if source.is_ipv4() && reply.len() > shared.config.tcp.mtu {
                            let mut ip = crate::wire::Ipv4Packet::new_unchecked(&mut reply[..]);
                            ip.set_dont_frag(false);
                            ip.fill_checksum();
                        }
                        let Ok(fragments) = ip::fragment_pooled(
                            reply,
                            shared.config.tcp.mtu,
                            inner.next_identification,
                            shared.packet_pool.as_ref(),
                        ) else {
                            continue;
                        };
                        inner.next_identification = inner.next_identification.wrapping_add(1);
                        echoes += 1;
                        inner.udp_out_bytes += layout.bytes;
                        for fragment in fragments {
                            inner.udp_out.push_back((None, fragment));
                        }
                    }
                } else if !matches!(protocol, Some(6 | 17))
                    && protocol != Some(if destination.is_ipv6() { 58 } else { 1 })
                    && !(destination.is_ipv6() && protocol == Some(59))
                {
                    inner.queue_icmp_error(
                        &raw_packet,
                        crate::icmp::ErrorKind::ProtocolUnreachable,
                        &shared.config,
                        &mut errors,
                    );
                }
            }
            let Some(udp_freed) = egress.submit(&mut inner, shared, now) else {
                return;
            };
            inner.changes(&mut wakers, &mut udp_notifies);
            inner.release_budget(before, &mut wakers);
            let blocked = output.capacity() == 0;
            let mut deadline = if blocked {
                inner.tcp.lifetime_deadline()
            } else if !inner.udp_out.is_empty() {
                Some(now)
            } else {
                inner.tcp.deadline()
            };
            if let Some(ip_deadline) = inner.ip.deadline() {
                deadline = Some(deadline.map_or(ip_deadline, |deadline| deadline.min(ip_deadline)));
            }
            (
                deadline,
                shared.epoch,
                blocked,
                udp_freed,
                inner.tcp.has_accepted(),
            )
        };
        wake(wakers);
        for notify in udp_notifies {
            notify.notify_waiters();
        }
        if (udp_freed || accepted)
            && let Some(owner) = driver.shared.upgrade()
        {
            if udp_freed {
                owner.udp_write.notify_waiters();
            }
            if accepted {
                owner.accept.notify_waiters();
            }
        }
        let sleep_at = deadline.map(|deadline| epoch + deadline);
        if sleep_at.is_some_and(|at| at <= Instant::now()) {
            tokio::task::yield_now().await;
            continue;
        }
        tokio::select! {
            biased;
            packet = input.recv() => { let Some(packet) = packet else { return }; pending = Some(packet); }
            _ = notify.notified() => (),
            available = egress.wait_for_capacity(), if blocked => { if !available { return; } }
            _ = output.closed() => return,
            _ = async { match sleep_at { Some(at) => tokio::time::sleep_until(at).await, None => std::future::pending().await } } => (),
        }
    }
}
