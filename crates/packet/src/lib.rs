//! Adapter layer between raw IP packets and TCP/UDP sessions; platform integration and policy decisions belong to the caller.
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
};

const QUEUE: usize = 256;
const MAX_UDP_SESSIONS: usize = 4096;
const UDP_SESSION_BYTES: usize = 32 << 20;

struct QueuedPayload {
    payload: Vec<u8>,
    _quota: Option<OwnedSemaphorePermit>,
}

#[derive(Clone)]
enum Reply {
    Stack(Arc<weft::runtime::DatagramSender>),
}

pub use weft::icmp::{Feedback as UdpError, FeedbackKind as UdpErrorKind};
pub use weft::packet_pool::PacketPool;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

pub enum Session {
    Tcp {
        source: SocketAddr,
        destination: SocketAddr,
        stream: BoxStream,
    },
    Udp(UdpSession),
}

/// UDP session keyed by source and destination addresses. The payload channel preserves datagram boundaries, including empty datagrams.
pub struct UdpSession {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    incoming: mpsc::Receiver<QueuedPayload>,
    replies: Reply,
}

impl UdpSession {
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.incoming.recv().await.map(|queued| queued.payload)
    }

    /// Pops an already queued datagram without waiting for the next packet.
    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        self.incoming.try_recv().ok().map(|queued| queued.payload)
    }

    pub async fn send(&self, payload: Vec<u8>) -> io::Result<()> {
        self.replier().send(payload).await
    }

    /// Reply handle decoupled from the receiver to allow concurrent send and receive.
    pub fn replier(&self) -> UdpReplier {
        UdpReplier {
            replies: self.replies.clone(),
        }
    }

    pub fn take_error(&self) -> io::Result<Option<UdpError>> {
        self.replier().take_error()
    }
    pub async fn recv_error(&self) -> io::Result<UdpError> {
        self.replier().recv_error().await
    }
}

/// Sends reply datagrams from the session destination back to the session source.
pub struct UdpReplier {
    replies: Reply,
}

impl UdpReplier {
    pub async fn send(&self, payload: Vec<u8>) -> io::Result<()> {
        match &self.replies {
            Reply::Stack(sender) => sender.send(&payload).await,
        }
    }

    pub fn take_error(&self) -> io::Result<Option<UdpError>> {
        match &self.replies {
            Reply::Stack(sender) => sender.take_error(),
        }
    }

    pub async fn recv_error(&self) -> io::Result<UdpError> {
        match &self.replies {
            Reply::Stack(sender) => sender.recv_error().await,
        }
    }
}

/// Bounded raw IP packet channel between the platform device and the network stack.
pub struct PacketIo {
    pub input: mpsc::Sender<Vec<u8>>,
    pub output: mpsc::Receiver<io::Result<Vec<u8>>>,
}

#[cfg(target_os = "android")]
pub struct AndroidPacketIo {
    pub input: mpsc::Sender<Vec<u8>>,
    pub output: mpsc::Receiver<Vec<u8>>,
    pub stack: weft::runtime::Stack,
}

/// Hides the concrete stack implementation from callers. Dropping it cancels all internal tasks.
pub struct PacketBackend {
    sessions: mpsc::Receiver<Session>,
    tasks: JoinSet<io::Result<()>>,
    stack: Option<weft::runtime::Stack>,
}

impl PacketBackend {
    pub fn new(mtu: usize) -> io::Result<(PacketIo, Self)> {
        Self::with_icmp(mtu, true)
    }

    /// Enables a packet buffer pool holding up to `capacity` raw IP packets. Devices can access the same pool via [Self::packet_pool].
    pub fn with_packet_pool_capacity(mtu: usize, capacity: usize) -> io::Result<(PacketIo, Self)> {
        Self::with_options(mtu, true, UDP_SESSION_BYTES, Vec::new(), capacity)
    }

    pub fn packet_pool(&self) -> Option<PacketPool> {
        self.stack.as_ref()?.packet_pool()
    }

    /// Disables local ICMP replies in the stack when the session proxy does not forward remote ICMP.
    pub fn with_icmp(mtu: usize, enable_icmp: bool) -> io::Result<(PacketIo, Self)> {
        Self::with_udp_budget(mtu, enable_icmp, UDP_SESSION_BYTES)
    }

    /// Shared byte limit for pending receive payloads across all transparent UDP sessions; empty datagrams remain bounded by the per-session datagram limit.
    pub fn with_udp_budget(
        mtu: usize,
        enable_icmp: bool,
        udp_session_bytes: usize,
    ) -> io::Result<(PacketIo, Self)> {
        Self::with_options(mtu, enable_icmp, udp_session_bytes, Vec::new(), 0)
    }

    /// Provides interface IPv4 prefixes so directed broadcasts are recognized and error replies to broadcasts are suppressed.
    pub fn with_ipv4_prefixes(
        mtu: usize,
        enable_icmp: bool,
        prefixes: Vec<(std::net::Ipv4Addr, u8)>,
    ) -> io::Result<(PacketIo, Self)> {
        Self::with_options(mtu, enable_icmp, UDP_SESSION_BYTES, prefixes, 0)
    }

    /// Configures the transparent UDP session byte budget, broadcast prefixes, ICMP replies, and device packet pool capacity.
    pub fn with_options(
        mtu: usize,
        enable_icmp: bool,
        udp_session_bytes: usize,
        ipv4_prefixes: Vec<(std::net::Ipv4Addr, u8)>,
        packet_pool_capacity: usize,
    ) -> io::Result<(PacketIo, Self)> {
        let tcp = weft::tcp::Config {
            mtu,
            congestion: weft::tcp::Congestion::Cubic,
            ..Default::default()
        };
        let (io, mut backend) = Self::with_native_options(
            tcp,
            enable_icmp,
            udp_session_bytes,
            ipv4_prefixes,
            packet_pool_capacity,
        )?;
        let (outgoing, output) = mpsc::channel(QUEUE);
        let mut packets = io.outgoing;
        backend.tasks.spawn(async move {
            while let Some(packet) = packets.recv().await {
                outgoing
                    .send(Ok(packet))
                    .await
                    .map_err(|_| io::Error::other("packet channel closed"))?;
            }
            Ok(())
        });
        Ok((PacketIo { input: io.incoming, output }, backend))
    }

    #[cfg(target_os = "android")]
    pub fn for_android(mtu: usize, send_capacity: usize) -> io::Result<(AndroidPacketIo, Self)> {
        let tcp = weft::tcp::Config {
            mtu,
            send_capacity,
            congestion: weft::tcp::Congestion::Cubic,
            ..Default::default()
        };
        let (io, backend) =
            Self::with_native_options(tcp, false, UDP_SESSION_BYTES, Vec::new(), 0)?;
        let stack = backend.stack.as_ref().expect("native stack should be initialized").clone();
        Ok((AndroidPacketIo { input: io.incoming, output: io.outgoing, stack }, backend))
    }

    fn with_native_options(
        tcp: weft::tcp::Config,
        enable_icmp: bool,
        udp_session_bytes: usize,
        ipv4_prefixes: Vec<(std::net::Ipv4Addr, u8)>,
        packet_pool_capacity: usize,
    ) -> io::Result<(weft::runtime::PacketIo, Self)> {
        if udp_session_bytes > u32::MAX as usize || udp_session_bytes > Semaphore::MAX_PERMITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid UDP session buffer limit",
            ));
        }
        let config = weft::runtime::Config {
            tcp,
            ipv4_prefixes,
            packet_pool_capacity,
            transparent: true,
            capture_udp: true,
            icmp_echo: enable_icmp,
            ..Default::default()
        };
        let (stack, mut io) = weft::runtime::Stack::new(config)?;
        let mut datagrams = io.datagrams.take().expect("UDP session capture should be enabled");
        let (accepted, sessions) = mpsc::channel(QUEUE);
        let mut tasks = JoinSet::new();
        let tcp_stack = stack.clone();
        let tcp_tx = accepted.clone();
        tasks.spawn(async move {
            loop {
                let stream = tcp_stack.accept().await?;
                let source = stream.peer_addr()?;
                let destination = stream.local_addr()?;
                tcp_tx
                    .send(Session::Tcp {
                        source,
                        destination,
                        stream: Box::new(stream),
                    })
                    .await
                    .map_err(|_| io::Error::other("session channel closed"))?;
            }
        });
        let udp_stack = stack.clone();
        tasks.spawn(async move {
            let budget = Arc::new(Semaphore::new(udp_session_bytes));
            let mut sessions: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<QueuedPayload>> =
                HashMap::new();
            while let Some(datagram) = datagrams.recv().await {
                let source = datagram.source;
                let destination = datagram.destination;
                let key = (source, destination);
                let Ok(length) = u32::try_from(datagram.payload.len()) else {
                    continue;
                };
                let Ok(quota) = budget.clone().try_acquire_many_owned(length) else {
                    continue;
                };
                let payload = QueuedPayload {
                    payload: datagram.payload.to_vec(),
                    _quota: Some(quota),
                };
                if sessions.len() >= MAX_UDP_SESSIONS {
                    sessions.retain(|_, sender| !sender.is_closed());
                }
                if let Some(sender) = sessions.get(&key) {
                    match sender.try_send(payload) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(payload)) => {
                            sessions.remove(&key);
                            if let Some(sender) =
                                new_native_udp(&accepted, &udp_stack, source, destination, payload)
                            {
                                sessions.insert(key, sender);
                            }
                        }
                    }
                } else if sessions.len() < MAX_UDP_SESSIONS
                    && let Some(sender) =
                        new_native_udp(&accepted, &udp_stack, source, destination, payload)
                {
                    sessions.insert(key, sender);
                }
            }
            Ok(())
        });
        Ok((
            io,
            Self {
                sessions,
                tasks,
                stack: Some(stack),
            },
        ))
    }

    pub async fn accept(&mut self) -> io::Result<Session> {
        tokio::select! {
            session = self.sessions.recv() => session.ok_or_else(|| io::Error::other("session channel closed")),
            result = self.tasks.join_next() => match result {
            Some(Ok(Err(error))) => Err(error),
            Some(Err(error)) => Err(io::Error::other(error)),
            _ => Err(io::Error::other("stack task terminated")),
            }
        }
    }
}

impl Drop for PacketBackend {
    fn drop(&mut self) {
        if let Some(stack) = &self.stack {
            stack.close();
        }
    }
}

fn new_udp(
    accepted: &mpsc::Sender<Session>,
    replies: &Reply,
    source: SocketAddr,
    destination: SocketAddr,
    payload: QueuedPayload,
) -> Option<mpsc::Sender<QueuedPayload>> {
    let (sender, incoming) = mpsc::channel(64);
    sender.try_send(payload).ok()?;
    accepted
        .try_send(Session::Udp(UdpSession {
            source,
            destination,
            incoming,
            replies: replies.clone(),
        }))
        .ok()?;
    Some(sender)
}

fn new_native_udp(
    accepted: &mpsc::Sender<Session>,
    stack: &weft::runtime::Stack,
    source: SocketAddr,
    destination: SocketAddr,
    payload: QueuedPayload,
) -> Option<mpsc::Sender<QueuedPayload>> {
    let sender = stack.datagram_sender(destination, source).ok()?;
    new_udp(
        accepted,
        &Reply::Stack(Arc::new(sender)),
        source,
        destination,
        payload,
    )
}
