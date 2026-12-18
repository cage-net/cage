//! Network over an IP tunnel: userspace stack, in-tunnel DNS resolution, and outbound TCP streams and UDP sessions.
//! Tunnel protocols only need to connect raw IP packets to [`PacketIo`] and maintain liveness state.
//!
//! [`PacketIo`]: crate::stack::PacketIo
use crate::stack::{Stack, TcpStream, UdpSocket};
use outbound::{Datagrams, Error, Io, Target};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::AbortHandle,
};

pub type Task = Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Spawns a tunnel task; when the task finishes, the tunnel is marked closed.
pub fn tasks_until_closed(alive: Arc<AtomicBool>, task: Task) -> AbortHandle {
    tokio::spawn(async move {
        task.await;
        alive.store(false, Ordering::Release);
    })
    .abort_handle()
}

/// Resolves the tunnel server address, preferring IPv4.
pub async fn resolve(host: &str, port: u16) -> Result<SocketAddr, Error> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addresses: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(Error::Connect)?
        .collect();
    addresses.sort_by_key(SocketAddr::is_ipv6);
    addresses.into_iter().next().ok_or_else(|| {
        Error::Connect(io::Error::new(io::ErrorKind::NotFound, "domain resolved to no addresses"))
    })
}

/// Tunnel shared across connections on an endpoint: established on first connection and rebuilt on the next connection after disconnect.
#[derive(Default)]
pub struct Shared(tokio::sync::Mutex<Option<Arc<Network>>>);

impl Shared {
    pub async fn get(
        &self,
        timeout: Duration,
        establish: impl std::future::Future<Output = Result<Network, Error>>,
        timeout_message: &str,
    ) -> Result<Arc<Network>, Error> {
        let mut slot = self.0.lock().await;
        if let Some(network) = slot.as_ref().filter(|network| network.alive()) {
            return Ok(network.clone());
        }
        *slot = None;
        let network = tokio::time::timeout(timeout, establish)
            .await
            .map_err(|_| Error::Protocol(timeout_message.into()))??;
        let network = Arc::new(network);
        *slot = Some(network.clone());
        Ok(network)
    }
}

const DNS_TTL: Duration = Duration::from_secs(120);
const DNS_CACHE: usize = 1024;
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_ATTEMPTS: usize = 3;

pub struct Network {
    stack: Stack,
    ipv4: bool,
    ipv6: bool,
    /// In-tunnel DNS servers, rotated sequentially on retry.
    dns: Vec<SocketAddr>,
    cache: Mutex<HashMap<String, (IpAddr, Instant)>>,
    alive: Arc<AtomicBool>,
    tasks: Vec<AbortHandle>,
    /// Tunnel resources dropped together with the network.
    _guard: Box<dyn Send + Sync>,
}

impl Network {
    /// Defaults to `1.1.1.1` when `dns` is empty, or `2606:4700:4700::1111` if IPv4 is not configured.
    /// `alive` is set to `false` by tunnel tasks when the tunnel closes; `tasks` are aborted when the network is dropped.
    pub fn new(
        stack: Stack,
        ipv4: bool,
        ipv6: bool,
        dns: &[IpAddr],
        alive: Arc<AtomicBool>,
        tasks: Vec<AbortHandle>,
        guard: Box<dyn Send + Sync>,
    ) -> Self {
        let dns = if !dns.is_empty() {
            dns.iter().map(|&ip| SocketAddr::new(ip, 53)).collect()
        } else if ipv4 {
            vec![SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53))]
        } else {
            vec![SocketAddr::from((Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 53))]
        };
        Self {
            stack,
            ipv4,
            ipv6,
            dns,
            cache: Mutex::new(HashMap::new()),
            alive,
            tasks,
            _guard: guard,
        }
    }

    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub async fn connect_tcp(self: &Arc<Self>, target: &Target) -> Result<Stream, Error> {
        let remote = self.resolve(target).await?;
        let inner = self.stack.connect(remote).await.map_err(Error::Connect)?;
        Ok(Stream {
            inner,
            _network: self.clone(),
        })
    }

    pub fn udp_session(self: &Arc<Self>) -> Result<Box<dyn Datagrams>, Error> {
        Ok(Box::new(Session {
            socket: self.stack.bind_udp().map_err(Error::Connect)?,
            network: self.clone(),
        }))
    }

    /// Resolves domain names through in-tunnel DNS to prevent local DNS leaks and keep answers consistent with the exit.
    async fn resolve(&self, target: &Target) -> Result<SocketAddr, Error> {
        let host = target.host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, target.port));
        }
        let key = host.to_ascii_lowercase();
        if let Some((ip, at)) = self.cache.lock().unwrap().get(&key).copied()
            && at.elapsed() < DNS_TTL
        {
            return Ok(SocketAddr::new(ip, target.port));
        }
        let mut ip = None;
        if self.ipv4 {
            ip = self.query(&key, 1).await?;
        }
        if ip.is_none() && self.ipv6 {
            ip = self.query(&key, 28).await?;
        }
        let ip = ip.ok_or_else(|| {
            Error::Connect(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{host} resolved to no addresses"),
            ))
        })?;
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= DNS_CACHE {
            cache.retain(|_, (_, at)| at.elapsed() < DNS_TTL);
            if cache.len() >= DNS_CACHE {
                cache.clear();
            }
        }
        cache.insert(key, (ip, Instant::now()));
        Ok(SocketAddr::new(ip, target.port))
    }

    async fn query(&self, host: &str, kind: u16) -> Result<Option<IpAddr>, Error> {
        let (id, query) = dns_query(host, kind)
            .ok_or_else(|| Error::Connect(io::Error::new(io::ErrorKind::InvalidInput, "invalid domain name")))?;
        let socket = self.stack.bind_udp().map_err(Error::Connect)?;
        for server in self.dns.iter().cycle().take(DNS_ATTEMPTS.max(self.dns.len())) {
            let server = *server;
            socket.send_to(&query, server).await.map_err(Error::Connect)?;
            let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
            while let Ok(reply) = tokio::time::timeout_at(deadline, socket.recv_from()).await {
                let (reply, source) = reply.map_err(Error::Connect)?;
                if source != server {
                    continue;
                }
                match parse_dns(&reply, id, kind) {
                    Some(answer) => return Ok(answer),
                    None => continue,
                }
            }
        }
        Err(Error::Connect(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("DNS lookup timed out for {host}"),
        )))
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Builds a recursive DNS query packet, returning the transaction ID and wire bytes; returns `None` if the domain is too long or has empty labels.
pub(crate) fn dns_query(name: &str, kind: u16) -> Option<(u16, Vec<u8>)> {
    let mut id = [0; 2];
    getrandom::fill(&mut id).ok()?;
    let mut query = Vec::with_capacity(name.len() + 18);
    query.extend_from_slice(&id);
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    if query.len() > 12 + 254 {
        return None;
    }
    query.push(0);
    query.extend_from_slice(&kind.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    Some((u16::from_be_bytes(id), query))
}

/// Extracts the first address of the requested record type from a DNS response. Returns `None` if the transaction ID mismatches or the packet is malformed (so the caller keeps waiting);
/// returns `Some(None)` if the valid response contains no matching record.
pub(crate) fn parse_dns(message: &[u8], id: u16, kind: u16) -> Option<Option<IpAddr>> {
    if message.len() < 12 || message[..2] != id.to_be_bytes() || message[2] & 0x80 == 0 {
        return None;
    }
    let rcode = message[3] & 0x0f;
    if rcode != 0 {
        return Some(None);
    }
    let questions = u16::from_be_bytes([message[4], message[5]]);
    let answers = u16::from_be_bytes([message[6], message[7]]);
    let mut pos = 12;
    let skip_name = |pos: &mut usize| -> Option<()> {
        loop {
            let len = *message.get(*pos)?;
            if len & 0xc0 == 0xc0 {
                *pos += 2;
                return Some(());
            }
            *pos += 1 + len as usize;
            if len == 0 {
                return Some(());
            }
        }
    };
    for _ in 0..questions {
        skip_name(&mut pos)?;
        pos += 4;
    }
    for _ in 0..answers {
        skip_name(&mut pos)?;
        let head = message.get(pos..pos + 10)?;
        let record = u16::from_be_bytes([head[0], head[1]]);
        let len = u16::from_be_bytes([head[8], head[9]]) as usize;
        pos += 10;
        let data = message.get(pos..pos + len)?;
        pos += len;
        match (record, len) {
            (1, 4) if kind == 1 => {
                return Some(Some(IpAddr::from(<[u8; 4]>::try_from(data).unwrap())));
            }
            (28, 16) if kind == 28 => {
                return Some(Some(IpAddr::from(<[u8; 16]>::try_from(data).unwrap())));
            }
            _ => {}
        }
    }
    Some(None)
}

/// In-tunnel TCP connection; retains a reference to the network so the tunnel stays alive until the connection closes.
pub struct Stream {
    inner: TcpStream,
    _network: Arc<Network>,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Session {
    socket: UdpSocket,
    network: Arc<Network>,
}

impl Datagrams for Session {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if !self.network.alive() {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "tunnel is closed"));
            }
            // Drop individual datagrams that fail to resolve or send without tearing down the session.
            match self.network.resolve(target).await {
                Ok(remote) => {
                    if let Err(error) = self.socket.send_to(payload, remote).await {
                        tracing::debug!(%remote, %error, "in-tunnel UDP send failed");
                    }
                }
                Err(error) => tracing::debug!(host = %target.host, %error, "in-tunnel UDP target resolution failed"),
            }
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let (payload, source) = self.socket.recv_from().await?;
            Ok((
                Target {
                    host: source.ip().to_string(),
                    port: source.port(),
                },
                payload,
            ))
        })
    }

    fn mtu(&self) -> Option<usize> {
        Some(self.network.stack.mtu())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_answers_follow_compressed_names_and_match_query() {
        let (id, query) = dns_query("Example.COM.", 1).unwrap();
        assert_eq!(&query[12..25], b"\x07Example\x03COM\x00");
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 2;
        // CNAME record followed by an A record, both using compression pointers back to the question name.
        reply.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        assert_eq!(
            parse_dns(&reply, id, 1),
            Some(Some(IpAddr::from([192, 0, 2, 7])))
        );
        assert_eq!(parse_dns(&reply, id, 28), Some(None));
        assert_eq!(parse_dns(&reply, id.wrapping_add(1), 1), None);
        assert_eq!(parse_dns(&reply[..reply.len() - 2], id, 1), None);
        assert!(dns_query("a..b", 1).is_none());
    }
}
