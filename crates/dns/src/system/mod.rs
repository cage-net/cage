//! System DNS resolver backend. When querying through a specific outbound, reads system-configured resolver addresses.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::wire;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use hickory_proto::rr::Name;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::{op::Message, rr::DNSClass};
use outbound::Exit;
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, OnceLock, RwLock},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Virtual DNS addresses used by packet-tunnel inbounds; must never be used as upstream system resolvers.
const VIRTUAL_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x6361, 0x6765, 1, 0, 0, 0, 1)),
];

/// Platform-injected physical-network system DNS list; refreshed in place with an incremented generation on network changes.
#[derive(Clone, Default)]
pub struct SystemResolvers {
    inner: Arc<RwLock<SystemResolversState>>,
}

#[derive(Default)]
struct SystemResolversState {
    addresses: Vec<SocketAddr>,
    generation: usize,
}

impl SystemResolvers {
    pub fn new(addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        let resolvers = Self::default();
        resolvers.set(addresses);
        resolvers
    }

    /// Parses a comma- or whitespace-separated list of system resolver IPs from the platform, filtering out loopback and tunnel virtual addresses.
    pub fn parse_physical(text: &str) -> Vec<SocketAddr> {
        let mut seen = HashSet::new();
        text.split(|ch: char| ch == ',' || ch.is_whitespace())
            .filter_map(|item| {
                let item = item.trim();
                if item.is_empty() {
                    return None;
                }
                let mut parts = item.splitn(2, '%');
                let ip = parts.next()?.parse::<IpAddr>().ok()?.to_canonical();
                if !is_usable_system_ip(ip, false) || !seen.insert(ip) {
                    return None;
                }
                match ip {
                    IpAddr::V4(v4) => Some(SocketAddr::new(IpAddr::V4(v4), 53)),
                    IpAddr::V6(v6) => {
                        let scope_id = parts
                            .next()
                            .and_then(|zone| {
                                zone.parse::<u32>()
                                    .ok()
                                    .or_else(|| outbound::interface_index(zone))
                            })
                            .unwrap_or(0);
                        Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                            v6, 53, 0, scope_id,
                        )))
                    }
                }
            })
            .collect()
    }

    /// Updates the current physical-network system DNS list, incrementing the generation only when contents change.
    pub fn set(&self, addresses: impl IntoIterator<Item = SocketAddr>) {
        let mut seen = HashSet::new();
        let filtered: Vec<SocketAddr> = addresses
            .into_iter()
            .filter_map(|mut address| {
                let ip = address.ip().to_canonical();
                if !is_usable_system_ip(ip, true) {
                    return None;
                }
                address.set_ip(ip);
                if address.port() == 0 {
                    address.set_port(53);
                }
                seen.insert(address).then_some(address)
            })
            .collect();
        let mut state = self.inner.write().unwrap();
        if state.addresses != filtered {
            state.addresses = filtered;
            state.generation = state.generation.wrapping_add(1);
        }
    }

    pub fn snapshot(&self) -> (usize, Vec<SocketAddr>) {
        let state = self.inner.read().unwrap();
        (state.generation, state.addresses.clone())
    }

    pub fn generation(&self) -> usize {
        self.inner.read().unwrap().generation
    }
}

fn is_usable_system_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() || VIRTUAL_DNS.contains(&ip) {
        return false;
    }
    if !allow_loopback && ip.is_loopback() {
        return false;
    }
    matches!(crate::FakeIp::global().lookup(ip), crate::FakeIpLookup::Real)
}

fn filter_direct_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
    allow_loopback: bool,
    exit: Exit,
    plain_listen: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    addresses
        .into_iter()
        .filter_map(|mut address| {
            let ip = address.ip().to_canonical();
            if !is_usable_system_ip(ip, allow_loopback) {
                return None;
            }
            address.set_ip(ip);
            if let SocketAddr::V6(ref mut v6) = address
                && v6.ip().is_unicast_link_local()
            {
                if v6.scope_id() == 0 {
                    if let Some(index) = exit.interface_index {
                        v6.set_scope_id(index);
                    } else {
                        return None;
                    }
                }
            }
            if plain_listen.iter().any(|listen| {
                listen.port() == address.port()
                    && (listen.ip().to_canonical() == ip
                        || (listen.ip().is_unspecified()
                            && listen.is_ipv4() == address.is_ipv4()))
            }) {
                return None;
            }
            seen.insert(address).then_some(address)
        })
        .collect()
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

pub(super) struct Resolver {
    permits: Arc<Semaphore>,
}

impl Resolver {
    pub fn new(capacity: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(capacity)),
        }
    }

    fn reserve(&self) -> io::Result<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        // Shared limit across upstreams and config reloads; permits are not released until blocking calls complete.
        static GLOBAL: OnceLock<Arc<Semaphore>> = OnceLock::new();
        let global = GLOBAL.get_or_init(|| Arc::new(Semaphore::new(64))).clone();
        Ok((
            self.permits
                .clone()
                .try_acquire_owned()
                .map_err(|error| io::Error::new(io::ErrorKind::WouldBlock, error))?,
            global
                .try_acquire_owned()
                .map_err(|error| io::Error::new(io::ErrorKind::WouldBlock, error))?,
        ))
    }

    /// Physical-network resolver addresses for direct system DNS: prefers platform-injected addresses, falling back to OS physical interface DNS.
    pub async fn direct_addresses(
        &self,
        exit: Exit,
        injected: Option<&SystemResolvers>,
        plain_listen: &[SocketAddr],
    ) -> io::Result<Vec<SocketAddr>> {
        if let Some(injected) = injected {
            let (_, addresses) = injected.snapshot();
            return Ok(filter_direct_addresses(addresses, true, exit, plain_listen));
        }
        let permits = self.reserve()?;
        let plain_listen = plain_listen.to_vec();
        blocking(permits, move || {
            #[cfg(target_os = "linux")]
            let (addresses, allow_loopback) = (linux::direct_servers(), true);
            #[cfg(target_os = "macos")]
            let (addresses, allow_loopback) = (macos::servers_for_interface(exit.interface_index), false);
            #[cfg(target_os = "windows")]
            let (addresses, allow_loopback) = (windows::servers_for_interface(exit.interface_index), false);
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            let (addresses, allow_loopback) = (Vec::<IpAddr>::new(), false);
            Ok(filter_direct_addresses(
                addresses
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, 53)),
                allow_loopback,
                exit,
                &plain_listen,
            ))
        })
        .await
    }

    pub async fn upstream_addresses(&self) -> io::Result<Vec<SocketAddr>> {
        let permits = self.reserve()?;
        blocking(permits, move || {
            #[cfg(target_os = "linux")]
            let addresses = linux::servers();
            #[cfg(target_os = "macos")]
            let addresses = macos::servers();
            #[cfg(target_os = "windows")]
            let addresses = windows::servers();
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            let addresses = Vec::<IpAddr>::new();
            let mut seen = std::collections::HashSet::new();
            Ok(addresses
                .into_iter()
                .map(|address| address.to_canonical())
                .filter(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast())
                .filter(|ip| !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local()))
                .filter(|ip| seen.insert(*ip))
                .map(|ip| SocketAddr::new(ip, 53))
                .collect())
        })
        .await
    }

    pub async fn exchange(
        &self,
        query: &Message,
        exit: Exit,
        listen: &[SocketAddr],
    ) -> io::Result<Vec<u8>> {
        let permits = self.reserve()?;
        if query.queries[0].query_class() != DNSClass::IN {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "system resolver only supports IN class queries",
            ));
        }
        #[cfg(target_os = "macos")]
        {
            let _ = (exit, listen);
            let _permits = permits;
            macos::exchange(query).await
        }
        #[cfg(target_os = "windows")]
        {
            let _ = (exit, listen);
            windows::exchange(query, permits).await
        }
        #[cfg(target_os = "linux")]
        {
            let query = query.clone();
            let listen = listen.to_vec();
            blocking(permits, move || linux::exchange(&query, exit, &listen)).await
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (exit, listen, permits);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "system DNS upstream is not supported on this platform",
            ))
        }
    }
}

async fn blocking<T: Send + 'static>(
    permits: (OwnedSemaphorePermit, OwnedSemaphorePermit),
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(move || {
        let _permits = permits;
        work()
    })
    .await
    .map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_blocking_query_keeps_capacity_until_native_work_finishes() {
        let resolver = Resolver::new(1);
        let permits = resolver.reserve().unwrap();
        let (started, pending) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let task = tokio::spawn(blocking(permits, move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
            Ok(())
        }));
        pending.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(resolver.reserve().is_err());
        release.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while resolver.permits.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let _permits = resolver.reserve().unwrap();
    }
}

/// Native record APIs return standalone RDATA; name compression pointers must not reference outside the callback buffer.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn record(name: Name, kind: u16, class: u16, ttl: u32, data: &[u8]) -> io::Result<Record> {
    use hickory_proto::serialize::binary::{BinDecoder, Restrict};
    let length = u16::try_from(data.len()).map_err(io::Error::other)?;
    let mut decoder = BinDecoder::new(data);
    let data = RData::read(&mut decoder, RecordType::from(kind), Restrict::new(length))
        .map_err(io::Error::other)?;
    if !decoder.is_empty() {
        return Err(io::Error::other("system DNS record contains trailing data"));
    }
    let mut record = Record::from_rdata(name, ttl, data);
    record.dns_class = DNSClass::from(class);
    Ok(record)
}
