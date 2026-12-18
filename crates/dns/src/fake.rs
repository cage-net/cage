//! Fake IP: assigns virtual addresses to domains for hijacked and listener queries, then maps them back to domains on connect.
//! Proxied connections forward the domain for remote resolution; direct connections resolve real addresses through this service rather than the system resolver to prevent recursive capture.
use crate::Service;
use geo::GeoData;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use outbound::{
    BoxStream, Connected, Connecting, ConnectingWithInfo, Datagrams, Error, Exit, Io, Outbound,
    Target, UdpConnecting,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

/// Maximum mappings retained per address family; evicts least-recently-used entries when full.
const CAPACITY: u128 = 65536;
/// Capacity and TTL bounds for pre-resolved real addresses.
const RESOLVED: usize = 4096;
const MIN_TTL: u32 = 10;
const MAX_TTL: u32 = 600;
const INTERVAL: Duration = Duration::from_secs(5);
const FILE: &str = "fake-ip.txt";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_suffix: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geosite: Vec<String>,
    #[serde(default = "inet4_range")]
    pub inet4_range: Ipv4Net,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inet6_range: Option<Ipv6Net>,
    #[serde(default = "ttl")]
    pub ttl: u32,
}
fn inet4_range() -> Ipv4Net {
    "198.18.0.0/15".parse().unwrap()
}
fn ttl() -> u32 {
    1
}

/// Allocation scope: all domains, only listed domains, or all domains except listed ones.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    All,
    Include,
    #[default]
    Exclude,
}

impl Settings {
    pub fn ranges(&self) -> Vec<IpNet> {
        std::iter::once(IpNet::V4(self.inet4_range))
            .chain(self.inet6_range.map(IpNet::V6))
            .collect()
    }
    pub(crate) fn validate(&self, occupied: &[IpAddr]) -> Result<(), String> {
        if self.inet4_range != self.inet4_range.trunc() || self.inet4_range.prefix_len() > 30 {
            return Err("invalid Fake IP IPv4 CIDR range".into());
        }
        if self
            .inet6_range
            .is_some_and(|range| range != range.trunc() || range.prefix_len() > 120)
        {
            return Err("invalid Fake IP IPv6 CIDR range".into());
        }
        let ranges = self.ranges();
        if ranges.iter().any(|range| {
            let address = range.network();
            address.is_unspecified() || address.is_loopback() || address.is_multicast()
        }) {
            return Err("Fake IP range must not be loopback, multicast, or unspecified".into());
        }
        if occupied
            .iter()
            .any(|address| ranges.iter().any(|range| range.contains(address)))
        {
            return Err("Fake IP range must not overlap DNS listener or upstream addresses".into());
        }
        if !(1..=3600).contains(&self.ttl) {
            return Err("Fake IP TTL must be between 1 and 3600 seconds".into());
        }
        for domain in self.domain.iter().chain(&self.domain_suffix) {
            if !crate::routing::valid_domain(domain) {
                return Err(format!("invalid Fake IP domain '{domain}'"));
            }
        }
        if self
            .geosite
            .iter()
            .any(|code| code.trim().is_empty() || code.trim() != code)
        {
            return Err("invalid Fake IP GEOSITE category".into());
        }
        Ok(())
    }
}

/// Domain suffixes that always resolve to real addresses: local networks, reverse lookups, captive portal checks, and NTP.
const EXEMPT: &[&str] = &[
    "local",
    "lan",
    "localdomain",
    "localhost",
    "internal",
    "home.arpa",
    "arpa",
    "captive.apple.com",
    "time.apple.com",
    "time.windows.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
    "time.google.com",
    "ntp.org",
];

fn under(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Allocation matcher configured for this service.
pub(crate) struct Matcher {
    mode: Mode,
    domains: HashSet<String>,
    suffixes: Vec<String>,
    sites: Vec<String>,
    geo: GeoData,
    pub ttl: u32,
    pub ipv6: bool,
    /// Hostnames of DNS upstreams and proxy servers that must resolve to real addresses.
    exempt: Mutex<HashSet<String>>,
}

impl Matcher {
    pub(crate) fn geo_rule_memory_bytes(&self) -> usize {
        self.geo.estimated_site_bytes()
    }

    pub(crate) fn new(
        settings: &Settings,
        upstream: &[String],
        files: &geo::DataFiles,
    ) -> Result<Self, String> {
        let sites: Vec<_> = settings
            .geosite
            .iter()
            .map(|code| code.to_ascii_uppercase())
            .collect();
        let geo = GeoData::from_files(files, &HashSet::new(), &sites.iter().cloned().collect())
            .map_err(|error| error.to_string())?;
        Ok(Self {
            mode: settings.mode,
            domains: settings
                .domain
                .iter()
                .map(|d| crate::routing::normalized(d))
                .collect(),
            suffixes: settings
                .domain_suffix
                .iter()
                .map(|d| crate::routing::normalized(d))
                .collect(),
            sites,
            geo,
            ttl: settings.ttl,
            ipv6: settings.inet6_range.is_some(),
            exempt: Mutex::new(
                upstream
                    .iter()
                    .map(|d| crate::routing::normalized(d))
                    .collect(),
            ),
        })
    }
    pub(crate) fn exempt(&self, names: impl IntoIterator<Item = String>) {
        self.exempt.lock().unwrap().extend(
            names
                .into_iter()
                .filter(|name| name.parse::<IpAddr>().is_err())
                .map(|name| crate::routing::normalized(&name)),
        );
    }
    /// Returns whether a normalized domain should be assigned a Fake IP.
    pub(crate) fn applies(&self, domain: &str) -> bool {
        if !domain.contains('.')
            || EXEMPT.iter().any(|suffix| under(domain, suffix))
            || self.exempt.lock().unwrap().contains(domain)
        {
            return false;
        }
        let listed = || {
            self.domains.contains(domain)
                || self.suffixes.iter().any(|suffix| under(domain, suffix))
                || self
                    .sites
                    .iter()
                    .any(|code| self.geo.site_matches(code, domain))
        };
        match self.mode {
            Mode::All => true,
            Mode::Include => listed(),
            Mode::Exclude => !listed(),
        }
    }
}

/// Result of looking up an IP address in the Fake IP pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// Address is outside the configured Fake IP ranges.
    Real,
    /// Address is within a Fake IP range, but its mapping was evicted or never allocated.
    Missing,
    Domain(String),
}

/// Mapping table for a single address family with LRU eviction.
struct Family {
    network: IpNet,
    size: u128,
    next: u128,
    names: HashMap<String, (IpAddr, u64)>,
    addresses: HashMap<IpAddr, String>,
    order: BTreeMap<u64, IpAddr>,
}

impl Family {
    fn new(network: IpNet) -> Self {
        let hosts = match network {
            // Exclude the network and broadcast addresses.
            IpNet::V4(net) => (1u128 << (32 - net.prefix_len())) - 2,
            IpNet::V6(net) => (1u128 << (128 - net.prefix_len()).min(127)) - 1,
        };
        Self {
            network,
            size: hosts.min(CAPACITY),
            next: 0,
            names: HashMap::new(),
            addresses: HashMap::new(),
            order: BTreeMap::new(),
        }
    }
    fn at(&self, offset: u128) -> IpAddr {
        match self.network {
            IpNet::V4(net) => IpAddr::V4((u32::from(net.network()) + 1 + offset as u32).into()),
            IpNet::V6(net) => IpAddr::V6((u128::from(net.network()) + 1 + offset).into()),
        }
    }
    fn offset(&self, address: IpAddr) -> Option<u128> {
        let (address, base) = match (address, self.network) {
            (IpAddr::V4(a), IpNet::V4(n)) => {
                (u128::from(u32::from(a)), u128::from(u32::from(n.network())))
            }
            (IpAddr::V6(a), IpNet::V6(n)) => (u128::from(a), u128::from(n.network())),
            _ => return None,
        };
        address
            .checked_sub(base + 1)
            .filter(|offset| *offset < self.size)
    }
    fn touch(&mut self, address: IpAddr, tick: u64) {
        let Some(name) = self.addresses.get(&address) else {
            return;
        };
        let (_, used) = self.names.get_mut(name).unwrap();
        self.order.remove(used);
        *used = tick;
        self.order.insert(tick, address);
    }
    fn remove(&mut self, address: IpAddr) {
        if let Some(name) = self.addresses.remove(&address)
            && let Some((_, used)) = self.names.remove(&name)
        {
            self.order.remove(&used);
        }
    }
    fn insert(&mut self, name: String, address: IpAddr, tick: u64) {
        self.addresses.insert(address, name.clone());
        self.names.insert(name, (address, tick));
        self.order.insert(tick, address);
    }
    fn assign(&mut self, name: &str, reserved: &HashSet<IpAddr>, tick: u64) -> Option<IpAddr> {
        if let Some((address, _)) = self.names.get(name) {
            let address = *address;
            self.touch(address, tick);
            return Some(address);
        }
        let address = loop {
            if self.next < self.size {
                let address = self.at(self.next);
                self.next += 1;
                if reserved.contains(&address) {
                    continue;
                }
                break address;
            }
            let (_, address) = self.order.pop_first()?;
            self.remove(address);
            break address;
        };
        self.insert(name.to_owned(), address, tick);
        Some(address)
    }
    /// Restores a persisted mapping if the address lies within the current range and is not reserved.
    fn restore(&mut self, name: String, address: IpAddr, reserved: &HashSet<IpAddr>, tick: u64) {
        let Some(offset) = self.offset(address) else {
            return;
        };
        if reserved.contains(&address) {
            return;
        }
        if let Some((old, _)) = self.names.get(&name) {
            let old = *old;
            self.remove(old);
        }
        self.remove(address);
        self.insert(name, address, tick);
        self.next = self.next.max(offset + 1);
    }
}

#[derive(Default)]
struct State {
    ipv4: Option<Family>,
    ipv6: Option<Family>,
    reserved: HashSet<IpAddr>,
    tick: u64,
    resolved: HashMap<String, Resolved>,
    dirty: bool,
}

#[derive(Default, Clone)]
struct Resolved {
    ipv4: Vec<IpAddr>,
    ipv6: Vec<IpAddr>,
    expires: Option<Instant>,
}

impl State {
    fn family(&mut self, address: IpAddr) -> Option<&mut Family> {
        match address {
            IpAddr::V4(_) => self.ipv4.as_mut(),
            IpAddr::V6(_) => self.ipv6.as_mut(),
        }
        .filter(|family| family.network.contains(&address))
    }
    fn tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }
}

/// Process-wide shared Fake IP pool; existing mappings survive config reloads and disabling Fake IP. Allocation is decided per DNS service.
#[derive(Default)]
pub struct FakeIp {
    state: Mutex<State>,
    persisted: OnceLock<()>,
}

impl FakeIp {
    pub fn estimated_cache_bytes(&self) -> usize {
        let state = self.state.lock().unwrap();
        let address_bytes = [&state.ipv4, &state.ipv6]
            .into_iter()
            .flatten()
            .map(|family| {
                let sample = family.names.keys().take(32);
                let sampled = family.names.len().min(32);
                let names_bytes = sample.map(String::len).sum::<usize>() * family.names.len();
                family.names.capacity() * (size_of::<(String, (IpAddr, u64))>() + 1)
                    + family.addresses.capacity() * (size_of::<(IpAddr, String)>() + 1)
                    + family.order.len() * size_of::<(u64, IpAddr)>()
                    + 2 * names_bytes.checked_div(sampled).unwrap_or(0)
            })
            .sum::<usize>();
        address_bytes + state.resolved.capacity() * (size_of::<(String, Resolved)>() + 1)
    }

    pub fn global() -> &'static Self {
        static FAKE_IP: OnceLock<FakeIp> = OnceLock::new();
        FAKE_IP.get_or_init(Self::default)
    }

    /// Configures address ranges when enabled, clearing a family's mappings if its range changes. Leaves existing mappings intact when disabled.
    /// Addresses in `reserved` are excluded from allocation within the Fake IP range.
    pub fn configure(&self, settings: Option<&Settings>, reserved: &[IpAddr]) {
        let Some(settings) = settings.filter(|settings| settings.enabled) else {
            return;
        };
        let mut state = self.state.lock().unwrap();
        state.reserved = reserved
            .iter()
            .map(|address| address.to_canonical())
            .collect();
        let ipv4 = IpNet::V4(settings.inet4_range);
        if state
            .ipv4
            .as_ref()
            .is_none_or(|family| family.network != ipv4)
        {
            state.ipv4 = Some(Family::new(ipv4));
        }
        let ipv6 = settings.inet6_range.map(IpNet::V6);
        if state.ipv6.as_ref().map(|family| family.network) != ipv6 {
            state.ipv6 = ipv6.map(Family::new);
        }
        let reserved: Vec<_> = state.reserved.iter().copied().collect();
        for address in reserved {
            if let Some(family) = state.family(address) {
                family.remove(address);
            }
        }
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.state
            .lock()
            .unwrap()
            .family(address.to_canonical())
            .is_some()
    }

    pub fn lookup(&self, address: IpAddr) -> Lookup {
        let address = address.to_canonical();
        let mut state = self.state.lock().unwrap();
        let tick = state.tick();
        let Some(family) = state.family(address) else {
            return Lookup::Real;
        };
        match family.addresses.get(&address).cloned() {
            Some(name) => {
                family.touch(address, tick);
                Lookup::Domain(name)
            }
            None => Lookup::Missing,
        }
    }

    /// Returns unexpired pre-resolved real addresses, IPv4 first.
    pub fn addresses(&self, name: &str) -> Option<Vec<IpAddr>> {
        let state = self.state.lock().unwrap();
        let resolved = state.resolved.get(name)?;
        if resolved
            .expires
            .is_none_or(|expires| expires <= Instant::now())
        {
            return None;
        }
        let addresses: Vec<_> = resolved
            .ipv4
            .iter()
            .chain(&resolved.ipv6)
            .copied()
            .collect();
        (!addresses.is_empty()).then_some(addresses)
    }

    pub(crate) fn assign(&self, name: &str, ipv6: bool) -> Option<IpAddr> {
        let mut state = self.state.lock().unwrap();
        let tick = state.tick();
        let State {
            ipv4: v4,
            ipv6: v6,
            reserved,
            dirty,
            ..
        } = &mut *state;
        let family = if ipv6 { v6.as_mut()? } else { v4.as_mut()? };
        let known = family.names.contains_key(name);
        let address = family.assign(name, reserved, tick)?;
        *dirty |= !known;
        Some(address)
    }

    /// Records real addresses for a single address family, replacing prior entries for that family.
    pub(crate) fn remember(&self, name: &str, addresses: &[IpAddr], ttl: u32) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        if state.resolved.len() >= RESOLVED && !state.resolved.contains_key(name) {
            state
                .resolved
                .retain(|_, resolved| resolved.expires.is_some_and(|expires| expires > now));
            if state.resolved.len() >= RESOLVED {
                state.resolved.clear();
            }
        }
        let entry = state.resolved.entry(name.to_owned()).or_default();
        let (ipv4, ipv6): (Vec<_>, Vec<_>) = addresses.iter().partition(|a| a.is_ipv4());
        if !ipv4.is_empty() {
            entry.ipv4 = ipv4;
        }
        if !ipv6.is_empty() {
            entry.ipv6 = ipv6;
        }
        entry.expires = Some(now + Duration::from_secs(ttl.clamp(MIN_TTL, MAX_TTL).into()));
    }

    /// Persists mappings so Fake IPs cached by apps still resolve across restarts. Only the first call takes effect.
    pub fn persist(&'static self, directory: &Path) {
        if self.persisted.set(()).is_err() {
            return;
        }
        let path = directory.join(FILE);
        self.load(&path);
        let spawned = std::thread::Builder::new()
            .name("cage-fake-ip".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(INTERVAL);
                    if let Err(error) = self.save(&path) {
                        tracing::warn!(%error, "failed to save Fake IP mappings");
                    }
                }
            });
        if let Err(error) = spawned {
            tracing::warn!(%error, "failed to spawn Fake IP persistence thread");
        }
    }

    fn load(&self, path: &Path) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let mut state = self.state.lock().unwrap();
        let reserved = state.reserved.clone();
        // File entries are ordered from least-recently-used to most-recently-used.
        for line in text.lines() {
            let Some((address, name)) = line.split_once(' ') else {
                continue;
            };
            let Ok(address) = address.parse::<IpAddr>() else {
                continue;
            };
            let tick = state.tick();
            if let Some(family) = state.family(address) {
                family.restore(name.to_owned(), address, &reserved, tick);
            }
        }
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        let text = {
            let mut state = self.state.lock().unwrap();
            if !state.dirty {
                return Ok(());
            }
            state.dirty = false;
            let mut entries: Vec<_> = [&state.ipv4, &state.ipv6]
                .into_iter()
                .flatten()
                .flat_map(|family| {
                    family
                        .names
                        .iter()
                        .map(|(name, (address, used))| (*used, *address, name))
                })
                .collect();
            entries.sort_unstable();
            entries
                .into_iter()
                .map(|(_, address, name)| format!("{address} {name}\n"))
                .collect::<String>()
        };
        let temporary = PathBuf::from(format!("{}.tmp", path.display()));
        std::fs::write(&temporary, text)?;
        std::fs::rename(temporary, path)
    }
}

impl Service {
    /// Resolves real addresses for a domain via this service, IPv4 first, bypassing Fake IP allocation and the system resolver.
    pub async fn addresses(&self, name: &str, exit: Exit) -> io::Result<Vec<IpAddr>> {
        if let Some(addresses) = FakeIp::global().addresses(name) {
            return Ok(addresses);
        }
        let context = crate::QueryContext {
            transport: flow::Transport::Udp,
            exit,
        };
        let request = |kind| crate::lookup::request(name, Some(kind)).map_err(io::Error::other);
        let (ipv4, ipv6) = (request("A")?, request("AAAA")?);
        let (ipv4, ipv6) = outbound::timing::measure("resolve", async {
            Ok::<_, io::Error>(tokio::join!(
                self.exchange(context, &ipv4),
                self.exchange(context, &ipv6)
            ))
        })
        .await?;
        let mut addresses = Vec::new();
        for (reply, ipv6) in [(ipv4, false), (ipv6, true)] {
            let Some(message) = reply.ok().and_then(|reply| crate::wire::parse(&reply).ok()) else {
                continue;
            };
            let found: Vec<_> = message
                .answers
                .iter()
                .filter_map(|r| r.data.ip_addr())
                .filter(|address| address.is_ipv6() == ipv6)
                .collect();
            if let Some(ttl) = message.answers.iter().map(|r| r.ttl).min()
                && !found.is_empty()
            {
                FakeIp::global().remember(name, &found, ttl);
            }
            addresses.extend(found);
        }
        if addresses.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "domain resolved to no addresses"));
        }
        Ok(addresses)
    }
}

/// Wraps an outbound to rewrite Fake IP targets. When `resolve` is true, resolves real addresses through this service (for direct and interface endpoints).
pub fn translate(
    inner: Arc<dyn Outbound>,
    service: Option<Arc<Service>>,
    resolve: bool,
) -> Arc<dyn Outbound> {
    Arc::new(Translate {
        inner,
        service,
        resolve,
    })
}

struct Translate {
    inner: Arc<dyn Outbound>,
    service: Option<Arc<Service>>,
    resolve: bool,
}

fn missing() -> Error {
    Error::Connect(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "no domain mapped to Fake IP",
    ))
}

impl Translate {
    /// Virtual addresses, plus ordinary domain names on locally resolved routes.
    async fn targets(&self, target: &Target, exit: Exit) -> Option<Result<Vec<Target>, Error>> {
        let name = match target.host.parse::<IpAddr>() {
            Ok(address) => match FakeIp::global().lookup(address) {
                Lookup::Real => return None,
                Lookup::Missing => return Some(Err(missing())),
                Lookup::Domain(name) => name,
            },
            Err(_) if self.resolve && self.service.is_some() => target.host.clone(),
            Err(_) => return None,
        };
        let port = target.port;
        Some(match (&self.service, self.resolve) {
            (Some(service), true) => service
                .addresses(&name, exit)
                .await
                .map(|addresses| {
                    addresses
                        .into_iter()
                        .map(|address| Target {
                            host: address.to_string(),
                            port,
                        })
                        .collect()
                })
                .map_err(Error::Connect),
            _ => Ok(vec![Target { host: name, port }]),
        })
    }
}

impl Outbound for Translate {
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
        self.connect_tcp_with_initial(target, exit, &[])
    }

    fn connect_tcp_with_initial<'a>(
        &'a self, target: &'a Target, exit: Exit, initial: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            let targets = match self.targets(target, exit).await {
                None => return self.inner.connect_tcp_with_initial(target, exit, initial).await,
                Some(targets) => targets?,
            };
            if let [target] = targets.as_slice() {
                return self.inner.connect_tcp_with_initial(target, exit, initial).await;
            }
            // Multiple addresses are returned only for locally resolved direct routes.
            // Race TCP handshakes with no application bytes; proxy OPEN stays on one target.
            let targets = outbound::interleave_address_families(targets, |target| {
                target.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6())
            });
            let trace = outbound::timing::current();
            outbound::staggered_connect(
                targets,
                |target| {
                    let inner = self.inner.clone();
                    let trace = trace.clone();
                    async move {
                        let connect = inner.connect_tcp_with_info(&target, exit);
                        match trace {
                            Some(trace) => trace.scope(connect).await,
                            None => connect.await,
                        }
                    }
                },
                missing(),
            )
            .await
        })
    }

    fn connect_udp_target<'a>(
        &'a self, target: &'a Target, exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let targets = match self.targets(target, exit).await {
                None => return self.inner.connect_udp_target(target, exit).await,
                Some(targets) => targets?,
            };
            let tracker = outbound::submission::Tracker::inherited();
            let mut last = missing();
            for actual in targets {
                match tracker.scope(self.inner.connect_udp_target(&actual, exit)).await {
                    Ok(Connected { io, info }) => return Ok(Connected {
                        io: Box::new(FixedSession { inner: io, original: target.clone(), actual }) as Box<dyn Datagrams>,
                        info,
                    }),
                    Err(error) if !tracker.may_retry() => return Err(error),
                    Err(error) => last = error,
                }
            }
            Err(last)
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { self.udp_session_with_info(exit).await.map(|c| c.io) })
    }
    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let connected = self.inner.udp_session_with_info(exit).await?;
            Ok(Connected {
                info: connected.info,
                io: Box::new(Session {
                    inner: connected.io,
                    outbound: Translate {
                        inner: self.inner.clone(),
                        service: self.service.clone(),
                        resolve: self.resolve,
                    },
                    exit,
                    targets: Mutex::default(),
                    origins: Mutex::default(),
                }) as Box<dyn Datagrams>,
            })
        })
    }
}

struct FixedSession {
    inner: Box<dyn Datagrams>,
    original: Target,
    actual: Target,
}

impl Datagrams for FixedSession {
    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        self.inner.shutdown_send()
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        if *target != self.original {
            return Box::pin(async { Err(io::ErrorKind::InvalidInput.into()) });
        }
        self.inner.send_to(&self.actual, payload)
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let (_, payload) = self.inner.recv_from().await?;
            Ok((self.original.clone(), payload))
        })
    }

    fn mtu(&self) -> Option<usize> {
        self.inner.mtu()
    }
}

/// Rewrites outgoing datagram targets from Fake IPs and restores the original Fake IP as the source on incoming packets.
struct Session {
    inner: Box<dyn Datagrams>,
    outbound: Translate,
    exit: Exit,
    /// Actual target resolved for each Fake IP target; resolved once per session.
    targets: Mutex<HashMap<Target, Target>>,
    /// Reverse mapping from actual targets back to their Fake IP targets.
    origins: Mutex<HashMap<Target, Target>>,
}

impl Session {
    async fn actual_target<'a>(&self, target: &'a Target) -> Option<std::borrow::Cow<'a, Target>> {
        use std::borrow::Cow;

        if let Some(actual) = self.targets.lock().unwrap().get(target).cloned() {
            return Some(Cow::Owned(actual));
        }
        let actual = match self.outbound.targets(target, self.exit).await {
            None => return Some(Cow::Borrowed(target)),
            // Drop datagrams whose Fake IP target cannot be rewritten, matching unreachable-target behavior.
            Some(result) => result.ok()?.into_iter().next()?,
        };
        self.targets
            .lock()
            .unwrap()
            .insert(target.clone(), actual.clone());
        if target
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| matches!(FakeIp::global().lookup(ip), Lookup::Domain(_)))
        {
            self.origins
                .lock()
                .unwrap()
                .insert(actual.clone(), target.clone());
        }
        Some(Cow::Owned(actual))
    }
}

impl Datagrams for Session {
    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        self.inner.shutdown_send()
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if let Some(actual) = self.actual_target(target).await {
                self.inner.send_to(&actual, payload).await?;
            }
            Ok(())
        })
    }

    fn supports_send_batch(&self, port: u16) -> bool {
        self.inner.supports_send_batch(port)
    }

    fn send_batch<'a>(&'a self, target: &'a Target, payloads: &'a [&'a [u8]]) -> Io<'a, usize> {
        Box::pin(async move {
            match self.actual_target(target).await {
                Some(actual) => self.inner.send_batch(&actual, payloads).await,
                // Matches per-packet resolution; uncached lookup failures can be retried on subsequent packets.
                None => Ok(usize::from(!payloads.is_empty())),
            }
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let (source, payload) = self.inner.recv_from().await?;
            let origins = self.origins.lock().unwrap();
            if let Some(origin) = origins.get(&source) {
                return Ok((origin.clone(), payload));
            }
            // A proxy may report the resolved IP as the source; if only one Fake IP target uses that port, attribute it there.
            let mut candidates = origins
                .iter()
                .filter(|(actual, _)| actual.port == source.port)
                .map(|(_, origin)| origin);
            let origin = match (candidates.next(), candidates.next()) {
                (Some(origin), None) if !self.outbound.resolve => origin.clone(),
                _ => source,
            };
            Ok((origin, payload))
        })
    }
    fn mtu(&self) -> Option<usize> {
        self.inner.mtu()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(json: serde_json::Value) -> Settings {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn modes_select_domains_and_builtin_exemptions_always_apply() {
        let list = serde_json::json!({"enabled": true, "domainSuffix": ["listed.test"], "domain": ["exact.test"]});
        let matcher = |mode: &str| {
            let mut json = list.clone();
            json["mode"] = mode.into();
            Matcher::new(&settings(json), &["doh.upstream.test".into()], &geo::DataFiles::default()).unwrap()
        };
        let (all, include, exclude) = (matcher("all"), matcher("include"), matcher("exclude"));
        for (domain, expected) in [
            ("a.listed.test", [true, true, false]),
            ("exact.test", [true, true, false]),
            ("sub.exact.test", [true, false, true]),
            ("other.test", [true, false, true]),
            // Built-in exemptions and DNS upstreams never receive Fake IPs regardless of mode.
            ("printer.local", [false; 3]),
            ("captive.apple.com", [false; 3]),
            ("doh.upstream.test", [false; 3]),
            ("intranet", [false; 3]),
        ] {
            assert_eq!(
                [
                    all.applies(domain),
                    include.applies(domain),
                    exclude.applies(domain)
                ],
                expected,
                "{domain}"
            );
        }
        all.exempt(["proxy.server.test".into(), "192.0.2.1".into()]);
        assert!(!all.applies("proxy.server.test"));
    }

    #[test]
    fn mappings_are_stable_skip_reserved_addresses_and_evict_least_recently_used() {
        let reserved: HashSet<IpAddr> = [IpAddr::from([10, 0, 0, 2])].into();
        // /29 provides 6 usable host addresses; reserving 1 leaves 5.
        let mut family = Family::new("10.0.0.0/29".parse().unwrap());
        let names: Vec<_> = (0..5).map(|i| format!("{i}.test")).collect();
        let assigned: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(tick, name)| family.assign(name, &reserved, tick as u64 + 1).unwrap())
            .collect();
        assert!(!assigned.contains(&IpAddr::from([10, 0, 0, 2])));
        assert!(!assigned.contains(&IpAddr::from([10, 0, 0, 7])));
        assert_eq!(family.assign("0.test", &reserved, 10), Some(assigned[0]));
        // 1.test is least recently used; the new domain reuses its address and invalidates the old mapping.
        assert_eq!(family.assign("new.test", &reserved, 11), Some(assigned[1]));
        assert_eq!(family.addresses.get(&assigned[1]).unwrap(), "new.test");
        assert!(!family.names.contains_key("1.test"));
        assert_eq!(family.addresses.len(), 5);
    }

    #[test]
    fn lookups_distinguish_missing_mappings_and_survive_disabling() {
        let pool = FakeIp::default();
        let mut config =
            settings(serde_json::json!({"enabled": true, "inet4Range": "240.0.0.0/24"}));
        pool.configure(Some(&config), &[IpAddr::from([240, 0, 0, 1])]);
        let address = pool.assign("www.example.test", false).unwrap();
        assert_eq!(address, IpAddr::from([240, 0, 0, 2]));
        assert!(pool.assign("www.example.test", true).is_none());
        let mapped = IpAddr::V6(std::net::Ipv4Addr::new(240, 0, 0, 2).to_ipv6_mapped());
        assert_eq!(
            pool.lookup(mapped),
            Lookup::Domain("www.example.test".into())
        );
        assert_eq!(pool.lookup(IpAddr::from([240, 0, 0, 9])), Lookup::Missing);
        assert_eq!(pool.lookup(IpAddr::from([192, 0, 2, 1])), Lookup::Real);
        // Existing mappings remain resolvable after disabling Fake IP.
        config.enabled = false;
        pool.configure(Some(&config), &[]);
        assert_eq!(
            pool.lookup(address),
            Lookup::Domain("www.example.test".into())
        );
        // Changing the CIDR range clears previous mappings.
        config.enabled = true;
        config.inet4_range = "240.0.1.0/24".parse().unwrap();
        pool.configure(Some(&config), &[]);
        assert_eq!(pool.lookup(address), Lookup::Real);
    }

    #[test]
    fn saved_mappings_are_restored_without_address_conflicts() {
        let directory = std::env::temp_dir().join(format!("cage-fake-ip-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(FILE);
        let config = settings(serde_json::json!({"enabled": true, "inet4Range": "240.0.2.0/29"}));
        let pool = FakeIp::default();
        pool.configure(Some(&config), &[]);
        let first = pool.assign("first.test", false).unwrap();
        let second = pool.assign("second.test", false).unwrap();
        pool.lookup(first);
        pool.save(&path).unwrap();

        let restored = FakeIp::default();
        restored.configure(Some(&config), &[]);
        restored.load(&path);
        assert_eq!(
            restored.lookup(second),
            Lookup::Domain("second.test".into())
        );
        assert_eq!(restored.lookup(first), Lookup::Domain("first.test".into()));
        // New allocations must not collide with restored mappings.
        let next = restored.assign("third.test", false).unwrap();
        assert!(next != first && next != second);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
