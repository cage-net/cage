//! Shared DNS forwarding service. Inbounds retain client addresses and identities; this crate handles DNS wire messages and upstream transports.
mod cache;
mod config;
mod fact;
mod fake;
pub use fact::Outcome;
pub use fake::{
    FakeIp, Lookup as FakeIpLookup, Mode as FakeIpMode, Settings as FakeIpSettings,
    translate as translate_fake_ip,
};
mod hints;
pub mod https;
mod intercept;
mod listener;
mod node;
pub use node::NodeResolver;
pub mod lookup;
mod observe;
pub mod records;
#[cfg(feature = "persistent-cache")]
mod persistence;
#[cfg(feature = "persistent-cache")]
pub use persistence::network_identity;
#[cfg(feature = "quality-statistics")]
pub mod quality;
mod routing;
#[cfg(test)]
mod routing_tests;
mod system;
mod transport;
mod wire;
pub use config::{Config, EncryptedListener, EncryptedProtocol, Hijack, Listener, ListenerAccess, Protocol, Upstream};
use flow::Transport;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{Name, RecordType};
pub use hints::Hints;
pub use listener::{Listeners, Running};
pub use observe::observe;
use outbound::{Exit, Outbound};
pub use routing::{Routing, RoutingMode, Rule as RoutingRule};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
pub use system::SystemResolvers;
pub use wire::{read_frame, write_frame};

pub const DEFAULT_DOH_URL: &str = "https://cloudflare-dns.com/dns-query";

/// Selects fixed bootstrap IP addresses for the built-in Cloudflare DoH upstream based on target address family.
pub fn default_doh_bootstrap(family: outbound::TargetFamily) -> Vec<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    const V4_PRIMARY: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const V4_SECONDARY: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1));
    const V6_PRIMARY: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    const V6_SECONDARY: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001));
    match family {
        outbound::TargetFamily::Ipv4 => vec![V4_PRIMARY, V4_SECONDARY],
        outbound::TargetFamily::Ipv6 => vec![V6_PRIMARY, V6_SECONDARY],
        outbound::TargetFamily::Dual => vec![V4_PRIMARY, V4_SECONDARY, V6_PRIMARY],
    }
}

/// Builds the default client DNS configuration when none is specified: direct exits use system DNS, proxied exits use Cloudflare DoH.
pub fn default_client_config(hijack: Vec<Hijack>, bootstrap: Vec<std::net::IpAddr>) -> Config {
    Config {
        upstream: vec![
            Upstream {
                name: "system".into(),
                kind: Protocol::System,
                server: None,
                port: None,
                url: None,
                server_name: None,
                bootstrap: Vec::new(),
                outbound: None,
                zero_rtt: None,
            },
            Upstream {
                name: "cloudflare-doh".into(),
                kind: Protocol::Doh,
                server: None,
                port: None,
                url: Some(DEFAULT_DOH_URL.into()),
                server_name: None,
                bootstrap,
                outbound: None,
                zero_rtt: None,
            },
        ],
        routing: Some(Routing {
            mode: RoutingMode::TrafficRules,
            rules: Vec::new(),
            fallback: Vec::new(),
        }),
        listen: Vec::new(),
        hijack,
        timeout_ms: 6000,
        max_inflight: 256,
        cache_capacity: None,
        fake_ip: None,
    }
}

/// Exit parameters supplied by the inbound so transparent-proxy upstream connections use the proper bypass mark and interface.
#[derive(Debug, Clone, Copy)]
pub struct QueryContext {
    pub transport: Transport,
    pub exit: Exit,
}
impl Default for QueryContext {
    fn default() -> Self {
        Self {
            transport: Transport::Udp,
            exit: Exit::default(),
        }
    }
}
enum Backend {
    System(system::Resolver),
    Network(Box<NetworkBackend>),
}
struct NetworkBackend {
    config: Upstream,
    addresses: Vec<SocketAddr>,
    outbound: Arc<dyn Outbound>,
    tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
    pool: transport::Pool,
}
/// Upstream connection route chosen from traffic routing rules.
pub enum QueryRoute {
    Direct {
        outbound: Arc<dyn Outbound>,
        /// Index of a named interface endpoint in the outbound list; `None` for default direct.
        index: Option<usize>,
        /// Physical network interface index bound to the named interface endpoint.
        interface_index: Option<u32>,
    },
    Proxy {
        index: usize,
        outbound: Arc<dyn Outbound>,
    },
    Block,
}

type QueryRouter = Box<
    dyn Fn(&str, Transport, Option<&flow::FlowDescriptor>, Option<SocketAddr>, Option<SocketAddr>) -> QueryRoute
        + Send
        + Sync,
>;

pub struct Service {
    query_router: std::sync::OnceLock<QueryRouter>,
    config: Config,
    plain_listen: Vec<SocketAddr>,
    backends: Vec<Backend>,
    default_client: bool,
    direct_outbound: Option<Arc<dyn Outbound>>,
    system_resolvers: std::sync::RwLock<Option<SystemResolvers>>,
    permits: Arc<Semaphore>,
    local: Option<(Name, Ipv4Addr)>,
    cache: Arc<cache::Cache>,
    #[cfg(feature = "persistent-cache")]
    persistence: std::sync::Mutex<Option<persistence::Worker>>,
    router: routing::Router,
    families: std::sync::OnceLock<Families>,
    fake: Option<fake::Matcher>,
    requires_addresses: std::sync::OnceLock<Box<dyn Fn(&str) -> bool + Send + Sync>>,
    #[cfg(feature = "quality-statistics")]
    pub(crate) quality: std::sync::OnceLock<quality::Observer>,
}
/// Returns the usable address families `(ipv4, ipv6)` for hijacked traffic to a queried domain.
pub type Families = Box<dyn Fn(&str) -> (bool, bool) + Send + Sync>;
impl Service {
    pub fn estimated_cache_bytes(&self) -> usize {
        self.cache.estimated_bytes()
    }

    pub fn geo_rule_memory_bytes(&self) -> usize {
        self.router.geo_rule_memory_bytes()
            + self.fake.as_ref().map_or(0, fake::Matcher::geo_rule_memory_bytes)
    }

    /// Construction and validation perform no network I/O; outbounds are supplied by name by the host.
    pub fn new(
        config: Config,
        outbound: impl FnMut(&str) -> Result<Arc<dyn Outbound>, String>,
    ) -> Result<Arc<Self>, String> {
        Self::with_local(config, None, None, outbound)
    }
    /// `local` specifies a locally answered domain and its IPv4 address (checked before upstreams; subdomains return NXDOMAIN).
    /// `cache_capacity` defaults to the built-in capacity; 0 disables caching.
    pub fn with_local(
        config: Config,
        local: Option<(&str, Ipv4Addr)>,
        cache_capacity: Option<usize>,
        outbound: impl FnMut(&str) -> Result<Arc<dyn Outbound>, String>,
    ) -> Result<Arc<Self>, String> {
        Self::with_geo_files(config, local, cache_capacity, &geo::DataFiles::default(), outbound)
    }

    /// Default client DNS service when none is configured: splits system DNS and encrypted DoH by exit without modifying user config.
    pub fn default_client(
        hijack: Vec<Hijack>,
        family: outbound::TargetFamily,
        local: Option<(&str, Ipv4Addr)>,
        direct: Arc<dyn Outbound>,
    ) -> Result<Arc<Self>, String> {
        Self::new_default_client(
            default_client_config(hijack, default_doh_bootstrap(family)),
            local,
            direct,
        )
    }

    /// Builds an exit-split default client resolver from a `[System, Network]` upstream pair (allows tests to substitute remote DoH).
    pub fn new_default_client(
        config: Config,
        local: Option<(&str, Ipv4Addr)>,
        direct: Arc<dyn Outbound>,
    ) -> Result<Arc<Self>, String> {
        Self::build(
            config,
            local,
            None,
            &geo::DataFiles::default(),
            true,
            Some(direct.clone()),
            |_| Ok(direct.clone()),
        )
    }

    pub fn with_geo_files(
        config: Config,
        local: Option<(&str, Ipv4Addr)>,
        cache_capacity: Option<usize>,
        files: &geo::DataFiles,
        outbound: impl FnMut(&str) -> Result<Arc<dyn Outbound>, String>,
    ) -> Result<Arc<Self>, String> {
        Self::build(config, local, cache_capacity, files, false, None, outbound)
    }

    fn build(
        config: Config,
        local: Option<(&str, Ipv4Addr)>,
        cache_capacity: Option<usize>,
        files: &geo::DataFiles,
        default_client: bool,
        direct_outbound: Option<Arc<dyn Outbound>>,
        mut outbound: impl FnMut(&str) -> Result<Arc<dyn Outbound>, String>,
    ) -> Result<Arc<Self>, String> {
        let local = local
            .map(|(domain, address)| {
                let mut name =
                    Name::from_utf8(domain).map_err(|_| format!("invalid domain: {domain}"))?;
                name.set_fqdn(true);
                Ok::<_, String>((name, address))
            })
            .transpose()?;
        config.validate()?;
        let router = routing::Router::new(&config, files)?;
        let fake = config
            .fake_ip
            .as_ref()
            .filter(|settings| settings.enabled)
            .map(|settings| fake::Matcher::new(settings, &config.upstream_hosts(), files))
            .transpose()?;
        let backends = config
            .upstream
            .iter()
            .map(|u| {
                if u.kind == Protocol::System {
                    return Ok(Backend::System(system::Resolver::new(config.max_inflight)));
                }
                let addresses = match u.host()?.parse() {
                    Ok(ip) => vec![ip],
                    Err(_) => u.bootstrap.clone(),
                }
                .into_iter()
                .map(|ip| SocketAddr::new(ip, u.port()))
                .collect();
                Ok(Backend::Network(Box::new(NetworkBackend {
                    config: u.clone(),
                    addresses,
                    outbound: outbound(u.outbound())?,
                    tls: transport::tls_config(u)?,
                    pool: transport::Pool::default(),
                })))
            })
            .collect::<Result<_, String>>()?;
        Ok(Arc::new(Self {
            permits: Arc::new(Semaphore::new(config.max_inflight)),
            plain_listen: config.plain_listeners().collect(),
            config,
            backends,
            default_client,
            direct_outbound,
            system_resolvers: std::sync::RwLock::new(None),
            local,
            router,
            query_router: std::sync::OnceLock::new(),
            families: std::sync::OnceLock::new(),
            fake,
            requires_addresses: std::sync::OnceLock::new(),
            #[cfg(feature = "quality-statistics")]
            quality: std::sync::OnceLock::new(),
            cache: Arc::new(cache::Cache::new(cache_capacity.unwrap_or(cache::CAPACITY))),
            #[cfg(feature = "persistent-cache")]
            persistence: std::sync::Mutex::new(None),
        }))
    }
    pub fn is_default(&self) -> bool {
        self.default_client
    }
    /// Attaches the platform-maintained list of physical-network system DNS resolvers.
    pub fn attach_system_resolvers(&self, resolvers: SystemResolvers) {
        *self.system_resolvers.write().unwrap() = Some(resolvers);
    }
    #[cfg(feature = "quality-statistics")]
    pub fn observe_quality(&self, collector: Arc<quality::Collector>, configuration: &[u8]) {
        let _ = self.quality.set(quality::Observer::new(
            collector,
            configuration,
            &self.config,
        ));
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    /// When set, A/AAAA queries from hijacked or listener traffic for unavailable address families return an empty NOERROR answer so apps skip them.
    /// Manual diagnostics and internal lookups are unaffected.
    pub fn restrict_families(&self, families: Families) {
        let _ = self.families.set(families);
    }
    /// Returns the usable address families `(ipv4, ipv6)` for hijacked traffic to this domain; both are enabled when unrestricted.
    pub fn families(&self, name: &str) -> (bool, bool) {
        self.families
            .get()
            .map_or((true, true), |families| families(name.trim_end_matches('.')))
    }
    pub fn hijacks(&self, transport: Transport, port: u16) -> bool {
        self.config.hijacks(transport, port)
    }
    /// Marks domains that must always resolve to real addresses (such as proxy server hostnames).
    pub fn exempt_fake_ip(&self, names: impl IntoIterator<Item = String>) {
        if let Some(fake) = &self.fake {
            fake.exempt(names);
        }
    }
    /// When set, domains matching the predicate resolve real addresses before Fake IP allocation to support IP-based routing;
    /// if resolution returns no records or fails, the real response is returned directly.
    pub fn require_addresses(&self, requires: Box<dyn Fn(&str) -> bool + Send + Sync>) {
        let _ = self.requires_addresses.set(requires);
    }
    /// Returns the normalized domain if this hijacked or listener query should be answered with a Fake IP.
    fn fake_name(&self, query: &hickory_proto::op::Message) -> Option<String> {
        let fake = self.fake.as_ref()?;
        let question = query.queries.first()?;
        if !matches!(
            question.query_type(),
            RecordType::A | RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
        ) || self
            .local
            .as_ref()
            .is_some_and(|(name, _)| name.zone_of(question.name()))
        {
            return None;
        }
        let name = question
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        fake.applies(&name).then_some(name)
    }
    pub fn route_queries(&self, router: QueryRouter) {
        let _ = self.query_router.set(router);
    }

    /// Answers with a Fake IP. HTTPS, SVCB, and AAAA (when no IPv6 Fake IP range is configured) return empty NOERROR answers
    /// to prevent apps from learning real addresses.
    async fn answer_fake(
        &self,
        context: QueryContext,
        request: &[u8],
        query: &hickory_proto::op::Message,
        name: String,
        admitted: bool,
        fact: &mut fact::Query<'_>,
        route: Option<&QueryRoute>,
    ) -> io::Result<Vec<u8>> {
        let fake = self.fake.as_ref().expect("fake name");
        let ipv6 = match query.queries[0].query_type() {
            RecordType::A => Some(false),
            RecordType::AAAA if fake.ipv6 => Some(true),
            _ => None,
        };
        if ipv6.is_some()
            && self
                .requires_addresses
                .get()
                .is_some_and(|requires| requires(&name))
        {
            let reply = self
                .resolve(context, request, query, admitted, fact, route, true)
                .await?;
            let Ok(message) = wire::parse(&reply) else {
                return Ok(reply);
            };
            let addresses: Vec<_> = message
                .answers
                .iter()
                .filter_map(|r| r.data.ip_addr())
                .collect();
            let ttl = message.answers.iter().map(|r| r.ttl).min();
            match ttl {
                Some(ttl)
                    if message.metadata.response_code == ResponseCode::NoError
                        && !addresses.is_empty() =>
                {
                    FakeIp::global().remember(&name, &addresses, ttl)
                }
                _ => return Ok(reply),
            }
        }
        let address = ipv6.and_then(|ipv6| FakeIp::global().assign(&name, ipv6));
        fact.answered(
            "fakeIp",
            None,
            if address.is_some() {
                Outcome::Answer
            } else {
                Outcome::NoData
            },
        );
        wire::answer(query, ResponseCode::NoError, address, fake.ttl)
    }
    /// Exchanges a DNS query without an inbound source (no query record is emitted).
    pub async fn exchange(&self, context: QueryContext, request: &[u8]) -> io::Result<Vec<u8>> {
        self.handle(context, request, false, true, None).await
    }
    /// Exchanges a manual diagnostic query; excluded from DNS quality statistics and query records.
    pub async fn exchange_diagnostic(
        &self,
        context: QueryContext,
        request: &[u8],
    ) -> io::Result<Vec<u8>> {
        self.handle(context, request, false, false, None).await
    }
    pub(crate) async fn exchange_via(
        &self,
        context: QueryContext,
        request: &[u8],
        via: records::Via,
    ) -> io::Result<Vec<u8>> {
        self.handle(context, request, false, true, Some(via)).await
    }
    /// Exchanges a query from an encrypted listener, recording the actual transport and peer/local addresses.
    pub async fn exchange_encrypted(
        &self,
        context: QueryContext,
        protocol: EncryptedProtocol,
        request: &[u8],
        client: SocketAddr,
        server: SocketAddr,
    ) -> io::Result<Vec<u8>> {
        self.exchange_via(
            context,
            request,
            records::Via {
                source: records::Source::Listener,
                encrypted: Some(protocol),
                origin: None,
                client: Some(client.to_string()),
                server: Some(server.to_string()),
            },
        )
        .await
    }
    pub(crate) fn admit(&self) -> Option<OwnedSemaphorePermit> {
        self.permits.clone().try_acquire_owned().ok()
    }
    pub(crate) async fn exchange_admitted(
        &self,
        context: QueryContext,
        request: &[u8],
        _permit: OwnedSemaphorePermit,
        via: records::Via,
    ) -> io::Result<Vec<u8>> {
        self.handle(context, request, true, true, Some(via)).await
    }
    async fn handle(
        &self,
        context: QueryContext,
        request: &[u8],
        admitted: bool,
        record: bool,
        via: Option<records::Via>,
    ) -> io::Result<Vec<u8>> {
        let has_ingress = via.is_some();
        let encrypted = via.as_ref().and_then(|via| via.encrypted);
        let remote = encrypted.is_some();
        let doq = encrypted == Some(EncryptedProtocol::Doq);
        let local_policy = !remote;
        let mut fact = fact::Query::start(self, record, via.clone(), context.transport, request);
        let mut query = match wire::query(request) {
            Ok(query) => query,
            Err(error) => {
                fact.discard();
                return Err(if remote {
                    io::Error::new(io::ErrorKind::InvalidInput, error)
                } else {
                    error
                });
            }
        };
        let normalized = if doq {
            match wire::doq_request(&mut query) {
                Ok(normalized) => normalized,
                Err(error) => {
                    fact.discard();
                    return Err(error);
                }
            }
        } else {
            None
        };
        let request = normalized.as_deref().unwrap_or(request);
        let supported = wire::supported(&query);
        // Internal lookups continue using preconfigured outbounds to avoid re-entering traffic routing while resolving outbound hosts.
        let route = self
            .query_router
            .get()
            .filter(|_| supported && (has_ingress || !record))
            .map(|router| {
                let name = query.queries[0].name().to_ascii();
                let via = via.as_ref();
                let origin = via.and_then(|via| via.origin.as_deref());
                router(
                    name.trim_end_matches('.'),
                    context.transport,
                    origin.and_then(|origin| origin.dns_flow.as_deref()),
                    via.and_then(|via| via.client.as_deref())
                        .and_then(|client| client.parse().ok()),
                    via.and_then(|via| via.server.as_deref())
                        .and_then(|server| server.parse().ok()),
                )
            });
        let reply = if matches!(route, Some(QueryRoute::Block)) {
            fact.answered("rule", None, Outcome::Refused);
            wire::failure(&query, ResponseCode::Refused)
        } else if supported {
            match (has_ingress && local_policy)
                .then(|| self.answer_unavailable(&query))
                .flatten()
            {
                Some(reply) => {
                    let outcome = match &reply {
                        Ok(reply) => Outcome::wire(reply),
                        Err(error) => Outcome::error(error),
                    };
                    fact.answered("local", None, outcome);
                    reply
                }
                None => match (has_ingress && local_policy).then(|| self.fake_name(&query)).flatten() {
                    Some(name) => {
                        self.answer_fake(context, request, &query, name, admitted, &mut fact, route.as_ref())
                            .await
                    }
                    None => {
                        self.resolve(context, request, &query, admitted, &mut fact, route.as_ref(), local_policy)
                            .await
                    }
                },
            }
        } else {
            fact.answered("unsupported", None, Outcome::Refused);
            wire::failure(&query, ResponseCode::Refused)
        };
        let reply = if doq {
            reply.and_then(wire::doq_response)
        } else if context.transport == Transport::Udp && !remote {
            reply.and_then(|reply| wire::udp_response(reply, &query))
        } else {
            reply
        };
        fact.finish(&reply);
        reply
    }
    async fn resolve(
        &self,
        context: QueryContext,
        request: &[u8],
        query: &hickory_proto::op::Message,
        admitted: bool,
        fact: &mut fact::Query<'_>,
        route: Option<&QueryRoute>,
        local_policy: bool,
    ) -> io::Result<Vec<u8>> {
        if let Some(reply) = local_policy.then(|| self.answer_local(query)).flatten() {
            let outcome = match &reply {
                Ok(reply) => Outcome::wire(reply),
                Err(error) => Outcome::error(error),
            };
            fact.answered("local", None, outcome);
            return reply;
        }
        let (matched, _, selected) = self.router.select_detail(
            query.queries[0].name(),
            query.queries[0].query_type(),
        );
        let filtered_selected;
        let selected: &[usize] = if self.default_client {
            let proxied = matches!(route, Some(QueryRoute::Proxy { .. }));
            filtered_selected = selected
                .iter()
                .copied()
                .filter(|&index| matches!(self.backends[index], Backend::Network(_)) == proxied)
                .collect::<Vec<_>>();
            &filtered_selected
        } else {
            selected
        };
        if self.query_router.get().is_none() {
            fact.routed(matched);
        }
        let system_generation = if self.default_client && !matches!(route, Some(QueryRoute::Proxy { .. })) {
            self.system_resolvers
                .read()
                .unwrap()
                .as_ref()
                .map_or(0, SystemResolvers::generation)
        } else {
            0
        };
        // Queries with identical upstream candidates must still cache separately per routed node; default direct also isolates by system resolver generation.
        let route_key = route.map(|route| {
            let index = match route {
                QueryRoute::Direct { index: None, .. } => usize::MAX,
                QueryRoute::Direct { index: Some(index), .. } => usize::MAX - 1 - *index,
                QueryRoute::Proxy { index, .. } => *index,
                QueryRoute::Block => unreachable!("blocked before resolution"),
            };
            let mut key = vec![cache::TRAFFIC_ROUTE, index];
            if self.default_client && matches!(route, QueryRoute::Direct { .. }) {
                key.push(system_generation);
            }
            key.extend(selected.iter().copied());
            key
        });
        let cache_key = route_key.as_deref().unwrap_or(selected);
        if let Some(hit) = self.cache.get_routed(query, context.exit, cache_key) {
            let source = if hit.restored {
                "restoredCache"
            } else {
                "memoryCache"
            };
            fact.answered(source, hit.backend, Outcome::response(&hit.message));
            return Self::answer_cached(query, hit.message);
        }
        let _permit = if admitted {
            None
        } else {
            match self.permits.try_acquire() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    fact.answered("admission", None, Outcome::Overloaded);
                    return wire::failure(query, ResponseCode::ServFail);
                }
            }
        };
        self.exchange_query(context, request, query, selected, cache_key, route, fact)
            .await
    }
    /// Serves a cached response preserving the client's transaction ID and original question section without consuming inflight capacity.
    fn answer_cached(
        query: &hickory_proto::op::Message,
        mut message: hickory_proto::op::Message,
    ) -> io::Result<Vec<u8>> {
        tracing::debug!(question = ?query.queries, "DNS cache hit");
        message.metadata.id = query.id;
        message.queries = query.queries.clone();
        if query.edns.is_none() {
            message.edns = None;
        }
        wire::encode(&message)
    }
    /// Returns an empty NOERROR answer for other record types so clients do not switch to IPv6, HTTP/3, or encrypted handshakes.
    fn answer_local(
        &self,
        query: &hickory_proto::op::Message,
    ) -> Option<io::Result<Vec<u8>>> {
        let (name, address) = self.local.as_ref()?;
        let question = query.queries.first()?;
        let reply = if question.name() == name {
            let address = (question.query_type() == RecordType::A).then_some(*address);
            wire::local(query, ResponseCode::NoError, address)
        } else if name.zone_of(question.name()) {
            wire::local(query, ResponseCode::NXDomain, None)
        } else {
            return None;
        };
        Some(reply)
    }
    /// Returns an empty NOERROR answer when the queried address family is unavailable.
    fn answer_unavailable(
        &self,
        query: &hickory_proto::op::Message,
    ) -> Option<io::Result<Vec<u8>>> {
        self.families.get()?;
        let question = query.queries.first()?;
        if self
            .local
            .as_ref()
            .is_some_and(|(name, _)| name.zone_of(question.name()))
        {
            return None;
        }
        let (ipv4, ipv6) = self.families(&question.name().to_ascii());
        let available = match question.query_type() {
            RecordType::A => ipv4,
            RecordType::AAAA => ipv6,
            _ => return None,
        };
        if available {
            return None;
        }
        let reply = wire::local(query, ResponseCode::NoError, None);
        Some(reply)
    }
    #[tracing::instrument(name = "dns_query", skip_all, fields(query_id = query.id, question = ?query.queries, transport = ?context.transport))]
    async fn exchange_query(
        &self,
        context: QueryContext,
        request: &[u8],
        query: &hickory_proto::op::Message,
        selected: &[usize],
        cache_key: &[usize],
        route: Option<&QueryRoute>,
        fact: &mut fact::Query<'_>,
    ) -> io::Result<Vec<u8>> {
        let generation = self.cache.generation();
        let budget = Duration::from_millis(self.config.timeout_ms);
        tracing::debug!(
            timeout_ms = self.config.timeout_ms,
            backends = self.backends.len(),
            "DNS query started"
        );
        let deadline = tokio::time::Instant::now() + budget;
        fact.deadline = Some(deadline);
        // Synthesize SERVFAIL after all upstreams fail; preserve the actual outcome of the last exchange.
        fact.set_outcome(Outcome::TransportError);
        let override_outbound = match route {
            Some(QueryRoute::Direct { outbound, .. } | QueryRoute::Proxy { outbound, .. }) => {
                Some(outbound)
            }
            None if self.default_client => self.direct_outbound.as_ref(),
            _ => None,
        };
        let direct_interface_index = match route {
            Some(QueryRoute::Direct { interface_index, .. }) => *interface_index,
            _ => None,
        };
        let physical_system_direct =
            self.default_client && !matches!(route, Some(QueryRoute::Proxy { .. }));
        let use_system = !physical_system_direct && !matches!(route, Some(QueryRoute::Proxy { .. }));
        let attached_system = if physical_system_direct {
            self.system_resolvers.read().unwrap().clone()
        } else {
            None
        };
        let system_direct_exit = Exit {
            interface_index: direct_interface_index.or(context.exit.interface_index),
            target_family: Some(outbound::TargetFamily::Dual),
            ..context.exit
        };
        let work = async {
            let system_addresses = if physical_system_direct {
                let resolver = selected.iter().find_map(|index| match &self.backends[*index] {
                    Backend::System(resolver) => Some(resolver),
                    Backend::Network(_) => None,
                });
                match resolver {
                    Some(resolver) => resolver
                        .direct_addresses(
                            system_direct_exit,
                            attached_system.as_ref(),
                            &self.plain_listen,
                        )
                        .await
                        .unwrap_or_default(),
                    None => Vec::new(),
                }
            } else if !use_system {
                let resolver = selected.iter().find_map(|index| match &self.backends[*index] {
                    Backend::System(resolver) => Some(resolver),
                    Backend::Network(_) => None,
                });
                match resolver {
                    Some(resolver) => resolver
                        .upstream_addresses().await.unwrap_or_default()
                        .into_iter()
                        .filter(|address| {
                            // System DNS config may point back to this service's own listener or a virtual interface.
                            !self.plain_listen.contains(address)
                                && matches!(FakeIp::global().lookup(address.ip()), FakeIpLookup::Real)
                        })
                        .collect::<Vec<_>>(),
                    None => Vec::new(),
                }
            } else {
                Vec::new()
            };
            let attempts: usize = selected
                .iter()
                .map(|index| match &self.backends[*index] {
                    Backend::System(_) => if use_system { 1 } else { system_addresses.len() },
                    Backend::Network(b) => b.addresses.len(),
                })
                .sum();
            let mut remaining = attempts;
            for index in selected {
                let config = &self.config.upstream[*index];
                let (backend, addresses) = match &self.backends[*index] {
                    Backend::System(resolver) if use_system => {
                        let available =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        let slice = available / remaining.max(1) as u32;
                        remaining = remaining.saturating_sub(1);
                        fact.begin(*index, None, tokio::time::Instant::now() + slice);
                        match tokio::time::timeout(
                            slice,
                            resolver.exchange(query, context.exit, &self.plain_listen),
                        )
                        .await
                        {
                            Ok(Ok(reply)) => {
                                let message = wire::parse(&reply);
                                fact.end(
                                    message
                                        .as_ref()
                                        .map_or(Outcome::InvalidResponse, Outcome::response),
                                );
                                if let Ok(message) = message {
                                    self.cache.insert_routed(
                                        query,
                                        &message,
                                        context.exit,
                                        generation,
                                        cache_key,
                                        Some(*index),
                                    );
                                }
                                tracing::debug!(
                                    backend = "system",
                                    bytes = reply.len(),
                                    "DNS query succeeded"
                                );
                                return Ok(reply);
                            }
                            Ok(Err(e)) => {
                                fact.end(Outcome::error(&e));
                                tracing::warn!(
                                    "system DNS upstream '{}' query failed: {e}",
                                    self.config.upstream[*index].name
                                );
                            }
                            Err(_) => {
                                fact.end(Outcome::Timeout);
                                tracing::warn!("system DNS upstream query timed out");
                            }
                        }
                        continue;
                    }
                    Backend::System(_) => (None, system_addresses.as_slice()),
                    Backend::Network(backend) => (Some(&**backend), backend.addresses.as_slice()),
                };
                for address in addresses {
                    let available = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let slice = available / remaining.max(1) as u32;
                    remaining = remaining.saturating_sub(1);
                    let mut wire = request.to_vec();
                    let id = rand::random::<u16>();
                    wire[..2].copy_from_slice(&id.to_be_bytes());
                    tracing::debug!(backend = %config.name, protocol = ?config.kind, %address, timeout_ms = slice.as_millis() as u64, "trying DNS upstream");
                    fact.begin(*index, Some(*address), tokio::time::Instant::now() + slice);
                    match tokio::time::timeout(
                        slice,
                        async {
                            match backend {
                                Some(backend) => transport::exchange(
                                    backend, *address, &wire, context.exit, override_outbound,
                                ).await,
                                None => transport::exchange_udp(
                                    &**override_outbound.expect("system addresses use a rule-selected outbound"),
                                    *address,
                                    &wire,
                                    if physical_system_direct { system_direct_exit } else { context.exit },
                                    true,
                                ).await,
                            }
                        },
                    )
                    .await
                    {
                        Ok(Ok(mut reply)) => {
                            let Ok(mut message) = wire::response(&reply, query, id) else {
                                fact.end(Outcome::InvalidResponse);
                                tracing::warn!(
                                    "DNS upstream '{}' ({address}) response did not match request",
                                    config.name
                                );
                                continue;
                            };
                            fact.end(Outcome::response(&message));
                            self.cache.insert_routed(
                                query,
                                &message,
                                context.exit,
                                generation,
                                cache_key,
                                Some(*index),
                            );
                            reply[..2].copy_from_slice(&request[..2]);
                            if query.edns.is_none() && message.edns.is_some() {
                                message.metadata.id = query.id;
                                message.edns = None;
                                reply = wire::encode(&message)?;
                            }
                            tracing::debug!(backend = %config.name, %address, bytes = reply.len(), "DNS query succeeded");
                            return Ok(reply);
                        }
                        Ok(Err(e)) => {
                            fact.end(Outcome::error(&e));
                            tracing::warn!(
                                "DNS upstream '{}' ({address}) query failed: {e}",
                                config.name
                            );
                        }
                        Err(_) => {
                            fact.end(Outcome::Timeout);
                            tracing::warn!(
                                "DNS upstream '{}' ({address}) query timed out",
                                config.name
                            );
                        }
                    }
                }
            }
            tracing::warn!("all DNS upstreams failed");
            wire::failure(query, ResponseCode::ServFail)
        };
        match tokio::time::timeout(budget, work).await {
            Ok(reply) => reply,
            Err(_) => {
                fact.set_outcome(Outcome::Timeout);
                tracing::warn!("DNS query overall deadline exceeded");
                wire::failure(query, ResponseCode::ServFail)
            }
        }
    }
    pub fn wrap(self: &Arc<Self>, inner: Arc<dyn Outbound>) -> Arc<dyn Outbound> {
        if self.config.hijack.is_empty() {
            inner
        } else {
            Arc::new(intercept::Intercept {
                service: self.clone(),
                inner,
            })
        }
    }
    /// Dedicated DNS outbound so inbounds can reuse existing stream and datagram reply paths.
    pub fn outbound(self: &Arc<Self>) -> Arc<dyn Outbound> {
        Arc::new(intercept::DnsOutbound(
            self.clone(),
            records::Source::Listener,
        ))
    }
    pub(crate) async fn serve_tcp<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        mut stream: S,
        exit: Exit,
        via: records::Via,
    ) -> io::Result<()> {
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(30), read_frame(&mut stream))
                .await
                .map_err(io::Error::other)??;
            let Some(frame) = frame else {
                return Ok(());
            };
            let reply = self
                .exchange_via(
                    QueryContext {
                        transport: Transport::Tcp,
                        exit,
                    },
                    &frame,
                    via.clone(),
                )
                .await?;
            Hints::global().ingest(&reply);
            tokio::time::timeout(Duration::from_secs(30), write_frame(&mut stream, &reply))
                .await
                .map_err(io::Error::other)??;
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detection {
    pub matched_index: Option<usize>,
    pub matched_by: String,
    pub upstream: Vec<String>,
    pub fake_ip: bool,
}

/// Previews DNS routing and Fake IP matching for a domain under the given config without network I/O.
pub fn detect(config: &Config, domain: &str, exempt_hosts: &[String]) -> Result<Detection, String> {
    detect_query(config, domain, "A", exempt_hosts)
}

pub fn detect_query(
    config: &Config,
    domain: &str,
    record_type: &str,
    exempt_hosts: &[String],
) -> Result<Detection, String> {
    detect_query_with_geo(config, domain, record_type, exempt_hosts, &geo::DataFiles::default())
}

pub fn needs_geosite(config: &Config) -> bool {
    routing::Router::sites(config).next().is_some()
        || config.fake_ip.as_ref().is_some_and(|settings| settings.enabled && !settings.geosite.is_empty())
}

pub fn detect_query_with_geo(
    config: &Config,
    domain: &str,
    record_type: &str,
    exempt_hosts: &[String],
    files: &geo::DataFiles,
) -> Result<Detection, String> {
    let record_type = routing::parse_query_type(record_type)?;
    let host = domain.trim();
    if host.is_empty()
        || host.parse::<std::net::IpAddr>().is_ok()
        || host.contains(['/', ':', '*', '?', '#'])
        || host.chars().any(char::is_whitespace)
    {
        return Err("please enter a valid domain name".into());
    }
    let name = Name::from_utf8(host).map_err(|_| "please enter a valid domain name".to_owned())?;
    config.validate()?;
    let router = routing::Router::new(config, files)?;
    let (matched_index, reason, indices) = router.select_detail(&name, record_type);
    let upstream = indices
        .iter()
        .map(|&index| config.upstream[index].name.clone())
        .collect();
    let matched_by = reason
        .unwrap_or(match config.routing.as_ref().map(|routing| routing.mode) {
            Some(RoutingMode::TrafficRules) => "trafficRules",
            Some(RoutingMode::DnsRules) => "fallback",
            None => "all",
        })
        .to_owned();
    let fake_ip = if let Some(fake) = config.fake_ip.as_ref().filter(|fake| fake.enabled) {
        let matcher = fake::Matcher::new(fake, &config.upstream_hosts(), files)?;
        matcher.exempt(exempt_hosts.iter().cloned());
        matcher.applies(&routing::normalized(&name.to_ascii()))
    } else {
        false
    };
    Ok(Detection {
        matched_index,
        matched_by,
        upstream,
        fake_ip,
    })
}

#[cfg(test)]
mod tests;
