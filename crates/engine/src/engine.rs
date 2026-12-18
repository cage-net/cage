//! Rule evaluation and outbound selection.
#[path = "rule_test.rs"]
pub mod rule_test;
use crate::{ApplicationFilter, ProxyConfig, TargetFamily, Tweak, controller};
use flow::{AppProtocol, DomainSource, Endpoint, FlowDescriptor, NetworkContext, Transport};
use geo::GeoData;
use outbound::{Direct, Marked, Outbound};
use policy::{Decision, Matcher, Policy, rule::Expression};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Virtual DNS and local addresses for packet-tunnel inbounds; reserved inside the default Fake IP range and never allocated.
const TUNNEL_ADDRESSES: [std::net::IpAddr; 4] = [
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1)),
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 2)),
    std::net::IpAddr::V6(std::net::Ipv6Addr::new(
        0xfd00, 0x6361, 0x6765, 1, 0, 0, 0, 1,
    )),
    std::net::IpAddr::V6(std::net::Ipv6Addr::new(
        0xfd00, 0x6361, 0x6765, 1, 0, 0, 0, 2,
    )),
];
/// Matched rule name when a virtual address has no corresponding domain.
pub const FAKE_IP_RULE: &str = "FAKE-IP";

/// Default client DNS policy enabled per runtime backend when `dns` is not explicitly configured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DefaultDns {
    /// Servers, explicit proxy listeners, and pure validation do not inject default DNS.
    #[default]
    None,
    /// L3 VPN / Packet Tunnel: hijack port 53 in all routing modes (keeping virtual DNS stable across hot reloads);
    /// direct traffic uses physical system DNS, proxied traffic uses Cloudflare DoH, and blocked traffic returns REFUSED.
    Packet,
    /// Transparent capture (macOS Transparent / Windows NetFilter / Linux eBPF):
    /// hijack port 53 in global/rule modes, and keep native system DNS in direct mode.
    Transparent,
}

impl DefaultDns {
    pub const fn for_backend(backend: crate::BackendKind) -> Self {
        match backend {
            crate::BackendKind::Listeners => Self::None,
            crate::BackendKind::Packet | crate::BackendKind::MacosPacket => Self::Packet,
            crate::BackendKind::Macos
            | crate::BackendKind::Netfilter
            | crate::BackendKind::Linux
            | crate::BackendKind::Windows => Self::Transparent,
        }
    }
}

/// Routing decision for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Pass,
    Direct,
    Block,
    /// Forward via the N-th outbound, indexed like [`ProxyConfig::outbound_names`]: proxies first, then endpoints.
    Proxy(usize),
}

/// Outbound corresponding to a routing decision.
pub struct Selected<'a> {
    pub quality: Option<outbound::QualityIdentity>,
    pub outbound: Arc<dyn Outbound>,
    /// Outbound name (`DIRECT` for direct connections).
    pub name: &'a str,
    /// Whether traffic is forwarded through a proxy. Interface endpoints dial destinations by IP like direct connections and are not counted as proxied.
    pub proxied: bool,
}

/// NetFilter only offloads a contiguous prefix of process-name rules; remaining PASS rules execute as DIRECT in userspace.
fn native_process_rules(policy: &Policy) -> Result<Vec<(String, Route)>, String> {
    let mut result = Vec::new();
    let mut prefix = true;
    for rule in &policy.rules {
        let name = match &rule.when {
            Expression::ProcessName { value }
                if !value.is_empty()
                    && !value.contains(['/', '\\', '*', '?', '\0'])
                    && value.encode_utf16().count() + 1 < 260 =>
            {
                Some(value)
            }
            _ => None,
        };
        prefix &= name.is_some();
        if prefix {
            let route = match rule.action {
                Decision::Pass => Route::Pass,
                Decision::Block => Route::Block,
                _ => Route::Direct, // Continue capturing; both DIRECT and proxied routes run in userspace.
            };
            result.push((name.unwrap().clone(), route));
        }
    }
    Ok(result)
}

impl ProxyConfig {
    pub fn netfilter_process_rules(&self) -> Result<Vec<(String, Route)>, String> {
        native_process_rules(&self.effective()?.policy()?)
    }
}

pub struct Engine {
    trace_recorder: crate::route_trace::Recorder,
    mode_rule: Option<&'static str>,
    pub(crate) block_stun: Arc<std::sync::atomic::AtomicBool>,
    rule_identities: HashMap<String, flow::RuleIdentity>,
    quality: Vec<outbound::QualityIdentity>,
    application_filter: ApplicationFilter,
    bypass_cidr: Vec<ipnet::IpNet>,
    bypass_ports: Vec<u16>,
    /// Enabled Fake IP ranges that capture must cover.
    fake_ip_ranges: Vec<ipnet::IpNet>,
    fake_ip_reserved: Option<std::net::IpAddr>,
    fake_ip_storage: Option<std::path::PathBuf>,
    controller: Option<Arc<controller::Route>>,
    dns: Option<Arc<dns::Service>>,
    dns_listener: Option<dns::Running>,
    policy: Policy,
    matcher: Arc<Matcher>,
    rule_memory_bytes: std::sync::OnceLock<usize>,
    /// Target per rule with the fallback default last; outbound names are resolved to indices at build time.
    routes: Vec<Target>,
    /// Auto-select groups referenced by rules.
    auto_groups: Arc<[AutoRoute]>,
    uses_domain: bool,
    hints_use_domain: bool,
    uses_protocol: bool,
    uses_interface: bool,
    uses_android_application: bool,
    rule_texts: Vec<String>,
    geo: Option<Arc<GeoData>>,
    proxy_names: Vec<String>,
    /// Whether each outbound is a network-interface endpoint.
    direct_nodes: Vec<bool>,
    outbounds: Vec<Arc<dyn Outbound>>,
    direct: Arc<dyn Outbound>,
    egress_exit: outbound::Exit,
    last_packet_interface: std::sync::atomic::AtomicU32,
    tweak: Tweak,
}

/// Destination of a rule action: a fixed route, or an auto-select group resolved to its current node at decision time.
#[derive(Debug, Clone, Copy)]
enum Target {
    Fixed(Route),
    Auto(usize),
}

struct AutoRoute {
    slot: Arc<crate::auto_group::Slot>,
    strategy: Option<crate::BalanceStrategy>,
    loads: Vec<crate::auto_group::LoadMember>,
    /// Lowercased member names and outbound indices in group order.
    members: Vec<(String, usize)>,
}

impl AutoRoute {
    /// Current node; falls back to the first member if unselected or no longer in the group, and blocks if the group is empty.
    fn route(&self, key: &str, advance: bool) -> Route {
        if let Some(strategy) = self.strategy {
            let names: Vec<&str> = self.members.iter().map(|(name, _)| name.as_str()).collect();
            return self
                .slot
                .pick_with_load(strategy, &names, key, advance, &self.loads)
                .map_or(Route::Block, |index| Route::Proxy(self.members[index].1));
        }
        let Some(&(_, first)) = self.members.first() else {
            return Route::Block;
        };
        let current = self.slot.get();
        let index = current
            .and_then(|current| {
                self.members
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(&current))
                    .map(|(_, index)| *index)
            })
            .unwrap_or(first);
        Route::Proxy(index)
    }
}

fn resolve(
    target: Target,
    auto_groups: &[AutoRoute],
    flow: &FlowDescriptor,
    advance: bool,
) -> Route {
    match target {
        Target::Fixed(route) => route,
        Target::Auto(index) => auto_groups[index].route(
            flow.domain.as_deref().unwrap_or(&flow.destination.host),
            advance,
        ),
    }
}

/// Domain-only flow used to predict the route during DNS queries; rules depending on IP, process, etc. do not match.
fn domain_flow(name: &str) -> FlowDescriptor {
    FlowDescriptor {
        source_mac: None,
        route_trace: None,
        id: 0,
        transport: Transport::Tcp,
        source: None,
        destination: Endpoint {
            host: name.to_owned(),
            port: 443,
        },
        domain: Some(name.to_owned()),
        domain_source: Some(DomainSource::Dns),
        query_domain: None,
        tags: Default::default(),
        protocol: None,
        application: None,
        network: NetworkContext {
            interface: None,
            interface_type: None,
            service: None,
            is_bound: None,
        },
        inbound: None,
    }
}

/// Subtract excluded subnets from a list of networks.
fn subtract(nets: Vec<ipnet::IpNet>, holes: &[ipnet::IpNet]) -> Vec<ipnet::IpNet> {
    fn split(net: ipnet::IpNet, hole: ipnet::IpNet, result: &mut Vec<ipnet::IpNet>) {
        if hole.contains(&net) {
            return;
        }
        if !net.contains(&hole) {
            result.push(net);
            return;
        }
        for child in net.subnets(net.prefix_len() + 1).unwrap() {
            split(child, hole, result);
        }
    }
    holes.iter().fold(nets, |nets, hole| {
        let mut result = Vec::new();
        for net in nets {
            split(net, *hole, &mut result);
        }
        result
    })
}

/// Proxy and endpoint server hostnames whose DNS queries must return real addresses.
pub(crate) fn server_hosts(config: &ProxyConfig) -> Vec<String> {
    fn collect(value: &serde_json::Value, hosts: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    match value {
                        serde_json::Value::String(host) if key == "server" => {
                            hosts.push(host.clone())
                        }
                        _ => collect(value, hosts),
                    }
                }
            }
            serde_json::Value::Array(values) => {
                values.iter().for_each(|value| collect(value, hosts))
            }
            _ => {}
        }
    }
    let mut hosts = Vec::new();
    for value in [
        serde_json::to_value(&config.proxies),
        serde_json::to_value(&config.endpoints),
    ]
    .into_iter()
    .flatten()
    {
        collect(&value, &mut hosts);
    }
    hosts
}

/// Proxy/endpoint hostnames dialed directly over physical egress or interface endpoints; must resolve directly in rule-based DNS routing to prevent bootstrap deadlocks.
fn direct_server_hosts(config: &ProxyConfig) -> HashSet<String> {
    fn collect(value: &serde_json::Value, hosts: &mut HashSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    match value {
                        serde_json::Value::String(host) if key == "server" => {
                            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
                            if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
                                hosts.insert(host);
                            }
                        }
                        _ => collect(value, hosts),
                    }
                }
            }
            serde_json::Value::Array(values) => {
                values.iter().for_each(|value| collect(value, hosts));
            }
            _ => {}
        }
    }
    let interface_endpoints: HashSet<String> = config
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.interface().is_some())
        .map(|endpoint| endpoint.name.to_ascii_lowercase())
        .collect();
    let is_direct = |dialer: Option<&str>| {
        dialer.is_none_or(|name| {
            name.eq_ignore_ascii_case("DIRECT")
                || interface_endpoints.contains(&name.to_ascii_lowercase())
        })
    };
    let mut hosts = HashSet::new();
    for proxy in config
        .proxies
        .iter()
        .filter(|proxy| is_direct(proxy.dialer.as_deref()))
    {
        if let Ok(value) = serde_json::to_value(proxy) {
            collect(&value, &mut hosts);
        }
    }
    for endpoint in config
        .endpoints
        .iter()
        .filter(|endpoint| is_direct(endpoint.dialer.as_deref()))
    {
        if let Ok(value) = serde_json::to_value(endpoint) {
            collect(&value, &mut hosts);
        }
    }
    hosts
}

fn android_application_condition(expression: &Expression) -> bool {
    match expression {
        Expression::BundleId { .. } | Expression::OwnerBundleId { .. } => true,
        Expression::And { expressions } | Expression::Or { expressions } => {
            expressions.iter().any(android_application_condition)
        }
        Expression::Not { expression } => android_application_condition(expression),
        _ => false,
    }
}

/// Keep evaluable alternatives. An unavailable conjunct or a negation of an
/// unavailable condition cannot safely become a match.
fn mobile_condition(condition: &Expression, android: bool) -> Option<Expression> {
    match condition {
        Expression::BundleId { .. } | Expression::OwnerBundleId { .. } if !android => None,
        Expression::SigningId { .. }
        | Expression::ProcessName { .. }
        | Expression::ProcessPathRegex { .. }
        | Expression::AncestorName { .. }
        | Expression::AncestorPathRegex { .. }
        | Expression::Interface { .. }
        | Expression::InterfaceType { .. }
        | Expression::SourceMac { .. } => None,
        Expression::And { expressions } => expressions
            .iter()
            .map(|child| mobile_condition(child, android))
            .collect::<Option<_>>()
            .map(|expressions| Expression::And { expressions }),
        Expression::Or { expressions } => {
            let kept: Vec<_> = expressions
                .iter()
                .filter_map(|child| mobile_condition(child, android))
                .collect();
            (!kept.is_empty()).then_some(Expression::Or { expressions: kept })
        }
        Expression::Not { expression } => {
            // Narrowing an alternative below NOT would widen the rule.
            let available = mobile_condition(expression, android)?;
            (&available == expression.as_ref()).then(|| condition.clone())
        }
        _ => Some(condition.clone()),
    }
}

pub(crate) fn required_geo_files(
    config: &ProxyConfig,
    mobile: Option<bool>,
) -> Result<Vec<geo::DataFile>, String> {
    let policy = config.policy()?;
    let mut countries = HashSet::new();
    let mut sites = HashSet::new();
    for condition in policy.conditions() {
        if let Some(android) = mobile {
            if let Some(condition) = mobile_condition(condition, android) {
                condition.geo_codes(&mut countries, &mut sites);
            }
        } else {
            condition.geo_codes(&mut countries, &mut sites);
        }
    }
    let mut files = Vec::with_capacity(2);
    if countries.iter().any(|country| country != "LAN") {
        files.push(geo::DataFile::Ip);
    }
    if !sites.is_empty() || config.dns.as_ref().is_some_and(dns::needs_geosite) {
        files.push(geo::DataFile::Site);
    }
    Ok(files)
}

impl Engine {
    /// Build an engine. Network settings shared by the process take effect on activation.
    pub fn new(config: &ProxyConfig) -> Result<Self, String> {
        Self::build(config, None, DefaultDns::None)
    }

    pub fn new_with_default_dns(
        config: &ProxyConfig,
        default_dns: DefaultDns,
    ) -> Result<Self, String> {
        Self::build(config, None, default_dns)
    }

    pub fn new_mobile_packet(config: &ProxyConfig, android: bool) -> Result<Self, String> {
        Self::build(config, Some(android), DefaultDns::Packet)
    }

    fn build(
        config: &ProxyConfig,
        mobile: Option<bool>,
        default_dns: DefaultDns,
    ) -> Result<Self, String> {
        let effective = config.effective()?;
        Self::build_effective(&effective, mobile, default_dns)
    }

    pub fn new_effective_mobile_packet(
        config: &ProxyConfig,
        android: bool,
    ) -> Result<Self, String> {
        Self::build_effective(config, Some(android), DefaultDns::Packet)
    }

    /// Build an engine from a config that already has platform overrides and provider resources composed.
    pub fn from_effective_config(config: &ProxyConfig) -> Result<Self, String> {
        Self::build_effective(config, None, DefaultDns::None)
    }

    pub fn from_effective_config_with_default_dns(
        config: &ProxyConfig,
        default_dns: DefaultDns,
    ) -> Result<Self, String> {
        Self::build_effective(config, None, default_dns)
    }

    fn build_effective(
        config: &ProxyConfig,
        mobile: Option<bool>,
        default_dns: DefaultDns,
    ) -> Result<Self, String> {
        let files = crate::providers::geo_data_files(config)?;
        Self::build_with_geo_and_dns(config, mobile, &files, default_dns, None)
    }

    pub(crate) fn build_with_geo(
        config: &ProxyConfig,
        mobile: Option<bool>,
        files: &geo::DataFiles,
    ) -> Result<Self, String> {
        Self::build_with_geo_and_dns(config, mobile, files, DefaultDns::None, None)
    }

    #[cfg(test)]
    pub(crate) fn new_with_default_dns_override(
        config: &ProxyConfig,
        default_dns: DefaultDns,
        override_dns: dns::Config,
    ) -> Result<Self, String> {
        let effective = config.effective()?;
        let files = crate::providers::geo_data_files(&effective)?;
        Self::build_with_geo_and_dns(&effective, None, &files, default_dns, Some(override_dns))
    }

    fn build_with_geo_and_dns(
        config: &ProxyConfig,
        mobile: Option<bool>,
        files: &geo::DataFiles,
        default_dns: DefaultDns,
        default_dns_override: Option<dns::Config>,
    ) -> Result<Self, String> {
        config.application_filter.validate()?;
        crate::providers::validate_update(config)?;
        if config.bypass_ports.contains(&0) {
            return Err("Bypass ports must be integers between 1 and 65535".into());
        }
        config.tweak.validate()?;
        let mut policy = config.policy()?;
        let mut rule_entries: Vec<_> = config.active_rules().collect();
        let mut application_filter = config.application_filter.clone();
        if let Some(android) = mobile {
            let mut retained = Vec::new();
            for (mut rule, entry) in policy
                .rules
                .drain(..)
                .zip(std::mem::take(&mut rule_entries))
            {
                if let Some(condition) = mobile_condition(&rule.when, android) {
                    rule.when = condition;
                    retained.push(rule);
                    rule_entries.push(entry);
                } else {
                    tracing::warn!("Skipped routing rule unsupported by current VPN mode");
                }
            }
            policy.rules = retained;
            policy.classifier.retain_mut(|rule| {
                if let Some(condition) = mobile_condition(&rule.when, android) {
                    rule.when = condition;
                    true
                } else {
                    tracing::warn!("Skipped classifier rule unsupported by current VPN mode");
                    false
                }
            });
            if !android && !application_filter.is_all() {
                tracing::warn!(
                    "Ignored per-application capture filter unsupported by current VPN mode"
                );
                application_filter = ApplicationFilter::default();
            }
        }
        let rule_texts: Vec<_> = rule_entries.iter().map(|entry| entry.display()).collect();
        if let Some(controller) = &config.controller {
            controller.validate(config)?;
        }
        let mut countries = HashSet::new();
        let mut sites = HashSet::new();
        for condition in policy.conditions() {
            condition.geo_codes(&mut countries, &mut sites);
        }
        let geo = if countries.is_empty() && sites.is_empty() {
            None
        } else {
            #[cfg(target_os = "android")]
            let data =
                GeoData::shared_android(files, &countries, &sites).map_err(|error| error.to_string())?;
            #[cfg(not(target_os = "android"))]
            let data =
                Arc::new(GeoData::from_files(files, &countries, &sites).map_err(|error| error.to_string())?);
            Some(data)
        };
        let block_stun = Arc::new(std::sync::atomic::AtomicBool::new(
            config.privacy.block_stun,
        ));
        let family = config.target_family();
        let egress_exit = outbound::Exit {
            target_family: (family != TargetFamily::Dual).then_some(family),
            ..config.egress_exit()?
        };
        let direct = Arc::new(
            Marked::with_exit(
                outbound::tcp_tuning::Tuned::wrap(
                    Arc::new(Direct),
                    config.tweak.tcp_not_sent_lowat(),
                ),
                egress_exit,
            )
            .map_err(|error| error.to_string())?,
        ) as Arc<dyn Outbound>;
        let direct = crate::stun_filter::wrap(direct, block_stun.clone());
        let outbounds = config
            .outbounds()?
            .into_iter()
            .map(|outbound| crate::stun_filter::wrap(outbound, block_stun.clone()))
            .collect::<Vec<_>>();
        let routing_mode = config
            .routing
            .as_ref()
            .map_or(crate::RoutingMode::Rule, |routing| routing.mode);
        let local = config.controller.as_ref().and_then(|controller| {
            Some((controller.domain.as_deref()?, controller.address))
        });
        let dns = match config.dns.clone() {
            Some(settings) => {
                let capacity = settings.cache_capacity;
                Some(dns::Service::with_geo_files(
                    settings,
                    local,
                    capacity,
                    files,
                    |name| crate::dns_group::resolve(config, &outbounds, &direct, name),
                )?)
            }
            None => match default_dns {
                DefaultDns::None => None,
                DefaultDns::Transparent if routing_mode == crate::RoutingMode::Direct => None,
                DefaultDns::Packet | DefaultDns::Transparent => Some(match default_dns_override {
                    Some(override_config) => {
                        dns::Service::new_default_client(override_config, local, direct.clone())?
                    }
                    None => dns::Service::default_client(
                        vec![dns::Hijack::Udp53, dns::Hijack::Tcp53],
                        family,
                        local,
                        direct.clone(),
                    )?,
                }),
            },
        };
        let indices: HashMap<_, _> = config
            .outbound_names()
            .enumerate()
            .map(|(index, name)| (name.to_lowercase(), index))
            .collect();
        let auto_names: Vec<String> = config
            .proxy_groups
            .iter()
            .filter(|group| group.kind.is_auto())
            .map(|group| group.name.to_lowercase())
            .collect();
        let quality_identities = config.quality_identities();
        let auto_groups: Arc<[AutoRoute]> = config
            .proxy_groups
            .iter()
            .filter(|group| group.kind.is_auto())
            .map(|group| AutoRoute {
                slot: crate::auto_group::slot(&group.name),
                strategy: matches!(group.kind, crate::GroupType::LoadBalance)
                    .then(|| group.strategy.unwrap_or_default()),
                loads: group
                    .members(&config.proxies)
                    .iter()
                    .filter_map(|proxy| {
                        let index = config
                            .proxies
                            .iter()
                            .position(|item| std::ptr::eq(item, *proxy))?;
                        Some(crate::auto_group::LoadMember::new(
                            proxy,
                            &quality_identities[index],
                        ))
                    })
                    .collect(),
                members: group
                    .members(&config.proxies)
                    .into_iter()
                    .filter_map(|proxy| {
                        let name = proxy.name.to_lowercase();
                        indices.get(&name).map(|index| (name, *index))
                    })
                    .collect(),
            })
            .collect();
        let routes: Vec<Target> = {
            policy
                .rules
                .iter()
                .map(|rule| &rule.action)
                .chain([&policy.default])
                .map(|decision| match decision {
                    Decision::Pass => Target::Fixed(Route::Pass),
                    Decision::Direct => Target::Fixed(Route::Direct),
                    Decision::Block => Target::Fixed(Route::Block),
                    Decision::Proxy { outbound } => {
                        let name = outbound.to_lowercase();
                        match indices.get(&name) {
                            Some(index) => Target::Fixed(Route::Proxy(*index)),
                            None => auto_names
                                .iter()
                                .position(|group| *group == name)
                                .map_or(Target::Fixed(Route::Block), Target::Auto),
                        }
                    }
                })
                .collect()
        };
        let direct_nodes: Vec<bool> = config
            .proxies
            .iter()
            .map(|_| false)
            .chain(
                config
                    .endpoints
                    .iter()
                    .map(|endpoint| endpoint.interface().is_some()),
            )
            .collect();
        let direct_interface_indices: Vec<Option<u32>> = config
            .proxies
            .iter()
            .map(|_| None)
            .chain(
                config
                    .endpoints
                    .iter()
                    .map(|endpoint| endpoint.interface().and_then(outbound::interface_index)),
            )
            .collect();
        let matcher = Arc::new(Matcher::new(&policy));
        if let Some(dns) = &dns
            && dns
                .config()
                .routing
                .as_ref()
                .is_some_and(|routing| routing.mode == dns::RoutingMode::TrafficRules)
        {
            let (
                matcher,
                geo,
                routes,
                auto_groups,
                direct,
                outbounds,
                direct_nodes,
                direct_interface_indices,
                bootstrap_hosts,
            ) = (
                matcher.clone(),
                geo.clone(),
                routes.clone(),
                auto_groups.clone(),
                direct.clone(),
                outbounds.clone(),
                direct_nodes.clone(),
                direct_interface_indices,
                direct_server_hosts(config),
            );
            dns.route_queries(Box::new(move |name, transport, origin, client, server| {
                let normalized = name.trim_end_matches('.').to_ascii_lowercase();
                if bootstrap_hosts.contains(&normalized) {
                    return dns::QueryRoute::Direct {
                        outbound: direct.clone(),
                        index: None,
                        interface_index: None,
                    };
                }
                let mut flow = origin.cloned().unwrap_or_else(|| {
                    let mut flow = domain_flow(name);
                    let endpoint = |addr: std::net::SocketAddr| Endpoint {
                        host: addr.ip().to_string(),
                        port: addr.port(),
                    };
                    flow.source = client.map(endpoint);
                    flow.destination = server.map(endpoint).unwrap_or_else(|| Endpoint {
                        host: name.to_owned(),
                        port: 53,
                    });
                    flow
                });
                flow.transport = transport;
                flow.domain = Some(name.to_owned());
                flow.domain_source = Some(DomainSource::Dns);
                let target = matcher
                    .first_query(&flow, geo.as_deref())
                    .map_or(*routes.last().unwrap(), |index| routes[index]);
                match resolve(target, &auto_groups, &flow, true) {
                    Route::Block => dns::QueryRoute::Block,
                    Route::Direct | Route::Pass => dns::QueryRoute::Direct {
                        outbound: direct.clone(),
                        index: None,
                        interface_index: None,
                    },
                    Route::Proxy(index) if direct_nodes.get(index).copied().unwrap_or(false) => {
                        dns::QueryRoute::Direct {
                            outbound: outbounds[index].clone(),
                            index: Some(index),
                            interface_index: direct_interface_indices.get(index).copied().flatten(),
                        }
                    }
                    Route::Proxy(index) => dns::QueryRoute::Proxy {
                        index,
                        outbound: outbounds[index].clone(),
                    },
                }
            }));
        }
        let fake_ip_ranges = config
            .dns
            .as_ref()
            .and_then(|dns| dns.fake_ip.as_ref())
            .filter(|fake| fake.enabled)
            .map(dns::FakeIpSettings::ranges)
            .unwrap_or_default();
        if let Some(dns) = &dns {
            dns.exempt_fake_ip(server_hosts(config));
            let address_rules: Vec<usize> = policy
                .rules
                .iter()
                .enumerate()
                .filter(|(_, rule)| policy.rule_uses(rule, Expression::uses_address))
                .map(|(index, _)| index)
                .collect();
            if !address_rules.is_empty() {
                // Domain-only flows cannot satisfy IP conditions; if an IP rule appears at or before the first match, real addresses are required for routing.
                let (matcher, geo) = (matcher.clone(), geo.clone());
                dns.require_addresses(Box::new(move |name| {
                    let first = matcher
                        .first(&domain_flow(name), geo.as_deref())
                        .unwrap_or(usize::MAX);
                    address_rules.first().is_some_and(|index| *index <= first)
                }));
            }
        }
        let families: Vec<TargetFamily> = config
            .proxies
            .iter()
            .map(|proxy| proxy.target_family.unwrap_or(family))
            .chain(config.endpoints.iter().map(|_| family))
            .collect();
        if let Some(dns) = &dns
            && (family != TargetFamily::Dual
                || families.iter().any(|family| *family != TargetFamily::Dual))
        {
            let (matcher, geo, routes, auto_groups) = (
                matcher.clone(),
                geo.clone(),
                routes.clone(),
                auto_groups.clone(),
            );
            dns.restrict_families(Box::new(move |name| {
                let flow = domain_flow(name);
                let target = matcher
                    .first(&flow, geo.as_deref())
                    .map_or(*routes.last().unwrap(), |index| routes[index]);
                // For load-balanced groups, DNS address-family prediction takes the union of all members' capabilities without advancing rotation.
                if let Target::Auto(index) = target
                    && auto_groups[index].strategy.is_some()
                {
                    return auto_groups[index].members.iter().fold(
                        (false, false),
                        |(v4, v6), (_, member)| {
                            let family = families[*member];
                            (v4 || family.allows_ipv4(), v6 || family.allows_ipv6())
                        },
                    );
                }
                let route = resolve(target, &auto_groups, &flow, false);
                match route {
                    Route::Proxy(index) => families.get(index).map_or((true, true), |family| {
                        (family.allows_ipv4(), family.allows_ipv6())
                    }),
                    _ => (family.allows_ipv4(), family.allows_ipv6()),
                }
            }));
        }
        let hints_use_domain = policy.conditions().any(Expression::uses_domain);
        let uses_android_application =
            mobile == Some(true) && policy.conditions().any(android_application_condition);
        Ok(Self {
            trace_recorder: crate::route_trace::Recorder::new(
                config,
                &policy,
                &quality_identities,
                &rule_texts,
            ),
            mode_rule: config
                .routing
                .as_ref()
                .and_then(|routing| routing.mode.label()),
            block_stun,
            rule_identities: crate::rule_identity::identities(
                rule_entries.iter().copied(),
                &policy,
            ),
            quality: quality_identities,
            application_filter,
            bypass_cidr: subtract(
                ipnet::IpNet::aggregate(&config.bypass_cidr),
                &fake_ip_ranges,
            ),
            fake_ip_ranges,
            fake_ip_reserved: config
                .controller
                .as_ref()
                .map(|controller| controller.address.into()),
            fake_ip_storage: None,
            bypass_ports: {
                let mut ports = config.bypass_ports.clone();
                ports.sort_unstable();
                ports.dedup();
                ports
            },
            controller: config
                .controller
                .as_ref()
                .and_then(controller::Route::new)
                .map(Arc::new),
            dns,
            dns_listener: None,
            matcher,
            rule_memory_bytes: std::sync::OnceLock::new(),
            routes,
            auto_groups,
            uses_domain: policy.uses_domain(),
            hints_use_domain,
            uses_protocol: policy.uses_protocol(),
            uses_interface: policy.uses_interface(),
            uses_android_application,
            policy,
            rule_texts,
            geo,
            proxy_names: config.outbound_names().map(str::to_owned).collect(),
            direct_nodes,
            outbounds,
            direct,
            egress_exit,
            last_packet_interface: std::sync::atomic::AtomicU32::new(0),
            tweak: config.tweak.clone(),
        })
    }

    /// Notify all active outbounds on this engine that the host network path changed.
    pub async fn notify_network_change(&self) {
        self.notify_network_change_with_exit(outbound::Exit::default())
            .await;
    }

    /// Notify all active outbounds on this engine that the host network path changed, merging `exit` with engine egress defaults.
    pub async fn notify_network_change_with_exit(&self, exit: outbound::Exit) {
        let effective_exit = exit.with_defaults(self.egress_exit);
        let mut pending: Vec<_> = std::iter::once(&self.direct)
            .chain(&self.outbounds)
            .map(|outbound| Some(outbound.notify_network_change(effective_exit)))
            .collect();
        std::future::poll_fn(move |cx| {
            let mut all_ready = true;
            for slot in &mut pending {
                if let Some(future) = slot {
                    if future.as_mut().poll(cx).is_ready() {
                        *slot = None;
                    } else {
                        all_ready = false;
                    }
                }
            }
            if all_ready {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;
    }

    /// Records the physical egress interface index attached to a managed packet tunnel and returns the previous index (`0` if none).
    pub fn swap_packet_interface(&self, interface: u32) -> u32 {
        self.last_packet_interface
            .swap(interface, std::sync::atomic::Ordering::AcqRel)
    }

    pub fn uses_android_application(&self) -> bool {
        self.uses_android_application
    }

    pub fn tweak(&self) -> &Tweak {
        &self.tweak
    }

    /// Apply process-wide network settings when starting or publishing the engine.
    pub fn activate_network_settings(&self) {
        outbound::quic::set_apple_batch(self.tweak.apple_batch());
        if let Some(settings) = self
            .dns
            .as_ref()
            .and_then(|service| service.config().fake_ip.as_ref())
        {
            let reserved: Vec<_> = self
                .fake_ip_reserved
                .into_iter()
                .chain(TUNNEL_ADDRESSES)
                .collect();
            dns::FakeIp::global().configure(Some(settings), &reserved);
        }
        if let Some(directory) = &self.fake_ip_storage {
            dns::FakeIp::global().persist(directory);
        }
    }

    /// Restore persisted Fake IP mappings after applying address ranges.
    pub fn set_fake_ip_storage(&mut self, directory: &std::path::Path) {
        self.fake_ip_storage = Some(directory.to_owned());
    }

    /// Hot reloads may occur on macOS between decision and forwarding; pin the outbound chain using the engine that actually forwards.
    /// Does not re-evaluate rules or re-schedule groups; clears conflicting policy attribution rather than guessing from current group config.
    pub fn finalize_route_trace(&self, trace: &mut Option<Arc<flow::RouteTrace>>, route: Route) {
        let Some(recorded) = trace else { return };
        let actual = self.trace_recorder.outbounds(route);
        if recorded.outbounds == actual {
            // Re-intern the outbound chain deserialized across the C boundary into the engine's shared record.
            Arc::make_mut(recorded).outbounds = actual;
            return;
        }
        let recorded = Arc::make_mut(recorded);
        if recorded
            .policy
            .as_ref()
            .is_some_and(|p| p.selected.as_deref() != actual.first().map(|h| h.name.as_ref()))
        {
            recorded.policy = None;
            recorded.complete = false;
        }
        recorded.outbounds = actual;
    }

    pub fn rule_identity(&self, matched: Option<&str>) -> Option<flow::RuleIdentity> {
        if matches!(matched, Some("DNS" | "CONTROLLER" | FAKE_IP_RULE)) {
            return None;
        }
        self.rule_identities
            .get(
                matched
                    .filter(|s| !s.eq_ignore_ascii_case("default direct") && *s != "默认直连")
                    .unwrap_or_default(),
            )
            .cloned()
    }

    /// When multiple DNS candidates agree on the route but not on a single matched rule, do not report default direct.
    pub fn hinted_rule_identity(
        &self,
        flow: &FlowDescriptor,
        matched: Option<&str>,
    ) -> Option<flow::RuleIdentity> {
        if matched.is_none()
            && flow.domain.is_none()
            && self.hints_use_domain
            && let Ok(address) = flow.destination.host.parse()
            && dns::Hints::global().candidates(address).len() > 1
        {
            return None;
        }
        self.rule_identity(matched)
    }

    pub fn decide(&self, flow: &FlowDescriptor) -> Route {
        self.decide_with_rule(flow).0
    }

    /// Capture scope settings do not affect Core rule evaluation; transparent backends enforce them before capture.
    pub fn bypass_cidr(&self) -> &[ipnet::IpNet] {
        &self.bypass_cidr
    }

    /// Enabled Fake IP ranges; already subtracted from `bypass_cidr`.
    pub fn fake_ip_ranges(&self) -> &[ipnet::IpNet] {
        &self.fake_ip_ranges
    }

    pub fn bypass_ports(&self) -> &[u16] {
        &self.bypass_ports
    }

    /// Use a single port-range condition per WFP filter to avoid combining ambiguity on the same field.
    pub fn capture_ports(&self) -> Vec<(u16, u16)> {
        let mut ranges = Vec::new();
        let mut start = 0u32;
        for &port in &self.bypass_ports {
            let port = u32::from(port);
            if start < port {
                ranges.push((start as u16, (port - 1) as u16));
            }
            start = port + 1;
        }
        if start <= u32::from(u16::MAX) {
            ranges.push((start as u16, u16::MAX));
        }
        ranges
    }

    pub fn application_filter(&self) -> &ApplicationFilter {
        &self.application_filter
    }

    pub fn netfilter_process_rules(&self) -> Result<Vec<(String, Route)>, String> {
        native_process_rules(&self.policy)
    }

    /// IP packet inbounds lack application identity and original egress interface, including inside expanded rule sets.
    pub fn validate_packet_rules(&self) -> Result<(), String> {
        fn requires_metadata(expression: &Expression) -> bool {
            match expression {
                Expression::BundleId { .. }
                | Expression::SigningId { .. }
                | Expression::OwnerBundleId { .. }
                | Expression::ProcessName { .. }
                | Expression::ProcessPathRegex { .. }
                | Expression::AncestorName { .. }
                | Expression::AncestorPathRegex { .. }
                | Expression::Interface { .. }
                | Expression::InterfaceType { .. } => true,
                Expression::And { expressions } | Expression::Or { expressions } => {
                    expressions.iter().any(requires_metadata)
                }
                Expression::Not { expression } => requires_metadata(expression),
                _ => false,
            }
        }
        self.application_filter
            .validate_backend(crate::BackendKind::Packet)?;
        for (index, rule) in self.policy.rules.iter().enumerate() {
            if requires_metadata(&rule.when) {
                return Err(format!(
                    "VPN mode does not support application or interface rules: {}",
                    self.rule_texts[index]
                ));
            }
        }
        Ok(())
    }

    /// Validate rules and DNS capture settings for macOS Packet Tunnel.
    pub fn validate_packet_tunnel(&self) -> Result<(), String> {
        self.validate_packet_rules()?;
        if let Some(service) = self.dns.as_ref().filter(|service| !service.is_default()) {
            let dns = service.config();
            if !dns.hijacks(Transport::Tcp, 53) || !dns.hijacks(Transport::Udp, 53) {
                return Err("DNS in VPN mode requires hijacking both TCP and UDP port 53".into());
            }
            if dns
                .upstream
                .iter()
                .any(|upstream| upstream.kind == dns::Protocol::System)
            {
                return Err(
                    "VPN mode does not support the system DNS upstream; please specify a DNS server"
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// WFP matches same-field conditions with OR, so compute the complement of excluded ranges instead of multiple NOT_EQUAL conditions.
    pub fn capture_cidr(&self, ipv6: bool) -> Vec<ipnet::IpNet> {
        fn subtract(net: ipnet::IpNet, excluded: &[ipnet::IpNet], result: &mut Vec<ipnet::IpNet>) {
            if excluded.iter().any(|other| other.contains(&net)) {
                return;
            }
            if !excluded.iter().any(|other| net.contains(other)) {
                result.push(net);
                return;
            }
            let children: Vec<_> = match net {
                ipnet::IpNet::V4(net) => net
                    .subnets(net.prefix_len() + 1)
                    .unwrap()
                    .map(ipnet::IpNet::V4)
                    .collect(),
                ipnet::IpNet::V6(net) => net
                    .subnets(net.prefix_len() + 1)
                    .unwrap()
                    .map(ipnet::IpNet::V6)
                    .collect(),
            };
            for child in children {
                subtract(child, excluded, result);
            }
        }
        let mut result = Vec::new();
        let root = if ipv6 { "::/0" } else { "0.0.0.0/0" }.parse().unwrap();
        let excluded: Vec<_> = self
            .bypass_cidr
            .iter()
            .copied()
            .filter(|net| matches!(net, ipnet::IpNet::V6(_)) == ipv6)
            .collect();
        subtract(root, &excluded, &mut result);
        result
    }

    pub fn decide_with_rule(&self, flow: &FlowDescriptor) -> (Route, Option<&str>) {
        let (route, rule, _, _) = self.evaluate_flow(flow, true, false);
        (route, rule)
    }

    /// Evaluate routing and keep tags produced during evaluation for connection details.
    pub fn decide_with_metadata(&self, flow: &mut FlowDescriptor) -> (Route, Option<&str>) {
        let (route, rule, tags, trace) = self.evaluate_flow(flow, true, true);
        flow.tags = tags;
        flow.route_trace = trace;
        (route, rule)
    }

    fn evaluate_flow(
        &self,
        flow: &FlowDescriptor,
        advance: bool,
        record: bool,
    ) -> (
        Route,
        Option<&str>,
        flow::Tags,
        Option<Arc<flow::RouteTrace>>,
    ) {
        if let Some(controller) = &self.controller
            && controller.matches(&flow.destination.host)
        {
            // Restrict the control interface to local access until authentication is implemented.
            let route = if controller::is_local(flow.source.as_ref()) {
                Route::Direct
            } else {
                Route::Block
            };
            return (route, Some("CONTROLLER"), flow::Tags::new(), None);
        }
        if self
            .dns
            .as_ref()
            .is_some_and(|dns| dns.hijacks(flow.transport, flow.destination.port))
        {
            return (Route::Direct, Some("DNS"), flow::Tags::new(), None);
        }
        if let Some(decided) = self.decide_fake_ip(flow, advance, record) {
            return decided;
        }
        let evaluation = if record {
            self.matcher.evaluate_recorded(flow, self.geo.as_deref())
        } else {
            self.matcher.evaluate(flow, self.geo.as_deref())
        };
        let (route, rule) = match evaluation.matched {
            Some(index) => (
                resolve(self.routes[index], &self.auto_groups, flow, advance),
                Some(self.rule_texts[index].as_str()),
            ),
            None => (
                resolve(
                    *self.routes.last().unwrap(),
                    &self.auto_groups,
                    flow,
                    advance,
                ),
                self.mode_rule,
            ),
        };
        let trace = record.then(|| self.trace_recorder.record(route, &evaluation));
        (route, rule, evaluation.tags, trace)
    }

    /// Evaluate flows targeting a virtual address by their mapped domain; IP conditions match pre-resolved real addresses (unmatched if unresolved).
    /// Virtual addresses cannot be returned to the OS so PASS becomes DIRECT; unmapped virtual addresses are blocked so the app re-resolves.
    fn decide_fake_ip(
        &self,
        flow: &FlowDescriptor,
        advance: bool,
        record: bool,
    ) -> Option<(
        Route,
        Option<&str>,
        flow::Tags,
        Option<Arc<flow::RouteTrace>>,
    )> {
        let address = flow.destination.host.parse().ok()?;
        let name = match dns::FakeIp::global().lookup(address) {
            dns::FakeIpLookup::Real => return None,
            dns::FakeIpLookup::Missing => {
                return Some((Route::Block, Some(FAKE_IP_RULE), flow::Tags::new(), None));
            }
            dns::FakeIpLookup::Domain(name) => name,
        };
        let mut candidate = flow.clone();
        candidate.destination.host = dns::FakeIp::global()
            .addresses(&name)
            .and_then(|addresses| addresses.first().map(ToString::to_string))
            .unwrap_or_else(|| name.clone());
        if candidate.domain.is_none() {
            candidate.domain = Some(name);
            candidate.domain_source = Some(DomainSource::FakeIp);
        }
        let evaluation = if record {
            self.matcher
                .evaluate_recorded(&candidate, self.geo.as_deref())
        } else {
            self.matcher.evaluate(&candidate, self.geo.as_deref())
        };
        let (route, rule) = match evaluation.matched {
            Some(index) => (
                resolve(self.routes[index], &self.auto_groups, &candidate, advance),
                Some(self.rule_texts[index].as_str()),
            ),
            None => (
                resolve(
                    *self.routes.last().unwrap(),
                    &self.auto_groups,
                    &candidate,
                    advance,
                ),
                self.mode_rule,
            ),
        };
        let route = if route == Route::Pass {
            Route::Direct
        } else {
            route
        };
        let trace = record.then(|| self.trace_recorder.record(route, &evaluation));
        Some((route, rule, evaluation.tags, trace))
    }

    /// Populate the mapped domain when targeting a virtual address; returns `None` outside virtual ranges.
    fn fake_ip_flow(&self, flow: &FlowDescriptor) -> Option<FlowDescriptor> {
        let address = flow.destination.host.parse().ok()?;
        let dns::FakeIpLookup::Domain(name) = dns::FakeIp::global().lookup(address) else {
            return dns::FakeIp::global()
                .contains(address)
                .then(|| flow.clone());
        };
        let mut flow = flow.clone();
        if flow.domain.is_none() {
            flow.domain = Some(name);
            flow.domain_source = Some(DomainSource::FakeIp);
        }
        Some(flow)
    }

    /// Evaluate a domainless IP flow using DNS hints when a single candidate domain exists or all candidates yield the same route.
    /// Populates the domain if unique, and returns the matched rule if all candidates hit the same rule. Returns `None` if hints are missing,
    /// routes disagree, or the decision depends on an unidentified application protocol.
    /// For virtual addresses, evaluates and populates the mapped domain, likewise returning `None` if protocol sniffing is required.
    pub fn hinted(&self, flow: &FlowDescriptor) -> Option<(FlowDescriptor, Route, Option<&str>)> {
        if let Some(mut flow) = self.fake_ip_flow(flow) {
            if self.depends_on_protocol(&flow) {
                return None;
            }
            let (route, rule) = self.decide_with_metadata(&mut flow);
            return Some((flow, route, rule));
        }
        if flow.domain.is_some() || !self.hints_use_domain {
            return None;
        }
        let address = flow.destination.host.parse().ok()?;
        let names = dns::Hints::global().candidates(address);
        let mut decided: Option<(Route, Option<&str>)> = None;
        let mut same_rule = true;
        let mut common_tags: Option<flow::Tags> = None;
        for name in &names {
            let mut candidate = flow.clone();
            candidate.domain = Some(name.clone());
            candidate.domain_source = Some(DomainSource::Dns);
            if self.depends_on_protocol(&candidate) {
                return None;
            }
            let (route, rule, tags, _) = self.evaluate_flow(&candidate, false, false);
            candidate.tags = tags;
            match &mut common_tags {
                Some(tags) => tags.retain(|key, value| candidate.tags.get(key) == Some(value)),
                None => common_tags = Some(candidate.tags),
            }
            match decided {
                Some((first, _)) if first != route => return None,
                Some((_, first)) => same_rule &= first == rule,
                None => decided = Some((route, rule)),
            }
        }
        let (_, rule) = decided?;
        let mut flow = flow.clone();
        flow.tags = common_tags.unwrap_or_default();
        if let [name] = names.as_slice() {
            flow.domain = Some(name.clone());
            flow.domain_source = Some(DomainSource::Dns);
        }
        // Multiple candidate domains agree on the route; perform one scheduling pass with one of them rather than re-matching as a domainless flow.
        let mut selected = flow.clone();
        selected.domain = names.first().cloned();
        let (route, _, _, mut trace) = self.evaluate_flow(&selected, true, true);
        if names.len() > 1
            && let Some(trace) = &mut trace
            && !trace.tag_rules.is_empty()
        {
            // Shared tag values do not guarantee they came from the same classifier rules.
            let trace = Arc::make_mut(trace);
            trace.tag_rules.clear();
            trace.complete = false;
        }
        flow.route_trace = trace;
        if names.len() > 1
            && let Some(trace) = &mut flow.route_trace
        {
            let trace = Arc::make_mut(trace);
            trace.tag_rules.clear();
            if !same_rule {
                trace.policy = None;
            }
            trace.complete = false;
        }
        Some((flow, route, rule.filter(|_| same_rule)))
    }

    pub fn uses_domain(&self) -> bool {
        self.uses_domain
    }

    pub fn uses_interface(&self) -> bool {
        self.uses_interface
    }

    /// Whether the flow's decision depends on an unidentified application protocol; when true, sniff the protocol before deciding.
    /// Compares only protocols possible for this transport; no sniffing is needed if all yield the same route.
    pub fn depends_on_protocol(&self, flow: &FlowDescriptor) -> bool {
        if flow.protocol.is_some() || !self.uses_protocol {
            return false;
        }
        let route = self.evaluate_flow(flow, false, false).0;
        let mut candidate = flow.clone();
        AppProtocol::ALL
            .into_iter()
            .filter(|protocol| protocol.transport() == flow.transport)
            .any(|protocol| {
                candidate.protocol = Some(protocol);
                self.evaluate_flow(&candidate, false, false).0 != route
            })
    }

    pub fn proxy(&self, index: usize) -> Option<Arc<dyn Outbound>> {
        self.outbounds
            .get(index)
            .cloned()
            .map(|outbound| self.wrap_dns(outbound, self.proxy_is_direct(index)))
    }

    /// Whether this outbound is an interface endpoint (dials destinations by IP like direct).
    pub fn proxy_is_direct(&self, index: usize) -> bool {
        self.direct_nodes.get(index).copied().unwrap_or(false)
    }

    pub fn proxy_name(&self, index: usize) -> Option<&str> {
        self.proxy_names.get(index).map(|s| s.as_str())
    }

    /// Outbound for a routing decision; returns `None` when blocked or when the index does not belong to this engine. PASS is treated as direct
    /// for inbounds that cannot hand connections back to the OS, connecting directly from the inbound instead.
    pub fn select(&self, route: Route) -> Option<Selected<'_>> {
        match route {
            Route::Block => None,
            Route::Pass | Route::Direct => Some(Selected {
                quality: None,
                outbound: self.direct(),
                name: "DIRECT",
                proxied: false,
            }),
            Route::Proxy(index) => Some(Selected {
                quality: self.quality.get(index).cloned(),
                outbound: self.proxy(index)?,
                name: self.proxy_name(index)?,
                proxied: !self.proxy_is_direct(index),
            }),
        }
    }

    pub fn direct(&self) -> Arc<dyn Outbound> {
        let direct = self.wrap_dns(self.direct.clone(), true);
        match &self.controller {
            Some(route) => Arc::new(controller::Gateway {
                route: route.clone(),
                inner: direct,
            }),
            None => direct,
        }
    }

    /// Virtual address for the controller domain; Linux capture must include it in captured destination CIDRs.
    pub fn controller_address(&self) -> Option<std::net::Ipv4Addr> {
        self.controller.as_ref().map(|route| route.address)
    }

    /// Estimated memory of rule texts and compiled indices for this generation; cached after the first query.
    pub fn rule_memory_bytes(&self) -> usize {
        *self.rule_memory_bytes.get_or_init(|| {
            self.matcher.estimated_rule_bytes(&self.policy)
                + self.rule_texts.capacity() * size_of::<String>()
                + self.rule_texts.iter().map(String::capacity).sum::<usize>()
                + self.routes.capacity() * size_of::<Target>()
                + self.rule_identities.capacity() * (size_of::<(String, flow::RuleIdentity)>() + 1)
                + self
                    .rule_identities
                    .iter()
                    .map(|(key, identity)| {
                        key.capacity()
                            + identity.id.capacity()
                            + identity.revision.capacity()
                            + identity.text.capacity()
                            + identity.target.capacity()
                    })
                    .sum::<usize>()
        })
    }

    pub fn geo_rule_memory_bytes(&self) -> usize {
        self.geo
            .as_ref()
            .map_or(0, |geo| geo.estimated_site_bytes())
            + self
                .dns
                .as_ref()
                .map_or(0, |dns| dns.geo_rule_memory_bytes())
    }

    pub fn dns(&self) -> Option<Arc<dns::Service>> {
        self.dns.clone()
    }

    /// Attach the platform-maintained list of physical network system DNS resolvers.
    pub fn attach_system_resolvers(&self, resolvers: dns::SystemResolvers) {
        if let Some(dns) = &self.dns {
            dns.attach_system_resolvers(resolvers);
        }
    }

    /// Start standalone DNS listeners in the host runtime; cancelled when the engine is dropped.
    pub fn start_dns_listeners(&mut self, exit: outbound::Exit) -> Result<(), String> {
        if self.dns_listener.is_some() {
            return Ok(());
        }
        self.activate_network_settings();
        if let Some(service) = &self.dns {
            self.dns_listener = dns::Running::start(service.clone(), exit)
                .map_err(|e| format!("DNS listener failed: {e}"))?;
        }
        Ok(())
    }
    pub fn dns_listener_stopped(&self) -> bool {
        self.dns_listener
            .as_ref()
            .is_some_and(dns::Running::is_finished)
    }
    /// Observation sits outside DNS hijacking so both hijacked and forwarded responses populate hints.
    /// Virtual destinations are rewritten before hijacking; when `resolve` is true, DNS resolves real addresses for outbounds that dial by IP.
    fn wrap_dns(&self, outbound: Arc<dyn Outbound>, resolve: bool) -> Arc<dyn Outbound> {
        match &self.dns {
            Some(dns) => dns::observe(
                dns::translate_fake_ip(dns.wrap(outbound), Some(dns.clone()), resolve),
                Some(dns),
            ),
            None => dns::observe(dns::translate_fake_ip(outbound, None, resolve), None),
        }
    }
}

#[cfg(test)]
mod mobile_policy_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn android_preserves_package_rules_and_portable_rule_set_alternatives() {
        let profile: ProxyConfig = crate::fixtures::parse(json!({
            "rules": [
                "SIGNING-ID,mac.identity,REJECT",
                "BUNDLE-ID,org.example.app,REJECT",
                "RULE-SET,shared,REJECT",
                "MATCH,DIRECT"
            ],
            "ruleSets": [{"name":"shared","rules":["SIGNING-ID,mac.identity","DOMAIN,example.org"]}]
        }))
        .unwrap();
        let android = Engine::new_mobile_packet(&profile, true).unwrap();
        assert!(android.uses_android_application());
        assert_eq!(
            android.rule_texts,
            [
                "BUNDLE-ID,org.example.app,REJECT",
                "RULE-SET,shared,REJECT",
                "MATCH,DIRECT"
            ]
        );
        assert!(matches!(android.policy.rules[1].when,
            Expression::Or { ref expressions } if expressions == &[Expression::Domain { value:"example.org".into() }]));
        assert!(
            android
                .rule_identities
                .contains_key("BUNDLE-ID,org.example.app,REJECT")
        );
        assert!(
            !android
                .rule_identities
                .contains_key("SIGNING-ID,mac.identity,REJECT")
        );
        let mut flow: FlowDescriptor = serde_json::from_value(json!({
            "id": 1, "transport": "tcp", "destination": {"host":"192.0.2.10","port":443},
            "network": {}, "application": {"bundle_id":"org.example.app", "uid":10001}
        }))
        .unwrap();
        assert_eq!(
            android.decide_with_rule(&flow).1,
            Some("BUNDLE-ID,org.example.app,REJECT")
        );
        flow.application = None;
        assert_eq!(android.decide_with_rule(&flow).1, Some("MATCH,DIRECT"));

        let ios = Engine::new_mobile_packet(&profile, false).unwrap();
        assert!(!ios.uses_android_application());
        assert_eq!(ios.rule_texts, ["RULE-SET,shared,REJECT", "MATCH,DIRECT"]);
        assert_eq!(profile.rules.len(), 4);
    }
}
