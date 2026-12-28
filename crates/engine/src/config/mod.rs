//! Configuration schema, validation, and policy construction from rules and rule sets.
mod acme;
mod classifier;
pub(crate) mod document;
pub use classifier::ClassifierConfig;
pub use document::{editor_resource_from_document, editor_resource_to_document};
mod endpoints;
mod inbounds;
mod ingress;
pub mod outbound_edit;
mod platforms;
mod proxies;
mod routing;
pub use routing::*;
mod uri;
pub(crate) mod warp_l4;

pub use acme::{
    ACME_SUPPORTED, AcmeChallenge, AcmeConfig, AcmeEab, EffectiveAcme, EffectiveChallenge,
    EffectiveHttp01, Http01Mode, InboundAcme, InboundAcme as AcmeInbound, default_http01_listen,
    resolve_inbound_acme,
};
pub(crate) use config_model::names::{label_error, node_name_error};
pub use config_model::v1::RuleEntry;
pub use config_model::{
    ApplicationFilter, ApplicationFilterMode, BackendKind, Bandwidth, CageCableAccess,
    CageCableServerAccess, Rate, RuleSet, WarpL4Proxy,
};
pub use endpoints::*;
pub(crate) use inbounds::listen_addresses;
pub use inbounds::*;
pub use ingress::*;
pub use proxies::*;
pub use uri::{ShareUri, UriImportItem, parse_proxy_uri, parse_proxy_uris, share_proxy_uri};

use crate::outbounds::build_outbounds;
use crate::{ControllerConfig, Engine, ProxyGroup, Tweak};
use outbound::Outbound;
use policy::{
    Decision, Policy,
    rule::{self, Expression, ScriptDefinition},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// Privacy settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Privacy {
    /// Drop plaintext UDP STUN packets forwarded through outbounds.
    pub block_stun: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyConfig {
    /// JSON Schema URI; tooling metadata, not a runtime parameter.
    #[serde(default, rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Config document major version (fixed at `1` for v1); defaults to `1` when omitted and preserved verbatim when declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<config_model::v1::ConfigVersion>,
    /// Remote provider definitions; resource snapshots are persisted separately by the daemon.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<crate::providers::Provider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_update: Option<crate::providers::ProviderUpdate>,
    #[serde(skip)]
    pub provider_resources: std::collections::BTreeMap<String, crate::providers::Resources>,
    #[serde(skip)]
    pub resources_resolved: bool,
    /// Routing mode; defaults to rule mode with public DNS when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<Routing>,
    /// Privacy settings.
    #[serde(default)]
    pub privacy: Privacy,
    /// Retain per-connection rate history for the last minute in daemon memory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub connection_rate_history: bool,
    #[serde(default)]
    pub application_filter: ApplicationFilter,
    /// Preserve an explicit capture.apps block, including mode=all, for platform inheritance.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[doc(hidden)]
    pub application_filter_configured: bool,
    /// DSCP bypass mark applied to all outbounds; 0 (default) disables marking.
    #[serde(default)]
    pub bypass_dscp: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<config_model::v1::EgressConfig>,
    /// Destination CIDRs natively bypassed before transparent capture; excluded from routing rule evaluation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_cidr: Vec<ipnet::IpNet>,
    /// Destination TCP/UDP ports natively bypassed before transparent capture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<dns::Config>,
    #[serde(default)]
    pub proxies: Vec<ProxyNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_groups: Vec<ProxyGroup>,
    /// Endpoints: underlying connectivity to any destination (such as interfaces and IP tunnels), sharing a namespace with proxies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<EndpointNode>,
    /// Single-line and structured routing rules, evaluated top to bottom.
    #[serde(default)]
    pub rules: Vec<RuleEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classifier: Vec<ClassifierConfig>,
    /// Named collections of match conditions; actions are determined by referencing rules.
    #[serde(default)]
    pub rule_sets: Vec<RuleSet>,
    /// Named scripts referenced via `script.ref`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<ScriptDefinition>,
    /// Front-end ingress listeners (TLS termination, connection- and HTTP-level routing, and reverse proxying).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ingress: Vec<IngressConfig>,
    /// Proxy listeners for backends that support explicit inbounds.
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    /// Shared concurrent stream limit across all authenticated protocol inbounds on this node; defaults to 1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inbound_flows: Option<std::num::NonZeroUsize>,
    /// Server TLS certificates referenced by ingress and standalone inbounds via `certRef`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub certs: BTreeMap<String, CertificateConfig>,
    /// ACME issuance defaults, accounts, and DNS providers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme: Option<AcmeConfig>,
    /// HTTP control API configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<ControllerConfig>,
    /// Daemon capture backend (`listeners`, `netfilter`, or `linux`; platform default when omitted). Read only at daemon startup.
    #[serde(skip)]
    pub backend: Option<String>,
    /// Linux eBPF capture scope, parsed by the daemon according to Linux capture settings. Read only at daemon startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netfilter_enabled: Option<bool>,
    /// LAN interfaces for standalone Linux source-MAC collection; built-in eBPF capture can also supply this directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_mac_interfaces: Vec<String>,
    /// Per-OS configuration overrides; entries for other platforms are preserved verbatim and skipped during validation.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub platforms: std::collections::BTreeMap<String, serde_json::Value>,
    /// Low-level transport and runtime tuning parameters.
    #[serde(default, skip_serializing_if = "is_default_tweak")]
    pub tweak: Tweak,
}

fn is_default_tweak(value: &Tweak) -> bool {
    *value == Tweak::default()
}

impl Serialize for ProxyConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Normalized<'a>(#[serde(with = "ProxyConfig")] &'a ProxyConfig);
        let value = serde_json::to_value(Normalized(self)).map_err(serde::ser::Error::custom)?;
        document::encode(value)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ProxyConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let document = <config_model::v1::Config as Deserialize>::deserialize(deserializer)?;
        let mut config =
            ProxyConfig::decode_document(document).map_err(serde::de::Error::custom)?;
        config.normalize_group_selection();
        Ok(config)
    }
}

impl ProxyConfig {
    pub(super) fn decode_document(
        document: config_model::v1::Config,
    ) -> Result<Self, serde_json::Error> {
        let mut config = ProxyConfig::deserialize(document::decode(document))?;
        config.refresh_backend(std::env::consts::OS);
        Ok(config)
    }

    pub fn refresh_backend(&mut self, platform: &str) {
        self.backend = match platform {
            "linux" => self.capture.as_ref().map(|_| {
                if self.capture_enabled.unwrap_or(true) {
                    "linux"
                } else {
                    "listeners"
                }
                .into()
            }),
            "windows" => self
                .netfilter_enabled
                .map(|enabled| if enabled { "netfilter" } else { "listeners" }.into()),
            _ => None,
        };
    }

    fn normalize_group_selection(&mut self) {
        let config = self;
        if config.proxy_groups.is_empty()
            || !config.providers.is_empty()
            || config
                .platforms
                .values()
                .any(|layer| layer.get("proxies").is_some() || layer.get("provider").is_some())
        {
            // The saved selection may refer to a node that only exists after
            // merging a platform. Resolve it against the effective document.
            return;
        }
        // Selections referencing resource IDs are resolved during provider composition; normalizing early would mis-select the first member.
        let ids: HashSet<_> = config
            .proxies
            .iter()
            .filter_map(|node| node.id.as_deref())
            .map(str::to_lowercase)
            .collect();
        let needs_resolution =
            |name: &String| name.contains('/') || ids.contains(&name.to_lowercase());
        for group in &mut config.proxy_groups {
            if group.selected.as_ref().is_some_and(needs_resolution)
                || matches!(&group.source, crate::GroupSource::Manual { members } if members.iter().any(needs_resolution))
            {
                continue;
            }
            group.normalize_selection(&config.proxies);
        }
    }
}

fn rule_set_expressions(set: &RuleSet) -> Result<Vec<Expression>, String> {
    if set.rules.is_empty() {
        return Err(format!("Rule set '{}' cannot be empty", set.name));
    }
    if set.rules.len() >= 128 {
        if let Some(domains) = rule::DomainSet::from_lines(&set.rules)
            .map_err(|error| format!("Rule set '{}': {error}", set.name))?
        {
            return Ok(vec![Expression::DomainSet(Arc::new(domains))]);
        }
    }
    set.rules
        .iter()
        .map(|line| {
            Expression::parse_condition(line)
                .and_then(|expression| {
                    if expression.reads_tags() {
                        return Err(rule::ParseError(
                            "Rule set conditions cannot read classification tags".into(),
                        ));
                    }
                    expression.validate_inline_scripts()?;
                    Ok(expression)
                })
                .map_err(|error| {
                    format!(
                        "Rule set '{}' condition '{}': {error}",
                        set.name,
                        line.trim()
                    )
                })
        })
        .collect()
}

fn script_expression(script: &ScriptDefinition) -> Result<Expression, String> {
    if script.code.trim().is_empty() {
        return Err(format!("Script '{}' cannot be empty", script.name));
    }
    let geosite: Vec<String> = script
        .geosite
        .iter()
        .map(|code| code.trim().to_ascii_uppercase())
        .collect();
    if geosite.iter().any(String::is_empty) {
        return Err(format!(
            "Script '{}' geosite category cannot be empty",
            script.name
        ));
    }
    script::check(&script::Source {
        code: script.code.clone(),
        geoip: script.geoip,
        geosite: geosite.clone(),
    })
    .map_err(|error| format!("Script '{}': {error}", script.name))?;
    Ok(Expression::Script {
        value: rule::ScriptSet {
            name: script.name.clone(),
            code: script.code.clone(),
            geoip: script.geoip,
            geosite,
        },
    })
}

impl ProxyConfig {
    /// Enumerate runtime certificates by source. Each named certificate appears once, independent of how many listeners reference it.
    pub fn server_certificates(&self) -> impl Iterator<Item = (String, &CertificateConfig)> {
        self.certs
            .iter()
            .map(|(name, source)| (format!("certs:{name}"), source))
            .chain(
                self.inbounds
                    .iter()
                    .filter_map(|entry| {
                        Some((format!("inbound:{}", entry.name), entry.tls.as_ref()?))
                    })
                    .chain(
                        self.ingress
                            .iter()
                            .map(|entry| (format!("ingress:{}", entry.name), &entry.tls)),
                    )
                    .filter(|(_, tls)| tls.cert_ref.is_none())
                    .map(|(name, tls)| (name, &tls.cert)),
            )
    }

    fn validate_cert_refs(&self) -> Result<(), String> {
        for (name, tls) in self
            .inbounds
            .iter()
            .filter_map(|i| Some((&i.name, i.tls.as_ref()?)))
            .chain(self.ingress.iter().map(|i| (&i.name, &i.tls)))
        {
            if let Some(cert_ref) = &tls.cert_ref {
                if tls.cert.file.is_some() || tls.cert.acme.is_some() {
                    return Err(format!(
                        "'{name}': certRef, file, and acme are mutually exclusive"
                    ));
                }
                if !self.certs.contains_key(cert_ref) {
                    return Err(format!(
                        "'{name}' references unknown certificate '{cert_ref}'"
                    ));
                }
            }
        }
        for name in self.certs.keys() {
            if let Some(error) = label_error(name, "Certificate name") {
                return Err(error);
            }
        }
        Ok(())
    }

    /// Rules eligible for matching; comments and disabled rules are retained only in the raw config.
    pub fn rule_source_bytes(&self) -> usize {
        fn rules_bytes(rules: &Vec<String>) -> usize {
            rules.capacity() * size_of::<String>()
                + rules.iter().map(String::capacity).sum::<usize>()
        }
        fn sets_bytes(sets: &Vec<RuleSet>) -> usize {
            sets.capacity() * size_of::<RuleSet>()
                + sets
                    .iter()
                    .map(|set| set.name.capacity() + rules_bytes(&set.rules))
                    .sum::<usize>()
        }
        self.rules.capacity() * size_of::<RuleEntry>()
            + self
                .rules
                .iter()
                .map(|rule| match rule {
                    RuleEntry::Text(text) => text.capacity(),
                    RuleEntry::Object(rule) => {
                        serde_json::to_vec(rule).map_or(0, |value| value.len())
                    }
                })
                .sum::<usize>()
            + sets_bytes(&self.rule_sets)
            + self
                .provider_resources
                .values()
                .map(|resources| sets_bytes(&resources.rule_sets))
                .sum::<usize>()
    }

    pub fn active_rules(&self) -> impl Iterator<Item = &RuleEntry> {
        self.rules.iter().filter(|rule| rule.enabled())
    }

    /// Warn only on explicit destination-CIDR rules proven to be completely bypassed; does not invalidate config.
    pub fn bypass_warnings(&self) -> Vec<String> {
        let excluded = ipnet::IpNet::aggregate(&self.bypass_cidr);
        self.rules
            .iter()
            .filter_map(RuleEntry::text)
            .map(|text| text.trim())
            .filter(|text| {
                !text.is_empty() && (!text.starts_with('#') || text.starts_with("# disabled:"))
            })
            .enumerate()
            .filter_map(|(index, rule)| {
                let mut fields = rule.split(',').map(str::trim);
                let kind = fields.next()?.to_ascii_uppercase();
                if !matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6" | "DST.IP") {
                    return None;
                }
                let net: ipnet::IpNet = fields.next()?.parse().ok()?;
                excluded
                    .iter()
                    .any(|other| other.contains(&net.trunc()))
                    .then(|| {
                        format!(
                            "Rule #{} target CIDR is fully bypassed and will not take effect under transparent capture",
                            index + 1
                        )
                    })
            })
            .collect()
    }
    /// Validate the entire configuration, including whether each proxy can be built. Performs no network I/O.
    pub fn validate(&self) -> Result<(), String> {
        Engine::new(self).map(|_| ())
    }

    /// macOS Packet Tunnel must not rely on system DNS to avoid the tunnel DNS recursively querying itself.
    pub fn validate_packet_tunnel(&self) -> Result<(), String> {
        Engine::new(self)?.validate_packet_tunnel()
    }

    /// Outbound names for proxies followed by endpoints; indices match [`Route::Proxy`].
    pub fn outbound_names(&self) -> impl Iterator<Item = &str> {
        self.proxies
            .iter()
            .map(|proxy| proxy.name.as_str())
            .chain(self.endpoints.iter().map(|endpoint| endpoint.name.as_str()))
    }

    /// Validate proxies, endpoints, and their names, returning the set of lowercased names.
    fn validate_nodes(&self) -> Result<HashSet<String>, String> {
        let mut ids = HashSet::new();
        for proxy in &self.proxies {
            proxies::validate_proxy(proxy)?;
            if let Some(id) = &proxy.id
                && (id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    || !ids.insert(id))
            {
                return Err("Proxy ID is invalid or duplicated".into());
            }
        }
        for endpoint in &self.endpoints {
            endpoint.validate()?;
        }
        let mut names = HashSet::new();
        for name in self.outbound_names() {
            if !names.insert(name.to_lowercase()) {
                return Err(format!("Duplicate outbound name: {name}"));
            }
        }
        Ok(names)
    }

    /// Build outbounds for all proxies and endpoints in [`Self::outbound_names`] order, without bypass marks.
    pub fn outbounds(&self) -> Result<Vec<Arc<dyn Outbound>>, String> {
        self.validate_nodes()?;
        if self.bypass_dscp > 63 {
            return Err("Bypass DSCP must be between 0 and 63".into());
        }
        let exit = self.egress_exit()?;
        build_outbounds(
            &self.proxies,
            &self.endpoints,
            &self.tweak,
            self.dns.as_ref(),
            self.target_family(),
        )?
        .into_iter()
        .enumerate()
        .map(|(index, outbound)| {
            let direct_interface = index >= self.proxies.len()
                && self.endpoints[index - self.proxies.len()]
                    .interface()
                    .is_some();
            let marked = if direct_interface {
                outbound::Marked::with_exit(
                    outbound,
                    outbound::Exit {
                        target_family: (self.target_family() != TargetFamily::Dual)
                            .then_some(self.target_family()),
                        ..exit
                    },
                )
            } else {
                outbound::Marked::with_physical_exit(outbound, exit)
            };
            marked
                .map(|outbound| Arc::new(outbound) as Arc<dyn Outbound>)
                .map_err(|error| error.to_string())
        })
        .collect()
    }

    pub fn target_family(&self) -> TargetFamily {
        match self
            .egress
            .as_ref()
            .and_then(|egress| egress.target_family.as_ref())
        {
            Some(config_model::v1::TargetFamily::Ipv4) => TargetFamily::Ipv4,
            Some(config_model::v1::TargetFamily::Ipv6) => TargetFamily::Ipv6,
            _ => TargetFamily::Dual,
        }
    }

    pub fn egress_exit(&self) -> Result<outbound::Exit, String> {
        let mut exit = outbound::Exit {
            dscp: (self.bypass_dscp != 0).then_some(self.bypass_dscp),
            ..outbound::Exit::default()
        };
        if let Some(egress) = &self.egress {
            exit.interface_index = egress
                .interface
                .as_deref()
                .map(|name| {
                    outbound::interface_index(name)
                        .ok_or_else(|| format!("Egress interface does not exist: {name}"))
                })
                .transpose()?;
            exit.source_ipv4 = egress.source_ipv4;
            exit.source_ipv6 = egress.source_ipv6;
            #[cfg(target_os = "linux")]
            {
                exit.mark = egress.mark.map(|mark| mark.get());
            }
        }
        Ok(exit)
    }

    /// Build a standalone test outbound for a proxy or endpoint, preserving its upstream chain and interface binding while bypassing routing rules.
    pub fn proxy_outbound(&self, name: &str) -> Result<Arc<dyn Outbound>, String> {
        let effective = self.effective()?;
        let config = effective.as_ref();
        let index = config
            .outbound_names()
            .position(|candidate| candidate == name)
            .ok_or_else(|| format!("Unknown outbound: {name}"))?;
        Ok(config.outbounds()?.swap_remove(index))
    }

    /// Egress exit for upstream DNS connections, reusing the first configured bypass interface and bypass mark.
    pub fn dns_exit(&self) -> Result<outbound::Exit, String> {
        let effective = self.effective()?;
        let config = effective.as_ref();
        Ok(outbound::Exit {
            interface_index: config
                .inbounds
                .iter()
                .find_map(|inbound| inbound.bypass_interface.as_deref())
                .map(|name| {
                    outbound::interface_index(name)
                        .ok_or_else(|| format!("DNS egress interface does not exist: {name}"))
                })
                .transpose()?,
            #[cfg(target_os = "linux")]
            mark: config
                .inbounds
                .iter()
                .find_map(|inbound| inbound.bypass_mark),
            target_family: (config.target_family() != TargetFamily::Dual)
                .then_some(config.target_family()),
            ..outbound::Exit::default()
        }
        .with_defaults(config.egress_exit()?))
    }

    pub fn policy(&self) -> Result<Policy, String> {
        let mut user_limits = std::collections::HashMap::new();
        let mut inbound_names = HashSet::new();
        let mut listeners = HashSet::new();
        let mut interfaces = HashSet::new();
        if let Some(global_acme) = &self.acme {
            if !ACME_SUPPORTED {
                return Err(
                    "ACME automatic certificates are not enabled in this build; cannot use acme configuration"
                        .into(),
                );
            }
            acme::validate_global_acme(global_acme)?;
        }
        let mut acme_http01: Vec<(String, EffectiveHttp01)> = Vec::new();
        self.validate_cert_refs()?;
        for (id, source) in self.server_certificates() {
            source.validate(&id)?;
            if let Some(order) = &source.acme {
                if !ACME_SUPPORTED {
                    return Err(format!(
                        "ACME automatic certificates are not enabled in this build; cannot issue '{id}'"
                    ));
                }
                let resolved = resolve_inbound_acme(&id, order, self.acme.as_ref())?;
                if let EffectiveChallenge::Http01(http) = resolved.challenge {
                    acme_http01.push((id, http));
                }
            }
        }
        let mut tcp_listeners: Vec<(&str, &[std::net::SocketAddr])> = Vec::new();
        let referenced_inbounds: HashSet<String> = self
            .ingress
            .iter()
            .flat_map(|entry| entry.routes.iter())
            .filter_map(|route| route.inbound.as_deref())
            .map(str::to_lowercase)
            .collect();
        for inbound in &self.inbounds {
            let referenced_by_ingress = referenced_inbounds.contains(&inbound.name.to_lowercase());
            let ingress_only = referenced_by_ingress && inbound.listen.is_empty();
            if referenced_by_ingress && inbound.tls.is_some() {
                return Err(format!(
                    "Inbound '{}' referenced by ingress cannot configure TLS directly",
                    inbound.name
                ));
            }
            if inbound.kind != InboundKind::Socks5
                && (inbound.udp.is_some()
                    || inbound.users.iter().any(|user| user.username.is_some()))
            {
                return Err(format!(
                    "Inbound '{}': username and udp toggle are only supported on SOCKS5 inbounds",
                    inbound.name
                ));
            }
            if !matches!(
                inbound.kind,
                InboundKind::Mixed | InboundKind::Socks5 | InboundKind::Http
            ) && inbound.optimistic_connect.is_some()
            {
                return Err(format!(
                    "Inbound '{}': optimisticConnect is only supported on mixed, socks5, and http inbounds",
                    inbound.name
                ));
            }
            for (index, user) in inbound.users.iter().enumerate() {
                let id = user.id.clone().unwrap_or_else(|| {
                    if user.uuid.is_empty() {
                        format!("{}/{}", inbound.name, index)
                    } else {
                        user.uuid.clone()
                    }
                });
                let limit = user
                    .rate_limit
                    .as_ref()
                    .map(config_model::NodeRateLimit::resolve)
                    .transpose()
                    .map_err(|error| format!("User '{id}': {error}"))?
                    .unwrap_or_default();
                if user_limits
                    .insert(id.clone(), limit)
                    .is_some_and(|previous| previous != limit)
                {
                    return Err(format!(
                        "User '{id}' has conflicting rateLimit settings across inbounds"
                    ));
                }
            }
            if !inbound.protocols.is_empty() && inbound.kind != InboundKind::Adaptive {
                return Err(format!(
                    "Inbound '{}' does not support protocols configuration",
                    inbound.name
                ));
            }
            if inbound.kind == InboundKind::Adaptive {
                let mut seen = HashSet::new();
                if inbound.protocols.iter().any(|p| !seen.insert(*p)) {
                    return Err(format!(
                        "Inbound '{}' protocols contains duplicate entries",
                        inbound.name
                    ));
                }
                let zero_rtt_supported = inbound
                    .effective_adaptive_protocols()
                    .iter()
                    .any(|p| matches!(p, AdaptiveProtocol::Tuic));
                if !zero_rtt_supported && inbound.tls.as_ref().is_some_and(|t| t.zero_rtt) {
                    return Err(format!(
                        "Adaptive inbound '{}' has invalid protocol parameters",
                        inbound.name
                    ));
                }
            }
            if !matches!(inbound.kind, InboundKind::CageWire)
                && (inbound.preauth_timeout_secs.is_some()
                    || inbound.allow_udp.is_some()
                    || inbound.ktls.is_some())
            {
                return Err(format!(
                    "Inbound '{}' does not support Cage Wire parameters",
                    inbound.name
                ));
            }
            if !matches!(inbound.kind, InboundKind::CageWire | InboundKind::CageCable)
                && inbound.users.iter().any(|user| user.previous_psk.is_some())
            {
                return Err(format!(
                    "Inbound '{}' does not support previousPsk rotation credentials",
                    inbound.name
                ));
            }
            if inbound.kind != InboundKind::CageWire
                && (inbound.open_timeout_secs.is_some()
                    || inbound.reuse.is_some()
                    || inbound.tcp.is_some()
                    || inbound.limits.is_some())
            {
                return Err("Cage Wire parameters are only valid for cage-wire inbounds".into());
            }
            if let Some(ktls) = inbound.ktls {
                ktls.validate()
                    .map_err(|error| format!("Inbound '{}': {error}", inbound.name))?;
            }
            if let Some(error) = label_error(&inbound.name, "Inbound name") {
                return Err(error);
            }
            if !inbound_names.insert(inbound.name.to_lowercase()) {
                return Err(format!("Duplicate inbound name: {}", inbound.name));
            }
            if inbound.kind == InboundKind::AnyTls
                && ((!ingress_only && inbound.tls.is_none()) || inbound.network != Network::Tcp)
            {
                return Err(format!(
                    "AnyTLS inbound '{}' requires a certificate and TCP transport",
                    inbound.name
                ));
            }
            if inbound.kind == InboundKind::Hysteria2 {
                if inbound
                    .tls
                    .as_ref()
                    .is_some_and(|t| t.zero_rtt || (!t.alpn.is_empty() && t.alpn != ["h3"]))
                    || !matches!(
                        inbound.effective_congestion_controller(),
                        CongestionController::Cubic | CongestionController::BbrQuiche
                    )
                {
                    return Err(format!(
                        "Hysteria2 inbound '{}' has invalid protocol parameters",
                        inbound.name
                    ));
                }
                if inbound.obfs_password.as_ref().is_some_and(|p| p.len() < 4) {
                    return Err("Obfuscation password is too short".into());
                }
                for user in &inbound.users {
                    if user
                        .password
                        .as_ref()
                        .is_some_and(|p| http_header_invalid(p))
                    {
                        return Err("Password contains unsupported characters".into());
                    }
                }
                if let Some(page) = &inbound.masquerade {
                    hysteria2::server::Masquerade {
                        status: page.status,
                        content_type: page.content_type.clone(),
                        body: page.body.clone(),
                    }
                    .validate()
                    .map_err(|e| e.to_string())?;
                }
            } else if inbound.obfs_password.is_some() || inbound.masquerade.is_some() {
                return Err(format!(
                    "Inbound '{}' does not support obfuscation or masquerade",
                    inbound.name
                ));
            }
            match inbound.kind {
                InboundKind::Adaptive
                | InboundKind::Http
                | InboundKind::Hysteria2
                | InboundKind::Socks5
                | InboundKind::Tuic
                | InboundKind::CageCable
                | InboundKind::CageWire
                | InboundKind::Vless
                | InboundKind::Trojan
                | InboundKind::AnyTls => {
                    if inbound.users.is_empty() && inbound.kind != InboundKind::Socks5 {
                        return Err(format!(
                            "Inbound '{}' requires at least one authenticated user",
                            inbound.name
                        ));
                    }
                    let mut user_ids = HashSet::new();
                    for user in &inbound.users {
                        if let Some(id) = &user.id {
                            if id.trim().is_empty() || !user_ids.insert(id) {
                                return Err(format!(
                                    "Inbound '{}' has an empty or duplicate user ID",
                                    inbound.name
                                ));
                            }
                        }
                    }
                    let mut users = HashSet::new();
                    let mut passwords = HashSet::new();
                    let mut usernames = HashSet::new();
                    let adaptive_protocols = (inbound.kind == InboundKind::Adaptive)
                        .then(|| inbound.effective_adaptive_protocols());
                    let adaptive_uuid = adaptive_protocols.as_ref().is_some_and(|list| {
                        list.iter().any(|p| {
                            matches!(
                                p,
                                AdaptiveProtocol::Vless
                                    | AdaptiveProtocol::Tuic
                                    | AdaptiveProtocol::Http
                            )
                        })
                    });
                    let adaptive_password = adaptive_protocols.as_ref().is_some_and(|list| {
                        list.iter().any(|p| {
                            matches!(
                                p,
                                AdaptiveProtocol::Trojan
                                    | AdaptiveProtocol::Tuic
                                    | AdaptiveProtocol::Hysteria2
                                    | AdaptiveProtocol::Http
                            )
                        })
                    });
                    let adaptive_header_pw = adaptive_protocols
                        .as_ref()
                        .is_some_and(|list| list.contains(&AdaptiveProtocol::Hysteria2));
                    let adaptive_unique_pw = adaptive_protocols.as_ref().is_some_and(|list| {
                        list.iter().any(|p| {
                            matches!(p, AdaptiveProtocol::Trojan | AdaptiveProtocol::Hysteria2)
                        })
                    });
                    for user in &inbound.users {
                        if inbound.kind == InboundKind::Socks5 {
                            let username = user.username.as_deref().unwrap_or_default();
                            let password = user.password.as_deref().unwrap_or_default();
                            config_model::validate_socks5_credentials(username, password)
                                .map_err(|error| format!("Inbound '{}': {error}", inbound.name))?;
                            if !user.uuid.is_empty() || !usernames.insert(username) {
                                return Err(format!(
                                    "Inbound '{}' has invalid SOCKS5 user or duplicate username",
                                    inbound.name
                                ));
                            }
                            continue;
                        }
                        if matches!(
                            inbound.kind,
                            InboundKind::Trojan | InboundKind::Hysteria2 | InboundKind::AnyTls
                        ) {
                            let password = user
                                .password
                                .as_deref()
                                .filter(|password| !password.is_empty())
                                .ok_or_else(|| {
                                    format!("Inbound '{}' requires a user password", inbound.name)
                                })?;
                            if !user.uuid.is_empty() || !passwords.insert(password) {
                                return Err(format!(
                                    "Inbound '{}' has an invalid or duplicate authenticated user",
                                    inbound.name
                                ));
                            }
                            continue;
                        }
                        if inbound.kind == InboundKind::Adaptive {
                            if adaptive_uuid || !user.uuid.is_empty() {
                                let uuid = outbound::parse_uuid(&user.uuid).map_err(|_| {
                                    format!("Inbound '{}' has an invalid user UUID", inbound.name)
                                })?;
                                if !users.insert(uuid) {
                                    return Err(format!(
                                        "Inbound '{}' has a duplicate user UUID",
                                        inbound.name
                                    ));
                                }
                            }
                            if adaptive_password {
                                let password = user
                                    .password
                                    .as_deref()
                                    .filter(|password| !password.is_empty())
                                    .ok_or_else(|| {
                                        format!(
                                            "Inbound '{}' requires a user password",
                                            inbound.name
                                        )
                                    })?;
                                if adaptive_header_pw && http_header_invalid(password) {
                                    return Err("Password contains unsupported characters".into());
                                }
                                if adaptive_unique_pw && !passwords.insert(password) {
                                    return Err(format!(
                                        "Inbound '{}' has an invalid or duplicate authenticated user",
                                        inbound.name
                                    ));
                                }
                            }
                            continue;
                        }
                        let uuid = outbound::parse_uuid(&user.uuid).map_err(|_| {
                            format!("Inbound '{}' has an invalid user UUID", inbound.name)
                        })?;
                        if !users.insert(uuid) {
                            return Err(format!(
                                "Inbound '{}' has a duplicate user UUID",
                                inbound.name
                            ));
                        }
                        if matches!(
                            inbound.kind,
                            InboundKind::Tuic | InboundKind::CageCable | InboundKind::Http
                        ) && user
                            .password
                            .as_ref()
                            .is_none_or(|password| password.is_empty())
                        {
                            return Err(format!(
                                "Inbound '{}' requires a user password",
                                inbound.name
                            ));
                        }
                    }
                    if let Some(tls) = &inbound.tls {
                        if let Some(ech) = tls.active_ech() {
                            if inbound.kind == InboundKind::CageCable && !inbound.access.direct {
                                return Err(format!(
                                    "Inbound '{}': ECH is only supported on Cage Cable inbounds with Direct access enabled",
                                    inbound.name
                                ));
                            }
                            if inbound.kind == InboundKind::Vless
                                && inbound
                                    .users
                                    .iter()
                                    .any(|user| user.flow.as_deref() == Some(vless::VISION))
                            {
                                return Err(format!(
                                    "Inbound '{}': VLESS Vision does not support ECH",
                                    inbound.name
                                ));
                            }
                            if tls.zero_rtt {
                                return Err(format!(
                                    "Inbound '{}': QUIC 0-RTT is not supported when ECH is enabled",
                                    inbound.name
                                ));
                            }
                            if !cfg!(feature = "ech") {
                                return Err(format!(
                                    "Inbound '{}': {}",
                                    inbound.name,
                                    crate::feature_disabled("ech")
                                ));
                            }
                            if ech.public_certificate.trim().is_empty()
                                || ech.public_private_key.trim().is_empty()
                                || !ech.keys.iter().any(|key| key.retry)
                                || ech.keys.iter().any(|key| {
                                    key.config.trim().is_empty()
                                        || key.private_key.trim().is_empty()
                                })
                            {
                                return Err(format!(
                                    "Inbound '{}' has invalid ECH configuration",
                                    inbound.name
                                ));
                            }
                        }
                        if tls.alpn.iter().any(|alpn| alpn.trim().is_empty()) {
                            return Err(format!(
                                "Inbound '{}' has invalid TLS parameters",
                                inbound.name
                            ));
                        }
                    }
                    for user in &inbound.users {
                        match user.flow.as_deref() {
                            None | Some("") => {}
                            Some(vless::VISION) if inbound.kind == InboundKind::Vless => {
                                if (!ingress_only && inbound.tls.is_none())
                                    || inbound.network != Network::Tcp
                                {
                                    return Err(format!(
                                        "VLESS inbound '{}' Vision requires TLS and TCP transport",
                                        inbound.name
                                    ));
                                }
                            }
                            Some(_) => {
                                return Err(format!(
                                    "Inbound '{}' has an invalid user flow",
                                    inbound.name
                                ));
                            }
                        }
                    }
                    if inbound.kind == InboundKind::CageWire {
                        if inbound.fallback.is_some()
                            || inbound.tls.as_ref().is_some_and(|tls| {
                                tls.zero_rtt
                                    || !tls.alpn_by_sni.is_empty()
                                    || (!tls.alpn.is_empty() && tls.alpn != ["http/1.1"])
                            })
                        {
                            return Err(
                                "Invalid TLS, fallback, or legacy protocol settings for Cage Wire inbound"
                                    .into(),
                            );
                        }
                        if inbound.network != Network::Tcp || !ingress_only && inbound.tls.is_none()
                        {
                            return Err(format!(
                                "Cage Wire inbound '{}' requires TCP and TLS 1.3",
                                inbound.name
                            ));
                        }
                        inbound
                            .cage_wire_server_config()?
                            .validate()
                            .map_err(|error| format!("Inbound '{}': {error}", inbound.name))?;
                        for user in &inbound.users {
                            let psk =
                                cage_wire::parse_psk(user.password.as_deref().unwrap_or_default())
                                    .map_err(|error| {
                                        format!("Inbound '{}': {error}", inbound.name)
                                    })?;
                            if let Some(previous) = &user.previous_psk {
                                let previous = cage_wire::parse_psk(previous).map_err(|error| {
                                    format!("Inbound '{}': {error}", inbound.name)
                                })?;
                                if previous == psk {
                                    return Err(format!(
                                        "Inbound '{}' has a duplicate rotation PSK for a user",
                                        inbound.name
                                    ));
                                }
                            }
                        }
                    } else if inbound.kind == InboundKind::CageCable {
                        if inbound.tls.as_ref().is_some_and(|tls| tls.zero_rtt) {
                            return Err(format!(
                                "Cage Cable inbound '{}' does not support TLS 0-RTT",
                                inbound.name
                            ));
                        }
                        let acme_default_service_id = inbound.tls.as_ref().and_then(|tls| {
                            let source = match &tls.cert_ref {
                                Some(reference) => self.certs.get(reference)?,
                                None => &tls.cert,
                            };
                            let mut hosts = source
                                .acme
                                .as_ref()?
                                .hosts
                                .iter()
                                .map(|host| host.trim())
                                .filter(|host| !host.is_empty() && !host.starts_with("*."));
                            let first = hosts.next()?;
                            hosts.next().is_none().then_some(first)
                        });
                        let effective_service_id = inbound
                            .service_id
                            .as_deref()
                            .or(acme_default_service_id)
                            .ok_or_else(|| {
                                format!(
                                    "Inbound '{}' is missing Cage Cable serviceId (must match client serviceId / domain)",
                                    inbound.name
                                )
                            })?;
                        cage_cable::validate_service_id(effective_service_id)?;
                        if inbound
                            .path
                            .as_deref()
                            .is_some_and(|p| !ingress::valid_origin_form_path(p))
                        {
                            return Err(format!(
                                "Inbound '{}' has an invalid Cage Cable path",
                                inbound.name
                            ));
                        }
                        for user in &inbound.users {
                            let psk =
                                cage_cable::parse_psk(user.password.as_deref().unwrap_or_default())
                                    .map_err(|error| {
                                        format!("Inbound '{}': {error}", inbound.name)
                                    })?;
                            if let Some(previous) = &user.previous_psk {
                                let previous = cage_cable::parse_psk(previous).map_err(|error| {
                                    format!("Inbound '{}': {error}", inbound.name)
                                })?;
                                if previous == psk {
                                    return Err(format!(
                                        "Inbound '{}' has a duplicate rotation PSK for a user",
                                        inbound.name
                                    ));
                                }
                            }
                        }
                        if inbound.network != Network::Tcp {
                            return Err(format!(
                                "Cage Cable inbound '{}' requires TCP listener configuration",
                                inbound.name
                            ));
                        }
                        if !ingress_only
                            && inbound.tls.is_none()
                            && (inbound.access.direct || !inbound.access.cdn)
                        {
                            return Err(format!(
                                "Cage Cable inbound '{}' plaintext origin requires CDN-only access with inner encryption enforced",
                                inbound.name
                            ));
                        }
                    } else if inbound.kind == InboundKind::Socks5 {
                        if inbound.network != Network::Tcp
                            || inbound.congestion_controller.is_some()
                            || inbound
                                .tls
                                .as_ref()
                                .is_some_and(|tls| tls.zero_rtt || !tls.alpn.is_empty())
                        {
                            return Err(format!(
                                "SOCKS5 inbound '{}' requires TCP and does not support ALPN or 0-RTT",
                                inbound.name
                            ));
                        }
                    } else if matches!(
                        inbound.kind,
                        InboundKind::Tuic
                            | InboundKind::Hysteria2
                            | InboundKind::Adaptive
                            | InboundKind::Http
                    ) {
                        if (!ingress_only && inbound.tls.is_none())
                            || inbound.network != Network::Tcp
                        {
                            return Err(format!(
                                "Inbound '{}' requires TLS and cannot use WebSocket or gRPC",
                                inbound.name
                            ));
                        }
                        if inbound.kind == InboundKind::Http
                            && inbound.tls.as_ref().is_some_and(|tls| tls.zero_rtt)
                        {
                            return Err(format!(
                                "Inbound '{}' does not support 0-RTT",
                                inbound.name
                            ));
                        }
                    } else {
                        if !ingress_only
                            && inbound.kind == InboundKind::Trojan
                            && inbound.tls.is_none()
                        {
                            return Err(format!(
                                "Trojan inbound '{}' requires a certificate and private key",
                                inbound.name
                            ));
                        }
                        if (inbound.kind == InboundKind::Vless
                            && inbound.users.iter().any(|user| user.password.is_some()))
                            || inbound.effective_congestion_controller()
                                != CongestionController::default()
                            || inbound.tls.as_ref().is_some_and(|tls| tls.zero_rtt)
                        {
                            return Err(format!(
                                "Inbound '{}' has invalid protocol parameters",
                                inbound.name
                            ));
                        }
                        if inbound.network == Network::Ws
                            && (!inbound.ws_path.starts_with('/')
                                || inbound
                                    .ws_path
                                    .chars()
                                    .any(|c| c.is_control() || c.is_whitespace())
                                || inbound.ws_path.contains('#'))
                        {
                            return Err(format!(
                                "Inbound '{}' has an invalid WebSocket path",
                                inbound.name
                            ));
                        }
                    }
                    if inbound.network != Network::Grpc && inbound.grpc_service_name.is_some() {
                        return Err(format!(
                            "Inbound '{}' cannot configure a gRPC service name",
                            inbound.name
                        ));
                    }
                    if inbound.network == Network::Grpc
                        && inbound
                            .tls
                            .as_ref()
                            .is_some_and(|tls| !tls.alpn.is_empty() && tls.alpn != ["h2"])
                    {
                        return Err(format!(
                            "Inbound '{}' gRPC transport requires h2 ALPN",
                            inbound.name
                        ));
                    }
                    match (&inbound.fallback, inbound.kind) {
                        (None, _) => {}
                        (Some(fallback), InboundKind::CageCable)
                        | (Some(fallback), InboundKind::Http)
                        | (Some(fallback), InboundKind::Adaptive) => {
                            let valid_host_port =
                                fallback.rsplit_once(':').is_some_and(|(host, port)| {
                                    !host.is_empty()
                                        && port.parse::<u16>().is_ok_and(|port| port != 0)
                                });
                            let valid_url = fallback
                                .strip_prefix("https://")
                                .or_else(|| fallback.strip_prefix("http://"))
                                .is_some_and(|rest| {
                                    let auth = rest.strip_suffix('/').unwrap_or(rest);
                                    if auth.is_empty()
                                        || auth.contains(['/', '?', '#', '@'])
                                        || auth.chars().any(char::is_whitespace)
                                    {
                                        return false;
                                    }
                                    if let Some(bracketed) = auth.strip_prefix('[') {
                                        bracketed.split_once(']').is_some_and(|(host, suffix)| {
                                            !host.is_empty()
                                                && (suffix.is_empty()
                                                    || suffix.strip_prefix(':').is_some_and(|p| {
                                                        p.parse::<u16>().is_ok_and(|p| p != 0)
                                                    }))
                                        })
                                    } else if let Some((host, port)) = auth.rsplit_once(':') {
                                        !host.is_empty()
                                            && port.parse::<u16>().is_ok_and(|p| p != 0)
                                    } else {
                                        true
                                    }
                                });
                            if !valid_host_port && !valid_url {
                                return Err(format!(
                                    "Inbound '{}' has an invalid fallback address",
                                    inbound.name
                                ));
                            }
                        }
                        (Some(_), _) => {
                            return Err(format!(
                                "Inbound '{}' cannot configure a fallback address",
                                inbound.name
                            ));
                        }
                    }
                    if matches!(inbound.kind, InboundKind::Vless | InboundKind::Trojan) {
                        network_transport(
                            inbound.network,
                            &inbound.ws_path,
                            None,
                            inbound.grpc_service_name.as_deref(),
                        )
                        .validate()
                        .map_err(|error| format!("Inbound '{}': {error}", inbound.name))?;
                    }
                    if inbound.network != Network::Ws && inbound.ws_path != default_ws_path() {
                        return Err(format!(
                            "Inbound '{}' cannot configure a WebSocket path",
                            inbound.name
                        ));
                    }
                }
                _ => {
                    if !inbound.users.is_empty()
                        || inbound.tls.is_some()
                        || inbound.fallback.is_some()
                        || inbound.network != Network::default()
                        || inbound.ws_path != default_ws_path()
                        || inbound.grpc_service_name.is_some()
                        || inbound.effective_congestion_controller()
                            != CongestionController::default()
                    {
                        return Err(format!(
                            "Inbound '{}' cannot configure remote protocol parameters",
                            inbound.name
                        ));
                    }
                }
            }
            if inbound.kind == InboundKind::Tun {
                let interface = inbound
                    .interface_name
                    .as_deref()
                    .ok_or_else(|| format!("Inbound '{}' requires interfaceName", inbound.name))?;
                if interface.is_empty()
                    || interface.len() > 15
                    || interface
                        .bytes()
                        .any(|c| !c.is_ascii_alphanumeric() && c != b'-' && c != b'_')
                    || !interfaces.insert(interface.to_lowercase())
                {
                    return Err(format!(
                        "Inbound '{}' interface name is invalid or duplicated",
                        inbound.name
                    ));
                }
                if !inbound.listen.is_empty() {
                    return Err(format!(
                        "TUN inbound '{}' cannot configure listen addresses",
                        inbound.name
                    ));
                }
                match (inbound.bypass_mark, inbound.bypass_interface.as_deref()) {
                    (Some(mark), None) if mark != 0 => {}
                    (None, Some(exit))
                        if !exit.trim().is_empty() && !exit.eq_ignore_ascii_case(interface) => {}
                    _ => {
                        return Err(format!(
                            "TUN inbound '{}' requires a non-zero bypassMark or a separate bypassInterface",
                            inbound.name
                        ));
                    }
                }
                continue;
            }
            if inbound.interface_name.is_some() || inbound.bypass_interface.is_some() {
                return Err(format!(
                    "Inbound '{}' cannot configure TUN interface parameters",
                    inbound.name
                ));
            }
            if inbound.listen.is_empty() && !referenced_by_ingress {
                return Err(format!(
                    "Inbound '{}' listen address is invalid or duplicated",
                    inbound.name
                ));
            }
            for address in &inbound.listen {
                // Transparent inbounds accept both TCP and UDP; TUIC and Hysteria2 bind UDP only.
                let tcp = !matches!(inbound.kind, InboundKind::Tuic | InboundKind::Hysteria2);
                let udp = matches!(
                    inbound.kind,
                    InboundKind::Hysteria2
                        | InboundKind::Tuic
                        | InboundKind::Http
                        | InboundKind::Transparent
                        | InboundKind::Adaptive
                ) || (inbound.kind == InboundKind::CageCable && inbound.access.direct);
                if address.port() == 0
                    || tcp && !listeners.insert((*address, false))
                    || udp && !listeners.insert((*address, true))
                {
                    return Err(format!(
                        "Inbound '{}' listen address is invalid or duplicated",
                        inbound.name
                    ));
                }
            }
            if !inbound.listen.is_empty()
                && !matches!(inbound.kind, InboundKind::Tuic | InboundKind::Hysteria2)
            {
                tcp_listeners.push((inbound.name.as_str(), inbound.listen.as_slice()));
            }
            if inbound.bypass_mark == Some(0)
                || inbound.kind != InboundKind::Transparent && inbound.bypass_mark.is_some()
            {
                return Err(format!("Inbound '{}' has an invalid bypassMark", inbound.name));
            }
        }
        self.validate_ingress(&mut listeners, &mut tcp_listeners)?;
        if let Some(dns) = &self.dns {
            for listener in &dns.listen {
                let address = listener.address();
                for transport in listener.transports() {
                    let udp = *transport == flow::Transport::Udp;
                    if listeners.iter().any(|(existing, existing_udp)| {
                        *existing_udp == udp
                            && acme::addresses_overlap(
                                std::slice::from_ref(existing),
                                std::slice::from_ref(address),
                            )
                    }) {
                        return Err(format!(
                            "DNS listener {address} has a {transport:?} port conflict"
                        ));
                    }
                    listeners.insert((*address, udp));
                    if !udp {
                        tcp_listeners.push(("DNS", std::slice::from_ref(address)));
                    }
                }
            }
            for listener in dns.encrypted_listeners() {
                if !self.certs.contains_key(&listener.tls.cert_ref) {
                    return Err(format!(
                        "DNS listener {} references unknown certificate '{}'",
                        listener.address, listener.tls.cert_ref
                    ));
                }
            }
        }
        if !acme_http01.is_empty() {
            let pairs: Vec<(&str, &EffectiveHttp01)> = acme_http01
                .iter()
                .map(|(name, http)| (name.as_str(), http))
                .collect();
            acme::validate_http01_conflicts(&pairs, &tcp_listeners)?;
        }
        for inbound in &self.inbounds {
            if inbound
                .bypass_interface
                .as_ref()
                .is_some_and(|exit| interfaces.contains(&exit.to_lowercase()))
            {
                return Err(format!(
                    "Inbound '{}' egress cannot use a TUN inbound interface",
                    inbound.name
                ));
            }
        }
        let mut names = self.validate_nodes()?;
        for group in &self.proxy_groups {
            group.validate(&self.proxies)?;
            if !names.insert(group.name.to_lowercase()) {
                return Err(format!("Duplicate outbound name: {}", group.name));
            }
        }
        let mut sets = HashMap::new();
        for set in &self.rule_sets {
            if let Some(error) = label_error(&set.name, "Rule set name") {
                return Err(error);
            }
            let expressions = rule_set_expressions(set)?;
            if sets.insert(set.name.to_lowercase(), expressions).is_some() {
                return Err(format!("Duplicate rule set name: {}", set.name));
            }
        }
        let mut scripts = HashMap::new();
        for script in &self.scripts {
            if let Some(error) = label_error(&script.name, "Script name") {
                return Err(error);
            }
            if scripts
                .insert(script.name.to_lowercase(), script_expression(script)?)
                .is_some()
            {
                return Err(format!("Duplicate script name: {}", script.name));
            }
        }
        for name in sets.keys() {
            resolve_set(name, &sets, &scripts, &mut Vec::new())?;
        }
        let mut rule_ids = HashSet::new();
        for entry in &self.rules {
            if let RuleEntry::Object(rule) = entry
                && let Some(id) = rule.id.as_deref()
                && (id.trim().is_empty() || id.trim() != id || !rule_ids.insert(id))
            {
                return Err(format!("Routing rule ID '{id}' is invalid or duplicated"));
            }
        }
        let mut policy = Policy {
            rules: Vec::new(),
            classifier: Vec::new(),
            default: Decision::Direct,
        };
        let mut rule_ids = HashSet::new();
        for entry in &self.rules {
            if let RuleEntry::Object(rule) = entry {
                if let Some(id) = rule.id.as_deref() {
                    if id.trim().is_empty()
                        || id.trim() != id
                        || id == "default"
                        || !rule_ids.insert(id)
                    {
                        return Err(format!("Rule ID '{id}' is invalid or duplicated"));
                    }
                }
            }
        }
        for entry in self.active_rules() {
            let mut rule = policy::rule::v1::compile_rule(entry)
                .map_err(|error| format!("Rule '{}': {error}", entry.display()))?
                .expect("active rule");
            rule.when = resolve_expression(&rule.when, &sets, &scripts, &mut Vec::new())?;
            policy.rules.push(rule);
        }
        let mut classifier_ids = HashSet::new();
        for (index, classifier) in self.classifier.iter().enumerate() {
            if let Some(id) = classifier.id()
                && (id.trim().is_empty() || id.trim() != id || !classifier_ids.insert(id))
            {
                return Err(format!("Classifier ID '{id}' is invalid or duplicated"));
            }
            if classifier.enabled() {
                let compiled = classifier
                    .compile(index, |expression| {
                        resolve_expression(expression, &sets, &scripts, &mut Vec::new())
                    })
                    .map_err(|error| format!("Classifier '{}': {error}", classifier.label(index)))?;
                policy.classifier.push(compiled);
            }
        }
        policy.validate_tags().map_err(|error| error.to_string())?;
        for rule in &mut policy.rules {
            if let Decision::Proxy { outbound } = &rule.action
                && !names.contains(&outbound.to_lowercase())
            {
                return Err(format!("Unknown outbound: {outbound}"));
            }
            // Auto-select groups keep the group name so the engine resolves the current node at decision time.
            if let Decision::Proxy { outbound } = &rule.action
                && let Some(group) = self.proxy_groups.iter().find(|group| {
                    !group.kind.is_auto() && group.name.to_lowercase() == outbound.to_lowercase()
                })
            {
                rule.action = group
                    .selected_proxy(&self.proxies)
                    .map(|proxy| Decision::Proxy {
                        outbound: proxy.name.clone(),
                    })
                    .unwrap_or(Decision::Block);
            }
        }
        if let Some(decision) = self
            .routing
            .as_ref()
            .map(|routing| routing.decision(self))
            .transpose()?
            .flatten()
        {
            policy.rules.clear();
            policy.default = decision;
        }
        Ok(policy)
    }

    fn validate_ingress<'a>(
        &'a self,
        listeners: &mut HashSet<(std::net::SocketAddr, bool)>,
        tcp_listeners: &mut Vec<(&'a str, &'a [std::net::SocketAddr])>,
    ) -> Result<(), String> {
        let mut ingress_names = HashSet::new();
        let inbound_map: HashMap<String, &InboundConfig> = self
            .inbounds
            .iter()
            .map(|inb| (inb.name.to_lowercase(), inb))
            .collect();

        for entry in &self.ingress {
            if let Some(error) = label_error(&entry.name, "Ingress name") {
                return Err(error);
            }
            if !ingress_names.insert(entry.name.to_lowercase()) {
                return Err(format!("Duplicate ingress name: {}", entry.name));
            }
            if entry.listen.is_empty() {
                return Err(format!("Ingress '{}' requires a listen address", entry.name));
            }
            for address in &entry.listen {
                if address.port() == 0
                    || !listeners.insert((*address, false))
                    || (entry.h3 && !listeners.insert((*address, true)))
                {
                    return Err(format!(
                        "Ingress '{}' listen address is invalid or duplicated",
                        entry.name
                    ));
                }
            }
            tcp_listeners.push((entry.name.as_str(), entry.listen.as_slice()));

            if entry.routes.is_empty() && entry.fallback.is_none() {
                return Err(format!(
                    "Ingress '{}' requires at least one route or a fallback address",
                    entry.name
                ));
            }

            let tls = &entry.tls;
            if let Some(ech) = tls.active_ech() {
                if tls.zero_rtt {
                    return Err(format!(
                        "Ingress '{}': QUIC 0-RTT is not supported when ECH is enabled",
                        entry.name
                    ));
                }
                if !cfg!(feature = "ech") {
                    return Err(format!(
                        "Ingress '{}': {}",
                        entry.name,
                        crate::feature_disabled("ech")
                    ));
                }
                if ech.public_certificate.trim().is_empty()
                    || ech.public_private_key.trim().is_empty()
                    || !ech.keys.iter().any(|key| key.retry)
                    || ech.keys.iter().any(|key| {
                        key.config.trim().is_empty() || key.private_key.trim().is_empty()
                    })
                {
                    return Err(format!(
                        "Ingress '{}' has invalid ECH configuration",
                        entry.name
                    ));
                }
            } else if tls.zero_rtt {
                return Err(format!(
                    "Ingress '{}' does not support QUIC 0-RTT",
                    entry.name
                ));
            }
            if tls
                .alpn
                .iter()
                .any(|alpn| alpn.trim().is_empty() || alpn.len() > 255)
            {
                return Err(format!(
                    "Ingress '{}' has invalid TLS parameters",
                    entry.name
                ));
            }
            entry
                .effective_alpn_by_sni()
                .map_err(|e| format!("Ingress '{}' has invalid TLS parameters: {e}", entry.name))?;

            if let Some(fallback) = &entry.fallback
                && !is_valid_http_origin(fallback)
                && !is_valid_host_port(fallback)
            {
                return Err(format!(
                    "Ingress '{}' has an invalid fallback address",
                    entry.name
                ));
            }

            let explicit_alpn = !tls.alpn.is_empty();
            let has_alpn = |needle: &str| {
                (entry.h3 && needle == "h3")
                    || tls.alpn.iter().any(|v| v == needle)
                    || tls
                        .alpn_by_sni
                        .values()
                        .any(|list| list.iter().any(|v| v == needle))
            };
            let has_http_layer = entry.has_http_layer();
            if has_http_layer
                && explicit_alpn
                && !has_alpn("h2")
                && !has_alpn("http/1.1")
                && !entry.h3
            {
                return Err(format!(
                    "Ingress '{}' configures HTTP routes or fallback, so ALPN must include h2 or http/1.1",
                    entry.name
                ));
            }

            struct CompiledConn {
                sni: Option<String>,
                alpn: Option<String>,
                ech: Option<bool>,
                h3: bool,
                tcp: bool,
            }
            struct CompiledHttp {
                sni: Option<String>,
                host: Option<String>,
                alpn: Option<String>,
                ech: Option<bool>,
                h3: bool,
            }
            let mut conn_rules = Vec::new();
            let mut http_rules = Vec::new();

            for (index, route) in entry.routes.iter().enumerate() {
                let rule_no = index + 1;
                if [
                    route.inbound.is_some(),
                    route.upstream.is_some(),
                    route.doh.is_some(),
                ]
                .into_iter()
                .filter(|set| *set)
                .count()
                    != 1
                {
                    return Err(format!(
                        "Ingress '{}' route #{rule_no} must specify exactly one target: inbound, upstream, or doh",
                        entry.name
                    ));
                }
                if route.doh.is_some() && self.dns.is_none() {
                    return Err(format!(
                        "Ingress '{}' DoH route requires a DNS configuration",
                        entry.name
                    ));
                }
                if route.path.is_some() && route.path_prefix.is_some() {
                    return Err(format!(
                        "Ingress '{}' route #{rule_no} cannot specify both path and pathPrefix",
                        entry.name
                    ));
                }
                if let Some(path) = &route.path {
                    validate_http_path(path).map_err(|e| {
                        format!("Ingress '{}' route #{rule_no}: {e}", entry.name)
                    })?;
                }
                if let Some(prefix) = &route.path_prefix {
                    ingress::validate_http_path_prefix(prefix).map_err(|e| {
                        format!("Ingress '{}' route #{rule_no}: {e}", entry.name)
                    })?;
                }
                route
                    .compile_headers()
                    .map_err(|e| format!("Ingress '{}' route #{rule_no}: {e}", entry.name))?;
                let sni = route
                    .sni
                    .as_deref()
                    .map(normalize_hostname_pattern)
                    .transpose()
                    .map_err(|e| format!("Ingress '{}' route #{rule_no}: {e}", entry.name))?;
                let host = route
                    .host
                    .as_deref()
                    .map(normalize_hostname_pattern)
                    .transpose()
                    .map_err(|e| format!("Ingress '{}' route #{rule_no}: {e}", entry.name))?;
                if let Some(alpn) = &route.alpn {
                    if alpn.trim().is_empty() || alpn != alpn.trim() || alpn.len() > 255 {
                        return Err(format!(
                            "Ingress '{}' route #{rule_no} has an invalid ALPN",
                            entry.name
                        ));
                    }
                    if alpn == "h3" && !entry.h3 {
                        return Err(format!(
                            "Ingress '{}' route #{rule_no} requires h3 to be enabled",
                            entry.name
                        ));
                    }
                    if explicit_alpn && !has_alpn(alpn) {
                        return Err(format!(
                            "Ingress '{}' route #{rule_no} ALPN '{alpn}' is not enabled in tls.alpn",
                            entry.name
                        ));
                    }
                    if route.is_http() && !matches!(alpn.as_str(), "h2" | "http/1.1" | "h3") {
                        return Err(format!(
                            "Ingress '{}' HTTP route #{rule_no} ALPN must be h2, http/1.1, or h3",
                            entry.name
                        ));
                    }
                }
                if route.ech.is_some() && tls.active_ech().is_none() {
                    return Err(format!(
                        "Ingress '{}' route #{rule_no} specifies an ech condition, but tls.ech is not enabled",
                        entry.name
                    ));
                }

                if let Some(upstream) = &route.upstream {
                    if route.is_http() {
                        if !is_valid_http_origin(upstream) {
                            return Err(format!(
                                "Ingress '{}' HTTP route #{rule_no} upstream must be an http:// or https:// origin",
                                entry.name
                            ));
                        }
                    } else if route.alpn.as_deref() == Some("h3") {
                        return Err(format!(
                            "Ingress '{}' H3 route #{rule_no} requires HTTP request-level conditions",
                            entry.name
                        ));
                    } else if !is_valid_host_port(upstream) {
                        return Err(format!(
                            "Ingress '{}' connection route #{rule_no} upstream must be host:port",
                            entry.name
                        ));
                    }
                }

                let mut quic_capable =
                    (route.upstream.is_some() && route.is_http()) || route.doh.is_some();
                let mut tcp_capable = true;
                if let Some(target_name) = &route.inbound {
                    let Some(target) = inbound_map.get(&target_name.to_lowercase()).copied() else {
                        return Err(format!(
                            "Ingress '{}' route #{rule_no} references unknown inbound '{target_name}'",
                            entry.name
                        ));
                    };
                    let Some(capabilities) = target.ingress_capabilities() else {
                        return Err(format!(
                            "Ingress '{}' route #{rule_no} cannot reference local inbound '{}'",
                            entry.name, target.name
                        ));
                    };
                    if matches!(target.kind, InboundKind::CageWire | InboundKind::CageCable)
                        && let Some(route_path) = &route.path
                    {
                        let expected_path = match target.kind {
                            InboundKind::CageWire => target
                                .path
                                .as_deref()
                                .unwrap_or(cage_wire::wire::DEFAULT_HANDSHAKE_PATH),
                            InboundKind::CageCable => target
                                .path
                                .as_deref()
                                .unwrap_or(cage_cable::DEFAULT_PATH),
                            _ => unreachable!(),
                        };
                        if route_path != expected_path {
                            return Err(format!(
                                "Ingress '{}' route #{rule_no} path '{}' does not match inbound '{}' path '{}'",
                                entry.name, route_path, target.name, expected_path
                            ));
                        }
                    }
                    tcp_capable = capabilities.tcp_connection;
                    if !route.is_http() && !tcp_capable {
                        if !capabilities.h3_connection {
                            return Err(format!(
                                "Ingress '{}' connection route #{rule_no} does not support inbound '{}'; use HTTP request-level conditions such as host or path",
                                entry.name, target.name
                            ));
                        }
                        if !entry.h3 {
                            return Err(format!(
                                "Ingress '{}' route #{rule_no} references QUIC inbound '{}' and requires h3 to be enabled",
                                entry.name, target.name
                            ));
                        }
                        if target.obfs_password.is_some() {
                            return Err(format!(
                                "Inbound '{}' with Salamander enabled cannot use shared QUIC ingress",
                                target.name
                            ));
                        }
                    }
                    if target.kind == InboundKind::Adaptive {
                        let protos = target.effective_adaptive_protocols();
                        if !entry.h3
                            && protos.iter().any(|p| {
                                matches!(p, AdaptiveProtocol::Tuic | AdaptiveProtocol::Hysteria2)
                            })
                        {
                            return Err(format!(
                                "Ingress '{}' route #{rule_no}: without h3 enabled, Adaptive inbound '{}' must be restricted to TCP protocols (excluding tuic/hysteria2)",
                                entry.name, target.name
                            ));
                        }
                        if explicit_alpn && route.alpn.as_deref() != Some("h3") {
                            if protos.iter().any(|p| {
                                matches!(p, AdaptiveProtocol::Vless | AdaptiveProtocol::Trojan)
                            }) && !has_alpn("http/1.1")
                            {
                                return Err(format!(
                                    "Ingress '{}' references Adaptive inbound '{}' with vless/trojan enabled, so tls.alpn must include http/1.1",
                                    entry.name, target.name
                                ));
                            }
                        }
                    }
                    if target.kind == InboundKind::Vless
                        && tls.active_ech().is_some()
                        && target
                            .users
                            .iter()
                            .any(|u| u.flow.as_deref() == Some(vless::VISION))
                    {
                        return Err(format!(
                            "Ingress '{}' with ECH enabled cannot reference VLESS inbound '{}' with Vision enabled",
                            entry.name, target.name
                        ));
                    }

                    quic_capable = if route.is_http() {
                        capabilities.supports_request("h3")
                    } else {
                        capabilities.h3_connection
                    };
                    if route.alpn.as_deref() == Some("h3") && !quic_capable {
                        return Err(format!(
                            "Ingress '{}' H3 route #{rule_no} does not support inbound '{}'",
                            entry.name, target.name
                        ));
                    }
                    if route.is_http() && capabilities.request_alpn.is_empty() {
                        return Err(format!(
                            "Ingress '{}' HTTP route #{rule_no} does not support inbound '{}'",
                            entry.name, target.name
                        ));
                    }
                    let supported = if route.is_http() {
                        capabilities
                            .request_alpn
                            .iter()
                            .copied()
                            .filter(|alpn| *alpn != "h3" || entry.h3)
                            .collect::<Vec<_>>()
                    } else {
                        let mut supported = capabilities.tcp_alpn.to_vec();
                        if entry.h3 && quic_capable {
                            supported.push("h3");
                        }
                        supported
                    };
                    if !supported.is_empty()
                        && (!supported
                            .iter()
                            .any(|alpn| !explicit_alpn || has_alpn(alpn))
                            || route
                                .alpn
                                .as_deref()
                                .is_some_and(|alpn| !supported.contains(&alpn)))
                    {
                        return Err(format!(
                            "Ingress '{}' route #{rule_no} ALPN is incompatible with inbound '{}' (supported: {})",
                            entry.name,
                            target.name,
                            supported.join(", ")
                        ));
                    }
                }

                if route.is_http() {
                    http_rules.push(CompiledHttp {
                        sni,
                        host,
                        alpn: route.alpn.clone(),
                        ech: route.ech,
                        h3: quic_capable,
                    });
                } else {
                    if has_http_layer && route.is_unconditional_connection() {
                        return Err(format!(
                            "Ingress '{}' unconditional connection route #{rule_no} cannot coexist with HTTP routes or fallback",
                            entry.name
                        ));
                    }
                    conn_rules.push(CompiledConn {
                        sni,
                        alpn: route.alpn.clone(),
                        ech: route.ech,
                        h3: quic_capable,
                        tcp: tcp_capable,
                    });
                }
            }

            // Verify connection-level and HTTP rules do not ambiguously overlap on the same SNI.
            for conn in &conn_rules {
                for http in &http_rules {
                    let common_tcp = conn.tcp
                        && ["h2", "http/1.1"].into_iter().any(|alpn| {
                            conn.alpn.as_deref().is_none_or(|a| a == alpn)
                                && http.alpn.as_deref().is_none_or(|a| a == alpn)
                        });
                    let common_h3 = entry.h3
                        && conn.h3
                        && http.h3
                        && conn.alpn.as_deref().is_none_or(|a| a == "h3")
                        && http.alpn.as_deref().is_none_or(|a| a == "h3");
                    if !common_tcp && !common_h3 {
                        continue;
                    }
                    if let (Some(ce), Some(he)) = (conn.ech, http.ech)
                        && ce != he
                    {
                        continue;
                    }
                    if let (Some(ca), Some(ha)) = (conn.alpn.as_deref(), http.alpn.as_deref())
                        && ca != ha
                    {
                        continue;
                    }
                    let overlaps = match (&conn.sni, &http.sni, &http.host) {
                        (None, _, _) => true,
                        (Some(cs), Some(hs), _) => hostname_patterns_overlap(cs, hs),
                        (Some(cs), None, Some(hh)) => hostname_patterns_overlap(cs, hh),
                        (Some(_), None, None) => false,
                    };
                    if overlaps {
                        return Err(format!(
                            "Ingress '{}' connection routes and HTTP routes have overlapping SNI/Host",
                            entry.name
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

fn resolve_set(
    name: &str,
    sets: &HashMap<String, Vec<Expression>>,
    scripts: &HashMap<String, Expression>,
    path: &mut Vec<String>,
) -> Result<Expression, String> {
    let key = name.to_lowercase();
    let Some(expressions) = sets.get(&key) else {
        return Err(format!("Rule set does not exist: {name}"));
    };
    if path.contains(&key) {
        return Err(format!("Circular rule set reference: {name}"));
    }
    if path.len() >= 16 {
        return Err(format!("Rule set reference depth exceeded: {name}"));
    }
    path.push(key);
    let resolved = expressions
        .iter()
        .map(|expression| resolve_expression(expression, sets, scripts, path))
        .collect::<Result<Vec<_>, _>>();
    path.pop();
    Ok(Expression::Or {
        expressions: resolved?,
    })
}

fn resolve_expression(
    expression: &Expression,
    sets: &HashMap<String, Vec<Expression>>,
    scripts: &HashMap<String, Expression>,
    path: &mut Vec<String>,
) -> Result<Expression, String> {
    match expression {
        Expression::RuleSet { name } => resolve_set(name, sets, scripts, path),
        Expression::ScriptRef { name } => scripts
            .get(&name.to_lowercase())
            .cloned()
            .ok_or_else(|| format!("Script does not exist: {name}")),
        Expression::And { expressions } => Ok(Expression::And {
            expressions: expressions
                .iter()
                .map(|item| resolve_expression(item, sets, scripts, path))
                .collect::<Result<_, _>>()?,
        }),
        Expression::Or { expressions } => Ok(Expression::Or {
            expressions: expressions
                .iter()
                .map(|item| resolve_expression(item, sets, scripts, path))
                .collect::<Result<_, _>>()?,
        }),
        Expression::Not { expression } => Ok(Expression::Not {
            expression: Box::new(resolve_expression(expression, sets, scripts, path)?),
        }),
        other => Ok(other.clone()),
    }
}

fn http_header_invalid(value: &str) -> bool {
    value.bytes().any(|b| b < 32 && b != 9 || b == 127)
}
