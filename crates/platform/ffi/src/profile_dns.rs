//! Mobile DNS configuration reading, normalized encoding, validation, and query detection.
use engine::{DnsDetection, DnsRoutingRule, ProxyConfig, RoutingMode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsSummary {
    pub enabled: bool,
    pub upstream_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_mode: Option<String>,
    pub rule_count: usize,
    pub fake_ip_enabled: bool,
    #[serde(default)]
    pub mode_overrides: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorDocument {
    #[serde(default)]
    pub dns: Option<DnsEditorConfig>,
    #[serde(default)]
    pub mode_overrides: ModeDnsOverrides,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ModeDnsOverrides {
    #[serde(default)]
    pub global: Option<DnsEditorOverride>,
    #[serde(default)]
    pub rule: Option<DnsEditorOverride>,
    #[serde(default)]
    pub direct: Option<DnsEditorOverride>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorConfig {
    #[serde(default)]
    pub upstreams: Vec<DnsEditorUpstream>,
    #[serde(default)]
    pub routing: Option<DnsEditorRouting>,
    #[serde(default)]
    pub listen: Vec<DnsEditorListener>,
    #[serde(default)]
    pub hijack: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_inflight: Option<u64>,
    #[serde(default)]
    pub cache_capacity: Option<u64>,
    #[serde(default)]
    pub fake_ip: Option<DnsEditorFakeIp>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorOverride {
    #[serde(default)]
    pub upstreams: Option<Vec<DnsEditorUpstream>>,
    #[serde(default)]
    pub routing: Option<DnsEditorRouting>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_inflight: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorUpstream {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub bootstrap: Vec<String>,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default)]
    pub zero_rtt: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorRouting {
    pub mode: String,
    #[serde(default)]
    pub rules: Vec<DnsEditorRule>,
    #[serde(default)]
    pub fallback: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorRule {
    #[serde(rename = "match")]
    pub match_condition: DnsEditorMatch,
    #[serde(default)]
    pub upstreams: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorMatch {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub values: Vec<String>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub geosite: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorListener {
    pub kind: String,
    pub address: String,
    #[serde(rename = "type", default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub raw: Option<Value>,
}

fn default_fake_ip_mode() -> String {
    "exclude".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsEditorFakeIp {
    pub enabled: bool,
    #[serde(default = "default_fake_ip_mode")]
    pub mode: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domain_suffixes: Vec<String>,
    #[serde(default)]
    pub geosite: Vec<String>,
    #[serde(default)]
    pub ipv4_range: Option<String>,
    #[serde(default)]
    pub ipv6_range: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

fn document_ref(prepared: &Value) -> &Value {
    prepared.get("config").unwrap_or(prepared)
}

fn document_mut(prepared: &mut Value) -> &mut Value {
    if prepared.get("config").is_some() {
        &mut prepared["config"]
    } else {
        prepared
    }
}

fn merge_dns_json(base: &mut Value, patch: &Value, at_routing: bool) {
    if at_routing
        && patch.get("mode").is_some()
        && patch.get("mode") != base.get("mode")
    {
        *base = patch.clone();
        return;
    }
    match (base, patch) {
        (Value::Object(base_map), Value::Object(patch_map)) => {
            for (key, value) in patch_map {
                let next_routing = key == "routing";
                merge_dns_json(
                    base_map.entry(key.clone()).or_insert(Value::Null),
                    value,
                    next_routing,
                );
            }
        }
        (base, patch) => *base = patch.clone(),
    }
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(item)) => {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_owned()]
            }
        }
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::trim))
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn clean_strings(values: &[String]) -> Vec<String> {
    values
        .iter()
        .flat_map(|item| item.lines())
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_upstream(value: &Value) -> Option<DnsEditorUpstream> {
    let object = value.as_object()?;
    let kind = object.get("type")?.as_str()?.to_owned();
    let name = object.get("name")?.as_str()?.to_owned();
    Some(DnsEditorUpstream {
        name,
        kind,
        server: object
            .get("server")
            .and_then(Value::as_str)
            .map(str::to_owned),
        port: object
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok()),
        url: object.get("url").and_then(Value::as_str).map(str::to_owned),
        sni: object
            .get("sni")
            .or_else(|| object.get("serverName"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        bootstrap: string_list(object.get("bootstrap")),
        outbound: object
            .get("outbound")
            .and_then(Value::as_str)
            .map(str::to_owned),
        zero_rtt: object.get("zeroRtt").and_then(Value::as_bool),
    })
}

fn parse_rule(value: &Value) -> Option<DnsEditorRule> {
    let object = value.as_object()?;
    let match_obj = object.get("match")?.as_object()?;
    let kind = match_obj.get("type")?.as_str()?.to_owned();
    let match_condition = if kind == "script.inline" {
        DnsEditorMatch {
            kind,
            values: Vec::new(),
            script: match_obj
                .get("value")
                .and_then(Value::as_str)
                .map(str::to_owned),
            geosite: string_list(match_obj.get("geosite")),
        }
    } else {
        DnsEditorMatch {
            kind,
            values: string_list(match_obj.get("value")),
            script: None,
            geosite: Vec::new(),
        }
    };
    Some(DnsEditorRule {
        match_condition,
        upstreams: string_list(object.get("upstreams").or_else(|| object.get("upstream"))),
    })
}

fn parse_routing(value: &Value) -> Option<DnsEditorRouting> {
    let object = value.as_object()?;
    let mode = object
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("dns-rules")
        .to_owned();
    if mode == "traffic-rules" {
        return Some(DnsEditorRouting {
            mode,
            rules: Vec::new(),
            fallback: Vec::new(),
        });
    }
    let rules = object
        .get("rules")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(parse_rule).collect())
        .unwrap_or_default();
    let fallback = string_list(object.get("fallback"));
    Some(DnsEditorRouting {
        mode,
        rules,
        fallback,
    })
}

fn parse_listeners(value: Option<&Value>) -> Vec<DnsEditorListener> {
    let items: Vec<&Value> = match value {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(item @ (Value::String(_) | Value::Object(_))) => vec![item],
        _ => Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|item| match item {
            Value::String(address) => {
                let trimmed = address.trim();
                (!trimmed.is_empty()).then(|| DnsEditorListener {
                    kind: "plain".to_owned(),
                    address: trimmed.to_owned(),
                    protocol: None,
                    path: None,
                    raw: None,
                })
            }
            Value::Object(object) => {
                let protocol = object
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let address = object
                    .get("address")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let path = object
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Some(DnsEditorListener {
                    kind: "encrypted".to_owned(),
                    address,
                    protocol,
                    path,
                    raw: Some(item.clone()),
                })
            }
            _ => None,
        })
        .collect()
}

fn parse_fake_ip(value: &Value) -> Option<DnsEditorFakeIp> {
    let object = value.as_object()?;
    Some(DnsEditorFakeIp {
        enabled: object
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        mode: object
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("exclude")
            .to_owned(),
        domains: string_list(object.get("domains")),
        domain_suffixes: string_list(object.get("domainSuffixes")),
        geosite: string_list(object.get("geosite")),
        ipv4_range: object
            .get("ipv4Range")
            .and_then(Value::as_str)
            .map(str::to_owned),
        ipv6_range: object
            .get("ipv6Range")
            .and_then(Value::as_str)
            .map(str::to_owned),
        ttl_secs: object.get("ttlSecs").and_then(Value::as_u64),
    })
}

fn parse_dns_config(value: &Value) -> Option<DnsEditorConfig> {
    let object = value.as_object()?;
    let upstreams = object
        .get("upstreams")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(parse_upstream).collect())
        .unwrap_or_default();
    Some(DnsEditorConfig {
        upstreams,
        routing: object.get("routing").and_then(parse_routing),
        listen: parse_listeners(object.get("listen")),
        hijack: string_list(object.get("hijack")),
        timeout_ms: object.get("timeoutMs").and_then(Value::as_u64),
        max_inflight: object.get("maxInflight").and_then(Value::as_u64),
        cache_capacity: object.get("cacheCapacity").and_then(Value::as_u64),
        fake_ip: object.get("fakeIp").and_then(parse_fake_ip),
    })
}

fn parse_dns_override(value: &Value) -> Option<DnsEditorOverride> {
    let object = value.as_object()?;
    let upstreams = object
        .get("upstreams")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(parse_upstream).collect());
    Some(DnsEditorOverride {
        upstreams,
        routing: object.get("routing").and_then(parse_routing),
        timeout_ms: object.get("timeoutMs").and_then(Value::as_u64),
        max_inflight: object.get("maxInflight").and_then(Value::as_u64),
    })
}

fn merged_section(document: &Value, platform: &str, key: &str) -> Option<Value> {
    let base = document.get(key).filter(|value| value.is_object());
    let patch = document
        .get("platforms")
        .and_then(|platforms| platforms.get(platform))
        .and_then(|section| section.get(key))
        .filter(|value| value.is_object());
    match (base, patch) {
        (Some(base), Some(patch)) => {
            let mut merged = base.clone();
            merge_dns_json(&mut merged, patch, false);
            Some(merged)
        }
        (None, Some(patch)) => Some(patch.clone()),
        (Some(base), None) => Some(base.clone()),
        (None, None) => None,
    }
}

pub fn inspect(document: &Value, platform: &str) -> DnsEditorDocument {
    let dns = merged_section(document, platform, "dns")
        .as_ref()
        .and_then(parse_dns_config);
    let routing = merged_section(document, platform, "routing");
    let mode_override = |mode: &str| {
        routing
            .as_ref()
            .and_then(|value| value.get(mode))
            .and_then(|entry| entry.get("dns"))
            .and_then(parse_dns_override)
    };
    DnsEditorDocument {
        dns,
        mode_overrides: ModeDnsOverrides {
            global: mode_override("global"),
            rule: mode_override("rule"),
            direct: mode_override("direct"),
        },
    }
}

pub fn summarize(document: &Value, platform: &str) -> DnsSummary {
    let inspected = inspect(document, platform);
    let mut mode_overrides = Vec::new();
    if inspected.mode_overrides.global.is_some() {
        mode_overrides.push("global".to_owned());
    }
    if inspected.mode_overrides.rule.is_some() {
        mode_overrides.push("rule".to_owned());
    }
    if inspected.mode_overrides.direct.is_some() {
        mode_overrides.push("direct".to_owned());
    }
    match inspected.dns {
        Some(dns) => {
            let routing_mode = dns.routing.as_ref().map(|routing| routing.mode.clone());
            let rule_count = dns
                .routing
                .as_ref()
                .filter(|routing| routing.mode == "dns-rules")
                .map_or(0, |routing| routing.rules.len());
            DnsSummary {
                enabled: true,
                upstream_count: dns.upstreams.len(),
                routing_mode,
                rule_count,
                fake_ip_enabled: dns.fake_ip.as_ref().is_some_and(|fake| fake.enabled),
                mode_overrides,
            }
        }
        None => DnsSummary {
            enabled: false,
            upstream_count: 0,
            routing_mode: None,
            rule_count: 0,
            fake_ip_enabled: false,
            mode_overrides,
        },
    }
}

fn encode_upstream(upstream: &DnsEditorUpstream) -> Result<Value, String> {
    let name = upstream.name.trim();
    if name.is_empty() {
        return Err("Please enter a DNS server name".into());
    }
    let kind = upstream.kind.trim().to_ascii_lowercase();
    if kind == "system" {
        return Ok(json!({
            "type": "system",
            "name": name,
        }));
    }
    let mut map = Map::new();
    map.insert("type".into(), Value::String(kind.clone()));
    map.insert("name".into(), Value::String(name.to_owned()));

    match kind.as_str() {
        "udp" | "tcp" | "dot" | "doq" => {
            let server = upstream
                .server
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("DNS server \"{name}\" requires a server address"))?;
            map.insert("server".into(), Value::String(server.to_owned()));
            if let Some(port) = upstream.port {
                if port == 0 {
                    return Err(format!("DNS server \"{name}\" port must be between 1 and 65535"));
                }
                map.insert("port".into(), json!(port));
            }
            if matches!(kind.as_str(), "dot" | "doq")
                && let Some(sni) = upstream
                    .sni
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
            {
                map.insert("sni".into(), Value::String(sni.to_owned()));
            }
            if kind == "doq"
                && let Some(zero_rtt) = upstream.zero_rtt
            {
                map.insert("zeroRtt".into(), Value::Bool(zero_rtt));
            }
        }
        "doh" => {
            let url = upstream
                .url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("DNS server \"{name}\" requires a DoH URL"))?;
            map.insert("url".into(), Value::String(url.to_owned()));
            if let Some(sni) = upstream
                .sni
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                map.insert("sni".into(), Value::String(sni.to_owned()));
            }
        }
        _ => return Err(format!("Unsupported DNS protocol \"{kind}\"")),
    }

    let bootstrap = clean_strings(&upstream.bootstrap);
    if !bootstrap.is_empty() {
        for ip in &bootstrap {
            if ip.parse::<IpAddr>().is_err() {
                return Err(format!("Bootstrap address \"{ip}\" must be a valid IP address"));
            }
        }
        map.insert("bootstrap".into(), json!(bootstrap));
    }

    if let Some(outbound) = upstream
        .outbound
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        map.insert("outbound".into(), Value::String(outbound.to_owned()));
    }

    Ok(Value::Object(map))
}

fn encode_rule(rule: &DnsEditorRule) -> Result<Value, String> {
    let upstreams = clean_strings(&rule.upstreams);
    if upstreams.is_empty() {
        return Err("DNS routing rule must select at least one upstream server".into());
    }
    let kind = rule.match_condition.kind.trim();
    let match_value = match kind {
        "domain.name" | "domain.suffix" | "domain.geo" | "query.type" => {
            let values = clean_strings(&rule.match_condition.values);
            if values.is_empty() {
                return Err("DNS routing rule requires match values".into());
            }
            json!({
                "type": kind,
                "value": values,
            })
        }
        "script.inline" => {
            let script = rule
                .match_condition
                .script
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or("Please enter an inline script expression")?;
            let geosite = clean_strings(&rule.match_condition.geosite);
            let mut match_map = Map::new();
            match_map.insert("type".into(), Value::String("script.inline".into()));
            match_map.insert("value".into(), Value::String(script.to_owned()));
            if !geosite.is_empty() {
                match_map.insert("geosite".into(), json!(geosite));
            }
            Value::Object(match_map)
        }
        _ => return Err("Invalid DNS routing rule match type".into()),
    };
    Ok(json!({
        "match": match_value,
        "upstreams": upstreams,
    }))
}

pub fn validate_rule(rule: &DnsEditorRule) -> Result<(), String> {
    let value = encode_rule(rule)?;
    let rule: DnsRoutingRule =
        serde_json::from_value(value).map_err(|error| format!("Invalid DNS routing rule: {error}"))?;
    engine::validate_dns_rule(rule)
}

fn encode_routing(routing: &DnsEditorRouting) -> Result<Value, String> {
    match routing.mode.as_str() {
        "traffic-rules" => Ok(json!({ "mode": "traffic-rules" })),
        "dns-rules" => {
            let fallback = clean_strings(&routing.fallback);
            if fallback.is_empty() {
                return Err("DNS fallback routing must select at least one server".into());
            }
            let rules = routing
                .rules
                .iter()
                .map(encode_rule)
                .collect::<Result<Vec<_>, _>>()?;
            let mut map = Map::new();
            map.insert("mode".into(), Value::String("dns-rules".into()));
            if !rules.is_empty() {
                map.insert("rules".into(), Value::Array(rules));
            }
            map.insert("fallback".into(), json!(fallback));
            Ok(Value::Object(map))
        }
        _ => Err("Invalid DNS routing mode".into()),
    }
}

fn encode_listeners(listeners: &[DnsEditorListener]) -> Result<Vec<Value>, String> {
    let mut result = Vec::new();
    for listener in listeners {
        if listener.kind == "encrypted" {
            let raw = listener
                .raw
                .clone()
                .filter(Value::is_object)
                .ok_or("Invalid encrypted DNS listener configuration")?;
            result.push(raw);
        } else {
            let address = listener.address.trim();
            if address.is_empty() {
                continue;
            }
            let parsed = address
                .parse::<SocketAddr>()
                .map_err(|_| format!("Invalid DNS listen address \"{address}\"; expected IP:port format"))?;
            if parsed.port() == 0 {
                return Err(format!("DNS listen address \"{address}\" port must be between 1 and 65535"));
            }
            result.push(Value::String(address.to_owned()));
        }
    }
    Ok(result)
}

fn encode_fake_ip(fake_ip: &DnsEditorFakeIp) -> Result<Value, String> {
    let mode = fake_ip.mode.as_str();
    if !matches!(mode, "all" | "include" | "exclude") {
        return Err("Invalid Fake IP scope mode".into());
    }
    let mut map = Map::new();
    map.insert("enabled".into(), Value::Bool(fake_ip.enabled));
    map.insert("mode".into(), Value::String(mode.to_owned()));
    let domains = clean_strings(&fake_ip.domains);
    if !domains.is_empty() {
        map.insert("domains".into(), json!(domains));
    }
    let suffixes = clean_strings(&fake_ip.domain_suffixes);
    if !suffixes.is_empty() {
        map.insert("domainSuffixes".into(), json!(suffixes));
    }
    let geosite = clean_strings(&fake_ip.geosite);
    if !geosite.is_empty() {
        map.insert("geosite".into(), json!(geosite));
    }
    if let Some(ipv4) = fake_ip
        .ipv4_range
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        map.insert("ipv4Range".into(), Value::String(ipv4.to_owned()));
    }
    if let Some(ipv6) = fake_ip
        .ipv6_range
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        map.insert("ipv6Range".into(), Value::String(ipv6.to_owned()));
    }
    if let Some(ttl) = fake_ip.ttl_secs {
        if !(1..=3600).contains(&ttl) {
            return Err("Fake IP TTL must be between 1 and 3600 seconds".into());
        }
        map.insert("ttlSecs".into(), json!(ttl));
    }
    Ok(Value::Object(map))
}

fn encode_dns_config(dns: &DnsEditorConfig) -> Result<Value, String> {
    if dns.upstreams.is_empty() {
        return Err("At least one DNS server is required".into());
    }
    let upstreams = dns
        .upstreams
        .iter()
        .map(encode_upstream)
        .collect::<Result<Vec<_>, _>>()?;
    let mut map = Map::new();
    map.insert("upstreams".into(), Value::Array(upstreams));
    if let Some(routing) = &dns.routing {
        map.insert("routing".into(), encode_routing(routing)?);
    }
    let listeners = encode_listeners(&dns.listen)?;
    if !listeners.is_empty() {
        map.insert("listen".into(), Value::Array(listeners));
    }
    let mut hijack = Vec::new();
    for item in clean_strings(&dns.hijack) {
        if !matches!(item.as_str(), "udp:53" | "tcp:53") {
            return Err(format!("Unsupported DNS hijack protocol \"{item}\""));
        }
        if !hijack.contains(&item) {
            hijack.push(item);
        }
    }
    if !hijack.is_empty() {
        map.insert("hijack".into(), json!(hijack));
    }
    if let Some(timeout_ms) = dns.timeout_ms {
        if !(1..=300_000).contains(&timeout_ms) {
            return Err("DNS query timeout must be between 1 and 300000 ms".into());
        }
        map.insert("timeoutMs".into(), json!(timeout_ms));
    }
    if let Some(max_inflight) = dns.max_inflight {
        if !(1..=65_536).contains(&max_inflight) {
            return Err("DNS max inflight queries must be between 1 and 65536".into());
        }
        map.insert("maxInflight".into(), json!(max_inflight));
    }
    if let Some(cache_capacity) = dns.cache_capacity {
        if cache_capacity > 1_000_000 {
            return Err("DNS cache capacity must be between 0 and 1000000".into());
        }
        map.insert("cacheCapacity".into(), json!(cache_capacity));
    }
    if let Some(fake_ip) = &dns.fake_ip {
        map.insert("fakeIp".into(), encode_fake_ip(fake_ip)?);
    }
    Ok(Value::Object(map))
}

fn encode_dns_override(override_dns: &DnsEditorOverride) -> Result<Value, String> {
    let mut map = Map::new();
    if let Some(upstreams) = &override_dns.upstreams {
        if upstreams.is_empty() {
            return Err("Mode override must include at least one DNS server".into());
        }
        let encoded = upstreams
            .iter()
            .map(encode_upstream)
            .collect::<Result<Vec<_>, _>>()?;
        map.insert("upstreams".into(), Value::Array(encoded));
    }
    if let Some(routing) = &override_dns.routing {
        map.insert("routing".into(), encode_routing(routing)?);
    }
    if let Some(timeout_ms) = override_dns.timeout_ms {
        if !(1..=300_000).contains(&timeout_ms) {
            return Err("DNS query timeout must be between 1 and 300000 ms".into());
        }
        map.insert("timeoutMs".into(), json!(timeout_ms));
    }
    if let Some(max_inflight) = override_dns.max_inflight {
        if !(1..=65_536).contains(&max_inflight) {
            return Err("DNS max inflight queries must be between 1 and 65536".into());
        }
        map.insert("maxInflight".into(), json!(max_inflight));
    }
    Ok(Value::Object(map))
}

fn update_mode_override_slot(routing_map: &mut Map<String, Value>, mode: &str, dns: Option<Value>) {
    match dns {
        Some(dns_value) => {
            let entry = routing_map
                .entry(mode.to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if !entry.is_object() {
                *entry = Value::Object(Map::new());
            }
            if let Some(entry_map) = entry.as_object_mut() {
                entry_map.insert("dns".into(), dns_value);
            }
        }
        None => {
            if let Some(entry_map) = routing_map.get_mut(mode).and_then(Value::as_object_mut) {
                entry_map.remove("dns");
                if entry_map.is_empty() {
                    routing_map.remove(mode);
                }
            }
        }
    }
}

pub fn apply(
    prepared: &mut Value,
    editor: &DnsEditorDocument,
    platform: &str,
) -> Result<(), String> {
    let encoded_dns = editor.dns.as_ref().map(encode_dns_config).transpose()?;
    let encoded_global = editor
        .mode_overrides
        .global
        .as_ref()
        .map(encode_dns_override)
        .transpose()?;
    let encoded_rule = editor
        .mode_overrides
        .rule
        .as_ref()
        .map(encode_dns_override)
        .transpose()?;
    let encoded_direct = editor
        .mode_overrides
        .direct
        .as_ref()
        .map(encode_dns_override)
        .transpose()?;

    let doc = document_mut(prepared);
    let Some(root) = doc.as_object_mut() else {
        return Err("Invalid configuration document".into());
    };

    let has_platform_dns = root
        .get("platforms")
        .and_then(|platforms| platforms.get(platform))
        .and_then(|section| section.get("dns"))
        .is_some_and(Value::is_object);
    let has_platform_routing = root
        .get("platforms")
        .and_then(|platforms| platforms.get(platform))
        .and_then(|section| section.get("routing"))
        .is_some_and(Value::is_object);

    match encoded_dns {
        Some(dns_value) => {
            if has_platform_dns {
                if let Some(section) = root
                    .get_mut("platforms")
                    .and_then(|platforms| platforms.get_mut(platform))
                    .and_then(Value::as_object_mut)
                {
                    section.insert("dns".into(), dns_value);
                }
            } else {
                root.insert("dns".into(), dns_value);
            }
        }
        None => {
            root.remove("dns");
            if let Some(section) = root
                .get_mut("platforms")
                .and_then(|platforms| platforms.get_mut(platform))
                .and_then(Value::as_object_mut)
            {
                section.remove("dns");
            }
        }
    }

    let any_override =
        encoded_global.is_some() || encoded_rule.is_some() || encoded_direct.is_some();

    let apply_routing = |container: &mut Map<String, Value>| {
        if any_override && !container.get("routing").is_some_and(Value::is_object) {
            container.insert("routing".into(), Value::Object(Map::new()));
        }
        if let Some(routing_map) = container.get_mut("routing").and_then(Value::as_object_mut) {
            update_mode_override_slot(routing_map, "global", encoded_global.clone());
            update_mode_override_slot(routing_map, "rule", encoded_rule.clone());
            update_mode_override_slot(routing_map, "direct", encoded_direct.clone());
            if routing_map.is_empty() {
                container.remove("routing");
            }
        }
    };

    if has_platform_routing {
        if let Some(section) = root
            .get_mut("platforms")
            .and_then(|platforms| platforms.get_mut(platform))
            .and_then(Value::as_object_mut)
        {
            apply_routing(section);
        }
    } else {
        apply_routing(root);
    }

    Ok(())
}

fn decode_prepared(prepared: &Value) -> Result<ProxyConfig, String> {
    let mut config: ProxyConfig = serde_json::from_value(document_ref(prepared).clone())
        .map_err(|error| format!("Invalid DNS configuration: {error}"))?;
    if let Some(resources) = prepared
        .get("providerResources")
        .filter(|value| !value.is_null())
    {
        config.provider_resources =
            serde_json::from_value(resources.clone()).map_err(|_| "Unable to read provider resource cache")?;
    }
    Ok(config)
}

fn effective_for_scope(
    prepared: &Value,
    mode: Option<RoutingMode>,
    platform: &str,
) -> Result<ProxyConfig, String> {
    let mut cloned = prepared.clone();
    let doc = document_mut(&mut cloned);
    if let Some(root) = doc.as_object_mut() {
        match mode {
            None => {
                root.remove("routing");
                if let Some(section) = root
                    .get_mut("platforms")
                    .and_then(|platforms| platforms.get_mut(platform))
                    .and_then(Value::as_object_mut)
                {
                    section.remove("routing");
                }
            }
            Some(target_mode) => {
                let mode_wire = match target_mode {
                    RoutingMode::Global => "global",
                    RoutingMode::Rule => "rule",
                    RoutingMode::Direct => "direct",
                };
                let set_mode = |container: &mut Map<String, Value>| {
                    let routing = container
                        .entry("routing".to_owned())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if !routing.is_object() {
                        *routing = Value::Object(Map::new());
                    }
                    if let Some(routing_map) = routing.as_object_mut() {
                        routing_map.insert("mode".into(), Value::String(mode_wire.to_owned()));
                    }
                };
                let has_platform_routing = root
                    .get("platforms")
                    .and_then(|platforms| platforms.get(platform))
                    .and_then(|section| section.get("routing"))
                    .is_some_and(Value::is_object);
                if has_platform_routing {
                    if let Some(section) = root
                        .get_mut("platforms")
                        .and_then(|platforms| platforms.get_mut(platform))
                        .and_then(Value::as_object_mut)
                    {
                        set_mode(section);
                    }
                } else {
                    set_mode(root);
                }
            }
        }
    }
    let config = decode_prepared(&cloned)?;
    config
        .effective_for_platform(platform)
        .map(std::borrow::Cow::into_owned)
}

fn validate_upstream_outbounds(
    upstreams: &[DnsEditorUpstream],
    valid_outbounds: &HashSet<String>,
) -> Result<(), String> {
    for upstream in upstreams {
        if upstream.kind.eq_ignore_ascii_case("system") {
            continue;
        }
        if let Some(outbound) = upstream
            .outbound
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            && !valid_outbounds.contains(&outbound.to_ascii_lowercase())
        {
            return Err(format!(
                "DNS server \"{}\" references non-existent outbound \"{outbound}\"",
                upstream.name.trim()
            ));
        }
    }
    Ok(())
}

/// Validates all enabled scopes (common default and every enabled mode override) so errors are caught before switching modes.
pub fn validate_all_scopes(
    prepared: &Value,
    editor: &DnsEditorDocument,
    platform: &str,
) -> Result<(), String> {
    let base = decode_prepared(prepared)?;
    let effective = base.effective_for_platform(platform)?;
    let mut valid_outbounds: HashSet<String> = HashSet::new();
    valid_outbounds.insert("direct".into());
    for name in effective.outbound_names() {
        valid_outbounds.insert(name.to_ascii_lowercase());
    }
    for group in &effective.proxy_groups {
        valid_outbounds.insert(group.name.to_ascii_lowercase());
    }
    if let Some(dns) = &editor.dns {
        validate_upstream_outbounds(&dns.upstreams, &valid_outbounds)?;
        let scoped = effective_for_scope(prepared, None, platform)?;
        scoped.detect_dns_query(None, "example.com", "A")?;
    }
    for (mode, label, override_dns) in [
        (RoutingMode::Global, "Global mode", &editor.mode_overrides.global),
        (RoutingMode::Rule, "Rule mode", &editor.mode_overrides.rule),
        (RoutingMode::Direct, "Direct mode", &editor.mode_overrides.direct),
    ] {
        let Some(override_dns) = override_dns else {
            continue;
        };
        if let Some(upstreams) = &override_dns.upstreams {
            validate_upstream_outbounds(upstreams, &valid_outbounds)?;
        }
        let scoped = effective_for_scope(prepared, Some(mode), platform)
            .map_err(|error| format!("{label} DNS configuration is invalid: {error}"))?;
        scoped
            .detect_dns_query(None, "example.com", "A")
            .map_err(|error| format!("{label} DNS configuration is invalid: {error}"))?;
    }
    Ok(())
}

pub fn detect(
    prepared: &Value,
    draft: Option<&DnsEditorDocument>,
    mode: Option<RoutingMode>,
    domain: &str,
    record_type: &str,
    platform: &str,
) -> Result<DnsDetection, String> {
    let mut candidate = prepared.clone();
    if let Some(draft) = draft {
        apply(&mut candidate, draft, platform)?;
    }
    let scoped = effective_for_scope(&candidate, mode, platform)?;
    scoped.detect_dns_query(None, domain, record_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_prepared() -> Value {
        json!({
            "config": {
                "proxies": [
                    { "name": "HK-1", "type": "socks5", "server": "127.0.0.1", "port": 1080 }
                ],
                "routing": {
                    "mode": "rule",
                    "global": { "outbound": "HK-1" }
                },
                "rules": ["MATCH,DIRECT"]
            },
            "providerResources": {}
        })
    }

    #[test]
    fn inspect_and_roundtrip_full_dns_document() {
        let mut prepared = sample_prepared();
        let editor = DnsEditorDocument {
            dns: Some(DnsEditorConfig {
                upstreams: vec![
                    DnsEditorUpstream {
                        name: "AliDNS DoH".into(),
                        kind: "doh".into(),
                        server: None,
                        port: None,
                        url: Some("https://dns.alidns.com/dns-query".into()),
                        sni: None,
                        bootstrap: vec!["223.5.5.5".into()],
                        outbound: Some("DIRECT".into()),
                        zero_rtt: None,
                    },
                    DnsEditorUpstream {
                        name: "CF DoQ".into(),
                        kind: "doq".into(),
                        server: Some("dns.cloudflare.com".into()),
                        port: Some(853),
                        url: None,
                        sni: Some("cloudflare-dns.com".into()),
                        bootstrap: vec!["1.1.1.1".into()],
                        outbound: Some("HK-1".into()),
                        zero_rtt: Some(false),
                    },
                ],
                routing: Some(DnsEditorRouting {
                    mode: "dns-rules".into(),
                    rules: vec![
                        DnsEditorRule {
                            match_condition: DnsEditorMatch {
                                kind: "domain.suffix".into(),
                                values: vec!["google.com".into()],
                                script: None,
                                geosite: vec![],
                            },
                            upstreams: vec!["CF DoQ".into()],
                        },
                        DnsEditorRule {
                            match_condition: DnsEditorMatch {
                                kind: "query.type".into(),
                                values: vec!["AAAA".into()],
                                script: None,
                                geosite: vec![],
                            },
                            upstreams: vec!["AliDNS DoH".into()],
                        },
                    ],
                    fallback: vec!["AliDNS DoH".into(), "CF DoQ".into()],
                }),
                listen: vec![DnsEditorListener {
                    kind: "plain".into(),
                    address: "127.0.0.1:5353".into(),
                    protocol: None,
                    path: None,
                    raw: None,
                }],
                hijack: vec!["udp:53".into(), "tcp:53".into()],
                timeout_ms: Some(4000),
                max_inflight: Some(128),
                cache_capacity: Some(2048),
                fake_ip: Some(DnsEditorFakeIp {
                    enabled: true,
                    mode: "exclude".into(),
                    domains: vec!["local.test".into()],
                    domain_suffixes: vec!["lan".into()],
                    geosite: vec![],
                    ipv4_range: Some("198.18.0.0/15".into()),
                    ipv6_range: None,
                    ttl_secs: Some(2),
                }),
            }),
            mode_overrides: ModeDnsOverrides {
                global: None,
                rule: None,
                direct: Some(DnsEditorOverride {
                    upstreams: Some(vec![DnsEditorUpstream {
                        name: "System".into(),
                        kind: "system".into(),
                        server: None,
                        port: None,
                        url: None,
                        sni: None,
                        bootstrap: vec![],
                        outbound: None,
                        zero_rtt: None,
                    }]),
                    routing: Some(DnsEditorRouting {
                        mode: "traffic-rules".into(),
                        rules: vec![],
                        fallback: vec![],
                    }),
                    timeout_ms: Some(3000),
                    max_inflight: None,
                }),
            },
        };

        apply(&mut prepared, &editor, "ios").unwrap();
        validate_all_scopes(&prepared, &editor, "ios").unwrap();

        // Preserves existing routing.mode and routing.global.outbound.
        assert_eq!(prepared["config"]["routing"]["mode"], "rule");
        assert_eq!(prepared["config"]["routing"]["global"]["outbound"], "HK-1");

        let reloaded = inspect(document_ref(&prepared), "ios");
        assert_eq!(reloaded, editor);

        let summary = summarize(document_ref(&prepared), "ios");
        assert!(summary.enabled);
        assert_eq!(summary.upstream_count, 2);
        assert_eq!(summary.routing_mode.as_deref(), Some("dns-rules"));
        assert_eq!(summary.rule_count, 2);
        assert!(summary.fake_ip_enabled);
        assert_eq!(summary.mode_overrides, vec!["direct"]);

        // Detect on common scope hits rule 0 for google.com.
        let hit = detect(&prepared, None, None, "maps.google.com", "A", "ios").unwrap();
        assert_eq!(hit.matched_index, Some(0));
        assert_eq!(hit.matched_by, "domain.suffix");
        assert_eq!(hit.upstream, vec!["CF DoQ"]);
        assert!(hit.fake_ip);

        // Detect on direct scope uses direct mode override (traffic-rules + system upstream).
        let direct = detect(
            &prepared,
            None,
            Some(RoutingMode::Direct),
            "maps.google.com",
            "A",
            "ios",
        )
        .unwrap();
        assert_eq!(direct.matched_by, "trafficRules");
        assert_eq!(direct.upstream, vec!["System"]);
    }

    #[test]
    fn disabling_dns_and_overrides_cleans_config_while_preserving_routing() {
        let mut prepared = sample_prepared();
        let enabled = DnsEditorDocument {
            dns: Some(DnsEditorConfig {
                upstreams: vec![DnsEditorUpstream {
                    name: "System".into(),
                    kind: "system".into(),
                    server: None,
                    port: None,
                    url: None,
                    sni: None,
                    bootstrap: vec![],
                    outbound: None,
                    zero_rtt: None,
                }],
                hijack: vec!["udp:53".into()],
                ..Default::default()
            }),
            mode_overrides: ModeDnsOverrides {
                direct: Some(DnsEditorOverride {
                    timeout_ms: Some(2500),
                    ..Default::default()
                }),
                ..Default::default()
            },
        };
        apply(&mut prepared, &enabled, "android").unwrap();
        validate_all_scopes(&prepared, &enabled, "android").unwrap();

        let cleared = DnsEditorDocument::default();
        apply(&mut prepared, &cleared, "android").unwrap();
        validate_all_scopes(&prepared, &cleared, "android").unwrap();

        assert!(prepared["config"].get("dns").is_none());
        assert!(prepared["config"]["routing"].get("direct").is_none());
        assert_eq!(prepared["config"]["routing"]["mode"], "rule");
        assert_eq!(prepared["config"]["routing"]["global"]["outbound"], "HK-1");
    }

    #[test]
    fn preserves_encrypted_listeners_and_rejects_invalid_outbound() {
        let mut prepared = json!({
            "config": {
                "dns": {
                    "upstreams": [{ "name": "local", "type": "udp", "server": "1.1.1.1" }],
                    "listen": [
                        "127.0.0.1:5353",
                        { "type": "doh", "address": "127.0.0.1:8443", "cert": "dns", "path": "/dns-query" }
                    ]
                },
                "rules": ["MATCH,DIRECT"]
            },
            "providerResources": {}
        });
        let inspected = inspect(document_ref(&prepared), "ios");
        assert_eq!(inspected.dns.as_ref().unwrap().listen.len(), 2);
        assert_eq!(inspected.dns.as_ref().unwrap().listen[1].kind, "encrypted");

        apply(&mut prepared, &inspected, "ios").unwrap();
        assert_eq!(
            prepared["config"]["dns"]["listen"][1],
            json!({ "type": "doh", "address": "127.0.0.1:8443", "cert": "dns", "path": "/dns-query" })
        );

        let mut bad = inspected;
        bad.dns.as_mut().unwrap().upstreams[0].outbound = Some("MissingProxy".into());
        apply(&mut prepared, &bad, "ios").unwrap();
        let err = validate_all_scopes(&prepared, &bad, "ios").unwrap_err();
        assert!(err.contains("MissingProxy"));
    }

    #[test]
    fn validates_inline_dns_script_rule() {
        let valid = DnsEditorRule {
            match_condition: DnsEditorMatch {
                kind: "script.inline".into(),
                values: vec![],
                script: Some("query.type === 'AAAA'".into()),
                geosite: vec![],
            },
            upstreams: vec!["primary".into()],
        };
        validate_rule(&valid).unwrap();

        let invalid = DnsEditorRule {
            match_condition: DnsEditorMatch {
                kind: "script.inline".into(),
                values: vec![],
                script: Some("query.type ===".into()),
                geosite: vec![],
            },
            upstreams: vec!["primary".into()],
        };
        assert!(validate_rule(&invalid).is_err());
    }
}
