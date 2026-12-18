//! Cross-format utilities for namespace validation, name deduplication, node ID derivation, rule checks, and protocol validation.
use crate::model::{
    Bandwidth, Hysteria2Port, Network, ProxyKind, ProxyNode, Rate, RuleSet, SectionKind,
    SkippedItem,
};
pub use config_model::names::{
    MAX_NAME, is_builtin_policy, label_error, node_name_error, sanitize_name, truncate_chars,
};
pub use proxy_uri::{normalize_congestion, normalize_udp_mode, parse_hysteria2_ports, parse_uuid};
use std::collections::HashSet;

const MAX_NAMESPACE: usize = 32;
const RESERVED_NAMESPACES: [&str; 6] = ["cage", "local", "pass", "direct", "reject", "tag"];

/// Validates a subscription namespace identifier: empty means the root scope; non-empty must match `[a-z][a-z0-9_-]{0,31}` and avoid reserved words.
pub fn validate_namespace(namespace: &str) -> Result<(), String> {
    if namespace.is_empty() {
        return Ok(());
    }
    if namespace.len() > MAX_NAMESPACE {
        return Err(format!(
            "Namespace '{namespace}' cannot exceed {MAX_NAMESPACE} characters"
        ));
    }
    let mut bytes = namespace.bytes();
    let valid = bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(format!(
            "Namespace '{namespace}' must start with a lowercase letter and contain only lowercase letters, digits, underscores, or hyphens"
        ));
    }
    if RESERVED_NAMESPACES.contains(&namespace) {
        return Err(format!("Namespace '{namespace}' is reserved"));
    }
    Ok(())
}

/// Case-insensitive deduplicator within a single namespace to prevent collisions across subscriptions.
#[derive(Debug, Default)]
pub struct UniqueNames {
    taken_lower: HashSet<String>,
    taken_ids: HashSet<String>,
}

impl UniqueNames {
    pub fn claim(&mut self, desired: &str, fallback: &str) -> String {
        let base = sanitize_name(Some(desired), fallback);
        if self.taken_lower.insert(base.to_ascii_lowercase()) {
            return base;
        }
        for suffix in 2.. {
            let tail = format!(" #{suffix}");
            let head = truncate_chars(&base, MAX_NAME.saturating_sub(tail.chars().count()));
            let candidate = format!("{head}{tail}");
            if self.taken_lower.insert(candidate.to_ascii_lowercase()) {
                return candidate;
            }
        }
        unreachable!()
    }

    pub fn try_reserve(&mut self, exact: &str) -> bool {
        self.taken_lower.insert(exact.to_ascii_lowercase())
    }

    /// Guarantees that every `ProxyNode.id` produced in a single parse pass is unique (appending a suffix when multiple nodes share a backend IP/port).
    pub fn claim_id(&mut self, base_id: &str) -> String {
        let base = truncate_chars(base_id, 128);
        if self.taken_ids.insert(base.to_ascii_lowercase()) {
            return base;
        }
        for suffix in 2.. {
            let tail = format!("_{suffix}");
            let head = truncate_chars(&base, 128usize.saturating_sub(tail.len()));
            let candidate = format!("{head}{tail}");
            if self.taken_ids.insert(candidate.to_ascii_lowercase()) {
                return candidate;
            }
        }
        unreachable!()
    }
}

/// Derives a stable namespace-isolated node ID (ASCII alphanumerics plus `_`/`-`, up to 128 characters).
pub fn derive_node_id(namespace: &str, remote_id: Option<&str>, fingerprint: &str) -> String {
    if let Some(raw_id) = remote_id.map(str::trim).filter(|id| !id.is_empty()) {
        let sanitized: String = raw_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !sanitized.is_empty() && sanitized == raw_id {
            let candidate = if namespace.is_empty() {
                sanitized
            } else {
                format!("sub_{namespace}_{sanitized}")
            };
            if candidate.len() <= 128 {
                return candidate;
            }
        }
    }
    let hash = fnv1a_128(&format!(
        "{namespace}\0{}\0{fingerprint}",
        remote_id.unwrap_or("")
    ));
    if namespace.is_empty() {
        format!("sub_{hash}")
    } else {
        format!("sub_{namespace}_{hash}")
    }
}

fn fnv1a_128(input: &str) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for byte in input.as_bytes() {
        h1 ^= u64::from(*byte);
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= u64::from(*byte).wrapping_add(0x9e);
        h2 = h2.wrapping_mul(0x100000001b3);
    }
    format!("{h1:016x}{h2:016x}")
}

/// Generates a consistent protocol fingerprint for ID derivation, excluding the node display name.
pub fn proxy_fingerprint(kind: &ProxyKind) -> String {
    serde_json::to_string(kind).unwrap_or_default()
}

pub fn validate_server(server: &str, port: u16) -> Result<(), String> {
    if server.is_empty()
        || server.len() > 253
        || server
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == 0)
        || port == 0
    {
        return Err("Invalid server address or port".into());
    }
    Ok(())
}

pub fn validate_sni(sni: Option<&str>) -> Result<Option<String>, String> {
    match sni.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => {
            if value
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte == 0)
            {
                return Err("SNI contains invalid whitespace or control characters".into());
            }
            Ok(Some(value.to_owned()))
        }
        None => Ok(None),
    }
}

pub fn validate_ws_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
        || path.contains('#')
    {
        return Err(format!("Invalid WebSocket path '{path}'"));
    }
    Ok(())
}

pub fn validate_alpn(alpn: &[String]) -> Result<(), String> {
    if alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
        return Err("Invalid ALPN parameter".into());
    }
    Ok(())
}

/// Validates core [`ProxyKind`] parameters consistently with Cage's core rules.
pub fn validate_proxy_kind(kind: &ProxyKind) -> Result<(), String> {
    match kind {
        ProxyKind::WarpL4(w) => validate_server(&w.server, w.port),
        ProxyKind::Socks5(socks) => {
            validate_server(&socks.server, socks.port)?;
            socks.validate_transport().map_err(str::to_owned)
        }
        ProxyKind::Http(http) => {
            validate_server(&http.server, http.port)?;
            http.validate_transport().map_err(str::to_owned)
        }
        ProxyKind::Hysteria2 {
            server,
            port,
            hop_interval,
            password,
            sni,
            obfs_password,
            ..
        } => {
            let first_port = match port {
                Hysteria2Port::Single(p) => *p,
                Hysteria2Port::Hopping(spec) => {
                    let (_, hopping) = parse_hysteria2_ports(spec)?;
                    if !hopping {
                        return Err("Port hopping requires at least two ports".into());
                    }
                    443
                }
            };
            validate_server(server, first_port)?;
            if password.is_empty() {
                return Err("Password cannot be empty".into());
            }
            if password.bytes().any(|b| b < 32 && b != 9 || b == 127) {
                return Err("Password contains unsupported characters".into());
            }
            if hop_interval.is_some_and(|i| i < 5) {
                return Err("Hop interval must be at least 5 seconds".into());
            }
            if obfs_password.as_ref().is_some_and(|p| p.len() < 4) {
                return Err("Obfuscation password is too short".into());
            }
            validate_sni(sni.as_deref())?;
            Ok(())
        }
        ProxyKind::Tuic {
            server,
            port,
            uuid,
            password,
            sni,
            alpn,
            ..
        } => {
            validate_server(server, *port)?;
            if parse_uuid(uuid).is_none() {
                return Err("Invalid UUID".into());
            }
            if password.is_empty() {
                return Err("Password cannot be empty".into());
            }
            validate_sni(sni.as_deref())?;
            if alpn.is_empty() {
                return Err("ALPN cannot be empty".into());
            }
            validate_alpn(alpn)?;
            Ok(())
        }
        ProxyKind::CageCable {
            server,
            port,
            uuid,
            psk,
            sni,
            path,
            ..
        } => {
            validate_server(server, *port)?;
            if parse_uuid(uuid).is_none() {
                return Err("Invalid UUID".into());
            }
            if psk.is_empty() {
                return Err("PSK cannot be empty".into());
            }
            validate_sni(sni.as_deref())?;
            if let Some(p) = path.as_deref() {
                validate_ws_path(p)?;
            }
            Ok(())
        }
        ProxyKind::CageWire {
            server,
            port,
            uuid,
            psk,
            tls,
            ..
        } => {
            validate_server(server, *port)?;
            if parse_uuid(uuid).is_none() || psk.is_empty() {
                return Err("Invalid Cage Wire credentials".into());
            }
            validate_sni(tls.sni.as_deref()).map(|_| ())
        }
        ProxyKind::Vless {
            flow,
            server,
            port,
            uuid,
            tls,
            sni,
            alpn,
            network,
            ws_path,
            grpc_service_name,
            ..
        } => {
            validate_server(server, *port)?;
            if parse_uuid(uuid).is_none() {
                return Err("Invalid UUID".into());
            }
            validate_sni(sni.as_deref())?;
            validate_alpn(alpn)?;
            if let Some(flow) = flow.as_deref().filter(|f| !f.is_empty()) {
                if flow != "xtls-rprx-vision" {
                    return Err(format!("Unsupported VLESS flow '{flow}'"));
                }
                if !*tls || *network != Network::Tcp {
                    return Err("Vision flow requires TCP + TLS".into());
                }
            }
            if *network != Network::Grpc && grpc_service_name.is_some() {
                return Err("gRPC service name is only valid with gRPC transport".into());
            }
            if *tls && *network == Network::Grpc && !alpn.is_empty() && alpn.as_slice() != ["h2"] {
                return Err("gRPC transport requires h2 ALPN".into());
            }
            if *network == Network::Ws {
                validate_ws_path(ws_path)?;
            }
            Ok(())
        }
        ProxyKind::AnyTls {
            server,
            port,
            password,
            sni,
            alpn,
            ..
        } => {
            validate_server(server, *port)?;
            if password.is_empty() {
                return Err("Password cannot be empty".into());
            }
            validate_sni(sni.as_deref())?;
            validate_alpn(alpn)
        }
        ProxyKind::Trojan {
            server,
            port,
            password,
            sni,
            alpn,
            network,
            ws_path,
            grpc_service_name,
            ..
        } => {
            validate_server(server, *port)?;
            if password.is_empty() {
                return Err("Password cannot be empty".into());
            }
            validate_sni(sni.as_deref())?;
            validate_alpn(alpn)?;
            if *network != Network::Grpc && grpc_service_name.is_some() {
                return Err("gRPC service name is only valid with gRPC transport".into());
            }
            if *network == Network::Grpc && !alpn.is_empty() && alpn.as_slice() != ["h2"] {
                return Err("gRPC transport requires h2 ALPN".into());
            }
            if *network == Network::Ws {
                validate_ws_path(ws_path)?;
            }
            Ok(())
        }
    }
}

/// Parses bandwidth rates such as `"100 Mbps"` or `"100"` (treated as Mbps when an integer is given).
pub fn parse_mbps_rate(raw: &serde_json::Value) -> Option<Rate> {
    match raw {
        serde_json::Value::Number(n) => n
            .as_u64()
            .filter(|&v| v > 0)
            .map(|v| Rate::Text(format!("{v}mbps"))),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let normalized = trimmed.replace(' ', "");
            if normalized.chars().all(|c| c.is_ascii_digit() || c == '.') {
                Some(Rate::Text(format!("{normalized}mbps")))
            } else {
                Some(Rate::Text(trimmed.to_owned()))
            }
        }
        _ => None,
    }
}

pub fn make_bandwidth(up: Option<Rate>, down: Option<Rate>) -> Option<Bandwidth> {
    match (up, down) {
        (None, None) => None,
        (upload, download) => Some(Bandwidth::Directions(config_model::v1::RateLimit {
            upload,
            download,
        })),
    }
}

/// Parses durations such as `"3m"`, `"300s"`, or `"1h30m"` into seconds (clamped to the `30..=3600` proxy-group check range or kept as-is).
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut num = String::new();
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(plain) = s.parse::<u64>() {
        return Some(plain);
    }
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
            continue;
        }
        let val: u64 = num.parse().ok()?;
        num.clear();
        let mult = match ch {
            's' | 'S' => 1,
            'm' | 'M' => 60,
            'h' | 'H' => 3600,
            'd' | 'D' => 86400,
            _ => return None,
        };
        total = total.checked_add(val.checked_mul(mult)?)?;
    }
    if !num.is_empty() {
        return None;
    }
    Some(total)
}

pub fn clamp_check_interval(secs: u64) -> u64 {
    secs.clamp(30, 3600)
}

/// Normalizes a `ProxyNode` before emitting it: validates name/ID/parameters and deduplicates.
pub fn finalize_proxy(
    namespace: &str,
    mut proxy: ProxyNode,
    remote_id: Option<&str>,
    names: &mut UniqueNames,
) -> Result<ProxyNode, String> {
    validate_proxy_kind(&proxy.kind)?;
    let fallback = format!("Node-{}", names.taken_lower.len() + 1);
    proxy.name = names.claim(&proxy.name, &fallback);
    if let Some(country) = &proxy.country {
        let trimmed = country.trim().to_ascii_uppercase();
        proxy.country = (trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()))
            .then_some(trimmed);
    }
    proxy.tags = proxy
        .tags
        .into_iter()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty() && label_error(t, "tag").is_none())
        .collect();
    let raw_id = if proxy.id.is_none() || !namespace.is_empty() {
        let effective_remote = remote_id.or(proxy.id.as_deref());
        let fp = proxy_fingerprint(&proxy.kind);
        derive_node_id(namespace, effective_remote, &fp)
    } else {
        proxy.id.take().unwrap()
    };
    proxy.id = Some(names.claim_id(&raw_id));
    Ok(proxy)
}

/// Validates and normalizes a single Clash/Cage rule line, handling namespace isolation for `RULE-SET` and `TAG`.
pub fn normalize_rule_line(
    raw: &str,
    namespace: &str,
    valid_targets: &HashSet<String>,
    valid_rule_sets: &HashSet<String>,
    valid_scripts: Option<&HashSet<String>>,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err("Empty line or comment".into());
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return Err("Rule has too few fields".into());
    }
    let kind_upper = parts[0].to_ascii_uppercase();
    if matches!(kind_upper.as_str(), "AND" | "OR" | "NOT") {
        // Keep the original structure of compound logical rules, checking only the trailing policy and optional no-resolve.
        let (target_raw, no_resolve) = split_rule_tail(trimmed)?;
        let target = resolve_rule_target(target_raw, valid_targets)?;
        let prefix = trimmed[..trimmed.rfind(',').unwrap()].trim_end();
        let prefix = if no_resolve {
            prefix[..prefix.rfind(',').unwrap()].trim_end()
        } else {
            prefix
        };
        return Ok(format!("{prefix},{target}"));
    }

    if kind_upper == "MATCH" {
        if parts.len() != 2 {
            return Err("Invalid MATCH rule format".into());
        }
        let target = resolve_rule_target(parts[1], valid_targets)?;
        return Ok(format!("MATCH,{target}"));
    }

    if parts.len() < 3 || parts.len() > 4 {
        return Err(format!("Unsupported field count for rule type '{}'", parts[0]));
    }
    if parts.len() == 4 && !parts[3].eq_ignore_ascii_case("no-resolve") {
        return Err(format!("Unsupported rule option '{}'", parts[3]));
    }

    let value = parts[1];
    if value.is_empty() {
        return Err("Rule match value cannot be empty".into());
    }

    let mapped_kind = match kind_upper.as_str() {
        "DOMAIN" | "DOMAIN.NAME" => "DOMAIN",
        "DOMAIN-SUFFIX" | "DOMAIN.SUFFIX" => "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD" | "DOMAIN.KEYWORD" => "DOMAIN-KEYWORD",
        "IP-CIDR" | "IP-CIDR6" | "DST.IP" => {
            if kind_upper == "IP-CIDR6" {
                "IP-CIDR6"
            } else {
                "IP-CIDR"
            }
        }
        "SRC-IP-CIDR" | "SRC.IP" => "SRC-IP-CIDR",
        "GEOIP" | "DST.IP.GEO" => "GEOIP",
        "GEOSITE" | "DOMAIN.GEO" => "GEOSITE",
        "DST-PORT" | "DST.PORT" => {
            value
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| format!("Invalid or unsupported destination port '{value}'"))?;
            "DST-PORT"
        }
        "SRC-PORT" | "SRC.PORT" => {
            value
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| format!("Invalid or unsupported source port '{value}'"))?;
            "SRC-PORT"
        }
        "NETWORK" => "NETWORK",
        "PROTOCOL" => "PROTOCOL",
        "PROCESS-NAME" | "APP.NAME" => "PROCESS-NAME",
        "PROCESS-PATH-REGEX" | "APP.PATH-REGEX" => "PROCESS-PATH-REGEX",
        "BUNDLE-ID" | "APP.BUNDLE-ID" => "BUNDLE-ID",
        "SIGNING-ID" | "APP.SIGNING-ID" => "SIGNING-ID",
        "OWNER-BUNDLE-ID" | "APP.OWNER-BUNDLE-ID" => "OWNER-BUNDLE-ID",
        "INBOUND" | "INBOUND.NAME" => "INBOUND",
        "INBOUND-PROTO" | "INBOUND.PROTO" => "INBOUND-PROTO",
        "INBOUND-PORT" | "INBOUND.PORT" => "INBOUND-PORT",
        "RULE-SET" | "RULE.SET" => {
            if !valid_rule_sets.contains(&value.to_ascii_lowercase()) {
                return Err(format!("Rule set '{value}' is not inlined or not supported"));
            }
            "RULE-SET"
        }
        "SCRIPT.REF" if valid_scripts.is_some() => {
            if !valid_scripts.unwrap().contains(&value.to_lowercase()) {
                return Err(format!("Script '{value}' does not exist"));
            }
            "script.ref"
        }
        "TAG" => {
            if value.contains(',') || value.contains('"') {
                return Err("Complex TAG expressions cannot be automatically rewritten".into());
            }
            let scoped = match value.split_once('=') {
                Some((k, v)) => format!("{}={}", scope_tag(k, namespace), v.trim()),
                None => scope_tag(value, namespace),
            };
            let target = resolve_rule_target(parts[2], valid_targets)?;
            return Ok(format!("TAG,{scoped},{target}"));
        }
        other => return Err(format!("Unsupported rule type '{other}'")),
    };

    let target = resolve_rule_target(parts[2], valid_targets)?;
    Ok(format!("{mapped_kind},{value},{target}"))
}

fn split_rule_tail(line: &str) -> Result<(&str, bool), String> {
    let mut iter = line.rsplitn(3, ',');
    let last = iter.next().ok_or("Missing policy")?.trim();
    if last.eq_ignore_ascii_case("no-resolve") {
        let target = iter.next().ok_or("Missing policy")?.trim();
        Ok((target, true))
    } else {
        Ok((last, false))
    }
}

pub(crate) fn resolve_rule_target(
    raw: &str,
    valid_targets: &HashSet<String>,
) -> Result<String, String> {
    let target = raw.trim();
    if target.is_empty() {
        return Err("Missing policy".into());
    }
    if target.eq_ignore_ascii_case("PASS") {
        return Ok("PASS".into());
    }
    if target.eq_ignore_ascii_case("DIRECT") {
        return Ok("DIRECT".into());
    }
    if target.eq_ignore_ascii_case("REJECT") || target.eq_ignore_ascii_case("REJECT-DROP") {
        return Ok("REJECT".into());
    }
    if valid_targets.contains(&target.to_ascii_lowercase()) {
        return Ok(target.to_owned());
    }
    Err(format!("Target policy '{target}' is not in the parsed subscription"))
}

/// Scopes an unprefixed tag into `<namespace>:<key>` when the subscription belongs to a non-empty namespace.
pub fn scope_tag(raw: &str, namespace: &str) -> String {
    let trimmed = raw.trim();
    if namespace.is_empty() || trimmed.contains(':') {
        return trimmed.to_owned();
    }
    format!("{namespace}:{trimmed}")
}

/// Collects valid policy target names after parsing a complete subscription (used when normalizing `rules`).
pub fn build_valid_targets(
    proxies: &[ProxyNode],
    endpoints: &[crate::model::EndpointNode],
    groups: &[crate::model::ProxyGroup],
) -> HashSet<String> {
    proxies
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .chain(endpoints.iter().map(|e| e.name.to_ascii_lowercase()))
        .chain(groups.iter().map(|g| g.name.to_ascii_lowercase()))
        .collect()
}

pub fn skipped(section: SectionKind, name: Option<&str>, reason: impl Into<String>) -> SkippedItem {
    SkippedItem {
        section,
        name: name.map(str::to_owned),
        reason: reason.into(),
    }
}

/// Clears dangling `dialer` references whose target does not exist among nodes/endpoints in the same namespace, recording a skipped notice.
pub fn prune_dangling_dialers(
    proxies: &mut [ProxyNode],
    endpoints: &mut [crate::model::EndpointNode],
    skipped_items: &mut Vec<SkippedItem>,
) {
    let valid: HashSet<String> = proxies
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .chain(endpoints.iter().map(|e| e.name.to_ascii_lowercase()))
        .collect();
    for proxy in proxies {
        if let Some(dialer) = &proxy.dialer
            && !dialer.eq_ignore_ascii_case("DIRECT")
            && !valid.contains(&dialer.to_ascii_lowercase())
        {
            skipped_items.push(skipped(
                SectionKind::Proxy,
                Some(&proxy.name),
                format!("Dialer proxy '{dialer}' was not imported; cleared dialer reference"),
            ));
            proxy.dialer = None;
        }
    }
    for endpoint in endpoints {
        if let Some(dialer) = &endpoint.dialer
            && !dialer.eq_ignore_ascii_case("DIRECT")
            && !valid.contains(&dialer.to_ascii_lowercase())
        {
            skipped_items.push(skipped(
                SectionKind::Endpoint,
                Some(&endpoint.name),
                format!("Dialer proxy '{dialer}' was not imported; cleared dialer reference"),
            ));
            endpoint.dialer = None;
        }
    }
}

pub fn empty_rule_set_names(rule_sets: &[RuleSet]) -> HashSet<String> {
    rule_sets
        .iter()
        .map(|s| s.name.to_ascii_lowercase())
        .collect()
}
