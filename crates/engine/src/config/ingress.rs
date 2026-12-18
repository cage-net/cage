//! Server front-end entry (`ingress`) configuration and route-matching helpers.
use super::{AdaptiveProtocol, InboundConfig, InboundKind, InboundTls, Network, listen_addresses};
use http::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, SocketAddr},
};

/// Whole-connection handoff capabilities and per-request HTTP versions supported by a shared ingress target.
#[derive(Clone, Copy)]
pub struct IngressCapabilities {
    pub tcp_connection: bool,
    pub h3_connection: bool,
    pub(super) request_alpn: &'static [&'static str],
    /// An empty slice indicates the protocol specifies no TCP ALPN.
    pub(super) tcp_alpn: &'static [&'static str],
}

impl IngressCapabilities {
    pub fn supports_request(&self, alpn: &str) -> bool {
        self.request_alpn.contains(&alpn)
    }
}

impl InboundConfig {
    pub fn ingress_capabilities(&self) -> Option<IngressCapabilities> {
        use InboundKind::*;

        let tcp = IngressCapabilities {
            tcp_connection: true,
            h3_connection: false,
            tcp_alpn: &[],
            request_alpn: &[],
        };
        Some(match self.kind {
            Mixed | Socks5 | Transparent | Tun => return None,
            CageWire => IngressCapabilities {
                tcp_connection: false,
                h3_connection: false,
                tcp_alpn: &["http/1.1"],
                request_alpn: &["http/1.1"],
            },
            AnyTls => tcp,
            Tuic | Hysteria2 => IngressCapabilities {
                tcp_connection: false,
                h3_connection: true,
                ..tcp
            },
            Vless | Trojan => {
                let alpn: &[&str] = match self.network {
                    Network::Tcp => &[],
                    Network::Ws => &["http/1.1"],
                    Network::Grpc => &["h2"],
                };
                IngressCapabilities {
                    tcp_alpn: alpn,
                    request_alpn: alpn,
                    ..tcp
                }
            }
            Http | CageCable => IngressCapabilities {
                h3_connection: true,
                tcp_alpn: &["h2", "http/1.1"],
                request_alpn: if self.kind == CageCable {
                    &["h2", "http/1.1", "h3"]
                } else {
                    &[]
                },
                ..tcp
            },
            Adaptive => {
                let protocols = self.effective_adaptive_protocols();
                let http = protocols.contains(&AdaptiveProtocol::Http);
                let tcp_alpn: &[&str] = if http {
                    &["h2", "http/1.1"]
                } else if protocols
                    .iter()
                    .any(|p| matches!(p, AdaptiveProtocol::Vless | AdaptiveProtocol::Trojan))
                {
                    &["http/1.1"]
                } else {
                    &[]
                };
                IngressCapabilities {
                    h3_connection: http
                        || protocols.iter().any(|p| {
                            matches!(p, AdaptiveProtocol::Tuic | AdaptiveProtocol::Hysteria2)
                        }),
                    tcp_alpn,
                    ..tcp
                }
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[serde(remote = "Self")]
pub struct IngressConfig {
    pub name: String,
    /// Listen address(es), accepting a single address or an array in the same format as `inbounds[].listen`.
    #[serde(with = "listen_addresses")]
    pub listen: Vec<SocketAddr>,
    pub tls: InboundTls,
    /// Also bind the same UDP port to serve HTTP/3.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub h3: bool,
    /// Preserve the presence of a paused feature for platform merging.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub h3_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_controller: Option<super::CongestionController>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<IngressRoute>,
    /// Default fallback upstream when no HTTP route matches; returns `404` if omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngressRoute {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<IngressRouteLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Exact HTTP request header matches; all entries must match, with case-insensitive header names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, String>>,
    /// Optional: require whether the connection was accepted via ECH (only allowed when `ingress.tls.ech` is enabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh: Option<dns::ListenerAccess>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IngressRouteLevel {
    Connection,
    Http,
}

impl IngressRoute {
    /// Routes with HTTP request predicates are HTTP request-level routes.
    pub fn is_http(&self) -> bool {
        self.level == Some(IngressRouteLevel::Http)
            || self.doh.is_some()
            || self.host.is_some()
            || self.path.is_some()
            || self.path_prefix.is_some()
            || self.headers.is_some()
    }

    /// Validate and precompile header predicates so runtime only performs HeaderMap lookups and value comparisons.
    pub fn compile_headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
        let Some(headers) = &self.headers else {
            return Ok(Vec::new());
        };
        if headers.is_empty() {
            return Err("headers must contain at least one header match condition".into());
        }
        let mut compiled = Vec::with_capacity(headers.len());
        let mut seen = HashSet::with_capacity(headers.len());
        for (name, value) in headers {
            let header = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("Invalid header name: {name}"))?;
            if !seen.insert(header.clone()) {
                return Err(format!("Duplicate header name: {name}"));
            }
            let value = HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_| format!("Invalid match value for header '{name}'"))?;
            compiled.push((header, value));
        }
        Ok(compiled)
    }

    /// Routes containing only connection metadata predicates are connection-level routes.
    pub fn is_connection(&self) -> bool {
        !self.is_http()
    }

    /// Catch-all connection-level route with no match predicates.
    pub fn is_unconditional_connection(&self) -> bool {
        self.is_connection() && self.sni.is_none() && self.alpn.is_none() && self.ech.is_none()
    }
}

/// Normalize a configured hostname pattern (exact domain/IP, or single-level wildcard `*.example.com`).
pub fn normalize_hostname_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains(['/', '?', '#', '@'])
    {
        return Err(format!("Invalid hostname pattern: {raw}"));
    }
    if let Some(suffix) = trimmed.strip_prefix("*.") {
        if suffix.contains('*') {
            return Err(format!(
                "Hostname pattern '{raw}' only supports single-level wildcards"
            ));
        }
        let normalized = normalize_dns_name(suffix)
            .ok_or_else(|| format!("Invalid wildcard hostname pattern: {raw}"))?;
        return Ok(format!("*.{normalized}"));
    }
    if trimmed.contains('*') {
        return Err(format!(
            "Hostname pattern '{raw}' only supports '*.domain' wildcards"
        ));
    }
    if let Some(bracketed) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = bracketed.parse::<IpAddr>() {
            return Ok(ip.to_string());
        }
        return Err(format!("Invalid hostname pattern: {raw}"));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    normalize_dns_name(trimmed).ok_or_else(|| format!("Invalid hostname pattern: {raw}"))
}

fn normalize_dns_name(raw: &str) -> Option<String> {
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() || stripped.len() > 253 {
        return None;
    }
    for label in stripped.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(stripped.to_ascii_lowercase())
}

/// Strip port and IPv6 brackets from HTTP `Host`/`:authority`, lowercasing and trimming any trailing dot.
pub fn normalize_http_host(authority: &str) -> Option<String> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.contains(['/', '?', '#', '@']) {
        return None;
    }
    let host = if let Some(after) = trimmed.strip_prefix('[') {
        let (ip, rest) = after.split_once(']')?;
        if !rest.is_empty()
            && !rest
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok())
        {
            return None;
        }
        ip
    } else if let Some((host, port)) = trimmed.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            host
        } else {
            return None;
        }
    } else {
        trimmed
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    normalize_dns_name(host)
}

/// Normalize a TLS SNI hostname (lowercase and strip trailing dot).
pub fn normalize_sni(sni: &str) -> Option<String> {
    let trimmed = sni.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    normalize_dns_name(trimmed)
}

/// Check whether a normalized pattern (exact or `*.suffix`) matches a normalized hostname.
pub fn matches_hostname(normalized_pattern: &str, normalized_value: &str) -> bool {
    if let Some(suffix) = normalized_pattern.strip_prefix("*.") {
        let Some(prefix) = normalized_value
            .strip_suffix(suffix)
            .and_then(|head| head.strip_suffix('.'))
        else {
            return false;
        };
        !prefix.is_empty() && !prefix.contains('.')
    } else {
        normalized_pattern == normalized_value
    }
}

/// Check whether two normalized hostname patterns overlap (used to detect connection-level vs. HTTP-level route conflicts).
pub fn hostname_patterns_overlap(a: &str, b: &str) -> bool {
    match (a.strip_prefix("*."), b.strip_prefix("*.")) {
        (Some(sa), Some(sb)) => sa == sb,
        (Some(_), None) => matches_hostname(a, b),
        (None, Some(_)) => matches_hostname(b, a),
        (None, None) => a == b,
    }
}

pub(crate) fn valid_origin_form_path(path: &str) -> bool {
    path.starts_with('/')
        && path.is_ascii()
        && !path.contains('#')
        && !path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        && path
            .parse::<http::uri::PathAndQuery>()
            .is_ok_and(|parsed| parsed.as_str() == path)
}

/// Validate an HTTP route exact path (valid HTTP `origin-form` starting with `/`, with no whitespace, control chars, or `#` fragment).
pub fn validate_http_path(path: &str) -> Result<(), String> {
    if !valid_origin_form_path(path) {
        return Err(format!("Invalid path: {path}"));
    }
    Ok(())
}

/// Validate an HTTP route path prefix (must start with `/`, with no whitespace, control chars, query, or fragment).
pub(super) fn validate_http_path_prefix(path: &str) -> Result<(), String> {
    if !valid_origin_form_path(path) || path.contains('?') {
        return Err(format!("Invalid path: {path}"));
    }
    Ok(())
}

/// Validate a TCP upstream address in `host:port` form.
pub fn is_valid_host_port(raw: &str) -> bool {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw.contains(['/', '?', '#', '@'])
    {
        return false;
    }
    if let Some(after) = raw.strip_prefix('[') {
        after.split_once(']').is_some_and(|(host, suffix)| {
            !host.is_empty()
                && suffix
                    .strip_prefix(':')
                    .is_some_and(|p| p.parse::<u16>().is_ok_and(|port| port != 0))
        })
    } else {
        raw.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty() && !host.contains(':') && port.parse::<u16>().is_ok_and(|p| p != 0)
        })
    }
}

/// Validate an `http://` or `https://` origin URL (no path, query, fragment, or userinfo).
pub fn is_valid_http_origin(raw: &str) -> bool {
    raw.strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .is_some_and(|rest| {
            let auth = rest.strip_suffix('/').unwrap_or(rest);
            if auth.is_empty()
                || auth.contains(['/', '?', '#', '@'])
                || auth.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return false;
            }
            if let Some(bracketed) = auth.strip_prefix('[') {
                bracketed.split_once(']').is_some_and(|(host, suffix)| {
                    !host.is_empty()
                        && (suffix.is_empty()
                            || suffix
                                .strip_prefix(':')
                                .is_some_and(|p| p.parse::<u16>().is_ok_and(|p| p != 0)))
                })
            } else if let Some((host, port)) = auth.rsplit_once(':') {
                !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)
            } else {
                true
            }
        })
}

/// Check whether an HTTP route matches the given path (exact path or query-bearing `origin-form`, or pathname prefix match).
pub fn matches_http_path(
    path: Option<&str>,
    path_prefix: Option<&str>,
    request_path: &str,
) -> bool {
    let clean = request_path.split('?').next().unwrap_or(request_path);
    if let Some(exact) = path {
        return if exact.contains('?') {
            request_path == exact
        } else {
            clean == exact
        };
    }
    if let Some(prefix) = path_prefix {
        return clean.starts_with(prefix);
    }
    true
}

impl IngressConfig {
    /// Return whether this `ingress` activates the HTTP request layer (has any HTTP-level route or a `fallback`).
    pub fn has_http_layer(&self) -> bool {
        self.routes.iter().any(IngressRoute::is_http) || self.fallback.is_some()
    }

    /// Compute the effective TCP ALPN list for this `ingress`.
    pub fn effective_tcp_alpn(&self, inbounds: &[super::InboundConfig]) -> Vec<Vec<u8>> {
        if !self.tls.alpn.is_empty() {
            return self
                .tls
                .alpn
                .iter()
                .filter(|v| !self.h3 || v.as_str() != "h3")
                .map(|v| v.as_bytes().to_vec())
                .collect();
        }
        let mut alpn = Vec::new();
        let mut push_unique = |proto: &[u8]| {
            if !alpn
                .iter()
                .any(|existing: &Vec<u8>| existing.as_slice() == proto)
            {
                alpn.push(proto.to_vec());
            }
        };
        let needs_http = self.has_http_layer()
            || self.routes.iter().any(|route| {
                route.inbound.as_deref().is_some_and(|name| {
                    let name = name.to_lowercase();
                    inbounds
                        .iter()
                        .find(|inb| inb.name.to_lowercase() == name)
                        .is_some_and(|inb| {
                            // Adaptive's TCP fallback accepts HTTP even when only QUIC proxy protocols are enabled.
                            inb.kind == InboundKind::Adaptive
                                || inb
                                    .ingress_capabilities()
                                    .is_some_and(|caps| !caps.tcp_alpn.is_empty())
                        })
                })
            });
        if needs_http {
            push_unique(b"h2");
            push_unique(b"http/1.1");
        }
        for route in &self.routes {
            if let Some(proto) = &route.alpn
                && (!self.h3 || proto != "h3")
            {
                push_unique(proto.as_bytes());
            }
        }
        alpn
    }

    /// Handshake precedence is independent of business route order.
    pub fn ech_sni_rules(&self) -> Result<Vec<(String, bool)>, String> {
        let mut rules = BTreeMap::new();
        for route in &self.routes {
            if let Some(name) = &route.sni {
                let pattern = normalize_hostname_pattern(name)?;
                *rules.entry(pattern).or_insert(true) &= route.ech == Some(true);
            }
        }
        let mut rules: Vec<_> = rules.into_iter().collect();
        rules.sort_by_key(|(pattern, _)| pattern.starts_with("*."));
        Ok(rules)
    }

    /// Compute per-SNI TCP ALPN override rules (exact hostnames take precedence over single-level wildcards).
    pub fn effective_alpn_by_sni(&self) -> Result<Vec<(String, Vec<Vec<u8>>)>, String> {
        let mut exact = Vec::new();
        let mut wild = Vec::new();
        let mut seen = HashSet::new();
        for (pattern, list) in &self.tls.alpn_by_sni {
            let normalized = normalize_hostname_pattern(pattern)?;
            if !seen.insert(normalized.clone()) {
                return Err(format!("Duplicate hostname pattern in alpnBySni: {pattern}"));
            }
            for proto in list {
                if proto.trim().is_empty() || proto != proto.trim() || proto.len() > 255 {
                    return Err(format!(
                        "Invalid ALPN '{proto}' for '{pattern}' in alpnBySni"
                    ));
                }
            }
            let alpn: Vec<Vec<u8>> = list
                .iter()
                .filter(|v| !self.h3 || v.as_str() != "h3")
                .map(|v| v.as_bytes().to_vec())
                .collect();
            if normalized.starts_with("*.") {
                wild.push((normalized, alpn));
            } else {
                exact.push((normalized, alpn));
            }
        }
        exact.extend(wild);
        Ok(exact)
    }
}

impl serde::Serialize for IngressConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct Normalized<'a>(#[serde(with = "IngressConfig")] &'a IngressConfig);
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(Normalized(self)).map_err(serde::ser::Error::custom)?,
        );
        crate::config::document::ingress_encode(&mut value);
        let document: config_model::v1::IngressConfig =
            serde_json::from_value(serde_json::Value::Object(value))
                .map_err(serde::ser::Error::custom)?;
        document.serialize(serializer)
    }
}
impl<'de> serde::Deserialize<'de> for IngressConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let document = config_model::v1::IngressConfig::deserialize(deserializer)?;
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(document).map_err(serde::de::Error::custom)?,
        );
        crate::config::document::ingress_decode(&mut value);
        Self::deserialize(serde_json::Value::Object(value)).map_err(serde::de::Error::custom)
    }
}
