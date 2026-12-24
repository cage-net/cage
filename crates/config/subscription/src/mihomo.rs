//! Mihomo (Clash.Meta) YAML subscription and Proxy-Provider parser.
use crate::common::{
    UniqueNames, build_valid_targets, clamp_check_interval, empty_rule_set_names, finalize_proxy,
    is_builtin_policy, label_error, make_bandwidth, normalize_congestion, normalize_rule_line,
    normalize_udp_mode, parse_hysteria2_ports, parse_mbps_rate, parse_uuid, prune_dangling_dialers,
    sanitize_name, skipped,
};
use crate::headers::{extract_text_directives, merge_meta, parse_headers};
use crate::model::{
    EndpointKind, EndpointNode, ExternalProvider, FormatKind, GroupCheck, GroupSource, GroupType,
    Network, ParseOptions, ParseScope, ParsedBundle, ProviderKind, ProxyGroup, ProxyKind,
    ProxyNode, Rate, RuleSet, RuleSetKind, SectionKind, SkippedItem, TargetFamily,
    WireGuardEndpoint, WireGuardReserved,
};
use crate::{Format, Input, ParseError};
use config_model::{HttpProxy, Socks5Proxy};
use serde::Deserialize;
use serde_saphyr::{DuplicateKeyPolicy, budget, from_str_with_options, options};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Mihomo (Clash.Meta-compatible) YAML format parser.
pub struct Mihomo;

const MAX_YAML_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct RawMihomoDoc {
    #[serde(default)]
    proxies: Vec<RawMihomoProxy>,
    #[serde(default, rename = "proxy-groups")]
    proxy_groups: Vec<RawMihomoGroup>,
    #[serde(default, rename = "proxy-providers")]
    proxy_providers: BTreeMap<String, RawMihomoProvider>,
    #[serde(default, rename = "rule-providers")]
    rule_providers: BTreeMap<String, RawMihomoRuleProvider>,
    #[serde(default)]
    rules: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrInt {
    Int(u64),
    Float(f64),
    Str(String),
}

impl StringOrInt {
    fn as_string(&self) -> String {
        match self {
            Self::Int(v) => v.to_string(),
            Self::Float(v) => v.to_string(),
            Self::Str(s) => s.clone(),
        }
    }

    fn as_rate(&self) -> Option<Rate> {
        let json = match self {
            Self::Int(v) => serde_json::Value::from(*v),
            Self::Float(v) => serde_json::Value::String(v.to_string()),
            Self::Str(s) => serde_json::Value::String(s.clone()),
        };
        parse_mbps_rate(&json)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawReserved {
    Bytes([u8; 3]),
    Vec(Vec<u8>),
    Str(String),
}

#[derive(Deserialize)]
struct RawWsOpts {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct RawGrpcOpts {
    #[serde(default, rename = "grpc-service-name")]
    grpc_service_name: Option<String>,
}

#[derive(Deserialize)]
struct RawMihomoProxy {
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    ports: Option<StringOrInt>,
    #[serde(default, rename = "hop-interval")]
    hop_interval: Option<u64>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    udp: Option<bool>,
    #[serde(default, rename = "name-cert-verify")]
    name_cert_verify: Option<String>,
    #[serde(default)]
    servername: Option<String>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default, rename = "disable-sni")]
    disable_sni: Option<bool>,
    #[serde(default)]
    alpn: Vec<String>,
    #[serde(default, rename = "skip-cert-verify")]
    skip_cert_verify: Option<bool>,
    #[serde(default, rename = "client-fingerprint")]
    client_fingerprint: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default, rename = "ws-opts")]
    ws_opts: Option<RawWsOpts>,
    #[serde(default, rename = "grpc-opts")]
    grpc_opts: Option<RawGrpcOpts>,
    #[serde(default, rename = "reality-opts")]
    reality_opts: Option<serde_json::Value>,
    #[serde(default, rename = "congestion-controller")]
    congestion_controller: Option<String>,
    #[serde(default, rename = "udp-relay-mode")]
    udp_relay_mode: Option<String>,
    #[serde(default, rename = "reduce-rtt")]
    reduce_rtt: Option<bool>,
    #[serde(default)]
    obfs: Option<String>,
    #[serde(default, rename = "obfs-password")]
    obfs_password: Option<String>,
    #[serde(default)]
    up: Option<StringOrInt>,
    #[serde(default)]
    down: Option<StringOrInt>,
    #[serde(default, rename = "dialer-proxy")]
    dialer_proxy: Option<String>,
    #[serde(default, rename = "ip-version")]
    ip_version: Option<String>,
    // WireGuard fields
    #[serde(default, rename = "private-key")]
    private_key: Option<String>,
    #[serde(default, rename = "public-key")]
    public_key: Option<String>,
    #[serde(default, rename = "pre-shared-key")]
    pre_shared_key: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
    #[serde(default)]
    dns: Vec<String>,
    #[serde(default)]
    mtu: Option<u16>,
    #[serde(default)]
    reserved: Option<RawReserved>,
    #[serde(default, rename = "amnezia-wg-option")]
    amnezia_wg_option: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawMihomoGroup {
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    proxies: Vec<String>,
    #[serde(default, rename = "use")]
    use_providers: Vec<String>,
    #[serde(default, rename = "include-all")]
    include_all: bool,
    #[serde(default, rename = "include-all-proxies")]
    include_all_proxies: bool,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default, rename = "exclude-filter")]
    exclude_filter: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct RawMihomoProvider {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct RawMihomoRuleProvider {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    behavior: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    payload: Vec<String>,
}

impl Format for Mihomo {
    fn kind(&self) -> FormatKind {
        FormatKind::Mihomo
    }

    fn name(&self) -> &'static str {
        "Mihomo (Clash YAML)"
    }

    fn matches(&self, input: &Input<'_>) -> bool {
        let Ok(text) = std::str::from_utf8(input.body) else {
            return false;
        };
        let (_, body) = extract_text_directives(text);
        let trimmed = body.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            return false;
        }
        trimmed.lines().any(|raw| {
            let line = raw.trim();
            !line.is_empty()
                && !line.starts_with('#')
                && (line.starts_with("proxies:")
                    || line.starts_with("proxy-groups:")
                    || line.starts_with("proxy-providers:")
                    || line.starts_with("rule-providers:"))
        })
    }

    fn parse(
        &self,
        input: &Input<'_>,
        options_arg: &ParseOptions,
    ) -> Result<ParsedBundle, ParseError> {
        let text = std::str::from_utf8(input.body)
            .map_err(|_| ParseError::new("Subscription content is not valid UTF-8"))?;
        if text.len() > MAX_YAML_BYTES {
            return Err(ParseError::new("Subscription content is too large"));
        }
        let (text_meta, body) = extract_text_directives(text);
        let meta = merge_meta(parse_headers(&input.headers), text_meta);

        let yaml_opts = options! {
            budget: budget! {
                max_reader_input_bytes: Some(MAX_YAML_BYTES),
                max_events: 500_000,
                max_aliases: 10_000,
                max_anchors: 10_000,
                max_depth: 64,
            },
            duplicate_keys: DuplicateKeyPolicy::LastWins,
        };
        let doc: RawMihomoDoc = from_str_with_options(body, yaml_opts)
            .map_err(|err| ParseError::new(format!("Failed to parse Mihomo YAML: {err}")))?;

        let mut names = UniqueNames::default();
        let mut proxies = Vec::new();
        let mut endpoints = Vec::new();
        let mut skipped_items = Vec::new();
        let mut external_providers = Vec::new();

        // Maps original names -> deduplicated names for updating dialer and group references within the same namespace.
        let mut name_map: BTreeMap<String, String> = BTreeMap::new();

        for raw in doc.proxies {
            let raw_name = raw.name.clone();
            if raw.kind.eq_ignore_ascii_case("wireguard") {
                match convert_wireguard(&raw) {
                    Ok(mut ep) => {
                        let claimed = names.claim(&ep.name, "WireGuard");
                        if !raw_name.is_empty() {
                            name_map.insert(raw_name.to_ascii_lowercase(), claimed.clone());
                        }
                        ep.name = claimed;
                        endpoints.push(ep);
                    }
                    Err(reason) => skipped_items.push(skipped(
                        SectionKind::Endpoint,
                        (!raw_name.is_empty()).then_some(raw_name.as_str()),
                        reason,
                    )),
                }
                continue;
            }
            match convert_proxy(&raw) {
                Ok(node) => match finalize_proxy(&options_arg.namespace, node, None, &mut names) {
                    Ok(finalized) => {
                        if !raw_name.is_empty() {
                            name_map.insert(raw_name.to_ascii_lowercase(), finalized.name.clone());
                        }
                        proxies.push(finalized);
                    }
                    Err(reason) => skipped_items.push(skipped(
                        SectionKind::Proxy,
                        (!raw_name.is_empty()).then_some(raw_name.as_str()),
                        reason,
                    )),
                },
                Err(reason) => skipped_items.push(skipped(
                    SectionKind::Proxy,
                    (!raw_name.is_empty()).then_some(raw_name.as_str()),
                    reason,
                )),
            }
        }

        // Update dialer references to deduplicated node names and prune dangling references.
        for proxy in &mut proxies {
            if let Some(dialer) = &proxy.dialer
                && let Some(mapped) = name_map.get(&dialer.to_ascii_lowercase())
            {
                proxy.dialer = Some(mapped.clone());
            }
        }
        for ep in &mut endpoints {
            if let Some(dialer) = &ep.dialer
                && let Some(mapped) = name_map.get(&dialer.to_ascii_lowercase())
            {
                ep.dialer = Some(mapped.clone());
            }
        }
        prune_dangling_dialers(&mut proxies, &mut endpoints, &mut skipped_items);

        for (name, prov) in doc.proxy_providers {
            external_providers.push(ExternalProvider {
                kind: ProviderKind::Proxy,
                name,
                url: prov.url,
                format: None,
                behavior: Some(prov.kind),
            });
        }

        let mut groups = Vec::new();
        let mut rule_sets = Vec::new();
        let mut rules = Vec::new();

        if options_arg.scope == ParseScope::Profile {
            // Process inline rule-providers first; record external URL/file providers in external_providers.
            let mut seen_rule_sets = HashSet::new();
            for (name, prov) in doc.rule_providers {
                if prov.kind.eq_ignore_ascii_case("inline") && !prov.payload.is_empty() {
                    if let Some(err) = label_error(&name, "rule set name") {
                        skipped_items.push(skipped(SectionKind::RuleSet, Some(&name), err));
                        continue;
                    }
                    match convert_rule_provider_payload(
                        prov.behavior.as_deref().unwrap_or("classical"),
                        &prov.payload,
                    ) {
                        Ok(conditions) if !conditions.is_empty() => {
                            if seen_rule_sets.insert(name.to_ascii_lowercase()) {
                                rule_sets.push(RuleSet {
                                    id: None,
                                    name,
                                    icon: None,
                                    kind: RuleSetKind::Rules,
                                    rules: conditions,
                                });
                            }
                        }
                        Ok(_) => skipped_items.push(skipped(
                            SectionKind::RuleSet,
                            Some(&name),
                            "Rule set contains no supported match conditions",
                        )),
                        Err(reason) => {
                            skipped_items.push(skipped(SectionKind::RuleSet, Some(&name), reason))
                        }
                    }
                } else {
                    external_providers.push(ExternalProvider {
                        kind: ProviderKind::Rule,
                        name,
                        url: prov.url,
                        format: prov.format,
                        behavior: prov.behavior,
                    });
                }
            }

            // First pass: collect all valid proxy group names and record mappings so forward references between groups are not dropped.
            let mut raw_groups: Vec<(String, RawMihomoGroup)> = Vec::new();
            for raw in doc.proxy_groups {
                let raw_name = raw.name.clone();
                if let Some(reason) = unsupported_group_reason(&raw) {
                    skipped_items.push(skipped(
                        SectionKind::Group,
                        (!raw_name.is_empty()).then_some(raw_name.as_str()),
                        reason,
                    ));
                    continue;
                }
                if let Some(policy) = builtin_default_for_group(&raw) {
                    if !raw_name.is_empty() {
                        name_map.insert(raw_name.to_ascii_lowercase(), policy.to_owned());
                    }
                    skipped_items.push(skipped(
                        SectionKind::Group,
                        (!raw_name.is_empty()).then_some(raw_name.as_str()),
                        format!("Group defaults to {policy}; rules targeting it were mapped directly to {policy}"),
                    ));
                    continue;
                }
                let claimed = names.claim(&raw_name, "Group");
                if !raw_name.is_empty() {
                    name_map.insert(raw_name.to_ascii_lowercase(), claimed.clone());
                }
                raw_groups.push((claimed, raw));
            }

            let valid_targets = build_group_and_outbound_targets(&proxies, &endpoints, &raw_groups);
            for (claimed_name, raw) in raw_groups {
                match convert_group(
                    &claimed_name,
                    &raw,
                    &name_map,
                    &valid_targets,
                    &mut skipped_items,
                ) {
                    Some(group) => groups.push(group),
                    None => skipped_items.push(skipped(
                        SectionKind::Group,
                        Some(&claimed_name),
                        "Proxy group has no available members; skipped",
                    )),
                }
            }

            let final_targets = build_valid_targets(&proxies, &endpoints, &groups);
            let valid_rule_sets = empty_rule_set_names(&rule_sets);
            for line in doc.rules {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                // Policies in Mihomo rules may refer to renamed nodes/groups; map the trailing policy name before validating.
                let rewritten = rewrite_rule_target(trimmed, &name_map);
                match normalize_rule_line(
                    &rewritten,
                    &options_arg.namespace,
                    &final_targets,
                    &valid_rule_sets,
                    None,
                ) {
                    Ok(normalized) => rules.push(normalized),
                    Err(reason) => {
                        skipped_items.push(skipped(SectionKind::Rule, Some(trimmed), reason))
                    }
                }
            }
        }

        Ok(ParsedBundle {
            format: FormatKind::Mihomo,
            namespace: options_arg.namespace.clone(),
            meta,
            proxies,
            endpoints,
            groups,
            rule_sets,
            scripts: Vec::new(),
            rules: rules.into_iter().map(Into::into).collect(),
            external_providers,
            skipped: skipped_items,
        })
    }
}

fn convert_proxy(raw: &RawMihomoProxy) -> Result<ProxyNode, String> {
    let kind_lower = raw.kind.trim().to_ascii_lowercase();
    let server = raw
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing server address".to_owned())?
        .to_owned();
    let target_family = match raw.ip_version.as_deref().map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("ipv4") => Some(TargetFamily::Ipv4),
        Some(v) if v.eq_ignore_ascii_case("ipv6") => Some(TargetFamily::Ipv6),
        _ => None,
    };
    let dialer = raw
        .dialer_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let bandwidth = make_bandwidth(
        raw.up.as_ref().and_then(StringOrInt::as_rate),
        raw.down.as_ref().and_then(StringOrInt::as_rate),
    );
    let sni = raw
        .servername
        .as_deref()
        .or(raw.sni.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let skip_cert_verify = raw.skip_cert_verify.unwrap_or(false);

    if raw.reality_opts.is_some() {
        return Err("REALITY transport security is not supported".into());
    }

    let kind = match kind_lower.as_str() {
        "vless" => {
            let port = raw.port.ok_or_else(|| "Missing port".to_owned())?;
            let uuid = raw
                .uuid
                .as_deref()
                .and_then(parse_uuid)
                .ok_or_else(|| "Invalid VLESS UUID".to_owned())?;
            let tls = raw.tls.unwrap_or(false);
            let (network, ws_path, ws_host, grpc_service_name) =
                extract_mihomo_transport(raw, true)?;
            ProxyKind::Vless {
                prewarm: None,
                flow: raw
                    .flow
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                server,
                port,
                uuid,
                tls,
                sni,
                alpn: raw.alpn.clone(),
                skip_cert_verify,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
            }
        }
        "anytls" => {
            if raw.tls == Some(false) || extract_mihomo_transport(raw, false)?.0 != Network::Tcp {
                return Err("AnyTLS requires TCP + TLS".into());
            }
            let port = raw.port.ok_or_else(|| "Missing port".to_owned())?;
            let password = raw
                .password
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "AnyTLS is missing password".to_owned())?
                .to_owned();
            ProxyKind::AnyTls {
                multiplex: None,
                server,
                port,
                password,
                sni,
                alpn: raw.alpn.clone(),
                skip_cert_verify,
            }
        }
        "trojan" => {
            let port = raw.port.ok_or_else(|| "Missing port".to_owned())?;
            let password = raw
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Trojan is missing password".to_owned())?
                .to_owned();
            let (network, ws_path, ws_host, grpc_service_name) =
                extract_mihomo_transport(raw, true)?;
            ProxyKind::Trojan {
                server,
                port,
                password,
                sni,
                alpn: raw.alpn.clone(),
                skip_cert_verify,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
            }
        }
        "tuic" => {
            if raw.token.as_deref().is_some_and(|t| !t.is_empty())
                && (raw.uuid.is_none() || raw.password.is_none())
            {
                return Err("TUIC v4 is not supported (only v5 is supported)".into());
            }
            let port = raw.port.ok_or_else(|| "Missing port".to_owned())?;
            let uuid = raw
                .uuid
                .as_deref()
                .and_then(parse_uuid)
                .ok_or_else(|| "Invalid TUIC UUID".to_owned())?;
            let password = raw
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "TUIC is missing password".to_owned())?
                .to_owned();
            let congestion_controller = match raw
                .congestion_controller
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(v) => normalize_congestion(v)?,
                None => config_model::CongestionController::quic_default(),
            };
            let udp_relay_mode = match raw
                .udp_relay_mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(v) => normalize_udp_mode(v)?,
                None => Default::default(),
            };
            let alpn = if raw.alpn.is_empty() {
                vec!["h3".into()]
            } else {
                raw.alpn.clone()
            };
            let effective_sni = if raw.disable_sni.unwrap_or(false) {
                None
            } else {
                sni
            };
            ProxyKind::Tuic {
                server,
                port,
                uuid,
                password,
                sni: effective_sni,
                alpn,
                skip_cert_verify,
                congestion_controller,
                udp_relay_mode,
                zero_rtt: raw.reduce_rtt.unwrap_or(false),
            }
        }
        "hysteria2" => {
            let password = raw
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Hysteria2 is missing password".to_owned())?
                .to_owned();
            let port_spec = raw
                .ports
                .as_ref()
                .map(StringOrInt::as_string)
                .or_else(|| raw.port.map(|p| p.to_string()))
                .ok_or_else(|| "Hysteria2 is missing port".to_owned())?;
            let (port, hopping) = parse_hysteria2_ports(&port_spec)?;
            if let Some(obfs) = raw.obfs.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && !obfs.eq_ignore_ascii_case("none")
                && !obfs.eq_ignore_ascii_case("salamander")
            {
                return Err(format!("Unsupported Hysteria2 obfuscation type '{obfs}'"));
            }
            ProxyKind::Hysteria2 {
                server,
                port,
                hop_interval: if hopping { raw.hop_interval } else { None },
                password,
                sni,
                skip_cert_verify,
                obfs_password: raw
                    .obfs_password
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            }
        }
        "socks5" => ProxyKind::Socks5(Socks5Proxy {
            server,
            port: raw.port.ok_or_else(|| "Missing port".to_owned())?,
            tls: raw.tls.unwrap_or(false),
            sni: sni.filter(|_| raw.tls == Some(true)),
            skip_cert_verify: raw.tls == Some(true) && skip_cert_verify,
            username: raw.username.clone().filter(|value| !value.is_empty()),
            password: raw.password.clone().filter(|value| !value.is_empty()),
            udp: raw.udp,
        }),
        "http" => ProxyKind::Http(HttpProxy {
            server,
            port: raw.port.ok_or_else(|| "Missing port".to_owned())?,
            tls: raw.tls,
            sni: sni.filter(|_| raw.tls == Some(true)),
            skip_cert_verify: raw.tls == Some(true) && skip_cert_verify,
            username: raw.username.clone().filter(|value| !value.is_empty()),
            password: raw.password.clone().filter(|value| !value.is_empty()),
            ..Default::default()
        }),
        other => return Err(format!("Unsupported protocol '{other}'")),
    };

    Ok(ProxyNode {
        quic_version: None,
        id: None,
        tls_verify_name: matches!(&kind, ProxyKind::Socks5(_))
            .then(|| raw.name_cert_verify.clone())
            .flatten(),
        ech: None,
        tls_alpn: None,
        dns: None,
        client_fingerprint: match &kind {
            ProxyKind::Vless { .. }
            | ProxyKind::Trojan { .. }
            | ProxyKind::AnyTls { .. }
            | ProxyKind::Hysteria2 { .. }
            | ProxyKind::Tuic { .. }
            | ProxyKind::Http(_)
            | ProxyKind::Socks5(Socks5Proxy { tls: true, .. }) => raw
                .client_fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_ascii_lowercase),
            _ => None,
        },
        rate_limit: None,
        multiplier: None,
        bandwidth,
        name: raw.name.clone(),
        dialer,
        tags: Vec::new(),
        country: None,
        target_family,
        kind,
    })
}

fn extract_mihomo_transport(
    raw: &RawMihomoProxy,
    allow_grpc: bool,
) -> Result<(Network, String, Option<String>, Option<String>), String> {
    let kind = raw
        .network
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tcp");
    if kind.eq_ignore_ascii_case("tcp") {
        Ok((Network::Tcp, crate::model::default_ws_path(), None, None))
    } else if kind.eq_ignore_ascii_case("ws") {
        let path = raw
            .ws_opts
            .as_ref()
            .and_then(|o| o.path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_owned();
        let host = raw.ws_opts.as_ref().and_then(|o| {
            o.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        });
        Ok((Network::Ws, path, host, None))
    } else if kind.eq_ignore_ascii_case("grpc") {
        if !allow_grpc {
            return Err("This protocol does not support gRPC transport".into());
        }
        let service_name = raw
            .grpc_opts
            .as_ref()
            .and_then(|o| o.grpc_service_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("GunService")
            .to_owned();
        Ok((
            Network::Grpc,
            crate::model::default_ws_path(),
            None,
            Some(service_name),
        ))
    } else {
        Err(format!("Unsupported transport '{kind}'"))
    }
}

fn convert_wireguard(raw: &RawMihomoProxy) -> Result<EndpointNode, String> {
    if raw.amnezia_wg_option.is_some() {
        return Err("AmneziaWG obfuscation extensions are not supported".into());
    }
    let server = raw
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WireGuard is missing server address".to_owned())?
        .to_owned();
    let port = raw.port.unwrap_or(51820);
    if port == 0 {
        return Err("Invalid WireGuard port".into());
    }
    let private_key = raw
        .private_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WireGuard is missing private key".to_owned())?
        .to_owned();
    let peer_public_key = raw
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WireGuard is missing peer public key".to_owned())?
        .to_owned();
    let ipv4 = raw
        .ip
        .as_deref()
        .map(|s| s.split('/').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<Ipv4Addr>()
                .map_err(|_| "Invalid WireGuard IPv4 address".to_owned())
        })
        .transpose()?;
    let ipv6 = raw
        .ipv6
        .as_deref()
        .map(|s| s.split('/').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<Ipv6Addr>()
                .map_err(|_| "Invalid WireGuard IPv6 address".to_owned())
        })
        .transpose()?;
    if ipv4.is_none() && ipv6.is_none() {
        return Err("WireGuard requires at least an IPv4 or IPv6 tunnel address".into());
    }
    let dns = raw
        .dns
        .iter()
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .collect();
    let reserved = match &raw.reserved {
        Some(RawReserved::Bytes(b)) => Some(WireGuardReserved::Bytes(*b)),
        Some(RawReserved::Vec(v)) if v.len() == 3 => {
            Some(WireGuardReserved::Bytes([v[0], v[1], v[2]]))
        }
        Some(RawReserved::Vec(_)) => return Err("WireGuard reserved field must be 3 bytes".into()),
        Some(RawReserved::Str(s)) if !s.trim().is_empty() => {
            Some(WireGuardReserved::Base64(s.trim().to_owned()))
        }
        _ => None,
    };
    let mtu = raw.mtu.unwrap_or(1420);
    if !(576..=1500).contains(&mtu) {
        return Err("WireGuard MTU must be between 576 and 1500".into());
    }
    Ok(EndpointNode {
        name: sanitize_name(Some(&raw.name), "WireGuard"),
        dialer: raw
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        kind: EndpointKind::WireGuard(WireGuardEndpoint {
            server,
            port,
            private_key,
            peer_public_key,
            pre_shared_key: raw
                .pre_shared_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            ipv4,
            ipv6,
            dns,
            mtu,
            keepalive: 25,
            reserved,
        }),
    })
}

fn builtin_default_for_group(raw: &RawMihomoGroup) -> Option<&'static str> {
    if !raw.kind.trim().eq_ignore_ascii_case("select") || raw.include_all || raw.include_all_proxies
    {
        return None;
    }
    let first = raw.proxies.first()?.trim();
    if first.eq_ignore_ascii_case("REJECT") || first.eq_ignore_ascii_case("REJECT-DROP") {
        return Some("REJECT");
    }
    let all_builtin = raw.proxies.iter().all(|m| is_builtin_policy(m));
    if all_builtin && first.eq_ignore_ascii_case("DIRECT") {
        return Some("DIRECT");
    }
    if all_builtin && first.eq_ignore_ascii_case("PASS") {
        return Some("PASS");
    }
    None
}

fn unsupported_group_reason(raw: &RawMihomoGroup) -> Option<String> {
    let kind = raw.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "select" | "url-test" | "fallback") {
        return Some(format!("Unsupported proxy group type '{}'", raw.kind));
    }
    if raw.filter.as_deref().is_some_and(|s| !s.trim().is_empty())
        || raw
            .exclude_filter
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        return Some("Regex group filters (filter / exclude-filter) are not supported".into());
    }
    None
}

fn build_group_and_outbound_targets(
    proxies: &[ProxyNode],
    endpoints: &[EndpointNode],
    raw_groups: &[(String, RawMihomoGroup)],
) -> HashSet<String> {
    proxies
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .chain(endpoints.iter().map(|e| e.name.to_ascii_lowercase()))
        .chain(raw_groups.iter().map(|(name, _)| name.to_ascii_lowercase()))
        .collect()
}

fn convert_group(
    name: &str,
    raw: &RawMihomoGroup,
    name_map: &BTreeMap<String, String>,
    valid_targets: &HashSet<String>,
    skipped_items: &mut Vec<SkippedItem>,
) -> Option<ProxyGroup> {
    let kind = match raw.kind.trim().to_ascii_lowercase().as_str() {
        "url-test" => GroupType::Latency,
        "fallback" => GroupType::Fallback,
        _ => GroupType::Select,
    };
    let check = if kind != GroupType::Select && (raw.url.is_some() || raw.interval.is_some()) {
        let mut c = GroupCheck::default();
        if let Some(url) = raw.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            c.url = url.to_owned();
        }
        if let Some(secs) = raw.interval {
            c.interval_seconds = clamp_check_interval(secs);
        }
        Some(c)
    } else {
        None
    };

    for provider in &raw.use_providers {
        skipped_items.push(skipped(
            SectionKind::Group,
            Some(name),
            format!("External proxy provider '{provider}' has not been fetched/inlined; reference ignored"),
        ));
    }

    if raw.include_all || raw.include_all_proxies {
        return Some(ProxyGroup {
            icon: None,
            name: name.to_owned(),
            kind,
            source: GroupSource::All,
            selected: None,
            check,
            strategy: None,
        });
    }

    let mut members = Vec::new();
    let mut seen = HashSet::new();
    for member in &raw.proxies {
        if is_builtin_policy(member) {
            continue;
        }
        let resolved = name_map
            .get(&member.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| member.clone());
        if is_builtin_policy(&resolved) {
            continue;
        }
        if valid_targets.contains(&resolved.to_ascii_lowercase())
            && !resolved.eq_ignore_ascii_case(name)
        {
            if seen.insert(resolved.to_ascii_lowercase()) {
                members.push(resolved);
            }
        } else {
            skipped_items.push(skipped(
                SectionKind::Group,
                Some(name),
                format!("Member '{member}' was not imported; ignored"),
            ));
        }
    }

    if members.is_empty() {
        return None;
    }

    Some(ProxyGroup {
        icon: None,
        name: name.to_owned(),
        kind,
        source: GroupSource::Manual { members },
        selected: None,
        check,
        strategy: None,
    })
}

fn convert_rule_provider_payload(
    behavior: &str,
    payload: &[String],
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    match behavior.trim().to_ascii_lowercase().as_str() {
        "classical" => {
            for line in payload {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    out.push(trimmed.to_owned());
                }
            }
        }
        "domain" => {
            for line in payload {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some(suffix) = trimmed.strip_prefix("+.") {
                    out.push(format!("DOMAIN-SUFFIX,{suffix}"));
                } else if let Some(suffix) = trimmed.strip_prefix('.') {
                    out.push(format!("DOMAIN-SUFFIX,{suffix}"));
                } else if trimmed.contains('*') {
                    continue;
                } else {
                    out.push(format!("DOMAIN,{trimmed}"));
                }
            }
        }
        "ipcidr" => {
            for line in payload {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if trimmed.contains(':') {
                    out.push(format!("IP-CIDR6,{trimmed}"));
                } else {
                    out.push(format!("IP-CIDR,{trimmed}"));
                }
            }
        }
        other => return Err(format!("Unsupported rule-provider behavior '{other}'")),
    }
    Ok(out)
}

fn rewrite_rule_target(line: &str, name_map: &BTreeMap<String, String>) -> String {
    let mut parts: Vec<&str> = line.split(',').collect();
    if parts.len() < 2 {
        return line.to_owned();
    }
    let idx = if parts
        .last()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("no-resolve"))
        && parts.len() >= 3
    {
        parts.len() - 2
    } else {
        parts.len() - 1
    };
    let raw_target = parts[idx].trim();
    if let Some(mapped) = name_map.get(&raw_target.to_ascii_lowercase()) {
        parts[idx] = mapped.as_str();
        return parts.join(",");
    }
    line.to_owned()
}
