//! sing-box JSON subscription parser (supports 1.11+ `endpoints` / `route.rules.action` and legacy fields).
use crate::common::{
    UniqueNames, build_valid_targets, clamp_check_interval, empty_rule_set_names, finalize_proxy,
    label_error, make_bandwidth, normalize_congestion, normalize_udp_mode, parse_duration_secs,
    parse_hysteria2_ports, parse_uuid, prune_dangling_dialers, sanitize_name, skipped,
};
use crate::headers::{extract_text_directives, merge_meta, parse_headers};
use crate::model::{
    EndpointKind, EndpointNode, ExternalProvider, FormatKind, GroupCheck, GroupSource, GroupType,
    Network, ParseOptions, ParseScope, ParsedBundle, ProviderKind, ProxyGroup, ProxyKind,
    ProxyNode, Rate, RuleSet, RuleSetKind, SectionKind, SkippedItem, WireGuardEndpoint,
    WireGuardReserved,
};
use crate::{Format, Input, ParseError};
use config_model::{HttpProxy, Socks5Proxy};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

/// sing-box JSON subscription format parser.
pub struct SingBox;

#[derive(Deserialize)]
struct RawSingBoxDoc {
    #[serde(default)]
    outbounds: Vec<RawSingBoxOutbound>,
    #[serde(default)]
    endpoints: Vec<RawSingBoxEndpoint>,
    #[serde(default)]
    route: Option<RawSingBoxRoute>,
}

#[derive(Deserialize)]
struct RawTls {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    insecure: bool,
    #[serde(default)]
    alpn: Vec<String>,
    #[serde(default)]
    reality: Option<RawReality>,
    #[serde(default)]
    utls: Option<RawUtls>,
}

#[derive(Deserialize)]
struct RawUtls {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    fingerprint: String,
}

#[derive(Deserialize)]
struct RawReality {
    #[serde(default)]
    enabled: bool,
}

#[derive(Deserialize)]
struct RawTransport {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    service_name: Option<String>,
}

#[derive(Deserialize)]
struct RawMultiplex {
    #[serde(default)]
    enabled: bool,
}

#[derive(Deserialize)]
struct RawObfs {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn to_vec(&self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s.clone()],
            Self::Many(v) => v.clone(),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum U16OrVec {
    One(u16),
    Many(Vec<u16>),
}

impl U16OrVec {
    fn to_vec(&self) -> Vec<u16> {
        match self {
            Self::One(v) => vec![*v],
            Self::Many(v) => v.clone(),
        }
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
struct RawSingBoxOutbound {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    server_port: Option<u16>,
    #[serde(default)]
    server_ports: Vec<String>,
    #[serde(default)]
    hop_interval: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    udp_over_tcp: Option<serde_json::Value>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    tls: Option<RawTls>,
    #[serde(default)]
    transport: Option<RawTransport>,
    #[serde(default)]
    multiplex: Option<RawMultiplex>,
    #[serde(default)]
    congestion_control: Option<String>,
    #[serde(default)]
    udp_relay_mode: Option<String>,
    #[serde(default)]
    zero_rtt_handshake: bool,
    #[serde(default)]
    obfs: Option<RawObfs>,
    #[serde(default)]
    up_mbps: Option<u64>,
    #[serde(default)]
    down_mbps: Option<u64>,
    #[serde(default)]
    detour: Option<String>,
    // Proxy group fields (selector / urltest)
    #[serde(default)]
    outbounds: Vec<String>,
    #[serde(default)]
    default: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    interval: Option<String>,
    // Legacy WireGuard outbound fields
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    peer_public_key: Option<String>,
    #[serde(default)]
    pre_shared_key: Option<String>,
    #[serde(default)]
    local_address: Vec<String>,
    #[serde(default)]
    mtu: Option<u16>,
    #[serde(default)]
    reserved: Option<RawReserved>,
}

#[derive(Deserialize)]
struct RawWgPeer {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    pre_shared_key: Option<String>,
    #[serde(default)]
    reserved: Option<RawReserved>,
}

#[derive(Deserialize)]
struct RawSingBoxEndpoint {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    address: Vec<String>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    mtu: Option<u16>,
    #[serde(default)]
    peers: Vec<RawWgPeer>,
    #[serde(default)]
    detour: Option<String>,
}

#[derive(Deserialize)]
struct RawSingBoxRoute {
    #[serde(default)]
    rules: Vec<RawSingBoxRule>,
    #[serde(default)]
    rule_set: Vec<RawSingBoxRuleSet>,
    #[serde(default, rename = "final")]
    final_outbound: Option<String>,
}

#[derive(Deserialize)]
struct RawSingBoxRuleSet {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    rules: Vec<RawSingBoxRule>,
}

#[derive(Deserialize)]
struct RawSingBoxRule {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    outbound: Option<String>,
    #[serde(default)]
    invert: bool,
    #[serde(default)]
    domain: Option<StringOrVec>,
    #[serde(default)]
    domain_suffix: Option<StringOrVec>,
    #[serde(default)]
    domain_keyword: Option<StringOrVec>,
    #[serde(default)]
    ip_cidr: Option<StringOrVec>,
    #[serde(default)]
    source_ip_cidr: Option<StringOrVec>,
    #[serde(default)]
    port: Option<U16OrVec>,
    #[serde(default)]
    source_port: Option<U16OrVec>,
    #[serde(default)]
    network: Option<StringOrVec>,
    #[serde(default)]
    protocol: Option<StringOrVec>,
    #[serde(default)]
    rule_set: Option<StringOrVec>,
    #[serde(default)]
    process_name: Option<StringOrVec>,
    #[serde(default)]
    ip_is_private: Option<bool>,
    #[serde(default)]
    domain_regex: Option<StringOrVec>,
    #[serde(default)]
    clash_mode: Option<String>,
    #[serde(default)]
    port_range: Option<StringOrVec>,
}

impl Format for SingBox {
    fn kind(&self) -> FormatKind {
        FormatKind::SingBox
    }

    fn name(&self) -> &'static str {
        "sing-box JSON"
    }

    fn matches(&self, input: &Input<'_>) -> bool {
        let Ok(text) = std::str::from_utf8(input.body) else {
            return false;
        };
        let (_, body) = extract_text_directives(text);
        let trimmed = body.trim_start();
        if !trimmed.starts_with('{') {
            return false;
        }
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            return false;
        };
        !map.contains_key("proxies")
            && (map
                .get("outbounds")
                .is_some_and(serde_json::Value::is_array)
                || map
                    .get("endpoints")
                    .is_some_and(serde_json::Value::is_array))
    }

    fn parse(&self, input: &Input<'_>, options: &ParseOptions) -> Result<ParsedBundle, ParseError> {
        let text = std::str::from_utf8(input.body)
            .map_err(|_| ParseError::new("Subscription content is not valid UTF-8"))?;
        let (text_meta, body) = extract_text_directives(text);
        let meta = merge_meta(parse_headers(&input.headers), text_meta);

        let doc: RawSingBoxDoc = serde_json::from_str(body.trim())
            .map_err(|err| ParseError::new(format!("Failed to parse sing-box JSON: {err}")))?;

        let mut names = UniqueNames::default();
        let mut proxies = Vec::new();
        let mut endpoints = Vec::new();
        let mut skipped_items = Vec::new();
        let mut external_providers = Vec::new();

        // Maps tag -> target policy name (including direct -> DIRECT / block -> REJECT).
        let mut tag_map: BTreeMap<String, String> = BTreeMap::new();
        let mut group_outbounds: Vec<(String, RawSingBoxOutbound)> = Vec::new();

        for ep in doc.endpoints {
            if ep.kind.eq_ignore_ascii_case("wireguard") {
                match convert_endpoint_wireguard(&ep) {
                    Ok(mut node) => {
                        let raw_tag = ep.tag.clone();
                        let claimed = names.claim(&node.name, "WireGuard");
                        if !raw_tag.is_empty() {
                            tag_map.insert(raw_tag.to_ascii_lowercase(), claimed.clone());
                        }
                        node.name = claimed;
                        endpoints.push(node);
                    }
                    Err(reason) => skipped_items.push(skipped(
                        SectionKind::Endpoint,
                        (!ep.tag.is_empty()).then_some(ep.tag.as_str()),
                        reason,
                    )),
                }
            } else {
                skipped_items.push(skipped(
                    SectionKind::Endpoint,
                    (!ep.tag.is_empty()).then_some(ep.tag.as_str()),
                    format!("Unsupported endpoint type '{}'", ep.kind),
                ));
            }
        }

        for ob in doc.outbounds {
            let kind_lower = ob.kind.trim().to_ascii_lowercase();
            match kind_lower.as_str() {
                "direct" => {
                    if !ob.tag.is_empty() {
                        tag_map.insert(ob.tag.to_ascii_lowercase(), "DIRECT".into());
                    }
                }
                "block" => {
                    if !ob.tag.is_empty() {
                        tag_map.insert(ob.tag.to_ascii_lowercase(), "REJECT".into());
                    }
                }
                "dns" => {
                    // DNS outbounds are handled by Cage's internal DNS engine; skip without recording a node failure.
                }
                "selector" | "urltest" => {
                    if options.scope == ParseScope::Profile {
                        let raw_tag = ob.tag.clone();
                        let claimed = names.claim(&raw_tag, "Group");
                        if !raw_tag.is_empty() {
                            tag_map.insert(raw_tag.to_ascii_lowercase(), claimed.clone());
                        }
                        group_outbounds.push((claimed, ob));
                    }
                }
                "wireguard" => match convert_legacy_wireguard(&ob) {
                    Ok(mut node) => {
                        let raw_tag = ob.tag.clone();
                        let claimed = names.claim(&node.name, "WireGuard");
                        if !raw_tag.is_empty() {
                            tag_map.insert(raw_tag.to_ascii_lowercase(), claimed.clone());
                        }
                        node.name = claimed;
                        endpoints.push(node);
                    }
                    Err(reason) => skipped_items.push(skipped(
                        SectionKind::Endpoint,
                        (!ob.tag.is_empty()).then_some(ob.tag.as_str()),
                        reason,
                    )),
                },
                _ => match convert_proxy(&ob) {
                    Ok(node) => {
                        let raw_tag = ob.tag.clone();
                        match finalize_proxy(&options.namespace, node, None, &mut names) {
                            Ok(finalized) => {
                                if !raw_tag.is_empty() {
                                    tag_map.insert(
                                        raw_tag.to_ascii_lowercase(),
                                        finalized.name.clone(),
                                    );
                                }
                                proxies.push(finalized);
                            }
                            Err(reason) => skipped_items.push(skipped(
                                SectionKind::Proxy,
                                (!raw_tag.is_empty()).then_some(raw_tag.as_str()),
                                reason,
                            )),
                        }
                    }
                    Err(reason) => skipped_items.push(skipped(
                        SectionKind::Proxy,
                        (!ob.tag.is_empty()).then_some(ob.tag.as_str()),
                        reason,
                    )),
                },
            }
        }

        for proxy in &mut proxies {
            if let Some(dialer) = &proxy.dialer
                && let Some(mapped) = tag_map.get(&dialer.to_ascii_lowercase())
            {
                proxy.dialer = Some(mapped.clone());
            }
        }
        for ep in &mut endpoints {
            if let Some(dialer) = &ep.dialer
                && let Some(mapped) = tag_map.get(&dialer.to_ascii_lowercase())
            {
                ep.dialer = Some(mapped.clone());
            }
        }
        prune_dangling_dialers(&mut proxies, &mut endpoints, &mut skipped_items);

        let mut groups = Vec::new();
        let mut rule_sets = Vec::new();
        let mut rules = Vec::new();

        if options.scope == ParseScope::Profile {
            let valid_before_prune: HashSet<String> = proxies
                .iter()
                .map(|p| p.name.to_ascii_lowercase())
                .chain(endpoints.iter().map(|e| e.name.to_ascii_lowercase()))
                .chain(group_outbounds.iter().map(|(n, _)| n.to_ascii_lowercase()))
                .collect();

            for (claimed_name, ob) in group_outbounds {
                match convert_group(
                    &claimed_name,
                    &ob,
                    &tag_map,
                    &valid_before_prune,
                    &mut skipped_items,
                ) {
                    Some(g) => groups.push(g),
                    None => skipped_items.push(skipped(
                        SectionKind::Group,
                        Some(&claimed_name),
                        "Proxy group has no available members; skipped",
                    )),
                }
            }

            if let Some(route) = doc.route {
                let mut seen_sets = HashSet::new();
                for rs in route.rule_set {
                    if rs.kind.eq_ignore_ascii_case("inline") {
                        if let Some(err) = label_error(&rs.tag, "rule set name") {
                            skipped_items.push(skipped(SectionKind::RuleSet, Some(&rs.tag), err));
                            continue;
                        }
                        let mut conds = Vec::new();
                        for r in &rs.rules {
                            match build_rule_condition(r, &empty_rule_set_names(&rule_sets)) {
                                Ok(Some(cond)) => conds.push(cond),
                                Ok(None) => {}
                                Err(reason) => skipped_items.push(skipped(
                                    SectionKind::RuleSet,
                                    Some(&rs.tag),
                                    reason,
                                )),
                            }
                        }
                        if conds.is_empty() {
                            skipped_items.push(skipped(
                                SectionKind::RuleSet,
                                Some(&rs.tag),
                                "Inline rule set contains no supported match conditions",
                            ));
                        } else if seen_sets.insert(rs.tag.to_ascii_lowercase()) {
                            rule_sets.push(RuleSet {
                                id: None,
                                name: rs.tag,
                                icon: None,
                                kind: RuleSetKind::Rules,
                                rules: conds,
                            });
                        }
                    } else {
                        external_providers.push(ExternalProvider {
                            kind: ProviderKind::Rule,
                            name: rs.tag,
                            url: rs.url,
                            format: rs.format,
                            behavior: Some(rs.kind),
                        });
                    }
                }

                let valid_targets = build_valid_targets(&proxies, &endpoints, &groups);
                let valid_rule_sets = empty_rule_set_names(&rule_sets);

                for r in route.rules {
                    match convert_route_rule(&r, &tag_map, &valid_targets, &valid_rule_sets) {
                        Ok(Some(line)) => rules.push(line),
                        Ok(None) => {}
                        Err(reason) => skipped_items.push(skipped(SectionKind::Rule, None, reason)),
                    }
                }

                if let Some(final_tag) = route
                    .final_outbound
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(target) =
                        resolve_singbox_target(final_tag, &tag_map, &valid_targets)
                    {
                        rules.push(format!("MATCH,{target}"));
                    } else {
                        skipped_items.push(skipped(
                            SectionKind::Rule,
                            Some(final_tag),
                            format!("Default outbound '{final_tag}' was not imported; cannot generate MATCH rule"),
                        ));
                    }
                }
            }
        }

        Ok(ParsedBundle {
            format: FormatKind::SingBox,
            namespace: options.namespace.clone(),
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

fn convert_proxy(ob: &RawSingBoxOutbound) -> Result<ProxyNode, String> {
    if ob.multiplex.as_ref().is_some_and(|m| m.enabled) {
        return Err("Multiplex is not supported".into());
    }
    if ob
        .tls
        .as_ref()
        .and_then(|t| t.reality.as_ref())
        .is_some_and(|r| r.enabled)
    {
        return Err("REALITY transport security is not supported".into());
    }
    let server = ob
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing server address".to_owned())?
        .to_owned();
    let dialer = ob
        .detour
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let tls_enabled = ob.tls.as_ref().is_some_and(|t| t.enabled);
    let client_fingerprint = ob
        .tls
        .as_ref()
        .and_then(|tls| tls.utls.as_ref())
        .filter(|utls| utls.enabled)
        .map(
            |utls| match utls.fingerprint.trim().to_ascii_lowercase().as_str() {
                ""
                | "chrome_psk"
                | "chrome_psk_shuffle"
                | "chrome_padding_psk_shuffle"
                | "chrome_pq"
                | "chrome_pq_psk" => "chrome".to_owned(),
                profile => profile.to_owned(),
            },
        );
    let sni = ob
        .tls
        .as_ref()
        .and_then(|t| t.server_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let skip_cert_verify = ob.tls.as_ref().is_some_and(|t| t.insecure);
    let alpn = ob.tls.as_ref().map(|t| t.alpn.clone()).unwrap_or_default();
    let (network, ws_path, ws_host, grpc_service_name) =
        extract_singbox_transport(ob.transport.as_ref())?;
    let bandwidth = make_bandwidth(
        ob.up_mbps
            .filter(|&v| v > 0)
            .map(|v| Rate::Text(format!("{v}mbps"))),
        ob.down_mbps
            .filter(|&v| v > 0)
            .map(|v| Rate::Text(format!("{v}mbps"))),
    );

    let kind_lower = ob.kind.trim().to_ascii_lowercase();
    let kind = match kind_lower.as_str() {
        "vless" => {
            let port = ob.server_port.ok_or_else(|| "Missing server port".to_owned())?;
            let uuid = ob
                .uuid
                .as_deref()
                .and_then(parse_uuid)
                .ok_or_else(|| "Invalid VLESS UUID".to_owned())?;
            ProxyKind::Vless {
                prewarm: None,
                flow: ob
                    .flow
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                server,
                port,
                uuid,
                tls: tls_enabled,
                sni,
                alpn,
                skip_cert_verify,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
            }
        }
        "anytls" => {
            if !tls_enabled || network != Network::Tcp {
                return Err("AnyTLS requires TCP + TLS".into());
            }
            let port = ob.server_port.ok_or_else(|| "Missing server port".to_owned())?;
            let password = ob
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
                alpn,
                skip_cert_verify,
            }
        }
        "trojan" => {
            if !tls_enabled {
                return Err("Trojan requires TLS".into());
            }
            let port = ob.server_port.ok_or_else(|| "Missing server port".to_owned())?;
            let password = ob
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Trojan is missing password".to_owned())?
                .to_owned();
            ProxyKind::Trojan {
                server,
                port,
                password,
                sni,
                alpn,
                skip_cert_verify,
                network,
                ws_path,
                ws_host,
                grpc_service_name,
            }
        }
        "tuic" => {
            let port = ob.server_port.ok_or_else(|| "Missing server port".to_owned())?;
            let uuid = ob
                .uuid
                .as_deref()
                .and_then(parse_uuid)
                .ok_or_else(|| "Invalid TUIC UUID".to_owned())?;
            let password = ob
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "TUIC is missing password".to_owned())?
                .to_owned();
            let congestion_controller = match ob
                .congestion_control
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(v) => normalize_congestion(v)?,
                None => config_model::CongestionController::quic_default(),
            };
            let udp_relay_mode = match ob
                .udp_relay_mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(v) => normalize_udp_mode(v)?,
                None => Default::default(),
            };
            let effective_alpn = if alpn.is_empty() {
                vec!["h3".into()]
            } else {
                alpn
            };
            ProxyKind::Tuic {
                server,
                port,
                uuid,
                password,
                sni,
                alpn: effective_alpn,
                skip_cert_verify,
                congestion_controller,
                udp_relay_mode,
                zero_rtt: ob.zero_rtt_handshake,
            }
        }
        "hysteria2" => {
            let password = ob
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Hysteria2 is missing password".to_owned())?
                .to_owned();
            let port_spec = if !ob.server_ports.is_empty() {
                ob.server_ports
                    .iter()
                    .map(|p| p.replace(':', "-"))
                    .collect::<Vec<_>>()
                    .join(",")
            } else {
                ob.server_port
                    .ok_or_else(|| "Hysteria2 is missing port".to_owned())?
                    .to_string()
            };
            let (port, hopping) = parse_hysteria2_ports(&port_spec)?;
            let hop_interval = if hopping {
                ob.hop_interval.as_deref().and_then(parse_duration_secs)
            } else {
                None
            };
            let obfs_password = match ob.obfs.as_ref() {
                None => None,
                Some(o) if o.kind.is_empty() || o.kind.eq_ignore_ascii_case("none") => None,
                Some(o) if o.kind.eq_ignore_ascii_case("salamander") => o
                    .password
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                Some(o) => return Err(format!("Unsupported Hysteria2 obfuscation type '{}'", o.kind)),
            };
            ProxyKind::Hysteria2 {
                server,
                port,
                hop_interval,
                password,
                sni,
                skip_cert_verify,
                obfs_password,
            }
        }
        "socks" => {
            if ob
                .version
                .as_deref()
                .is_some_and(|v| !v.is_empty() && v != "5")
            {
                return Err("Only SOCKS5 is supported".into());
            }
            if ob.udp_over_tcp.as_ref().is_some_and(|setting| {
                setting
                    .as_bool()
                    .or_else(|| setting.get("enabled").and_then(serde_json::Value::as_bool))
                    .unwrap_or(true)
            }) {
                return Err("SOCKS5 UDP over TCP extension is not supported".into());
            }
            ProxyKind::Socks5(Socks5Proxy {
                server,
                port: ob.server_port.ok_or_else(|| "Missing server port".to_owned())?,
                tls: tls_enabled,
                sni: sni.filter(|_| tls_enabled),
                skip_cert_verify: tls_enabled && skip_cert_verify,
                username: ob.username.clone().filter(|value| !value.is_empty()),
                password: ob.password.clone().filter(|value| !value.is_empty()),
                udp: match ob.network.as_deref() {
                    None | Some("") => None,
                    Some("tcp") => Some(false),
                    Some("udp") => return Err("UDP-only SOCKS5 outbound is not supported".into()),
                    _ => return Err("Invalid SOCKS5 network type".into()),
                },
            })
        }
        "http" => ProxyKind::Http(HttpProxy {
            server,
            port: ob.server_port.ok_or_else(|| "Missing server port".to_owned())?,
            tls: tls_enabled.then_some(true),
            sni: if tls_enabled { sni } else { None },
            skip_cert_verify: tls_enabled && skip_cert_verify,
            username: ob.username.clone().filter(|value| !value.is_empty()),
            password: ob.password.clone().filter(|value| !value.is_empty()),
            ..Default::default()
        }),
        other => return Err(format!("Unsupported protocol '{other}'")),
    };

    Ok(ProxyNode {
        quic_version: None,
        id: None,
        client_fingerprint,
        tls_verify_name: None,
        ech: None,
        tls_alpn: None,
        dns: None,
        rate_limit: None,
        multiplier: None,
        bandwidth,
        name: ob.tag.clone(),
        dialer,
        tags: Vec::new(),
        country: None,
        target_family: None,
        kind,
    })
}

fn extract_singbox_transport(
    transport: Option<&RawTransport>,
) -> Result<(Network, String, Option<String>, Option<String>), String> {
    let Some(t) = transport else {
        return Ok((Network::Tcp, crate::model::default_ws_path(), None, None));
    };
    let kind = t.kind.trim();
    if kind.is_empty() || kind.eq_ignore_ascii_case("tcp") {
        Ok((Network::Tcp, crate::model::default_ws_path(), None, None))
    } else if kind.eq_ignore_ascii_case("ws") {
        let path = t
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_owned();
        let host = t
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        Ok((Network::Ws, path, host, None))
    } else if kind.eq_ignore_ascii_case("grpc") {
        let service_name = t
            .service_name
            .as_deref()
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

fn convert_endpoint_wireguard(ep: &RawSingBoxEndpoint) -> Result<EndpointNode, String> {
    if ep.peers.len() != 1 {
        return Err("WireGuard endpoint only supports a single peer".into());
    }
    let peer = &ep.peers[0];
    let server = peer
        .address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WireGuard is missing server address".to_owned())?
        .to_owned();
    let port = peer.port.unwrap_or(51820);
    let peer_public_key = peer
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WireGuard is missing peer public key".to_owned())?
        .to_owned();
    build_wireguard_endpoint(
        &ep.tag,
        ep.detour.as_deref(),
        server,
        port,
        ep.private_key.as_deref(),
        peer_public_key,
        peer.pre_shared_key.as_deref(),
        &ep.address,
        ep.mtu,
        peer.reserved.as_ref(),
    )
}

fn convert_legacy_wireguard(ob: &RawSingBoxOutbound) -> Result<EndpointNode, String> {
    let server = ob
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WireGuard is missing server address".to_owned())?
        .to_owned();
    let port = ob.server_port.unwrap_or(51820);
    let peer_public_key = ob
        .peer_public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WireGuard is missing peer public key".to_owned())?
        .to_owned();
    build_wireguard_endpoint(
        &ob.tag,
        ob.detour.as_deref(),
        server,
        port,
        ob.private_key.as_deref(),
        peer_public_key,
        ob.pre_shared_key.as_deref(),
        &ob.local_address,
        ob.mtu,
        ob.reserved.as_ref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_wireguard_endpoint(
    tag: &str,
    dialer: Option<&str>,
    server: String,
    port: u16,
    private_key: Option<&str>,
    peer_public_key: String,
    pre_shared_key: Option<&str>,
    addresses: &[String],
    mtu: Option<u16>,
    reserved: Option<&RawReserved>,
) -> Result<EndpointNode, String> {
    if port == 0 {
        return Err("Invalid WireGuard port".into());
    }
    let private_key = private_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WireGuard is missing private key".to_owned())?
        .to_owned();
    let mut ipv4 = None;
    let mut ipv6 = None;
    for raw in addresses {
        let addr_part = raw.split('/').next().unwrap_or(raw).trim();
        if let Ok(ip) = addr_part.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) if ipv4.is_none() => ipv4 = Some(v4),
                IpAddr::V6(v6) if ipv6.is_none() => ipv6 = Some(v6),
                _ => {}
            }
        }
    }
    if ipv4.is_none() && ipv6.is_none() {
        return Err("WireGuard requires at least an IPv4 or IPv6 tunnel address".into());
    }
    let mtu = mtu.unwrap_or(1420);
    if !(576..=1500).contains(&mtu) {
        return Err("WireGuard MTU must be between 576 and 1500".into());
    }
    let reserved = match reserved {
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
    Ok(EndpointNode {
        name: sanitize_name(Some(tag), "WireGuard"),
        dialer: dialer
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        kind: EndpointKind::WireGuard(WireGuardEndpoint {
            server,
            port,
            private_key,
            peer_public_key,
            pre_shared_key: pre_shared_key
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            ipv4,
            ipv6,
            dns: Vec::new(),
            mtu,
            keepalive: 25,
            reserved,
        }),
    })
}

fn convert_group(
    name: &str,
    ob: &RawSingBoxOutbound,
    tag_map: &BTreeMap<String, String>,
    valid_targets: &HashSet<String>,
    skipped_items: &mut Vec<SkippedItem>,
) -> Option<ProxyGroup> {
    let kind = if ob.kind.eq_ignore_ascii_case("urltest") {
        GroupType::Latency
    } else {
        GroupType::Select
    };
    let check = if kind == GroupType::Latency && (ob.url.is_some() || ob.interval.is_some()) {
        let mut c = GroupCheck::default();
        if let Some(url) = ob.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            c.url = url.to_owned();
        }
        if let Some(secs) = ob.interval.as_deref().and_then(parse_duration_secs) {
            c.interval_seconds = clamp_check_interval(secs);
        }
        Some(c)
    } else {
        None
    };

    let mut members = Vec::new();
    let mut seen = HashSet::new();
    for raw_member in &ob.outbounds {
        let mapped = tag_map
            .get(&raw_member.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| raw_member.clone());
        if mapped == "DIRECT" || mapped == "REJECT" || mapped == "PASS" {
            continue;
        }
        if valid_targets.contains(&mapped.to_ascii_lowercase())
            && !mapped.eq_ignore_ascii_case(name)
        {
            if seen.insert(mapped.to_ascii_lowercase()) {
                members.push(mapped);
            }
        } else {
            skipped_items.push(skipped(
                SectionKind::Group,
                Some(name),
                format!("Member '{raw_member}' was not imported; ignored"),
            ));
        }
    }

    if members.is_empty() {
        return None;
    }

    let selected = if kind == GroupType::Select {
        ob.default
            .as_deref()
            .and_then(|d| {
                tag_map
                    .get(&d.to_ascii_lowercase())
                    .or(Some(&d.to_owned()))
                    .cloned()
            })
            .filter(|s| members.iter().any(|m| m.eq_ignore_ascii_case(s)))
    } else {
        None
    };

    Some(ProxyGroup {
        icon: None,
        name: name.to_owned(),
        kind,
        source: GroupSource::Manual { members },
        selected,
        check,
        strategy: None,
    })
}

fn resolve_singbox_target(
    raw: &str,
    tag_map: &BTreeMap<String, String>,
    valid_targets: &HashSet<String>,
) -> Option<String> {
    let mapped = tag_map
        .get(&raw.to_ascii_lowercase())
        .map(String::as_str)
        .unwrap_or(raw);
    if mapped == "DIRECT" || mapped == "REJECT" || mapped == "PASS" {
        return Some(mapped.to_owned());
    }
    if valid_targets.contains(&mapped.to_ascii_lowercase()) {
        return Some(mapped.to_owned());
    }
    None
}

fn convert_route_rule(
    rule: &RawSingBoxRule,
    tag_map: &BTreeMap<String, String>,
    valid_targets: &HashSet<String>,
    valid_rule_sets: &HashSet<String>,
) -> Result<Option<String>, String> {
    let target = match rule.action.as_deref().map(str::trim) {
        Some("hijack-dns") | Some("sniff") | Some("resolve") => {
            return Err(format!(
                "Action '{}' is controlled by local capture settings; skipped",
                rule.action.as_deref().unwrap_or("")
            ));
        }
        Some("reject") => "REJECT".to_owned(),
        Some("route") | None => {
            let raw_out = rule
                .outbound
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Rule is missing outbound target".to_owned())?;
            resolve_singbox_target(raw_out, tag_map, valid_targets)
                .ok_or_else(|| format!("Rule target '{raw_out}' was not imported"))?
        }
        Some(other) => return Err(format!("Unsupported rule action '{other}'")),
    };

    let Some(cond) = build_rule_condition(rule, valid_rule_sets)? else {
        return Ok(None);
    };
    Ok(Some(format!("{cond},{target}")))
}

fn build_rule_condition(
    rule: &RawSingBoxRule,
    valid_rule_sets: &HashSet<String>,
) -> Result<Option<String>, String> {
    if rule.ip_is_private.is_some()
        || rule.domain_regex.is_some()
        || rule.clash_mode.is_some()
        || rule.port_range.is_some()
    {
        return Err("Rule contains unsupported match conditions (e.g. ip_is_private / domain_regex / port_range / clash_mode)".into());
    }

    let mut clauses: Vec<String> = Vec::new();
    let push_list = |clauses: &mut Vec<String>, kind: &str, items: &Option<StringOrVec>| {
        let Some(vals) = items.as_ref().map(StringOrVec::to_vec) else {
            return;
        };
        let valid: Vec<String> = vals
            .into_iter()
            .map(|v| format!("({kind},{})", v.trim()))
            .collect();
        if valid.len() == 1 {
            clauses.push(valid[0].trim_matches(|c| c == '(' || c == ')').to_owned());
        } else if valid.len() > 1 {
            clauses.push(format!("OR,({})", valid.join(",")));
        }
    };

    push_list(&mut clauses, "DOMAIN", &rule.domain);
    push_list(&mut clauses, "DOMAIN-SUFFIX", &rule.domain_suffix);
    push_list(&mut clauses, "DOMAIN-KEYWORD", &rule.domain_keyword);
    push_list(&mut clauses, "IP-CIDR", &rule.ip_cidr);
    push_list(&mut clauses, "SRC-IP-CIDR", &rule.source_ip_cidr);
    push_list(&mut clauses, "PROCESS-NAME", &rule.process_name);

    if let Some(ports) = rule.port.as_ref().map(U16OrVec::to_vec) {
        let items: Vec<String> = ports
            .into_iter()
            .filter(|&p| p != 0)
            .map(|p| format!("(DST-PORT,{p})"))
            .collect();
        if items.len() == 1 {
            clauses.push(items[0].trim_matches(|c| c == '(' || c == ')').to_owned());
        } else if items.len() > 1 {
            clauses.push(format!("OR,({})", items.join(",")));
        }
    }
    if let Some(ports) = rule.source_port.as_ref().map(U16OrVec::to_vec) {
        let items: Vec<String> = ports
            .into_iter()
            .filter(|&p| p != 0)
            .map(|p| format!("(SRC-PORT,{p})"))
            .collect();
        if items.len() == 1 {
            clauses.push(items[0].trim_matches(|c| c == '(' || c == ')').to_owned());
        } else if items.len() > 1 {
            clauses.push(format!("OR,({})", items.join(",")));
        }
    }
    if let Some(nets) = rule.network.as_ref().map(StringOrVec::to_vec) {
        let items: Vec<String> = nets
            .into_iter()
            .filter_map(|n| match n.trim().to_ascii_uppercase().as_str() {
                "TCP" => Some("(NETWORK,TCP)".to_owned()),
                "UDP" => Some("(NETWORK,UDP)".to_owned()),
                _ => None,
            })
            .collect();
        if items.len() == 1 {
            clauses.push(items[0].trim_matches(|c| c == '(' || c == ')').to_owned());
        } else if items.len() > 1 {
            clauses.push(format!("OR,({})", items.join(",")));
        }
    }
    if let Some(protos) = rule.protocol.as_ref().map(StringOrVec::to_vec) {
        let mut items = Vec::new();
        for p in protos {
            match p.trim().to_ascii_lowercase().as_str() {
                "tls" | "quic" | "http" | "ssh" => {
                    items.push(format!("(PROTOCOL,{})", p.trim().to_ascii_uppercase()));
                }
                "dns" => return Err("DNS protocol rules are controlled by local DNS capture settings; skipped".into()),
                other => return Err(format!("Unsupported protocol match '{other}'")),
            }
        }
        if items.len() == 1 {
            clauses.push(items[0].trim_matches(|c| c == '(' || c == ')').to_owned());
        } else if items.len() > 1 {
            clauses.push(format!("OR,({})", items.join(",")));
        }
    }
    if let Some(sets) = rule.rule_set.as_ref().map(StringOrVec::to_vec) {
        let mut items = Vec::new();
        for s in sets {
            if !valid_rule_sets.contains(&s.trim().to_ascii_lowercase()) {
                return Err(format!("Rule set '{s}' is remote or binary and cannot be inlined"));
            }
            items.push(format!("(RULE-SET,{})", s.trim()));
        }
        if items.len() == 1 {
            clauses.push(items[0].trim_matches(|c| c == '(' || c == ')').to_owned());
        } else if items.len() > 1 {
            clauses.push(format!("OR,({})", items.join(",")));
        }
    }

    if clauses.is_empty() {
        return Ok(None);
    }
    let expr = if clauses.len() == 1 {
        clauses.pop().unwrap()
    } else {
        let wrapped: Vec<String> = clauses.into_iter().map(|c| format!("({c})")).collect();
        format!("AND,({})", wrapped.join(","))
    };
    Ok(Some(if rule.invert {
        format!("NOT,(({expr}))")
    } else {
        expr
    }))
}
