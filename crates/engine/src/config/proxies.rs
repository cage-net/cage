//! Proxy node configuration and validation.
use super::{label_error, node_name_error};
pub(super) use config_model::default_ws_path;
pub use config_model::{
    CongestionController, Hysteria2Port, Network, ProxyKind, ProxyNode, RateLimit, TargetFamily,
    UdpRelayMode,
};
use config_model::{HttpCarrier, HttpProxy};
use outbound::Target;
use std::collections::HashSet;

/// Server address and port hopping; hopping is disabled when the port set contains a single port.
pub(crate) fn hysteria2_endpoint(
    server: &str,
    port: &Hysteria2Port,
    hop_interval: Option<u64>,
) -> Result<(Target, Option<hysteria2::Hop>), String> {
    let ports = match port {
        Hysteria2Port::Single(port) => vec![*port],
        Hysteria2Port::Hopping(ports) => hysteria2::parse_ports(ports)?,
    };
    let target = Target {
        host: server.to_owned(),
        port: ports[0],
    };
    let interval = hop_interval
        .map(std::time::Duration::from_secs)
        .unwrap_or(hysteria2::DEFAULT_HOP_INTERVAL);
    if interval < hysteria2::MIN_HOP_INTERVAL {
        return Err("Hop interval cannot be shorter than 5 seconds".into());
    }
    Ok((
        target,
        (ports.len() > 1).then_some(hysteria2::Hop { ports, interval }),
    ))
}

pub(super) fn server_error(name: &str, server: &str, port: u16) -> Option<String> {
    let invalid = server.is_empty()
        || server.len() > 253
        || server
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == 0)
        || port == 0;
    invalid.then(|| format!("Proxy '{name}' has an invalid server address or port"))
}

pub(crate) fn effective_client_service_id<'a>(
    service_id: Option<&'a str>,
    sni: Option<&'a str>,
    server: &'a str,
) -> &'a str {
    service_id
        .or_else(|| sni.filter(|value| !value.is_empty()))
        .unwrap_or(server)
}

pub(super) fn is_default_cable_alpn(
    carrier: config_model::CageCableCarrier,
    alpn: &[String],
) -> bool {
    match carrier {
        config_model::CageCableCarrier::H2 => alpn == ["h2"],
        config_model::CageCableCarrier::H3 => alpn == ["h3"],
        config_model::CageCableCarrier::Ws => alpn == ["http/1.1"],
        config_model::CageCableCarrier::Auto => {
            alpn.len() == 3
                && ["h2", "h3", "http/1.1"]
                    .iter()
                    .all(|required| alpn.iter().any(|value| value == required))
        }
    }
}

const SUPPORTED_TLS_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "okhttp",
    "edge",
    "opera",
    "chrome_100",
    "chrome_101",
    "chrome_104",
    "chrome_105",
    "chrome_106",
    "chrome_107",
    "chrome_108",
    "chrome_109",
    "chrome_110",
    "chrome_114",
    "chrome_116",
    "chrome_117",
    "chrome_118",
    "chrome_119",
    "chrome_120",
    "chrome_123",
    "chrome_124",
    "chrome_126",
    "chrome_127",
    "chrome_128",
    "chrome_129",
    "chrome_130",
    "chrome_131",
    "chrome_132",
    "chrome_133",
    "chrome_134",
    "chrome_135",
    "chrome_136",
    "chrome_137",
    "chrome_138",
    "chrome_139",
    "chrome_140",
    "chrome_141",
    "chrome_142",
    "chrome_143",
    "chrome_144",
    "chrome_145",
    "chrome_146",
    "chrome_147",
    "chrome_148",
    "chrome_149",
    "edge_101",
    "edge_122",
    "edge_127",
    "edge_131",
    "edge_134",
    "edge_135",
    "edge_136",
    "edge_137",
    "edge_138",
    "edge_139",
    "edge_140",
    "edge_141",
    "edge_142",
    "edge_143",
    "edge_144",
    "edge_145",
    "edge_146",
    "edge_147",
    "edge_148",
    "firefox_109",
    "firefox_117",
    "firefox_128",
    "firefox_133",
    "firefox_135",
    "firefox_136",
    "firefox_139",
    "firefox_142",
    "firefox_143",
    "firefox_144",
    "firefox_145",
    "firefox_146",
    "firefox_147",
    "firefox_148",
    "firefox_149",
    "firefox_150",
    "firefox_151",
    "firefox_152",
    "firefox_android_135",
    "firefox_private_135",
    "firefox_private_136",
    "okhttp_3.11",
    "okhttp_3.14",
    "okhttp_3.9",
    "okhttp_4.10",
    "okhttp_4.12",
    "okhttp_4.9",
    "okhttp_5",
    "opera_116",
    "opera_117",
    "opera_118",
    "opera_119",
    "opera_120",
    "opera_121",
    "opera_122",
    "opera_123",
    "opera_124",
    "opera_125",
    "opera_126",
    "opera_127",
    "opera_128",
    "opera_129",
    "opera_130",
    "opera_131",
    "safari_15.3",
    "safari_15.5",
    "safari_15.6.1",
    "safari_16",
    "safari_16.5",
    "safari_17.0",
    "safari_17.2.1",
    "safari_17.4.1",
    "safari_17.5",
    "safari_17.6",
    "safari_18",
    "safari_18.2",
    "safari_18.3",
    "safari_18.3.1",
    "safari_18.5",
    "safari_26",
    "safari_26.1",
    "safari_26.2",
    "safari_26.3",
    "safari_26.4",
    "safari_ios_16.5",
    "safari_ios_17.2",
    "safari_ios_17.4.1",
    "safari_ios_18.1.1",
    "safari_ios_26",
    "safari_ios_26.2",
    "safari_ipad_18",
    "safari_ipad_26",
    "safari_ipad_26.2",
];

/// Known upstream browser profile names whose algorithms are absent in pinned BoringSSL and fall back when ECH is off.
const FALLBACK_TLS_FINGERPRINTS: &[&str] = &[
    "chrome_150",
    "chrome_151",
    "chrome_152",
    "chrome_153",
    "chrome_154",
    "okhttp_3.13",
];

fn validate_tls_fingerprint(proxy_name: &str, profile: &str, ech_enabled: bool) -> Result<(), String> {
    let valid = SUPPORTED_TLS_FINGERPRINTS.contains(&profile)
        || (!ech_enabled && FALLBACK_TLS_FINGERPRINTS.contains(&profile));
    if !valid {
        return Err(format!(
            "Proxy '{proxy_name}' has an unsupported TLS fingerprint '{profile}'"
        ));
    }
    Ok(())
}

pub(crate) fn validate_proxy(proxy: &ProxyNode) -> Result<(), String> {
    let (uses_tls, skip_cert_verify, zero_rtt, vision) = match &proxy.kind {
        ProxyKind::WarpL4(_) => (false, false, false, false),
        ProxyKind::Socks5(socks) => (socks.tls, socks.skip_cert_verify, false, false),
        ProxyKind::Http(http) => (http.uses_tls(), http.skip_cert_verify, false, false),
        ProxyKind::Hysteria2 {
            skip_cert_verify, ..
        } => (true, *skip_cert_verify, false, false),
        ProxyKind::Tuic {
            skip_cert_verify,
            zero_rtt,
            ..
        } => (true, *skip_cert_verify, *zero_rtt, false),
        ProxyKind::CageCable {
            skip_cert_verify, ..
        } => (true, *skip_cert_verify, false, false),
        ProxyKind::CageWire { tls, .. } => (true, tls.skip_cert_verify, false, false),
        ProxyKind::Vless {
            tls,
            skip_cert_verify,
            flow,
            ..
        } => (
            *tls,
            *skip_cert_verify,
            false,
            flow.as_deref() == Some(vless::VISION),
        ),
        ProxyKind::AnyTls {
            skip_cert_verify, ..
        }
        | ProxyKind::Trojan {
            skip_cert_verify, ..
        } => (true, *skip_cert_verify, false, false),
    };
    if let Some(verify_name) = proxy.tls_verify_name.as_deref() {
        let verify_name = verify_name.trim();
        if verify_name.is_empty() {
            return Err(format!(
                "Proxy '{}' TLS verify name cannot be empty",
                proxy.name
            ));
        }
        if !uses_tls {
            return Err(format!(
                "Proxy '{}' requires TLS to configure tlsVerifyName",
                proxy.name
            ));
        }
        if tls::server_name(verify_name).is_err() {
            return Err(format!(
                "Proxy '{}' has an invalid TLS verify name",
                proxy.name
            ));
        }
    }
    let ech_enabled = proxy.ech.as_ref().is_some_and(|ech| ech.enabled);
    if let Some(profile) = proxy.client_fingerprint.as_deref() {
        validate_tls_fingerprint(&proxy.name, profile, ech_enabled)?;
    }
    if let ProxyKind::CageWire { tls, .. } = &proxy.kind
        && let Some(profile) = tls.fingerprint.as_deref()
    {
        validate_tls_fingerprint(&proxy.name, profile, ech_enabled)?;
    }
    if let Some(ech) = &proxy.ech
        && ech.enabled
    {
        if ech.config_list.is_some() && ech.dns.is_some() {
            return Err(format!(
                "Proxy '{}': ECH must use either manual configList or DNS auto-discovery, not both",
                proxy.name
            ));
        }
        if ech.config_list.is_none() && ech.dns.is_none() {
            return Err(format!(
                "Proxy '{}': ECH requires either configList or dns",
                proxy.name
            ));
        }
        if ech
            .config_list
            .as_deref()
            .is_some_and(|list| list.trim().is_empty())
        {
            return Err(format!(
                "Proxy '{}' ECH configList cannot be empty",
                proxy.name
            ));
        }
        if ech
            .dns
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err(format!(
                "Proxy '{}' ECH DNS upstream name cannot be empty",
                proxy.name
            ));
        }
        if !uses_tls {
            return Err(format!(
                "Proxy '{}' requires TLS to configure ECH",
                proxy.name
            ));
        }
        if skip_cert_verify {
            return Err(format!(
                "Proxy '{}' requires TLS certificate verification when ECH is enabled",
                proxy.name
            ));
        }
        if vision {
            return Err(format!(
                "Proxy '{}': VLESS Vision does not support ECH",
                proxy.name
            ));
        }
        if zero_rtt {
            return Err(format!(
                "Proxy '{}': QUIC 0-RTT is not supported when ECH is enabled",
                proxy.name
            ));
        }
    }
    if proxy.quic_version.is_some()
        && !matches!(
            proxy.kind,
            ProxyKind::Hysteria2 { .. }
                | ProxyKind::Tuic { .. }
                | ProxyKind::Http(HttpProxy {
                    carrier: HttpCarrier::H3,
                    ..
                })
                | ProxyKind::CageCable {
                    access: config_model::CageCableAccess::Direct,
                    carrier: cage_cable::Carrier::Auto | cage_cable::Carrier::H3,
                    ..
                }
        )
    {
        return Err(format!(
            "Proxy '{}' does not support specifying QUIC version",
            proxy.name
        ));
    }
    if proxy
        .multiplier
        .is_some_and(|value| !value.is_finite() || value < 0.0)
    {
        return Err(format!(
            "Proxy '{}' traffic multiplier must be a finite number >= 0",
            proxy.name
        ));
    }
    if let Some(bandwidth) = &proxy.bandwidth {
        bandwidth
            .validate()
            .map_err(|error| format!("Proxy '{}' nominal bandwidth: {error}", proxy.name))?;
    }
    if let Some(limit) = &proxy.rate_limit {
        limit
            .resolve()
            .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
    }
    if let Some(alpn) = &proxy.tls_alpn {
        if alpn
            .iter()
            .any(|value| value.trim().is_empty() || value.len() > 255)
        {
            return Err(format!("Proxy '{}' has an invalid ALPN", proxy.name));
        }
        if let ProxyKind::CageCable { carrier, .. } = &proxy.kind {
            if !alpn.is_empty() && !is_default_cable_alpn(*carrier, alpn) {
                return Err(format!(
                    "Proxy '{}' ALPN conflicts with its configured Cage Cable carrier",
                    proxy.name
                ));
            }
        } else {
            let required: &[&str] = match &proxy.kind {
                ProxyKind::Http(http) => match http.carrier {
                    HttpCarrier::H1 => &["http/1.1"],
                    HttpCarrier::H2 => &["h2"],
                    HttpCarrier::H3 => &["h3"],
                },
                ProxyKind::Hysteria2 { .. } => &["h3"],
                _ => &[],
            };
            if !required.is_empty()
                && required
                    .iter()
                    .any(|required| !alpn.iter().any(|value| value == required))
            {
                return Err(format!(
                    "Proxy '{}' ALPN must include the protocol required by its carrier",
                    proxy.name
                ));
            }
        }
    }
    if let Some(error) = node_name_error(&proxy.name, "Proxy") {
        return Err(error);
    }
    let mut tags = HashSet::new();
    for tag in &proxy.tags {
        if let Some(error) = label_error(tag, &format!("Proxy '{}' tag", proxy.name)) {
            return Err(error);
        }
        if !tags.insert(tag.to_lowercase()) {
            return Err(format!(
                "Proxy '{}' has duplicate tag '{tag}'",
                proxy.name
            ));
        }
    }
    match &proxy.kind {
        ProxyKind::WarpL4(config) => {
            super::warp_l4::validate(config, &proxy.name)?;
        }
        ProxyKind::Socks5(socks) => {
            if let Some(error) = server_error(&proxy.name, &socks.server, socks.port) {
                return Err(error);
            }
            socks
                .validate_transport()
                .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
        }
        ProxyKind::Http(http) => {
            if let Some(error) = server_error(&proxy.name, &http.server, http.port) {
                return Err(error);
            }
            http.validate_transport()
                .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
        }
        ProxyKind::Hysteria2 {
            server,
            port,
            hop_interval,
            password,
            sni,
            skip_cert_verify,
            obfs_password,
        } => {
            let (target, hop) = hysteria2_endpoint(server, port, *hop_interval)
                .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
            if let Some(error) = server_error(&proxy.name, server, target.port) {
                return Err(error);
            }
            hysteria2::Config {
                client_fingerprint: proxy.client_fingerprint.clone(),
                quic_version: proxy.quic_version,
                server: target,
                hop,
                password: password.clone(),
                server_name: sni.clone(),
                verify_name: None,
                skip_cert_verify: *skip_cert_verify,
                ech: None,
                obfs_password: obfs_password.clone(),
                windows: Default::default(),
                transmit: Default::default(),
            }
            .validate()
            .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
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
            if let Some(error) = server_error(&proxy.name, server, *port) {
                return Err(error);
            }
            if tuic::parse_uuid(uuid).is_err() {
                return Err(format!("Proxy '{}' has an invalid UUID", proxy.name));
            }
            if password.is_empty() {
                return Err(format!("Proxy '{}' password cannot be empty", proxy.name));
            }
            if sni.as_deref().is_some_and(|sni| {
                sni.is_empty()
                    || sni
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || byte == 0)
            }) {
                return Err(format!("Proxy '{}' has an invalid SNI", proxy.name));
            }
            if alpn.is_empty()
                || alpn
                    .iter()
                    .any(|protocol| protocol.is_empty() || protocol.len() > 255)
            {
                return Err(format!("Proxy '{}' has an invalid ALPN", proxy.name));
            }
        }
        ProxyKind::CageCable {
            server,
            port,
            uuid,
            psk,
            service_id,
            sni,
            path,
            carrier,
            auth_header,
            proof_header,
            ..
        } => {
            if auth_header
                .as_deref()
                .is_some_and(|h| !cage_cable::valid_auth_header(h, *carrier))
            {
                return Err(format!("Proxy '{}' has an invalid auth header name", proxy.name));
            }
            if proof_header
                .as_deref()
                .is_some_and(|h| !cage_cable::valid_proof_header(h))
            {
                return Err(format!("Proxy '{}' has an invalid proof header name", proxy.name));
            }
            cage_cable::validate_service_id(effective_client_service_id(
                service_id.as_deref(),
                sni.as_deref(),
                server,
            ))?;
            if let Some(error) = server_error(&proxy.name, server, *port) {
                return Err(error);
            }
            if cage_cable::parse_uuid(uuid).is_err() {
                return Err(format!("Proxy '{}' has an invalid UUID", proxy.name));
            }
            cage_cable::parse_psk(psk).map_err(|error| format!("Proxy '{}': {error}",proxy.name))?;
            if sni.as_deref().is_some_and(|sni| {
                sni.is_empty()
                    || sni
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || byte == 0)
            }) {
                return Err(format!("Proxy '{}' has an invalid SNI", proxy.name));
            }
            if path
                .as_deref()
                .is_some_and(|p| !super::ingress::valid_origin_form_path(p))
            {
                return Err(format!("Proxy '{}' has an invalid path", proxy.name));
            }
        }
        ProxyKind::CageWire {
            server,
            port,
            uuid,
            psk,
            service_id,
            tls,
            path,
            auth_header,
            tcp,
            prewarm,
            open_timeout_secs,
            recycle_confirm_timeout_secs,
            ktls,
            ..
        } => {
            ktls.validate().map_err(str::to_owned)?;
            if let Some(error) = server_error(&proxy.name, server, *port) {
                return Err(error);
            }
            outbound::parse_uuid(uuid).map_err(|_| "Invalid Cage Wire UUID".to_owned())?;
            cage_wire::parse_psk(psk).map_err(|error| format!("Proxy '{}': {error}",proxy.name))?;
            cage_wire::validate_service_id(effective_client_service_id(
                service_id.as_deref(),
                tls.sni.as_deref(),
                server,
            ))?;
            if let Some(sni) = &tls.sni {
                ::tls::server_name(sni)?;
            }
            if path
                .as_deref()
                .is_some_and(|p| !(super::ingress::valid_origin_form_path(p) && cage_wire::wire::valid_path(p)))
            {
                return Err(format!("Proxy '{}' has an invalid path", proxy.name));
            }
            if auth_header.as_deref().is_some_and(|h| !cage_wire::wire::valid_auth_header(h)) {
                return Err(format!("Proxy '{}' has an invalid auth header name", proxy.name));
            }
            if tcp.raw_escalation_bytes == Some(0)
                || *open_timeout_secs == 0
                || *recycle_confirm_timeout_secs == 0
                || prewarm.max_idle > 128
                || prewarm.min_idle > prewarm.max_idle
                || prewarm.idle_ttl_secs == 0
                || prewarm.deactivate_after_secs == 0
                || !(tls.alpn.is_empty() || (tls.alpn.len() == 1 && tls.alpn[0] == "http/1.1"))
            {
                return Err("Invalid Cage Wire outbound parameters".into());
            }
        }
        ProxyKind::Vless {
            prewarm,
            flow,
            server,
            port,
            uuid,
            sni,
            alpn,
            tls,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
            ..
        } => {
            if let Some(error) = server_error(&proxy.name, server, *port) {
                return Err(error);
            }
            if outbound::parse_uuid(uuid).is_err() {
                return Err(format!("Proxy '{}' has an invalid UUID", proxy.name));
            }
            if sni.as_deref().is_some_and(|sni| {
                sni.is_empty()
                    || sni
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || byte == 0)
            }) {
                return Err(format!("Proxy '{}' has an invalid SNI", proxy.name));
            }
            if alpn
                .iter()
                .any(|protocol| protocol.is_empty() || protocol.len() > 255)
            {
                return Err(format!("Proxy '{}' has an invalid ALPN", proxy.name));
            }
            if let Some(prewarm) = prewarm {
                prewarm
                    .validate()
                    .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
                if prewarm.enabled && (!*tls || *network != Network::Tcp) {
                    return Err(format!(
                        "Proxy '{}' prewarm requires TCP + TLS",
                        proxy.name
                    ));
                }
            }
            if let Some(flow) = flow.as_deref().filter(|flow| !flow.is_empty()) {
                if flow != vless::VISION {
                    return Err(format!("Proxy '{}' has an unsupported VLESS flow", proxy.name));
                }
                if !*tls || *network != Network::Tcp {
                    return Err(format!("Proxy '{}' Vision requires TCP + TLS", proxy.name));
                }
            }
            if *network != Network::Grpc && grpc_service_name.is_some() {
                return Err(format!(
                    "Proxy '{}' cannot configure a gRPC service name",
                    proxy.name
                ));
            }
            if *tls && *network == Network::Grpc && !alpn.is_empty() && alpn != &["h2"] {
                return Err(format!(
                    "Proxy '{}' gRPC transport requires h2 ALPN",
                    proxy.name
                ));
            }
            network_transport(
                *network,
                ws_path,
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
            )
            .validate()
            .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
        }
        ProxyKind::AnyTls {
            server,
            port,
            password,
            sni,
            alpn,
            ..
        } => {
            if let Some(error) = server_error(&proxy.name, server, *port) {
                return Err(error);
            }
            if password.is_empty() {
                return Err(format!("Proxy '{}' password cannot be empty", proxy.name));
            }
            if sni.as_deref().is_some_and(|sni| {
                sni.is_empty()
                    || sni
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || byte == 0)
            }) {
                return Err(format!("Proxy '{}' has an invalid SNI", proxy.name));
            }
            if alpn
                .iter()
                .any(|protocol| protocol.is_empty() || protocol.len() > 255)
            {
                return Err(format!("Proxy '{}' has an invalid ALPN", proxy.name));
            }
        }
        ProxyKind::Trojan {
            server,
            port,
            password,
            sni,
            alpn,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
            ..
        } => {
            if let Some(error) = server_error(&proxy.name, server, *port) {
                return Err(error);
            }
            if password.is_empty() {
                return Err(format!("Proxy '{}' password cannot be empty", proxy.name));
            }
            if sni.as_deref().is_some_and(|sni| {
                sni.is_empty()
                    || sni
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || byte == 0)
            }) {
                return Err(format!("Proxy '{}' has an invalid SNI", proxy.name));
            }
            if alpn
                .iter()
                .any(|protocol| protocol.is_empty() || protocol.len() > 255)
            {
                return Err(format!("Proxy '{}' has an invalid ALPN", proxy.name));
            }
            if *network != Network::Grpc && grpc_service_name.is_some() {
                return Err(format!(
                    "Proxy '{}' cannot configure a gRPC service name",
                    proxy.name
                ));
            }
            if *network == Network::Grpc && !alpn.is_empty() && alpn != &["h2"] {
                return Err(format!(
                    "Proxy '{}' gRPC transport requires h2 ALPN",
                    proxy.name
                ));
            }
            network_transport(
                *network,
                ws_path,
                ws_host.as_deref(),
                grpc_service_name.as_deref(),
            )
            .validate()
            .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod rate_limit_tests {
    use super::*;
    use serde_json::json;

    fn node(limit: serde_json::Value) -> Result<ProxyNode, serde_json::Error> {
        let mut value = json!({"name":"node","type":"socks5","server":"test.invalid","port":1080});
        if !limit.is_null() {
            value["rateLimit"] = limit;
        }
        serde_json::from_value(value)
    }

    #[test]
    fn multiplier_preserves_metadata_and_rejects_invalid_values() {
        let mut node = node(serde_json::Value::Null).unwrap();
        assert!(
            serde_json::to_value(&node)
                .unwrap()
                .get("multiplier")
                .is_none()
        );
        for value in [0.0, 0.5, 1.0, 2.5] {
            node.multiplier = Some(value);
            assert!(validate_proxy(&node).is_ok());
            let encoded = serde_json::to_value(&node).unwrap();
            let restored: ProxyNode = serde_json::from_value(encoded.clone()).unwrap();
            assert_eq!(restored.multiplier, Some(value));
            assert_eq!(encoded["multiplier"], json!(value));
        }
        for value in [-1.0, f64::INFINITY, f64::NAN] {
            node.multiplier = Some(value);
            assert!(validate_proxy(&node).is_err());
        }
    }

    #[test]
    fn rate_limit_config_validates_units_and_build_support() {
        for invalid in [
            json!({"upload": -1}),
            json!({"download": 0.5}),
            json!({"uplod": 100}),
            json!({"upload": null}),
        ] {
            assert!(node(invalid).is_err());
        }
        assert!(
            validate_proxy(&node(json!({"download": 9_007_199_254_740_992u64})).unwrap()).is_err()
        );
        assert!(validate_proxy(&node(json!({"upload": 0})).unwrap()).is_ok());
        assert!(validate_proxy(&node(serde_json::Value::Null).unwrap()).is_ok());
        assert!(validate_proxy(&node(json!({"upload": "fast"})).unwrap()).is_err());
        assert!(validate_proxy(&node(json!({"download": "0mbps"})).unwrap()).is_ok());
        let node = node(json!({"upload": 125000, "download": "2 Mbps"})).unwrap();
        let limit = node.rate_limit.as_ref().unwrap().resolve().unwrap();
        assert_eq!((limit.upload, limit.download), (125000, 250000));
        assert!(validate_proxy(&node).is_ok());
        assert_eq!(
            serde_json::to_value(node).unwrap()["rateLimit"],
            json!({"upload": 125000, "download": "2 Mbps"})
        );
    }

    #[cfg(feature = "tls-fingerprint")]
    #[test]
    fn supported_fingerprint_table_matches_transport_profiles() {
        let expected: Vec<String> = SUPPORTED_TLS_FINGERPRINTS
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        assert_eq!(expected, transport::tls_fingerprint_profiles());
    }
}

pub(crate) fn congestion_to_tuic(controller: CongestionController) -> tuic::Congestion {
    match controller {
        CongestionController::Cubic => tuic::Congestion::Cubic,
        CongestionController::Bbr => tuic::Congestion::Bbr,
        CongestionController::BbrQuiche => tuic::Congestion::BbrQuiche,
        CongestionController::Bbr2 => tuic::Congestion::Bbr2,
        CongestionController::NewReno => tuic::Congestion::NewReno,
        CongestionController::Taut => tuic::Congestion::Taut,
    }
}

pub(crate) fn congestion_to_cage_cable(controller: CongestionController) -> cage_cable::Congestion {
    match controller {
        CongestionController::Cubic => cage_cable::Congestion::Cubic,
        CongestionController::Bbr => cage_cable::Congestion::Bbr,
        CongestionController::BbrQuiche => cage_cable::Congestion::BbrQuiche,
        CongestionController::Bbr2 => cage_cable::Congestion::Bbr2,
        CongestionController::NewReno => cage_cable::Congestion::NewReno,
        CongestionController::Taut => cage_cable::Congestion::Taut,
    }
}

pub fn network_transport(
    network: Network,
    ws_path: &str,
    ws_host: Option<&str>,
    grpc_service_name: Option<&str>,
) -> transport::Transport {
    match network {
        Network::Tcp => transport::Transport::Tcp,
        Network::Ws => transport::Transport::WebSocket {
            path: ws_path.into(),
            host: ws_host.map(str::to_owned),
        },
        Network::Grpc => transport::Transport::Grpc {
            service_name: grpc_service_name.unwrap_or("GunService").into(),
        },
    }
}

pub(super) fn is_default_network(value: &Network) -> bool {
    *value == Network::default()
}

pub(super) fn is_default_ws_path(value: &String) -> bool {
    value == "/"
}
