//! Single and batch share-URI import and proxy share-URI export.
use super::proxies::{
    CongestionController, Hysteria2Port, ProxyKind, ProxyNode, UdpRelayMode, congestion_to_tuic,
    network_transport, validate_proxy,
};
use outbound::Target;
use proxy_uri::base64_decode_flexible;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareUri {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ShareUri {
    fn ok(uri: String, note: Option<&str>) -> Self {
        Self {
            uri: Some(uri),
            note: note.map(str::to_owned),
            error: None,
        }
    }

    fn err(message: &str) -> Self {
        Self {
            uri: None,
            note: None,
            error: Some(message.to_owned()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UriImportItem {
    pub line: usize,
    pub raw: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parse a single proxy share URI into a validated proxy node.
pub fn parse_proxy_uri(raw: &str) -> Result<ProxyNode, String> {
    let node = proxy_uri::parse(raw)?;
    validate_proxy(&node)?;
    Ok(node)
}

/// Parse multiple share URIs from newline-delimited text (or Base64-encoded lines).
pub fn parse_proxy_uris(input: &str) -> Vec<UriImportItem> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let decoded_block = if !trimmed.contains("://")
        && let Ok(bytes) = base64_decode_flexible(trimmed)
        && let Ok(text) = std::str::from_utf8(&bytes)
        && text.contains("://")
    {
        Some(text.to_owned())
    } else {
        None
    };
    let source = decoded_block.as_deref().unwrap_or(trimmed);
    source
        .lines()
        .enumerate()
        .filter_map(|(index, raw)| {
            let line = raw.trim();
            if line.is_empty() {
                return None;
            }
            Some(match parse_proxy_uri(line) {
                Ok(proxy) => UriImportItem {
                    line: index + 1,
                    raw: line.to_owned(),
                    proxy: Some(proxy),
                    error: None,
                },
                Err(error) => UriImportItem {
                    line: index + 1,
                    raw: line.to_owned(),
                    proxy: None,
                    error: Some(error),
                },
            })
        })
        .collect()
}

/// Export a proxy node to its protocol-specific share URI.
pub fn share_proxy_uri(proxy: &ProxyNode) -> ShareUri {
    if proxy.dialer.is_some() {
        return ShareUri::err("Proxies with a dialer chain cannot be shared as a URI.");
    }
    if proxy.dns.as_ref().is_some_and(|dns| dns.dnssec) {
        return ShareUri::err(
            "This proxy requires DNSSEC validation; share the full configuration instead.",
        );
    }
    if matches!(proxy.kind, ProxyKind::WarpL4(_)) {
        return ShareUri::err("This proxy type does not support URI sharing.");
    }
    let (uses_tls, skip_cert_verify) = match &proxy.kind {
        ProxyKind::WarpL4(_) => (false, false),
        ProxyKind::Socks5(s) => (s.tls, s.skip_cert_verify),
        ProxyKind::Http(h) => (h.uses_tls(), h.skip_cert_verify),
        ProxyKind::Vless {
            tls,
            skip_cert_verify,
            ..
        } => (*tls, *skip_cert_verify),
        ProxyKind::Trojan {
            skip_cert_verify, ..
        }
        | ProxyKind::AnyTls {
            skip_cert_verify, ..
        }
        | ProxyKind::Tuic {
            skip_cert_verify, ..
        }
        | ProxyKind::Hysteria2 {
            skip_cert_verify, ..
        }
        | ProxyKind::CageCable {
            skip_cert_verify, ..
        } => (true, *skip_cert_verify),
        ProxyKind::CageWire { tls, .. } => (true, tls.skip_cert_verify),
    };
    let ech_config_list = if let Some(ech) = &proxy.ech
        && ech.enabled
    {
        if ech.dns.is_some() {
            return ShareUri::err(
                "This proxy uses local DNS-based ECH auto-discovery; share via .cageprofile or full configuration instead.",
            );
        }
        if !uses_tls {
            return ShareUri::err("TLS is not enabled; cannot export ECH configuration.");
        }
        if skip_cert_verify {
            return ShareUri::err(
                "TLS certificate verification is required when ECH is enabled; cannot export share URI.",
            );
        }
        let Some(raw) = ech.config_list.as_deref() else {
            return ShareUri::err("configList is required when ECH is enabled.");
        };
        match proxy_uri::parse_ech_config_list(raw) {
            Ok(normalized) => Some(normalized),
            Err(error) => return ShareUri::err(&error),
        }
    } else {
        None
    };
    let verify_name = proxy
        .tls_verify_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if verify_name.is_some() && !uses_tls {
        return ShareUri::err("TLS is not enabled; cannot export TLS verify name.");
    }
    let mut notes: Vec<&'static str> = Vec::new();
    let mut push_note = |note: &'static str| {
        if !notes.contains(&note) {
            notes.push(note);
        }
    };
    if proxy.dns.as_ref().is_some_and(|dns| {
        dns.upstream
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
    }) {
        push_note("Custom per-node DNS upstream was not exported in the URI.");
    }
    let mut third_party_tls_extras: Vec<(&str, String)> = Vec::new();
    let is_cage_native = matches!(
        proxy.kind,
        ProxyKind::CageCable { .. } | ProxyKind::CageWire { .. }
    );
    if !is_cage_native {
        if let Some(name) = verify_name {
            third_party_tls_extras.push(("verify_name", name.to_owned()));
        }
        if let Some(ech) = &ech_config_list {
            third_party_tls_extras.push(("ech", ech.clone()));
        }
        if !third_party_tls_extras.is_empty() {
            push_note(
                "Includes Cage TLS extension parameters (ech / verify_name), which third-party clients may ignore.",
            );
        }
        if matches!(
            proxy.kind,
            ProxyKind::Socks5(_) | ProxyKind::Http(_) | ProxyKind::Hysteria2 { .. }
        ) && let Some(alpn) = &proxy.tls_alpn
            && !alpn.is_empty()
        {
            if !uses_tls {
                return ShareUri::err("TLS is not enabled; cannot export ALPN.");
            }
            third_party_tls_extras.push(("alpn", alpn.join(",")));
        }
    }

    let result: Result<String, String> = match &proxy.kind {
        ProxyKind::WarpL4(_) => unreachable!(),
        ProxyKind::Socks5(socks) => Ok(share_socks5_proxy_uri(proxy, socks)),
        ProxyKind::Http(http) => Ok(share_http_proxy_uri(proxy, http)),
        ProxyKind::Hysteria2 {
            server,
            port,
            hop_interval,
            password,
            sni,
            skip_cert_verify,
            obfs_password,
        } => {
            let port_spec = match port {
                Hysteria2Port::Single(p) => p.to_string(),
                Hysteria2Port::Hopping(s) => s.clone(),
            };
            hysteria2::uri::to_uri(
                &hysteria2::uri::UriConfig {
                    quic_version: proxy.quic_version,
                    client_fingerprint: proxy.client_fingerprint.clone(),
                    server: server.clone(),
                    port: port_spec,
                    hop_interval: *hop_interval,
                    password: password.clone(),
                    server_name: sni.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    obfs_password: obfs_password.clone(),
                },
                &proxy.name,
            )
        }
        ProxyKind::Tuic {
            server,
            port,
            uuid,
            password,
            sni,
            alpn,
            skip_cert_verify,
            congestion_controller,
            udp_relay_mode,
            zero_rtt,
        } => {
            if matches!(
                congestion_controller,
                CongestionController::BbrQuiche
                    | CongestionController::Bbr2
                    | CongestionController::Taut
            ) {
                push_note(
                    "Includes Cage extended congestion control; third-party clients may fall back to BBR.",
                );
            }
            tuic::parse_uuid(uuid)
                .map_err(|_| "Invalid TUIC UUID".to_string())
                .and_then(|uuid| {
                    let mut cfg = tuic::Config::new(
                        Target {
                            host: server.clone(),
                            port: *port,
                        },
                        uuid,
                        password.clone(),
                    );
                    cfg.server_name = sni.clone();
                    cfg.alpn = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
                    cfg.skip_cert_verify = *skip_cert_verify;
                    cfg.client_fingerprint = proxy.client_fingerprint.clone();
                    cfg.quic_version = proxy.quic_version;
                    cfg.congestion = congestion_to_tuic(*congestion_controller);
                    cfg.udp_mode = match udp_relay_mode {
                        UdpRelayMode::Native => tuic::UdpMode::Native,
                        UdpRelayMode::Quic => tuic::UdpMode::Quic,
                    };
                    cfg.zero_rtt = *zero_rtt;
                    tuic::uri::to_uri(&cfg, &proxy.name)
                })
        }
        ProxyKind::CageCable { .. } => {
            let (uri, has_tuning) =
                match share_cage_cable_uri(proxy, verify_name, ech_config_list.as_deref()) {
                    Ok(pair) => pair,
                    Err(error) => return ShareUri::err(&error),
                };
            if has_tuning {
                push_note("Transport tuning parameters were not exported in the URI.");
            }
            Ok(uri)
        }
        ProxyKind::CageWire { .. } => {
            let (uri, has_tuning) =
                match share_cage_wire_uri(proxy, verify_name, ech_config_list.as_deref()) {
                    Ok(pair) => pair,
                    Err(error) => return ShareUri::err(&error),
                };
            if has_tuning {
                push_note("Transport tuning and prewarm parameters were not exported in the URI.");
            }
            Ok(uri)
        }
        ProxyKind::Vless {
            prewarm,
            flow,
            server,
            port,
            uuid,
            tls,
            sni,
            alpn,
            skip_cert_verify,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
        } => {
            if prewarm.is_some() {
                push_note("Local parameters such as prewarm were not exported in the URI.");
            }
            outbound::parse_uuid(uuid)
                .map_err(|_| "Invalid VLESS UUID".to_string())
                .and_then(|uuid| {
                    let cfg = vless::Config {
                        flow: flow.clone(),
                        server: Target {
                            host: server.clone(),
                            port: *port,
                        },
                        uuid,
                        tls: tls.then(|| transport::Tls {
                            client_fingerprint: proxy.client_fingerprint.clone(),
                            server_name: sni.clone(),
                            alpn: alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
                            skip_cert_verify: *skip_cert_verify,
                            ..transport::Tls::default()
                        }),
                        transport: network_transport(
                            *network,
                            ws_path,
                            ws_host.as_deref(),
                            grpc_service_name.as_deref(),
                        ),
                    };
                    vless::uri::to_uri(&cfg, &proxy.name)
                })
        }
        ProxyKind::AnyTls {
            multiplex: _,
            server,
            port,
            password,
            sni,
            alpn,
            skip_cert_verify,
        } => {
            let cfg = anytls::Config {
                server: Target {
                    host: server.clone(),
                    port: *port,
                },
                password: password.clone(),
                tls: transport::Tls {
                    client_fingerprint: proxy.client_fingerprint.clone(),
                    server_name: sni.clone(),
                    alpn: alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
                    skip_cert_verify: *skip_cert_verify,
                    ..transport::Tls::default()
                },
            };
            anytls::uri::to_uri(&cfg, &proxy.name)
        }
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
            ..
        } => {
            let cfg = trojan::Config {
                server: Target {
                    host: server.clone(),
                    port: *port,
                },
                password: password.clone(),
                tls: transport::Tls {
                    client_fingerprint: proxy.client_fingerprint.clone(),
                    server_name: sni.clone(),
                    alpn: alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
                    skip_cert_verify: *skip_cert_verify,
                    ..transport::Tls::default()
                },
                transport: network_transport(
                    *network,
                    ws_path,
                    ws_host.as_deref(),
                    grpc_service_name.as_deref(),
                ),
            };
            trojan::uri::to_uri(&cfg, &proxy.name)
        }
    };
    let joined_note = (!notes.is_empty()).then(|| notes.join(" "));
    match result {
        Ok(uri) => ShareUri::ok(
            append_query_params(uri, &third_party_tls_extras),
            joined_note.as_deref(),
        ),
        Err(message) => ShareUri::err(&message),
    }
}

fn append_query_params(uri: String, extras: &[(&str, String)]) -> String {
    if extras.is_empty() {
        return uri;
    }
    use outbound::uri::percent_encode_form;
    let (base, fragment) = match uri.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (uri.as_str(), None),
    };
    let mut out = String::with_capacity(uri.len() + extras.len() * 24);
    out.push_str(base);
    let has_query = base.contains('?');
    for (index, (key, value)) in extras.iter().enumerate() {
        if index == 0 && !has_query {
            out.push_str(if base.ends_with('/') { "?" } else { "/?" });
        } else if !(index == 0 && (base.ends_with('?') || base.ends_with('&'))) {
            out.push('&');
        }
        out.push_str(&percent_encode_form(key));
        out.push('=');
        out.push_str(&percent_encode_form(value));
    }
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    out
}

fn share_cage_cable_uri(
    proxy: &ProxyNode,
    verify_name: Option<&str>,
    ech_config_list: Option<&str>,
) -> Result<(String, bool), String> {
    use config_model::{
        CageCableAccess, CageCableCarrier, CageCableH2Config,
        CageCableInnerCipher, cable_default_record_size_kib,
    };
    use outbound::uri::{format_host, format_uri};

    let ProxyKind::CageCable {
        access,
        carrier,
        server,
        port,
        uuid,
        psk,
        service_id,
        path,
        auth_header,
        proof_header,
        sni,
        skip_cert_verify,
        congestion_controller,
        inner_cipher,
        udp_multi_target,
        h2,
        record_size_kib,
        h3_datagram,
    } = &proxy.kind
    else {
        unreachable!()
    };
    let uuid = proxy_uri::parse_uuid(uuid).ok_or_else(|| "Invalid Cage Cable UUID".to_owned())?;
    let psk = proxy_uri::parse_psk(psk)?;
    let mut query: Vec<(&str, String)> = Vec::new();
    if *access == CageCableAccess::Cdn {
        query.push(("access", "cdn".into()));
    }
    match carrier {
        CageCableCarrier::Auto => {}
        CageCableCarrier::H2 => query.push(("carrier", "h2".into())),
        CageCableCarrier::H3 => query.push(("carrier", "h3".into())),
        CageCableCarrier::Ws => query.push(("carrier", "ws".into())),
    }
    if let Some(sni) = sni.as_deref().filter(|v| !v.is_empty()) {
        query.push(("sni", sni.to_owned()));
    }
    if let Some(service_id) = service_id.as_deref().filter(|v| !v.is_empty()) {
        query.push(("service_id", service_id.to_owned()));
    }
    if let Some(path) = path
        .as_deref()
        .filter(|v| !v.is_empty() && *v != cage_cable::DEFAULT_PATH)
    {
        query.push(("path", path.to_owned()));
    }
    if let Some(header) = auth_header.as_deref().filter(|v| !v.is_empty()) {
        query.push(("auth_header", header.to_owned()));
    }
    if let Some(header) = proof_header
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case(cage_cable::DEFAULT_PROOF_HEADER))
    {
        query.push(("proof_header", header.to_ascii_lowercase()));
    }
    if let Some(alpn) = &proxy.tls_alpn
        && !alpn.is_empty()
        && !super::proxies::is_default_cable_alpn(*carrier, alpn)
    {
        query.push(("alpn", alpn.join(",")));
    }
    if *congestion_controller != CongestionController::cage_cable_default() {
        query.push((
            "cc",
            proxy_uri::congestion_to_param(*congestion_controller).into(),
        ));
    }
    if let Some(enabled) = h3_datagram {
        query.push(("h3_datagram", if *enabled { "1" } else { "0" }.into()));
    }
    match inner_cipher {
        CageCableInnerCipher::Auto => {}
        CageCableInnerCipher::Chacha20 => query.push(("inner_cipher", "chacha20".into())),
        CageCableInnerCipher::Aes256Gcm => query.push(("inner_cipher", "aes-256-gcm".into())),
    }
    if let Some(version) = proxy.quic_version {
        query.push(("quic_version", version.name().into()));
    }
    if let Some(fp) = proxy
        .client_fingerprint
        .as_deref()
        .filter(|v| !v.is_empty())
    {
        query.push(("fp", fp.to_ascii_lowercase()));
    }
    if let Some(name) = verify_name {
        query.push(("verify_name", name.to_owned()));
    }
    if let Some(ech) = ech_config_list {
        query.push(("ech", ech.to_owned()));
    }
    if *skip_cert_verify {
        query.push(("insecure", "1".into()));
    }
    let has_tuning = *udp_multi_target
        || *h2 != CageCableH2Config::default()
        || *record_size_kib != cable_default_record_size_kib();
    let auth = format!("{uuid}:{psk}");
    let uri = format_uri(
        "cage-cable",
        Some(&auth),
        &format!("{}:{}", format_host(server), port),
        &query,
        Some(&proxy.name),
    );
    Ok((uri, has_tuning))
}

fn share_cage_wire_uri(
    proxy: &ProxyNode,
    verify_name: Option<&str>,
    ech_config_list: Option<&str>,
) -> Result<(String, bool), String> {
    use config_model::{CageWireKtls, CageWirePrewarm, CageWireReuse, CageWireTcp, CageWireTls};
    use outbound::uri::{format_host, format_uri};

    let ProxyKind::CageWire {
        server,
        port,
        uuid,
        psk,
        service_id,
        tls,
        path,
        auth_header,
        tcp,
        reuse,
        prewarm,
        open_timeout_secs,
        recycle_confirm_timeout_secs,
        ktls,
    } = &proxy.kind
    else {
        unreachable!()
    };
    let uuid = proxy_uri::parse_uuid(uuid).ok_or_else(|| "Invalid Cage Wire UUID".to_owned())?;
    let psk = proxy_uri::parse_psk(psk)?;
    let mut query: Vec<(&str, String)> = Vec::new();
    if let Some(service_id) = service_id.as_deref().filter(|v| !v.is_empty()) {
        query.push(("service_id", service_id.to_owned()));
    }
    if let Some(path) = path.as_deref().filter(|v| !v.is_empty() && *v != "/") {
        query.push(("path", path.to_owned()));
    }
    if let Some(header) = auth_header
        .as_deref()
        .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("authorization"))
    {
        query.push(("auth_header", header.to_owned()));
    }
    if let Some(sni) = tls.sni.as_deref().filter(|v| !v.is_empty()) {
        query.push(("sni", sni.to_owned()));
    }
    let default_alpn = CageWireTls::default().alpn;
    if tls.alpn.is_empty() {
        query.push(("alpn", "none".into()));
    } else if tls.alpn != default_alpn {
        query.push(("alpn", tls.alpn.join(",")));
    }
    if let Some(fp) = proxy
        .client_fingerprint
        .as_deref()
        .or(tls.fingerprint.as_deref())
        .filter(|v| !v.is_empty())
    {
        query.push(("fp", fp.to_ascii_lowercase()));
    }
    if let Some(name) = verify_name {
        query.push(("verify_name", name.to_owned()));
    }
    if let Some(ech) = ech_config_list {
        query.push(("ech", ech.to_owned()));
    }
    if tls.skip_cert_verify {
        query.push(("insecure", "1".into()));
    }
    let has_tuning = !tls.session_resumption
        || *tcp != CageWireTcp::default()
        || *reuse != CageWireReuse::default()
        || *prewarm != CageWirePrewarm::default()
        || *open_timeout_secs != 10
        || *recycle_confirm_timeout_secs != 5
        || *ktls != CageWireKtls::default();
    let auth = format!("{uuid}:{psk}");
    let uri = format_uri(
        "cage-wire",
        Some(&auth),
        &format!("{}:{}", format_host(server), port),
        &query,
        Some(&proxy.name),
    );
    Ok((uri, has_tuning))
}

fn share_socks5_proxy_uri(proxy: &ProxyNode, socks: &config_model::Socks5Proxy) -> String {
    use outbound::uri::{format_host, format_uri, percent_encode_component};

    let mut query = Vec::new();
    if socks.tls {
        query.push(("tls", "1".into()));
    }
    if let Some(sni) = &socks.sni {
        query.push(("sni", sni.clone()));
    }
    if socks.skip_cert_verify {
        query.push(("allowInsecure", "1".into()));
    }
    if let Some(fp) = &proxy.client_fingerprint {
        query.push(("fp", fp.clone()));
    }
    if let Some(udp) = socks.udp {
        query.push(("udp", if udp { "1" } else { "0" }.into()));
    }
    let credentials = socks
        .username
        .as_ref()
        .zip(socks.password.as_ref())
        .map(|(user, pass)| {
            format!(
                "{}:{}",
                percent_encode_component(user),
                percent_encode_component(pass)
            )
        });
    if query.is_empty() && credentials.is_none() {
        return socks5::uri::to_uri(
            &Target {
                host: socks.server.clone(),
                port: socks.port,
            },
            &proxy.name,
        );
    }
    format_uri(
        "socks5",
        credentials.as_deref(),
        &format!("{}:{}", format_host(&socks.server), socks.port),
        &query,
        Some(&proxy.name),
    )
}

fn share_http_proxy_uri(proxy: &ProxyNode, http: &config_model::HttpProxy) -> String {
    use outbound::uri::{format_host, format_uri, percent_encode_component};

    let mut query = Vec::new();
    if !http.carrier.is_h1() {
        query.push(("carrier", http.carrier.name().into()));
    }
    if let Some(tls) = http.tls
        && (!http.carrier.is_h1() || !tls)
    {
        query.push(("tls", if tls { "1" } else { "0" }.into()));
    }
    if let Some(sni) = &http.sni {
        query.push(("sni", sni.clone()));
    }
    if http.skip_cert_verify {
        query.push(("allowInsecure", "1".into()));
    }
    if let Some(fp) = &proxy.client_fingerprint {
        query.push(("fp", fp.clone()));
    }
    if let Some(version) = proxy.quic_version {
        query.push(("quic_version", version.name().into()));
    }
    let credentials = http
        .username
        .as_ref()
        .zip(http.password.as_ref())
        .map(|(user, pass)| {
            format!(
                "{}:{}",
                percent_encode_component(user),
                percent_encode_component(pass)
            )
        });
    if !http.uses_tls() && query.is_empty() && credentials.is_none() {
        return http_proxy::uri::to_uri(
            &Target {
                host: http.server.clone(),
                port: http.port,
            },
            &proxy.name,
        );
    }
    format_uri(
        if http.uses_tls() { "https" } else { "http" },
        credentials.as_deref(),
        &format!("{}:{}", format_host(&http.server), http.port),
        &query,
        Some(&proxy.name),
    )
}

#[cfg(test)]
mod tests {
    use super::super::Network;
    use super::*;
    use crate::ProxyConfig;

    fn default_node(name: String, kind: ProxyKind) -> ProxyNode {
        ProxyNode {
            id: None,
            client_fingerprint: None,
            quic_version: None,
            tls_verify_name: None,
            ech: None,
            tls_alpn: None,
            dns: None,
            rate_limit: None,
            multiplier: None,
            bandwidth: None,
            name,
            dialer: None,
            tags: Vec::new(),
            country: None,
            target_family: None,
            kind,
        }
    }

    fn validate_node(node: &ProxyNode) {
        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "proxies": [node],
        }))
        .unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn fingerprint_settings_round_trip_even_when_unavailable() {
        for (uri, profile) in [
            (
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&fp=firefox",
                "firefox",
            ),
            ("hysteria2://secret@example.com:443?fp=firefox", "firefox"),
            (
                "trojan://secret@example.com:443?fp=chrome_154",
                "chrome_154",
            ),
            (
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&flow=xtls-rprx-vision&fp=firefox",
                "firefox",
            ),
        ] {
            let node = parse_proxy_uri(uri).unwrap();
            assert_eq!(node.client_fingerprint.as_deref(), Some(profile));
            validate_node(&node);
            let shared = share_proxy_uri(&node).uri.unwrap();
            assert_eq!(
                parse_proxy_uri(&shared).unwrap().client_fingerprint,
                node.client_fingerprint
            );
        }
    }

    #[test]
    fn quic_version_round_trips_without_fingerprint_feature() {
        for uri in [
            "hysteria2://secret@example.com:443?quic_version=v2",
            "tuic://11111111-1111-1111-1111-111111111111:secret@example.com:443?quic_version=v2",
        ] {
            let node = parse_proxy_uri(uri).unwrap();
            assert_eq!(node.quic_version, Some(outbound::QuicVersion::V2));
            let shared = share_proxy_uri(&node).uri.unwrap();
            assert_eq!(
                parse_proxy_uri(&shared).unwrap().quic_version,
                node.quic_version
            );
        }
    }

    #[test]
    fn authenticated_socks5_uri_round_trips() {
        let uri = "socks5://user%3Aname:p%40ss%3A%23@[2001:db8::1]:443?tls=1&sni=sni.example&tlsVerifyName=cert.example&udp=1#socks";
        let node = parse_proxy_uri(uri).unwrap();
        let shared = share_proxy_uri(&node).uri.unwrap();
        let decoded = parse_proxy_uri(&shared).unwrap();
        assert_eq!(node.kind, decoded.kind);
        assert_eq!(node.tls_verify_name, decoded.tls_verify_name);
        assert!(parse_proxy_uri("socks5://user@host:1080").is_err());
        assert!(parse_proxy_uri("socks5://host:1080?allowInsecure=1").is_err());
    }

    #[test]
    fn round_trips_all_supported_protocols() {
        let samples = vec![
            ProxyNode {
                name: "SOCKS Node".into(),
                ..default_node(
                    "SOCKS Node".into(),
                    ProxyKind::Socks5(config_model::Socks5Proxy {
                        server: "2001:db8::1".into(),
                        port: 1080,
                        ..Default::default()
                    }),
                )
            },
            default_node(
                "HTTP Node".into(),
                ProxyKind::Http(config_model::HttpProxy {
                    server: "proxy.example.com".into(),
                    port: 8080,
                    ..Default::default()
                }),
            ),
            default_node(
                "HTTPS Node".into(),
                ProxyKind::Http(config_model::HttpProxy {
                    server: "proxy.example.com".into(),
                    port: 443,
                    tls: Some(true),
                    username: Some("test-user".into()),
                    password: Some("p@ss:#".into()),
                    ..Default::default()
                }),
            ),
            ProxyNode {
                quic_version: Some(outbound::QuicVersion::V2),
                client_fingerprint: Some("chrome".into()),
                ..default_node(
                    "HTTP 3 Node".into(),
                    ProxyKind::Http(config_model::HttpProxy {
                        server: "2001:db8::2".into(),
                        port: 443,
                        carrier: config_model::HttpCarrier::H3,
                        sni: Some("proxy.example.com".into()),
                        skip_cert_verify: true,
                        ..Default::default()
                    }),
                )
            },
            default_node(
                "Hysteria2 Hopping".into(),
                ProxyKind::Hysteria2 {
                    server: "2001:db8::2".into(),
                    port: Hysteria2Port::Hopping("443,8443-8450".into()),
                    hop_interval: Some(15),
                    password: "p@ss#?".into(),
                    sni: Some("hy2.example.com".into()),
                    skip_cert_verify: true,
                    obfs_password: Some("obfs&secret".into()),
                },
            ),
            default_node(
                "TUIC Node".into(),
                ProxyKind::Tuic {
                    server: "192.0.2.10".into(),
                    port: 8443,
                    uuid: "00000000-0000-4000-8000-000000000001".into(),
                    password: "secret:/?#".into(),
                    sni: Some("server.example.com".into()),
                    alpn: vec!["h3".into()],
                    skip_cert_verify: true,
                    congestion_controller: CongestionController::Taut,
                    udp_relay_mode: UdpRelayMode::Quic,
                    zero_rtt: true,
                },
            ),
            default_node(
                "VLESS WS".into(),
                ProxyKind::Vless {
                    prewarm: None,
                    flow: None,
                    server: "example.com".into(),
                    port: 443,
                    uuid: "01234567-89ab-4def-8123-456789abcdef".into(),
                    tls: true,
                    sni: Some("vless.example.com".into()),
                    alpn: vec!["h2".into(), "http/1.1".into()],
                    skip_cert_verify: true,
                    network: Network::Ws,
                    ws_path: "/node?a=b&c=d".into(),
                    ws_host: Some("cdn.example.com".into()),
                    grpc_service_name: None,
                },
            ),
            default_node(
                "VLESS Vision".into(),
                ProxyKind::Vless {
                    prewarm: None,
                    flow: Some("xtls-rprx-vision".into()),
                    server: "example.com".into(),
                    port: 443,
                    uuid: "01234567-89ab-4def-8123-456789abcdef".into(),
                    tls: true,
                    sni: None,
                    alpn: Vec::new(),
                    skip_cert_verify: false,
                    network: Network::Tcp,
                    ws_path: "/".into(),
                    ws_host: None,
                    grpc_service_name: None,
                },
            ),
            default_node(
                "AnyTLS".into(),
                ProxyKind::AnyTls {
                    multiplex: None,
                    server: "::1".into(),
                    port: 443,
                    password: "p@ss:#".into(),
                    sni: Some("anytls.example.com".into()),
                    alpn: vec!["h2".into()],
                    skip_cert_verify: true,
                },
            ),
            default_node(
                "Trojan TCP".into(),
                ProxyKind::Trojan {
                    server: "example.com".into(),
                    port: 443,
                    password: "p@ss:#".into(),
                    sni: Some("trojan.example.com".into()),
                    alpn: vec!["h2".into()],
                    skip_cert_verify: true,
                    network: Network::Tcp,
                    ws_path: "/".into(),
                    ws_host: None,
                    grpc_service_name: None,
                },
            ),
        ];

        for node in samples {
            let shared = share_proxy_uri(&node);
            let uri = shared
                .uri
                .unwrap_or_else(|| panic!("share failed: {:?}", shared.error));
            let parsed =
                parse_proxy_uri(&uri).unwrap_or_else(|e| panic!("parse failed for {uri}: {e}"));
            validate_node(&parsed);
            assert_eq!(parsed.name, node.name);
            assert_eq!(
                serde_json::to_value(&parsed).unwrap(),
                serde_json::to_value(&node).unwrap()
            );
        }
    }

    #[test]
    fn retired_cage_protocol_uris_are_unsupported() {
        for uri in [
            "cage://11111111-1111-1111-1111-111111111111:secret@example.com:443",
            "cage-quic://11111111-1111-1111-1111-111111111111:secret@example.com:443",
            "cage-duo://11111111-1111-1111-1111-111111111111:secret@example.com:443",
        ] {
            assert!(parse_proxy_uri(uri).is_err());
        }
    }

    #[test]
    fn imports_plain_and_base64_batches_and_sanitizes_names() {
        let vless = "vless://01234567-89ab-4def-8123-456789abcdef@192.0.2.10:8443/?sni=server.example.com&allowInsecure=1&security=tls&type=tcp&encryption=none#Fallback%20(US,%201)";
        let hy2 = "hy2://pass123@example.com?mport=20000-20010&insecure=1&obfs=salamander&obfs-password=secret123#DIRECT";
        let socks_plain = "socks5://127.0.0.1:1080";
        let invalid =
            "vless://01234567-89ab-4def-8123-456789abcdef@example.com:443?security=reality";

        let batch = parse_proxy_uris(&format!("{vless}\n\n{hy2}\n{socks_plain}\n{invalid}"));
        assert_eq!(batch.len(), 4);
        let p0 = batch[0].proxy.as_ref().unwrap();
        assert_eq!(p0.name, "Fallback [US  1]");
        validate_node(p0);
        let p1 = batch[1].proxy.as_ref().unwrap();
        assert_eq!(p1.name, "Node DIRECT");
        validate_node(p1);
        let p2 = batch[2].proxy.as_ref().unwrap();
        assert_eq!(p2.name, "127.0.0.1:1080");
        validate_node(p2);
        assert!(batch[3].error.as_deref().unwrap().contains("REALITY"));

        let b64 = outbound::uri::base64_encode(format!("{vless}\n{socks_plain}").as_bytes());
        let decoded_batch = parse_proxy_uris(&b64);
        assert_eq!(decoded_batch.len(), 2);
        assert!(decoded_batch.iter().all(|item| item.proxy.is_some()));
    }

    #[test]
    fn rejects_warp_dialer_and_legacy_unsupported_variants() {
        let socks = default_node(
            "chained".into(),
            ProxyKind::Socks5(config_model::Socks5Proxy {
                server: "127.0.0.1".into(),
                port: 1080,
                ..Default::default()
            }),
        );
        let mut with_dialer = socks;
        with_dialer.dialer = Some("upstream".into());
        assert!(share_proxy_uri(&with_dialer).error.is_some());
        assert!(parse_proxy_uri("trojan://pw@host:443?security=none").is_err());
        assert!(parse_proxy_uri("hy2://pw@host:443?pinSHA256=abc").is_err());
        assert!(parse_proxy_uri("cage-duo://u@host:443").is_err());
    }

    #[test]
    fn cage_credentials_with_reserved_characters_share_one_canonical_encoding() {
        // 32 bytes of 0xfb exercise both reserved characters and padding.
        let password = outbound::uri::percent_encode_component(
            "+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s=",
        );
        let canonical = "-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s";
        for scheme in ["cage-wire", "cage-cable"] {
            let uri = format!(
                "{scheme}://550e8400-e29b-41d4-a716-446655440000:{password}@edge.example.com:443/"
            );
            let node = parse_proxy_uri(&uri).unwrap();
            let shared = share_proxy_uri(&node).uri.unwrap();
            assert!(shared.contains(&format!(":{canonical}@")));
            let reparsed = parse_proxy_uri(&shared).unwrap();
            assert_eq!(
                serde_json::to_value(&node).unwrap(),
                serde_json::to_value(&reparsed).unwrap()
            );
        }
    }

    #[test]
    fn cage_cable_uri_round_trips_and_normalizes_psk() {
        let hex_psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let expected_psk = proxy_uri::parse_psk(hex_psk).unwrap();
        assert_eq!(expected_psk.len(), 43);
        assert!(!expected_psk.contains('='));

        let direct_uri = format!(
            "cage-cable://0123456789AB4DEF8123456789ABCDEF:{hex_psk}@edge.example.com/?carrier=h3&sni=edge.example.com&cc=new-reno&h3_datagram=0&quic_version=v2&fp=chrome&verify_name=cert.example&alpn=h3&ech=AQIDBA==#Tokyo%20Cable"
        );
        let node = parse_proxy_uri(&direct_uri).unwrap();
        assert_eq!(node.name, "Tokyo Cable");
        assert_eq!(node.client_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(node.tls_verify_name.as_deref(), Some("cert.example"));
        assert_eq!(node.quic_version, Some(outbound::QuicVersion::V2));
        assert_eq!(node.tls_alpn, None);
        assert_eq!(
            node.ech.as_ref().and_then(|e| e.config_list.as_deref()),
            Some("AQIDBA==")
        );
        if let ProxyKind::CageCable {
            port,
            uuid,
            psk,
            congestion_controller,
            h3_datagram,
            ..
        } = &node.kind
        {
            assert_eq!(*port, 443);
            assert_eq!(uuid, "01234567-89ab-4def-8123-456789abcdef");
            assert_eq!(psk, &expected_psk);
            assert_eq!(*congestion_controller, CongestionController::NewReno);
            assert_eq!(*h3_datagram, Some(false));
        } else {
            panic!("expected CageCable");
        }
        let shared = share_proxy_uri(&node);
        assert!(shared.note.is_none(), "{:?}", shared.note);
        let shared_uri = shared.uri.unwrap();
        assert!(shared_uri.contains(&format!(":{expected_psk}@edge.example.com:443/")));
        assert!(!shared_uri.contains("alpn="), "{shared_uri}");
        let reparsed = parse_proxy_uri(&shared_uri).unwrap();
        assert_eq!(
            serde_json::to_value(&reparsed).unwrap(),
            serde_json::to_value(&node).unwrap()
        );

        let std_b64_psk = "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8=";
        let cdn_uri = format!(
            "cage-cable://01234567-89ab-4def-8123-456789abcdef:{}@[2001:db8::1]:8443/?access=cdn&carrier=ws&sni=sync.example.com&serviceId=sync.example.com&path=%2Fcustom&authHeader=x-token&innerCipher=aes-256-gcm#CF%20Edge",
            outbound::uri::percent_encode_component(std_b64_psk)
        );
        let cdn = parse_proxy_uri(&cdn_uri).unwrap();
        let cdn_shared = share_proxy_uri(&cdn).uri.unwrap();
        assert_eq!(
            serde_json::to_value(parse_proxy_uri(&cdn_shared).unwrap()).unwrap(),
            serde_json::to_value(&cdn).unwrap()
        );

        // Non-default tuning fields emit an export note.
        let mut tuned = cdn;
        if let ProxyKind::CageCable {
            udp_multi_target, ..
        } = &mut tuned.kind
        {
            *udp_multi_target = true;
        }
        assert!(
            share_proxy_uri(&tuned)
                .note
                .as_deref()
                .is_some_and(|n| n.contains("tuning"))
        );

        // Negative cases: ech + insecure=1, quic_version in CDN mode, invalid PSK length.
        assert!(
            parse_proxy_uri(&format!(
                "cage-cable://01234567-89ab-4def-8123-456789abcdef:{expected_psk}@edge.example.com:443/?ech=AQID&insecure=1"
            ))
            .is_err()
        );
        assert!(
            parse_proxy_uri(&format!(
                "cage-cable://01234567-89ab-4def-8123-456789abcdef:{expected_psk}@edge.example.com:443/?access=cdn&carrier=ws&quic_version=v1"
            ))
            .is_err()
        );
        assert!(
            parse_proxy_uri(
                "cage-cable://01234567-89ab-4def-8123-456789abcdef:c2hvcnQ@edge.example.com:443"
            )
            .is_err()
        );
        for bad_alpn in [
            "carrier=h2&alpn=http%2F1.1",
            "carrier=ws&alpn=h2",
            "carrier=h3&alpn=h2",
            "carrier=h2&alpn=h2,http%2F1.1",
        ] {
            assert!(
                parse_proxy_uri(&format!(
                    "cage-cable://01234567-89ab-4def-8123-456789abcdef:{expected_psk}@edge.example.com:443/?{bad_alpn}"
                ))
                .is_err(),
                "{bad_alpn}"
            );
        }
    }

    #[test]
    fn cage_wire_uri_round_trips_and_validates_handshake_params() {
        let psk = proxy_uri::parse_psk(
            "0909090909090909090909090909090909090909090909090909090909090909",
        )
        .unwrap();
        let long_uri = format!(
            "cage-wire://550e8400-e29b-41d4-a716-446655440000:{psk}@wire.example.com/?service_id=svc.example&path=%2Fstream&auth_header=x-auth&sni=wire.example.com&alpn=http%2F1.1&fp=firefox&verify_name=verify.example&ech=AQIDBA#Long%20Wire"
        );
        let node = parse_proxy_uri(&long_uri).unwrap();
        let shared = share_proxy_uri(&node);
        assert!(shared.note.is_none(), "{:?}", shared.note);
        let reparsed = parse_proxy_uri(&shared.uri.unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(&reparsed).unwrap(),
            serde_json::to_value(&node).unwrap()
        );

        let no_alpn_uri = format!(
            "cage-wire://550e8400-e29b-41d4-a716-446655440000:{psk}@wire.example.com:8443/?alpn=none#Wire"
        );
        let no_alpn_node = parse_proxy_uri(&no_alpn_uri).unwrap();
        if let ProxyKind::CageWire { tls, .. } = &no_alpn_node.kind {
            assert!(tls.alpn.is_empty());
        } else {
            panic!("expected CageWire");
        }
        let no_alpn_shared = share_proxy_uri(&no_alpn_node).uri.unwrap();
        assert!(no_alpn_shared.contains("alpn=none"), "{no_alpn_shared}");
        assert_eq!(
            serde_json::to_value(parse_proxy_uri(&no_alpn_shared).unwrap()).unwrap(),
            serde_json::to_value(&no_alpn_node).unwrap()
        );

        let mut tuned = no_alpn_node;
        if let ProxyKind::CageWire { tcp, .. } = &mut tuned.kind {
            tcp.mode = config_model::CageWireMode::Raw;
        }
        assert!(
            share_proxy_uri(&tuned)
                .note
                .as_deref()
                .is_some_and(|n| n.contains("tuning"))
        );

        // Handshake mode option is no longer supported; empty ALPN via `alpn=` must still work.
        assert!(
            parse_proxy_uri(&format!(
                "cage-wire://550e8400-e29b-41d4-a716-446655440000:{psk}@wire.example.com:443/?handshake=short&path=%2Fx"
            ))
            .is_err()
        );
        assert!(
            parse_proxy_uri(&format!(
                "cage-wire://550e8400-e29b-41d4-a716-446655440000:{psk}@wire.example.com:443/?handshake=short"
            ))
            .is_err()
        );
        let empty_alpn = parse_proxy_uri(&format!(
            "cage-wire://550e8400-e29b-41d4-a716-446655440000:{psk}@wire.example.com:443/?alpn="
        ))
        .unwrap();
        if let ProxyKind::CageWire { tls, .. } = &empty_alpn.kind {
            assert!(tls.alpn.is_empty());
        } else {
            panic!("expected CageWire");
        }
        for bad_alpn in ["h2", "h2,http%2F1.1", "http%2F1.1,h2", "h3"] {
            assert!(
                parse_proxy_uri(&format!(
                    "cage-wire://550e8400-e29b-41d4-a716-446655440000:{psk}@wire.example.com:443/?alpn={bad_alpn}"
                ))
                .is_err(),
                "{bad_alpn}"
            );
        }
    }

    #[test]
    fn tls_ech_and_verify_name_round_trip_and_fail_closed() {
        for uri in [
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&ech=AQIDBA==&verify_name=cert.example#v",
            "trojan://secret@example.com:443?ech=AQIDBA==&verify_name=cert.example#t",
            "anytls://secret@example.com:443?ech=AQIDBA==&verify_name=cert.example#a",
            "tuic://11111111-1111-1111-1111-111111111111:secret@example.com:443?ech=AQIDBA==&verify_name=cert.example#u",
            "hysteria2://secret@example.com:443?ech=AQIDBA==&verify_name=cert.example#h",
            "https://example.com:443?ech=AQIDBA==&verify_name=cert.example#p",
            "socks5://example.com:1080?tls=1&ech=AQIDBA==&verify_name=cert.example#s",
        ] {
            let node = parse_proxy_uri(uri).unwrap_or_else(|e| panic!("{uri}: {e}"));
            let shared = share_proxy_uri(&node);
            assert!(
                shared.note.as_deref().is_some_and(|n| n.contains("ech")),
                "{uri}: {:?}",
                shared.note
            );
            let reparsed = parse_proxy_uri(&shared.uri.unwrap()).unwrap();
            assert_eq!(reparsed.ech, node.ech, "{uri}");
            assert_eq!(reparsed.tls_verify_name, node.tls_verify_name, "{uri}");
        }

        // Local DNS auto-discovered ECH must be rejected on export.
        let mut dns_ech = parse_proxy_uri("trojan://secret@example.com:443#t").unwrap();
        dns_ech.ech = Some(config_model::ProxyEch {
            enabled: true,
            config_list: None,
            dns: Some("doh-cf".into()),
        });
        assert!(share_proxy_uri(&dns_ech).error.is_some());

        // Disabled ECH is omitted on export without error.
        dns_ech.ech.as_mut().unwrap().enabled = false;
        let disabled_share = share_proxy_uri(&dns_ech);
        assert!(disabled_share.error.is_none());
        assert!(!disabled_share.uri.unwrap().contains("ech="));

        // Plaintext protocols forbid ech / verify_name.
        assert!(parse_proxy_uri("http://example.com:8080?ech=AQID").is_err());
        assert!(parse_proxy_uri("socks5://example.com:1080?verify_name=cert.example").is_err());
        assert!(
            parse_proxy_uri(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=none&ech=AQID"
            )
            .is_err()
        );

        // Hysteria2 export preserves the custom-DNS notice and merges multiple notes.
        let mut hy2 = parse_proxy_uri("hysteria2://secret@example.com:443?ech=AQID").unwrap();
        hy2.dns = Some(config_model::ProxyDns {
            upstream: Some("custom-dns".into()),
            dnssec: false,
        });
        let hy2_note = share_proxy_uri(&hy2).note.unwrap();
        assert!(hy2_note.contains("DNS"), "{hy2_note}");
        assert!(hy2_note.contains("ech"), "{hy2_note}");
    }
}
