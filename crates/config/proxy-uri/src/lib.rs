//! Proxy share URI parsing, shared by single-URI import and URI subscriptions.
use cage_proto::auth_header::Envelope;
use config_model::{
    CageCableAccess, CageCableCarrier, CageCableH2Config,
    CageCableInnerCipher, CageWireKtls, CageWirePrewarm, CageWireReuse, CageWireTcp, CageWireTls,
    CongestionController, HttpCarrier, HttpProxy, Hysteria2Port, Network, ProxyEch, ProxyKind,
    ProxyNode, QuicVersion, Socks5Proxy, cable_default_record_size_kib, default_ws_path,
    names::sanitize_name,
};

mod params;
pub use params::{
    base64_decode_flexible, congestion_to_param, normalize_congestion, normalize_udp_mode,
    parse_ech_config_list, parse_hysteria2_ports, parse_psk, parse_uuid, percent_decode,
};

struct ParsedUri<'a> {
    scheme: String,
    authority: &'a str,
    query: Vec<(String, String)>,
    fragment: Option<String>,
}

impl ParsedUri<'_> {
    fn param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn first_param(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| self.param(k))
    }

    fn bool_param(&self, keys: &[&str]) -> Result<Option<bool>, String> {
        let Some(raw) = self.first_param(keys) else {
            return Ok(None);
        };
        let v = raw.trim();
        if v == "1" || v.eq_ignore_ascii_case("true") {
            Ok(Some(true))
        } else if v == "0" || v.eq_ignore_ascii_case("false") {
            Ok(Some(false))
        } else {
            Err(format!("Invalid boolean value for parameter '{}'", keys[0]))
        }
    }
}

fn split_uri(raw: &str) -> Result<ParsedUri<'_>, String> {
    let trimmed = raw.trim();
    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| "URI is missing scheme prefix".to_owned())?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let (before_hash, fragment) = match rest.split_once('#') {
        Some((head, frag)) => (head, Some(percent_decode(frag)?)),
        None => (rest, None),
    };
    let (before_query, query_raw) = match before_hash.split_once('?') {
        Some((head, q)) => (head, Some(q)),
        None => (before_hash, None),
    };
    let authority = match before_query.split_once('/') {
        Some((auth, _)) => auth,
        None => before_query,
    };
    let mut query = Vec::new();
    if let Some(q) = query_raw {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (percent_decode_form(k)?, percent_decode_form(v)?),
                None => (percent_decode_form(pair)?, String::new()),
            };
            query.push((k, v));
        }
    }
    Ok(ParsedUri {
        scheme,
        authority,
        query,
        fragment,
    })
}

fn percent_decode_form(input: &str) -> Result<String, String> {
    let replaced = input.replace('+', " ");
    percent_decode(&replaced)
}

fn parse_authority(authority: &str) -> Result<(Option<&str>, &str, Option<&str>), String> {
    if authority.is_empty() {
        return Err("URI is missing server address".into());
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    if hostport.is_empty() {
        return Err("URI is missing server address".into());
    }
    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        let (addr, tail) = after_open
            .split_once(']')
            .ok_or_else(|| "Invalid IPv6 address format".to_owned())?;
        let port = if tail.is_empty() {
            None
        } else {
            let p = tail
                .strip_prefix(':')
                .ok_or_else(|| "Invalid port format".to_owned())?;
            Some(p)
        };
        (addr, port)
    } else {
        match hostport.split_once(':') {
            Some((addr, tail)) => {
                if tail.contains(':') {
                    return Err("IPv6 address must be enclosed in brackets".into());
                }
                (addr, Some(tail))
            }
            None => (hostport, None),
        }
    };
    if host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == 0)
    {
        return Err("Invalid server address".into());
    }
    Ok((userinfo, host, port))
}

fn parse_port(spec: Option<&str>) -> Result<u16, String> {
    let raw = spec.ok_or_else(|| "URI is missing server port".to_owned())?;
    raw.parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| format!("Invalid port '{raw}'"))
}

fn decode_userinfo(userinfo: Option<&str>) -> Result<Option<(String, Option<String>)>, String> {
    let Some(raw) = userinfo else {
        return Ok(None);
    };
    Ok(Some(match raw.split_once(':') {
        Some((u, p)) => (percent_decode(u)?, Some(percent_decode(p)?)),
        None => (percent_decode(raw)?, None),
    }))
}

fn default_proxy_node(name: String, kind: ProxyKind) -> ProxyNode {
    ProxyNode {
        quic_version: None,
        id: None,
        client_fingerprint: None,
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

fn display_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

pub fn parse(raw: &str) -> Result<ProxyNode, String> {
    let parsed = split_uri(raw)?;
    let mut node = match parsed.scheme.as_str() {
        "socks" | "socks5" | "http" | "https" => parse_basic_proxy_uri(&parsed),
        "vless" => parse_vless_uri(&parsed),
        "trojan" | "anytls" => parse_tls_password_uri(&parsed),
        "tuic" => parse_tuic_uri(&parsed),
        "hysteria2" | "hy2" => parse_hy2_uri(&parsed),
        "cage-cable" => parse_cage_cable_uri(&parsed),
        "cage-wire" => parse_cage_wire_uri(&parsed),
        other => Err(format!("Unsupported protocol '{other}://'")),
    }?;
    let (uses_tls, skip_cert_verify) = match &node.kind {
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
    if matches!(
        node.kind,
        ProxyKind::Vless { .. }
            | ProxyKind::Trojan { .. }
            | ProxyKind::AnyTls { .. }
            | ProxyKind::Hysteria2 { .. }
            | ProxyKind::Tuic { .. }
            | ProxyKind::CageCable { .. }
            | ProxyKind::CageWire { .. }
            | ProxyKind::Http(_)
            | ProxyKind::Socks5(_)
    ) {
        node.client_fingerprint = parsed
            .param("fp")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase);
    }
    if matches!(
        node.kind,
        ProxyKind::Socks5(_)
            | ProxyKind::Http(_)
            | ProxyKind::Hysteria2 { .. }
            | ProxyKind::CageCable { .. }
    ) && let Some(raw_alpn) = parsed.param("alpn")
    {
        let trimmed = raw_alpn.trim();
        let list: Vec<String> = trimmed
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect();
        if let ProxyKind::CageCable { carrier, .. } = &node.kind {
            if !trimmed.is_empty()
                && (trimmed.split(',').any(|part| part.trim().is_empty())
                    || !valid_cable_alpn(*carrier, &list))
            {
                return Err(format!(
                    "Unsupported Cage Cable ALPN '{trimmed}' for selected carrier"
                ));
            }
        } else if !list.is_empty() {
            if !uses_tls {
                return Err("TLS must be enabled to specify ALPN".into());
            }
            node.tls_alpn = Some(list);
        }
    }
    if let Some(verify_name) = parsed
        .first_param(&["verify_name", "verifyName", "tlsVerifyName"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !uses_tls {
            return Err("TLS must be enabled to specify certificate verification name".into());
        }
        node.tls_verify_name = Some(verify_name.to_owned());
    }
    if let Some(raw_ech) = parsed
        .first_param(&["ech", "ech_config_list", "echConfigList"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !uses_tls {
            return Err("TLS must be enabled to configure ECH".into());
        }
        if skip_cert_verify {
            return Err("Cannot skip TLS certificate verification when ECH is enabled".into());
        }
        node.ech = Some(ProxyEch {
            enabled: true,
            config_list: Some(parse_ech_config_list(raw_ech)?),
            dns: None,
        });
    }
    if let Some(version) = parsed.param("quic_version") {
        if !matches!(
            node.kind,
            ProxyKind::Hysteria2 { .. }
                | ProxyKind::Tuic { .. }
                | ProxyKind::Http(HttpProxy {
                    carrier: HttpCarrier::H3,
                    ..
                })
                | ProxyKind::CageCable {
                    access: CageCableAccess::Direct,
                    carrier: CageCableCarrier::Auto | CageCableCarrier::H3,
                    ..
                }
        ) {
            return Err("This node does not support specifying a QUIC version".into());
        }
        node.quic_version = Some(match version {
            "v1" => QuicVersion::V1,
            "v2" => QuicVersion::V2,
            _ => return Err(format!("Unsupported QUIC version '{version}'")),
        });
    }
    Ok(node)
}

fn parse_basic_proxy_uri(parsed: &ParsedUri<'_>) -> Result<ProxyNode, String> {
    let decoded_auth;
    let authority = if !parsed.authority.contains('@') && !parsed.authority.contains(':') {
        if let Ok(bytes) = base64_decode_flexible(parsed.authority)
            && let Ok(text) = String::from_utf8(bytes)
        {
            decoded_auth = text;
            decoded_auth.trim()
        } else {
            parsed.authority
        }
    } else {
        parsed.authority
    };
    let (userinfo, host, port_raw) = parse_authority(authority)?;
    let port = parse_port(port_raw)?;
    let name = sanitize_name(
        parsed.fragment.as_deref(),
        &format!("{}:{port}", display_host(host)),
    );
    let (username, password) = match decode_userinfo(userinfo)? {
        Some((username, password)) => (Some(username), password),
        None => (None, None),
    };
    let kind = if matches!(parsed.scheme.as_str(), "http" | "https") {
        let carrier = match parsed.param("carrier") {
            None | Some("h1") => HttpCarrier::H1,
            Some("h2") => HttpCarrier::H2,
            Some("h3") => HttpCarrier::H3,
            Some(_) => return Err("Invalid HTTP carrier version".into()),
        };
        let is_https = parsed.scheme == "https";
        let tls = parsed.bool_param(&["tls"])?;
        if is_https && tls == Some(false) {
            return Err("HTTPS proxy requires TLS".into());
        }
        let http = HttpProxy {
            server: host.to_owned(),
            port,
            carrier,
            tls: tls.or((is_https && carrier.is_h1()).then_some(true)),
            sni: parsed.param("sni").map(str::to_owned),
            skip_cert_verify: parsed
                .bool_param(&["allowInsecure", "allow_insecure", "insecure"])?
                .unwrap_or(false),
            username,
            password,
        };
        http.validate_transport()?;
        ProxyKind::Http(http)
    } else {
        let socks = Socks5Proxy {
            server: host.to_owned(),
            port,
            tls: parsed.bool_param(&["tls"])?.unwrap_or(false),
            sni: parsed.param("sni").map(str::to_owned),
            skip_cert_verify: parsed
                .bool_param(&["allowInsecure", "allow_insecure", "insecure"])?
                .unwrap_or(false),
            username,
            password,
            udp: parsed.bool_param(&["udp"])?,
        };
        socks.validate_transport()?;
        ProxyKind::Socks5(socks)
    };
    Ok(default_proxy_node(name, kind))
}

fn parse_transport_params(
    parsed: &ParsedUri<'_>,
    allow_grpc: bool,
) -> Result<(Network, String, Option<String>, Option<String>), String> {
    let kind = parsed
        .param("type")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("tcp");
    if kind.eq_ignore_ascii_case("tcp") {
        Ok((Network::Tcp, default_ws_path(), None, None))
    } else if kind.eq_ignore_ascii_case("ws") || kind.eq_ignore_ascii_case("websocket") {
        let path = parsed
            .param("path")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("/")
            .to_owned();
        let host = parsed
            .param("host")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        Ok((Network::Ws, path, host, None))
    } else if kind.eq_ignore_ascii_case("grpc") {
        if !allow_grpc {
            return Err("This protocol does not support gRPC transport".into());
        }
        let service_name = parsed
            .param("serviceName")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("GunService")
            .to_owned();
        Ok((Network::Grpc, default_ws_path(), None, Some(service_name)))
    } else {
        Err(format!("Unsupported transport '{kind}'"))
    }
}

fn parse_tls_params(
    parsed: &ParsedUri<'_>,
    required: bool,
) -> Result<(bool, Option<String>, Vec<String>, bool), String> {
    let enabled = match parsed.param("security").map(str::trim) {
        None => required,
        Some(v) if v.eq_ignore_ascii_case("tls") => true,
        Some(v) if v.eq_ignore_ascii_case("none") => {
            if required {
                return Err("This protocol requires TLS".into());
            }
            false
        }
        Some(v) if v.eq_ignore_ascii_case("reality") => {
            return Err("REALITY transport security is not supported".into());
        }
        Some(other) => return Err(format!("Unsupported transport security mode '{other}'")),
    };
    if !enabled {
        return Ok((false, None, Vec::new(), false));
    }
    let sni = parsed
        .first_param(&["sni", "peer"])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let alpn = parsed
        .param("alpn")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let skip_cert_verify = parsed
        .bool_param(&["allowInsecure", "allow_insecure", "insecure"])?
        .unwrap_or(false);
    Ok((true, sni, alpn, skip_cert_verify))
}

fn parse_vless_uri(parsed: &ParsedUri<'_>) -> Result<ProxyNode, String> {
    let (userinfo, host, port_raw) = parse_authority(parsed.authority)?;
    let port = parse_port(port_raw)?;
    let Some((raw_uuid, pass)) = decode_userinfo(userinfo)? else {
        return Err("VLESS URI is missing UUID".into());
    };
    if pass.is_some() {
        return Err("Invalid VLESS credentials".into());
    }
    let uuid = parse_uuid(&raw_uuid).ok_or_else(|| "Invalid VLESS UUID".to_owned())?;
    if let Some(enc) = parsed.param("encryption").map(str::trim)
        && !enc.is_empty()
        && !enc.eq_ignore_ascii_case("none")
    {
        return Err("Only VLESS nodes with encryption=none are supported".into());
    }
    let flow = parsed
        .param("flow")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let (tls, sni, alpn, skip_cert_verify) = parse_tls_params(parsed, false)?;
    let (network, ws_path, ws_host, grpc_service_name) = parse_transport_params(parsed, true)?;
    let name = sanitize_name(
        parsed.fragment.as_deref(),
        &format!("{}:{port}", display_host(host)),
    );
    Ok(default_proxy_node(
        name,
        ProxyKind::Vless {
            prewarm: None,
            flow,
            server: host.to_owned(),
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
        },
    ))
}

fn parse_tls_password_uri(parsed: &ParsedUri<'_>) -> Result<ProxyNode, String> {
    let (userinfo, host, port_raw) = parse_authority(parsed.authority)?;
    let anytls = parsed.scheme == "anytls";
    let label = if anytls { "AnyTLS" } else { "Trojan" };
    let port = if anytls && port_raw.is_none() {
        443
    } else {
        parse_port(port_raw)?
    };
    let Some((password, extra)) = decode_userinfo(userinfo)? else {
        return Err(format!("{label} URI is missing password"));
    };
    let password = match extra {
        Some(p) => format!("{password}:{p}"),
        None => password,
    };
    if password.is_empty() {
        return Err(format!("{label} URI is missing password"));
    }
    let (_, sni, alpn, skip_cert_verify) = parse_tls_params(parsed, true)?;
    let (network, ws_path, ws_host, grpc_service_name) = parse_transport_params(parsed, true)?;
    let name = sanitize_name(
        parsed.fragment.as_deref(),
        &format!("{}:{port}", display_host(host)),
    );
    if anytls {
        if network != Network::Tcp {
            return Err("AnyTLS requires TCP transport".into());
        }
        return Ok(default_proxy_node(
            name,
            ProxyKind::AnyTls {
                multiplex: None,
                server: host.to_owned(),
                port,
                password,
                sni,
                alpn,
                skip_cert_verify,
            },
        ));
    }
    Ok(default_proxy_node(
        name,
        ProxyKind::Trojan {
            server: host.to_owned(),
            port,
            password,
            sni,
            alpn,
            skip_cert_verify,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
        },
    ))
}

fn parse_tuic_uri(parsed: &ParsedUri<'_>) -> Result<ProxyNode, String> {
    let (userinfo, host, port_raw) = parse_authority(parsed.authority)?;
    let port = parse_port(port_raw)?;
    let Some((raw_uuid, raw_pass)) = decode_userinfo(userinfo)? else {
        return Err("TUIC URI is missing credentials".into());
    };
    let uuid = parse_uuid(&raw_uuid).ok_or_else(|| "Invalid TUIC UUID".to_owned())?;
    let password = raw_pass.unwrap_or_default();
    if password.is_empty() {
        return Err("TUIC URI is missing password (passwordless v4 token is not supported)".into());
    }
    let sni = parsed
        .first_param(&["sni", "peer"])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let skip_cert_verify = parsed
        .bool_param(&["allow_insecure", "allowInsecure", "insecure"])?
        .unwrap_or(false);
    let congestion_controller = match parsed
        .first_param(&["congestion_control", "congestionController"])
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => normalize_congestion(raw)?,
        None => config_model::CongestionController::quic_default(),
    };
    let udp_relay_mode = match parsed
        .first_param(&["udp_relay_mode", "udpRelayMode"])
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => normalize_udp_mode(raw)?,
        None => Default::default(),
    };
    let zero_rtt = parsed
        .bool_param(&["zero_rtt", "zeroRtt", "reduce_rtt"])?
        .unwrap_or(false);
    let mut alpn: Vec<String> = parsed
        .param("alpn")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if alpn.is_empty() {
        alpn.push("h3".into());
    }
    let name = sanitize_name(
        parsed.fragment.as_deref(),
        &format!("{}:{port}", display_host(host)),
    );
    let kind = ProxyKind::Tuic {
        server: host.to_owned(),
        port,
        uuid,
        password,
        sni,
        alpn,
        skip_cert_verify,
        congestion_controller,
        udp_relay_mode,
        zero_rtt,
    };
    Ok(default_proxy_node(name, kind))
}

fn parse_hy2_uri(parsed: &ParsedUri<'_>) -> Result<ProxyNode, String> {
    let (userinfo, host, port_raw) = parse_authority(parsed.authority)?;
    let Some((pw_head, pw_tail)) = decode_userinfo(userinfo)? else {
        return Err("Hysteria2 URI is missing password".into());
    };
    let password = match pw_tail {
        Some(t) => format!("{pw_head}:{t}"),
        None => pw_head,
    };
    if password.is_empty() {
        return Err("Hysteria2 URI is missing password".into());
    }
    let raw_mport = parsed
        .param("mport")
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let port_spec = raw_mport.or(port_raw).unwrap_or("443");
    let (port, _) = parse_hysteria2_ports(port_spec)?;
    let hop_interval = parsed
        .first_param(&["hop_interval", "hopInterval", "hop-interval"])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "Invalid hop interval".to_owned())
        })
        .transpose()?;
    if hop_interval.is_some_and(|secs| secs < 5) {
        return Err("Hop interval must be at least 5 seconds".into());
    }
    let secret = parsed
        .first_param(&["obfs-password", "obfsPassword", "obfs_password"])
        .filter(|value| !value.is_empty());
    let obfs_password = match parsed.param("obfs").map(str::trim) {
        Some(kind) if kind.eq_ignore_ascii_case("none") => None,
        None | Some("") => secret,
        Some(kind) if kind.eq_ignore_ascii_case("salamander") => {
            Some(secret.ok_or("Missing Salamander obfuscation password")?)
        }
        Some(other) => return Err(format!("Unsupported Hysteria2 obfuscation type '{other}'")),
    };
    if obfs_password.is_some_and(|value| value.len() < 4) {
        return Err("Salamander obfuscation password is too short".into());
    }
    let sni = parsed
        .first_param(&["sni", "peer"])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let skip_cert_verify = parsed
        .bool_param(&["insecure", "allowInsecure", "allow_insecure"])?
        .unwrap_or(false);
    if !skip_cert_verify
        && parsed
            .first_param(&["pinSHA256", "pinsha256"])
            .is_some_and(|value| !value.trim().is_empty())
    {
        return Err("Certificate fingerprint pinning (pinSHA256) is not supported".into());
    }
    let port_label = match &port {
        Hysteria2Port::Single(p) => p.to_string(),
        Hysteria2Port::Hopping(s) => s.clone(),
    };
    let name = sanitize_name(
        parsed.fragment.as_deref(),
        &format!("{}:{port_label}", display_host(host)),
    );
    Ok(default_proxy_node(
        name,
        ProxyKind::Hysteria2 {
            server: host.to_owned(),
            port,
            hop_interval,
            password,
            sni,
            skip_cert_verify,
            obfs_password: obfs_password.map(str::to_owned),
        },
    ))
}

fn parse_uuid_psk_auth(userinfo: Option<&str>, label: &str) -> Result<(String, String), String> {
    let Some((raw_uuid, raw_psk)) = decode_userinfo(userinfo)? else {
        return Err(format!("{label} URI is missing credentials (uuid:psk required)"));
    };
    let uuid = parse_uuid(&raw_uuid).ok_or_else(|| format!("Invalid {label} UUID"))?;
    let psk_raw = raw_psk.ok_or_else(|| format!("{label} URI is missing PSK (uuid:psk required)"))?;
    let psk = parse_psk(&psk_raw)?;
    Ok((uuid, psk))
}

fn valid_cable_alpn(carrier: CageCableCarrier, alpn: &[String]) -> bool {
    match carrier {
        CageCableCarrier::H2 => alpn == ["h2"],
        CageCableCarrier::H3 => alpn == ["h3"],
        CageCableCarrier::Ws => alpn == ["http/1.1"],
        CageCableCarrier::Auto => {
            alpn.len() == 3
                && ["h2", "h3", "http/1.1"]
                    .iter()
                    .all(|required| alpn.iter().any(|value| value == required))
        }
    }
}

fn valid_origin_form_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() >= usize::from(u16::MAX) {
        return false;
    }
    let (pathname, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let valid_path_byte = |b: u8| {
        matches!(
            b,
            0x21
                | b'"'
                | 0x24..=0x3B
                | 0x3D
                | 0x40..=0x5F
                | 0x61..=0x7A
                | b'{'
                | b'|'
                | b'}'
                | 0x7E
        )
    };
    let valid_query_byte = |b: u8| matches!(b, 0x21 | 0x24..=0x3B | 0x3D | 0x3F..=0x7E);
    pathname.bytes().all(valid_path_byte) && query.is_none_or(|q| q.bytes().all(valid_query_byte))
}

fn parse_optional_path(parsed: &ParsedUri<'_>, label: &str) -> Result<Option<String>, String> {
    let Some(path) = parsed.param("path").filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if !valid_origin_form_path(path) {
        return Err(format!(
            "Invalid {label} path '{path}' (must be valid HTTP origin-form starting with /)"
        ));
    }
    Ok(Some(path.to_owned()))
}

fn parse_optional_auth_header(
    parsed: &ParsedUri<'_>,
    label: &str,
    envelope: Envelope,
) -> Result<Option<String>, String> {
    let Some(header) = parsed.first_param(&["auth_header", "authHeader"]) else {
        return Ok(None);
    };
    if !envelope.allows_auth_header(header) {
        return Err(format!("Invalid {label} auth header name '{header}'"));
    }
    Ok(Some(header.to_owned()))
}

fn parse_optional_proof_header(
    parsed: &ParsedUri<'_>,
    label: &str,
) -> Result<Option<String>, String> {
    let Some(header) = parsed.first_param(&["proof_header", "proofHeader"]) else {
        return Ok(None);
    };
    let header = header.trim();
    if !cage_proto::auth_header::allows_proof_header(header) {
        return Err(format!("Invalid {label} proof header name '{header}'"));
    }
    let lower = header.to_ascii_lowercase();
    if lower == cage_proto::auth_header::DEFAULT_PROOF_HEADER {
        Ok(None)
    } else {
        Ok(Some(lower))
    }
}

fn parse_cage_cable_uri(parsed: &ParsedUri<'_>) -> Result<ProxyNode, String> {
    let (userinfo, host, port_raw) = parse_authority(parsed.authority)?;
    let port = match port_raw {
        Some(_) => parse_port(port_raw)?,
        None => 443,
    };
    let (uuid, psk) = parse_uuid_psk_auth(userinfo, "Cage Cable")?;
    let access = match parsed
        .param("access")
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => CageCableAccess::Direct,
        Some(v) if v.eq_ignore_ascii_case("direct") => CageCableAccess::Direct,
        Some(v) if v.eq_ignore_ascii_case("cdn") => CageCableAccess::Cdn,
        Some(other) => return Err(format!("Unsupported Cage Cable access mode '{other}'")),
    };
    let carrier = match parsed
        .param("carrier")
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => CageCableCarrier::Auto,
        Some(v) if v.eq_ignore_ascii_case("auto") => CageCableCarrier::Auto,
        Some(v) if v.eq_ignore_ascii_case("h2") => CageCableCarrier::H2,
        Some(v) if v.eq_ignore_ascii_case("h3") || v.eq_ignore_ascii_case("quic") => {
            CageCableCarrier::H3
        }
        Some(v) if v.eq_ignore_ascii_case("ws") || v.eq_ignore_ascii_case("websocket") => {
            CageCableCarrier::Ws
        }
        Some(other) => return Err(format!("Unsupported Cage Cable carrier '{other}'")),
    };
    let sni = parsed
        .first_param(&["sni", "peer"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let service_id = parsed
        .first_param(&["service_id", "serviceId"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let path = parse_optional_path(parsed, "Cage Cable")?;
    let envelope = match carrier {
        CageCableCarrier::Ws => Envelope::WebSocket,
        CageCableCarrier::H2 | CageCableCarrier::H3 | CageCableCarrier::Auto => Envelope::Grpc,
    };
    let auth_header = parse_optional_auth_header(parsed, "Cage Cable", envelope)?;
    let proof_header = parse_optional_proof_header(parsed, "Cage Cable")?;
    let congestion_controller = match parsed
        .first_param(&["cc", "congestion_control", "congestionController"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => normalize_congestion(raw)?,
        None => CongestionController::cage_cable_default(),
    };
    let h3_datagram = parsed.bool_param(&["h3_datagram", "h3Datagram"])?;
    if parsed.first_param(&["inner_encryption", "innerEncryption"]).is_some() {
        return Err("Cage Cable v1 requires inner encryption and has no encryption switch".into());
    }
    let inner_cipher = match parsed
        .first_param(&["inner_cipher", "innerCipher"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => CageCableInnerCipher::Auto,
        Some(v) if v.eq_ignore_ascii_case("auto") => CageCableInnerCipher::Auto,
        Some(v) if v.eq_ignore_ascii_case("chacha20") => CageCableInnerCipher::Chacha20,
        Some(v)
            if v.eq_ignore_ascii_case("aes-256-gcm")
                || v.eq_ignore_ascii_case("aes_256_gcm")
                || v.eq_ignore_ascii_case("aes256gcm") =>
        {
            CageCableInnerCipher::Aes256Gcm
        }
        Some(other) => return Err(format!("Unsupported Cage Cable inner cipher '{other}'")),
    };
    let skip_cert_verify = parsed
        .bool_param(&["insecure", "allowInsecure", "allow_insecure"])?
        .unwrap_or(false);
    let name = sanitize_name(
        parsed.fragment.as_deref(),
        &format!("{}:{port}", display_host(host)),
    );
    Ok(default_proxy_node(
        name,
        ProxyKind::CageCable {
            access,
            carrier,
            server: host.to_owned(),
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
            udp_multi_target: false,
            h2: CageCableH2Config::default(),
            record_size_kib: cable_default_record_size_kib(),
            h3_datagram,
        },
    ))
}

fn parse_cage_wire_uri(parsed: &ParsedUri<'_>) -> Result<ProxyNode, String> {
    let (userinfo, host, port_raw) = parse_authority(parsed.authority)?;
    let port = match port_raw {
        Some(_) => parse_port(port_raw)?,
        None => 443,
    };
    let (uuid, psk) = parse_uuid_psk_auth(userinfo, "Cage Wire")?;
    if parsed.param("handshake").is_some() {
        return Err("Cage Wire handshake selection is unsupported".into());
    }
    let path = parse_optional_path(parsed, "Cage Wire")?;
    let auth_header = parse_optional_auth_header(parsed, "Cage Wire", Envelope::Wire)?;
    let service_id = parsed
        .first_param(&["service_id", "serviceId"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let sni = parsed
        .first_param(&["sni", "peer"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let skip_cert_verify = parsed
        .bool_param(&["insecure", "allowInsecure", "allow_insecure"])?
        .unwrap_or(false);
    let mut tls = CageWireTls {
        sni,
        skip_cert_verify,
        ..CageWireTls::default()
    };
    if let Some(raw_alpn) = parsed.param("alpn") {
        let trimmed = raw_alpn.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            tls.alpn = Vec::new();
        } else {
            let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
            if parts.as_slice() != ["http/1.1"] {
                return Err(format!(
                    "Unsupported Cage Wire ALPN '{trimmed}' (only http/1.1 or none is allowed)"
                ));
            }
            tls.alpn = vec!["http/1.1".to_owned()];
        }
    }
    let name = sanitize_name(
        parsed.fragment.as_deref(),
        &format!("{}:{port}", display_host(host)),
    );
    Ok(default_proxy_node(
        name,
        ProxyKind::CageWire {
            server: host.to_owned(),
            port,
            uuid,
            psk,
            service_id,
            tls,
            path,
            auth_header,
            tcp: CageWireTcp::default(),
            reuse: CageWireReuse::default(),
            prewarm: CageWirePrewarm::default(),
            open_timeout_secs: 10,
            recycle_confirm_timeout_secs: 5,
            ktls: CageWireKtls::default(),
        },
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn cage_uri_checks_the_selected_carriers_header_names() {
        let parse = |scheme: &str, query: &str| {
            super::parse(&format!(
                "{scheme}://550e8400-e29b-41d4-a716-446655440000:{}@example.com/?{query}",
                "42".repeat(32)
            ))
        };
        for scheme in ["cage-wire", "cage-cable"] {
            assert!(parse(scheme, "authHeader=X-Token").is_ok());
            for field in ["TE", "HoSt", "Upgrade", "X%2FToken", "%20X-Token", ""] {
                assert!(
                    parse(scheme, &format!("auth_header={field}")).is_err(),
                    "{field}"
                );
            }
        }
        for carrier in ["auto", "h2", "h3"] {
            for field in ["Content-Type", "gRpc-Encoding"] {
                assert!(
                    parse(
                        "cage-cable",
                        &format!("carrier={carrier}&authHeader={field}")
                    )
                    .is_err()
                );
            }
        }
        assert!(parse("cage-cable", "carrier=ws&authHeader=Sec-WebSocket-Key").is_err());
        assert!(parse("cage-cable", "carrier=ws&authHeader=Content-Type").is_ok());

        let custom = parse("cage-cable", "proofHeader=X-Sync-Token").unwrap();
        let config_model::ProxyKind::CageCable { proof_header, .. } = custom.kind else {
            panic!("expected CageCable");
        };
        assert_eq!(proof_header.as_deref(), Some("x-sync-token"));

        let default_proof = parse("cage-cable", "proof_header=X-Request-Id").unwrap();
        let config_model::ProxyKind::CageCable { proof_header, .. } = default_proof.kind else {
            panic!("expected CageCable");
        };
        assert_eq!(proof_header, None);

        for reserved in [
            "Content-Type",
            "Date",
            "Server",
            "Alt-Svc",
            "gRpc-Status",
            "Sec-WebSocket-Accept",
            "Transfer-Encoding",
        ] {
            assert!(
                parse("cage-cable", &format!("proofHeader={reserved}")).is_err(),
                "{reserved}"
            );
        }
    }

    #[test]
    fn cage_uri_enforces_alpn_and_origin_form_path_rules() {
        let parse = |scheme: &str, host: &str, query: &str| {
            super::parse(&format!(
                "{scheme}://550e8400-e29b-41d4-a716-446655440000:{}@{host}/?{query}",
                "42".repeat(32)
            ))
        };

        // Cage Wire allows only `http/1.1` or empty/`none` ALPN.
        assert!(parse("cage-wire", "example.com", "alpn=http%2F1.1").is_ok());
        assert!(parse("cage-wire", "example.com", "alpn=none").is_ok());
        assert!(parse("cage-wire", "example.com", "alpn=").is_ok());
        for bad_alpn in ["h2", "h3", "h2,http%2F1.1", "http%2F1.1,h2", "http%2F1.1,"] {
            assert!(
                parse("cage-wire", "example.com", &format!("alpn={bad_alpn}")).is_err(),
                "{bad_alpn}"
            );
        }

        // Cage Cable rejects ALPN values that conflict with an explicit carrier and normalizes matching defaults.
        for (query, ok) in [
            ("carrier=h2&alpn=h2", true),
            ("carrier=h3&alpn=h3", true),
            ("carrier=ws&alpn=http%2F1.1", true),
            ("carrier=auto&alpn=h2,h3,http%2F1.1", true),
            ("carrier=h2&alpn=http%2F1.1", false),
            ("carrier=h2&alpn=h2,http%2F1.1", false),
            ("carrier=ws&alpn=h2", false),
            ("carrier=h3&alpn=h2", false),
            ("carrier=auto&alpn=h2", false),
            ("carrier=h2&alpn=none", false),
        ] {
            let res = parse("cage-cable", "example.com", query);
            assert_eq!(res.is_ok(), ok, "{query}: {res:?}");
            if let Ok(node) = res {
                assert_eq!(node.tls_alpn, None, "{query}");
            }
        }

        // Both Cage Wire and Cage Cable require valid HTTP origin-form path_and_query without `#`, whitespace, or control chars.
        for scheme in ["cage-wire", "cage-cable"] {
            let ok = parse(scheme, "198.51.100.10:443", "sni=edge.example.com&path=%2Fsync%3Fa%3D%252F%26b%3D1").unwrap();
            match &ok.kind {
                config_model::ProxyKind::CageWire {
                    service_id,
                    path,
                    tls,
                    ..
                } => {
                    assert_eq!(service_id, &None);
                    assert_eq!(tls.sni.as_deref(), Some("edge.example.com"));
                    assert_eq!(path.as_deref(), Some("/sync?a=%2F&b=1"));
                }
                config_model::ProxyKind::CageCable {
                    service_id,
                    path,
                    sni,
                    ..
                } => {
                    assert_eq!(service_id, &None);
                    assert_eq!(sni.as_deref(), Some("edge.example.com"));
                    assert_eq!(path.as_deref(), Some("/sync?a=%2F&b=1"));
                }
                _ => panic!("unexpected kind"),
            }

            for bad_path in [
                "sync",
                "%2Fsync%23frag",
                "%2Fsync%20space",
                "%20%2Fsync",
                "%2Fsync%0d%0a",
                "%2Fsync%00",
                "%2Fsync%7f",
                "%2F%E4%B8%AD%E6%96%87",
            ] {
                assert!(
                    parse(scheme, "example.com", &format!("path={bad_path}")).is_err(),
                    "{scheme}: {bad_path}"
                );
            }
        }
    }
}
