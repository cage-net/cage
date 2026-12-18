//! Lightweight URI encoding helpers shared across protocols.
use crate::Target;

pub fn encode_alpn(alpn: &[Vec<u8>]) -> Result<String, String> {
    let mut items = Vec::with_capacity(alpn.len());
    for proto in alpn {
        let s = std::str::from_utf8(proto).map_err(|_| "ALPN contains non-UTF-8 bytes".to_string())?;
        if !s.is_empty() {
            items.push(s);
        }
    }
    Ok(items.join(","))
}

pub fn format_uuid(uuid: [u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0],
        uuid[1],
        uuid[2],
        uuid[3],
        uuid[4],
        uuid[5],
        uuid[6],
        uuid[7],
        uuid[8],
        uuid[9],
        uuid[10],
        uuid[11],
        uuid[12],
        uuid[13],
        uuid[14],
        uuid[15]
    )
}

pub fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

pub fn format_uri(
    scheme: &str,
    auth: Option<&str>,
    authority_host_port: &str,
    query: &[(&str, String)],
    fragment: Option<&str>,
) -> String {
    let mut uri = String::new();
    uri.push_str(scheme);
    uri.push_str("://");
    if let Some(auth) = auth
        && !auth.is_empty()
    {
        uri.push_str(auth);
        uri.push('@');
    }
    uri.push_str(authority_host_port);
    if !query.is_empty() {
        uri.push_str("/?");
        for (index, (key, value)) in query.iter().enumerate() {
            if index > 0 {
                uri.push('&');
            }
            uri.push_str(&percent_encode_form(key));
            uri.push('=');
            uri.push_str(&percent_encode_form(value));
        }
    }
    if let Some(fragment) = fragment
        && !fragment.is_empty()
    {
        uri.push('#');
        uri.push_str(&percent_encode_component(fragment));
    }
    uri
}

pub fn format_base64_host_port_uri(scheme: &str, target: &Target, name: &str) -> String {
    let raw = format!("{}:{}", format_host(&target.host), target.port);
    let encoded = base64_encode(raw.as_bytes());
    format_uri(scheme, None, &encoded, &[], Some(name))
}

/// Authentication and target fields for `<uuid>:<password>@<host>:<port>` QUIC URIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicUriParts {
    pub quic_version: Option<crate::QuicVersion>,
    pub client_fingerprint: Option<String>,
    pub server: Target,
    pub uuid: [u8; 16],
    pub password: String,
    pub server_name: Option<String>,
    pub skip_cert_verify: bool,
    pub congestion: &'static str,
    pub udp_mode: &'static str,
    pub zero_rtt: bool,
}

pub fn format_quic_uri(
    scheme: &str,
    parts: &QuicUriParts,
    extra: &[(&'static str, String)],
    alpn: Option<&str>,
    name: &str,
) -> String {
    let mut query: Vec<(&'static str, String)> = Vec::with_capacity(extra.len() + 6);
    query.extend(extra.iter().cloned());
    if let Some(version) = parts.quic_version {
        query.push(("quic_version", version.name().into()));
    }
    if let Some(profile) = &parts.client_fingerprint {
        query.push(("fp", profile.clone()));
    }
    if let Some(sni) = &parts.server_name
        && !sni.is_empty()
    {
        query.push(("sni", sni.clone()));
    }
    if let Some(alpn) = alpn
        && !alpn.is_empty()
    {
        query.push(("alpn", alpn.to_owned()));
    }
    query.push((
        "allow_insecure",
        if parts.skip_cert_verify { "1" } else { "0" }.into(),
    ));
    query.push(("congestion_control", parts.congestion.to_owned()));
    query.push(("udp_relay_mode", parts.udp_mode.to_owned()));
    if parts.zero_rtt {
        query.push(("zero_rtt", "1".into()));
    }
    let auth = format!(
        "{}:{}",
        format_uuid(parts.uuid),
        percent_encode_component(&parts.password)
    );
    let address = format!("{}:{}", format_host(&parts.server.host), parts.server.port);
    format_uri(scheme, Some(&auth), &address, &query, Some(name))
}

pub fn percent_encode_component(input: &str) -> String {
    percent_encode_with(input, false)
}

pub fn percent_encode_form(input: &str) -> String {
    percent_encode_with(input, true)
}

fn percent_encode_with(input: &str, form: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || if form {
                matches!(byte, b'*' | b'-' | b'.' | b'_')
            } else {
                matches!(
                    byte,
                    b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
                )
            };
        if form && byte == b' ' {
            out.push('+');
        } else if keep {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}
