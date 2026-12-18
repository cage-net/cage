use base64::Engine as _;
use config_model::{CongestionController, Hysteria2Port, UdpRelayMode};

/// Decodes standard and URL-safe Base64, with or without `=` padding.
pub fn base64_decode_flexible(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.is_empty() {
        return Err("Empty Base64 input".into());
    }
    let mut padded = cleaned;
    match padded.len() % 4 {
        0 => {}
        1 => return Err("Invalid Base64 length".into()),
        2 => padded.push_str("=="),
        3 => padded.push('='),
        _ => unreachable!(),
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|_| "Invalid Base64 data".into())
}

/// Parses a UUID and normalizes it to lowercase `8-4-4-4-12` format.
pub fn parse_uuid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex: String = if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
            return None;
        }
        trimmed.chars().filter(|&c| c != '-').collect()
    } else if trimmed.len() == 32 {
        trimmed.to_owned()
    } else {
        return None;
    };
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &lower[0..8],
        &lower[8..12],
        &lower[12..16],
        &lower[16..20],
        &lower[20..32]
    ))
}

/// Parses a 32-byte PSK (accepting 64-character hex, standard Base64, or URL-safe Base64, with or without padding)
/// and normalizes it to 43-character unpadded Base64URL.
pub fn parse_psk(raw: &str) -> Result<String, String> {
    let psk = cage_proto::credentials::parse_psk(raw)?;
    Ok(cage_proto::credentials::encode_psk(&psk))
}

/// Parses and validates a manual ECHConfigList (accepting standard or URL-safe Base64, with or without padding)
/// and normalizes it to standard padded Base64.
pub fn parse_ech_config_list(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ECH config cannot be empty".into());
    }
    let decoded = base64_decode_flexible(trimmed).map_err(|_| "Invalid Base64 in ECH config".to_owned())?;
    if decoded.is_empty() {
        return Err("ECH config cannot be empty".into());
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(decoded))
}

pub fn normalize_congestion(raw: &str) -> Result<CongestionController, String> {
    let key = raw.trim().to_ascii_lowercase();
    match key.as_str() {
        "cubic" => Ok(CongestionController::Cubic),
        "bbr" => Ok(CongestionController::Bbr),
        "bbr_quiche" | "bbr-quiche" => Ok(CongestionController::BbrQuiche),
        "bbr2" | "bbrv2" => Ok(CongestionController::Bbr2),
        "new_reno" | "new-reno" | "newreno" => Ok(CongestionController::NewReno),
        "taut" => Ok(CongestionController::Taut),
        _ => Err(format!("Unsupported congestion controller '{raw}'")),
    }
}

/// Formats a congestion controller as a `kebab-case` `cage-cable://` query parameter value.
pub const fn congestion_to_param(controller: CongestionController) -> &'static str {
    match controller {
        CongestionController::Cubic => "cubic",
        CongestionController::Bbr => "bbr",
        CongestionController::BbrQuiche => "bbr-quiche",
        CongestionController::Bbr2 => "bbr2",
        CongestionController::NewReno => "new-reno",
        CongestionController::Taut => "taut",
    }
}

pub fn normalize_udp_mode(raw: &str) -> Result<UdpRelayMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "native" => Ok(UdpRelayMode::Native),
        "quic" => Ok(UdpRelayMode::Quic),
        _ => Err(format!("Unsupported UDP relay mode '{raw}'")),
    }
}

/// Parses a single port or a Hysteria2 port-hopping set, such as `"20000-50000"` or `"443,8443-8450"`.
pub fn parse_hysteria2_ports(text: &str) -> Result<(Hysteria2Port, bool), String> {
    let cleaned = text.trim().replace('\u{FF0C}', ",").replace(' ', "");
    if cleaned.is_empty() {
        return Err("Hysteria2 port cannot be empty".into());
    }
    let invalid = || format!("Invalid Hysteria2 port '{text}'");
    let port = |raw: &str| match raw.parse::<u16>() {
        Ok(value) if value != 0 => Ok(value),
        _ => Err(invalid()),
    };
    let mut lowest = u16::MAX;
    let mut highest = 0;
    for part in cleaned.split(',') {
        let (start, end) = part.split_once('-').unwrap_or((part, part));
        let (start, end) = (port(start)?, port(end)?);
        if start > end {
            return Err(invalid());
        }
        lowest = lowest.min(start);
        highest = highest.max(end);
    }
    if lowest == highest {
        return Ok((Hysteria2Port::Single(lowest), false));
    }
    Ok((Hysteria2Port::Hopping(cleaned), true))
}

pub fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes
                .get(i + 1)
                .ok_or_else(|| "Invalid percent encoding".to_owned())?;
            let lo = *bytes
                .get(i + 2)
                .ok_or_else(|| "Invalid percent encoding".to_owned())?;
            let val = (hex_val(hi)? << 4) | hex_val(lo)?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "Invalid UTF-8 encoding".to_owned())
}

fn hex_val(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("Invalid hex encoding".into()),
    }
}
