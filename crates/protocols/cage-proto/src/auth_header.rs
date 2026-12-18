//! HTTP fields used for routing, framing and carrier negotiation cannot carry credentials.
use crate::credentials::{BASE64URL, Engine as _};
use bytes::BytesMut;

pub const DEFAULT_AUTH_HEADER: &str = "authorization";
pub const DEFAULT_PROOF_HEADER: &str = "x-request-id";
pub const GRPC_USER_AGENT: &str = "grpc-go/1.68.0";
const BEARER_PREFIX: &[u8] = b"Bearer ";

/// Unified 3-stage credential recognition outcome shared by Cage Wire and Cage Cable (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision<T> {
    /// Stage 1: Unmatched route, missing/malformed header, or no real configured key verified the AEAD tag.
    /// Hand the unmodified request and any pre-read bytes to the ordinary HTTP chain (or default 404 when no fallback exists).
    Unrecognized,
    /// Stage 2: A real configured key verified the AEAD tag, but decrypted metadata, mode, cipher policy,
    /// stream ID, or freshness/replay claim failed. Respond locally with standard HTTP 404 without contacting fallback.
    RecognizedInvalid,
    /// Stage 3: Identity, metadata, and freshness verified; protocol takeover is irrevocable.
    Accepted(T),
}

impl<T> AuthDecision<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> AuthDecision<U> {
        match self {
            Self::Unrecognized => AuthDecision::Unrecognized,
            Self::RecognizedInvalid => AuthDecision::RecognizedInvalid,
            Self::Accepted(val) => AuthDecision::Accepted(f(val)),
        }
    }
}

/// Format a `SystemTime` as an RFC 9110 §5.6.7 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
pub fn fmt_http_date(now: std::time::SystemTime) -> String {
    let secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let wday = ((days + 4).rem_euclid(7)) as usize;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WDAYS[wday],
        d,
        MONTHS[(m - 1) as usize],
        year,
        hour,
        min,
        sec
    )
}

/// Build the unified local default HTTP response used across Cage Wire, Cage Cable, and shared `ingress`
/// for Stage-1 requests without a fallback backend and Stage-2 recognized-but-unaccepted requests.
pub fn default_http_response<B>(
    status: http::StatusCode,
    version: http::Version,
    close_http1: bool,
    body: B,
) -> http::Response<B> {
    let date = fmt_http_date(std::time::SystemTime::now());
    let mut builder = http::Response::builder()
        .status(status)
        .version(version)
        .header(http::header::DATE, date)
        .header(http::header::CONTENT_LENGTH, "0");
    if close_http1 && version == http::Version::HTTP_11 {
        builder = builder.header(http::header::CONNECTION, "close");
    }
    builder.body(body).expect("valid default HTTP response")
}

/// Serialize a unified HTTP/1.1 default response with `Connection: close` and an empty body.
pub fn default_http1_response_bytes(status: http::StatusCode) -> Vec<u8> {
    let date = fmt_http_date(std::time::SystemTime::now());
    let reason = status.canonical_reason().unwrap_or("Error");
    format!(
        "HTTP/1.1 {} {}\r\ndate: {}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        status.as_u16(),
        reason,
        date
    )
    .into_bytes()
}

/// Select a realistic HTTP/1.1 or WebSocket `User-Agent` aligned with the active TLS fingerprint profile.
pub fn browser_user_agent(fingerprint: Option<&str>) -> &'static str {
    let fp = fingerprint.unwrap_or_default().trim();
    if fp.starts_with("firefox") || fp.starts_with("ff") {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0"
    } else if fp.starts_with("safari") || fp.starts_with("ios") {
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15"
    } else if fp.starts_with("okhttp") {
        "okhttp/4.12.0"
    } else if fp.starts_with("edge") {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
    } else {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
}

/// Optional HTTP/1.1 fields must never create a second credential field.
pub fn append_http1_defaults(
    out: &mut String,
    auth_header: &str,
    user_agent: &str,
    websocket_authority: Option<&str>,
) {
    let mut field = |name: &str, value: &str| {
        if !name.eq_ignore_ascii_case(auth_header) {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
    };
    field("User-Agent", user_agent);
    if websocket_authority.is_none() {
        field("Accept", "*/*");
    }
    field("Accept-Language", "en-US,en;q=0.9");
    field("Cache-Control", "no-cache");
    if let Some(authority) = websocket_authority {
        field("Pragma", "no-cache");
        if !auth_header.eq_ignore_ascii_case("Origin") {
            out.push_str("Origin: https://");
            out.push_str(authority);
            out.push_str("\r\n");
        }
    }
}

pub fn uses_bearer(name: &str) -> bool {
    name.eq_ignore_ascii_case(DEFAULT_AUTH_HEADER)
}

/// Standard Authorization requires Bearer. Custom fields also allow bare tokens.
pub fn token<'a>(name: &str, value: &'a [u8]) -> Option<&'a [u8]> {
    let value = value.trim_ascii();
    match value.split_at_checked(BEARER_PREFIX.len()) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case(BEARER_PREFIX) => {
            Some(&rest[rest.iter().position(|b| *b != b' ')?..])
        }
        _ if !value.is_empty() && !uses_bearer(name) => Some(value),
        _ => None,
    }
}

/// Format an explicit `Bearer <base64url>` value.
pub fn encode_bearer(raw_token: &[u8]) -> String {
    format!("Bearer {}", BASE64URL.encode(raw_token))
}

/// Format a credential header value according to Cage rules:
/// `Authorization` uses `Bearer <base64url>`; custom headers emit bare `<base64url>`.
pub fn encode_auth_token(name: &str, raw_token: &[u8]) -> String {
    if uses_bearer(name) {
        encode_bearer(raw_token)
    } else {
        BASE64URL.encode(raw_token)
    }
}

/// Pre-size an HTTP `HeaderValue` buffer for lock-free in-place Base64URL encoding.
pub fn header_buffer(name: &str, raw_len: usize) -> BytesMut {
    let encoded_len = (raw_len * 4).div_ceil(3);
    let prefix_len = if uses_bearer(name) {
        BEARER_PREFIX.len()
    } else {
        0
    };
    let mut buf = BytesMut::with_capacity(prefix_len + encoded_len);
    if prefix_len != 0 {
        buf.extend_from_slice(BEARER_PREFIX);
    }
    buf.resize(prefix_len + encoded_len, 0);
    buf
}

/// Complete a pre-sized [`header_buffer`] into an [`http::HeaderValue`].
pub fn finish_header_buffer(raw_token: &[u8], mut buf: BytesMut) -> http::HeaderValue {
    let offset = if buf.starts_with(BEARER_PREFIX) {
        BEARER_PREFIX.len()
    } else {
        0
    };
    let n = BASE64URL
        .encode_slice(raw_token, &mut buf[offset..])
        .expect("pre-sized base64url buffer");
    debug_assert_eq!(n + offset, buf.len());
    http::HeaderValue::from_maybe_shared(buf.freeze()).expect("base64url ASCII")
}

/// Extract a single unique HTTP header value; missing or duplicate headers return `None`.
pub fn unique_header_bytes<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a [u8]> {
    let mut iter = headers.get_all(name).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    Some(first.as_bytes())
}

/// Decode a single raw HTTP header value into a fixed-length binary token using canonical unpadded Base64URL.
pub fn decode_fixed_auth_value<const N: usize>(name: &str, raw: &[u8]) -> Option<[u8; N]> {
    let b64 = token(name, raw)?;
    let expected_b64_len = (N * 4).div_ceil(3);
    if b64.len() != expected_b64_len {
        return None;
    }
    let mut out = [0u8; N];
    (BASE64URL.decode_slice(b64, &mut out) == Ok(N)).then_some(out)
}

/// Decode a single raw HTTP header value into a bounded variable-length binary token (`min_len..=max_len`).
pub fn decode_auth_value(
    name: &str,
    raw: &[u8],
    min_len: usize,
    max_len: usize,
) -> Option<Vec<u8>> {
    let b64 = token(name, raw)?;
    let max_b64_len = (max_len * 4).div_ceil(3);
    if b64.is_empty() || b64.len() > max_b64_len {
        return None;
    }
    let decoded = BASE64URL.decode(b64).ok()?;
    (min_len..=max_len).contains(&decoded.len()).then_some(decoded)
}

/// Enforce header uniqueness and decode a fixed-length binary token.
pub fn extract_fixed_auth_token<const N: usize>(
    headers: &http::HeaderMap,
    name: &str,
) -> Option<[u8; N]> {
    decode_fixed_auth_value(name, unique_header_bytes(headers, name)?)
}

/// Enforce header uniqueness and decode a bounded variable-length binary token.
pub fn extract_auth_token(
    headers: &http::HeaderMap,
    name: &str,
    min_len: usize,
    max_len: usize,
) -> Option<Vec<u8>> {
    decode_auth_value(name, unique_header_bytes(headers, name)?, min_len, max_len)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Envelope {
    Wire,
    Grpc,
    WebSocket,
}

impl Envelope {
    pub fn allows_auth_header(self, name: &str) -> bool {
        let Ok(name) = http::HeaderName::from_bytes(name.as_bytes()) else {
            return false;
        };
        let name = name.as_str();
        if matches!(
            name,
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "proxy-connection"
                | "keep-alive"
                | "upgrade"
                | "te"
                | "trailer"
        ) {
            return false;
        }
        match self {
            Self::Wire => true,
            Self::Grpc => name != "content-type" && !name.starts_with("grpc-"),
            Self::WebSocket => !name.starts_with("sec-websocket-"),
        }
    }
}

/// Validate an HTTP response header name carrying `ServerProof` across Direct H2, H3 and WSS.
pub fn allows_proof_header(name: &str) -> bool {
    let Ok(name) = http::HeaderName::from_bytes(name.as_bytes()) else {
        return false;
    };
    let name = name.as_str();
    !matches!(
        name,
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "content-type"
            | "alt-svc"
            | "date"
            | "server"
    ) && !name.starts_with("grpc-")
        && !name.starts_with("sec-websocket-")
}

#[cfg(test)]
mod tests {
    use super::Envelope::*;
    use super::*;

    #[test]
    fn field_names_are_checked_case_insensitively_for_each_envelope() {
        for envelope in [Wire, Grpc, WebSocket] {
            for name in [
                "",
                " bad",
                "x/name",
                ":authority",
                "Host",
                "Content-Length",
                "Transfer-Encoding",
                "Connection",
                "Proxy-Connection",
                "Keep-Alive",
                "Upgrade",
                "TE",
                "Trailer",
            ] {
                assert!(!envelope.allows_auth_header(name), "{envelope:?} {name}");
            }
            assert!(envelope.allows_auth_header("Authorization"));
            assert!(envelope.allows_auth_header("X-Token"));
            for name in ["Content-Type", "gRPC-Timeout", "Grpc-Encoding"] {
                assert_eq!(envelope.allows_auth_header(name), envelope != Grpc);
            }
            assert_eq!(
                envelope.allows_auth_header("Sec-WebSocket-Key"),
                envelope != WebSocket
            );
        }
        assert!(allows_proof_header("X-Request-Id"));
        assert!(allows_proof_header("x-sync-token"));
        for bad in [
            "",
            ":status",
            "Content-Type",
            "Alt-Svc",
            "Date",
            "Server",
            "grpc-status",
            "Sec-WebSocket-Accept",
            "Transfer-Encoding",
        ] {
            assert!(!allows_proof_header(bad), "{bad}");
        }
    }

    #[test]
    fn auth_token_extraction_enforces_uniqueness_scheme_and_canonical_base64url() {
        let raw_36 = [0xa5u8; 36];
        let encoded_default = encode_auth_token("Authorization", &raw_36);
        assert!(encoded_default.starts_with("Bearer "));
        let encoded_custom = encode_auth_token("X-Auth", &raw_36);
        assert!(!encoded_custom.starts_with("Bearer "));

        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", encoded_default.parse().unwrap());
        assert_eq!(
            extract_fixed_auth_token::<36>(&headers, "Authorization"),
            Some(raw_36)
        );
        assert_eq!(
            extract_auth_token(&headers, "authorization", 36, 36).as_deref(),
            Some(raw_36.as_slice())
        );

        // Duplicate headers must always fail, even if one is valid.
        headers.append("authorization", encoded_default.parse().unwrap());
        assert_eq!(
            extract_fixed_auth_token::<36>(&headers, "authorization"),
            None
        );

        // Bare token rejected on Authorization, accepted on custom header (along with Bearer + extra spaces).
        let mut custom = http::HeaderMap::new();
        custom.insert("x-auth", encoded_custom.parse().unwrap());
        assert_eq!(
            extract_fixed_auth_token::<36>(&custom, "X-Auth"),
            Some(raw_36)
        );
        assert_eq!(decode_fixed_auth_value::<36>("authorization", encoded_custom.as_bytes()), None);
        assert_eq!(
            decode_fixed_auth_value::<36>(
                "x-auth",
                format!("  bEaReR   {encoded_custom}  ").as_bytes()
            ),
            Some(raw_36)
        );

        // Padding and non-zero trailing bits must be rejected.
        let raw_59 = [0x5au8; 59];
        let mut bad_trailing = BASE64URL.encode(raw_59);
        bad_trailing.pop();
        bad_trailing.push('B');
        assert_eq!(
            decode_auth_value("x-auth", bad_trailing.as_bytes(), 59, 123),
            None
        );
        assert_eq!(
            decode_auth_value(
                "x-auth",
                format!("{}=", BASE64URL.encode(raw_59)).as_bytes(),
                59,
                123
            ),
            None
        );

        // Pre-sized HeaderValue buffer matches encode_auth_token byte-for-byte.
        for name in ["Authorization", "x-custom-token"] {
            let buf = header_buffer(name, raw_59.len());
            let val = finish_header_buffer(&raw_59, buf);
            assert_eq!(val.to_str().unwrap(), encode_auth_token(name, &raw_59));
        }
    }

    #[test]
    fn http_date_and_default_response_formatting_match_rfc9110() {
        use std::time::{Duration, UNIX_EPOCH};
        assert_eq!(fmt_http_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            fmt_http_date(UNIX_EPOCH + Duration::from_secs(784_111_777)),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        assert_eq!(
            fmt_http_date(UNIX_EPOCH + Duration::from_secs(1_709_251_199)),
            "Thu, 29 Feb 2024 23:59:59 GMT"
        );
        let res = default_http_response(http::StatusCode::NOT_FOUND, http::Version::HTTP_2, false, ());
        assert_eq!(res.status(), http::StatusCode::NOT_FOUND);
        assert_eq!(res.headers().get(http::header::CONTENT_LENGTH).unwrap(), "0");
        assert!(res.headers().contains_key(http::header::DATE));
        assert!(!res.headers().contains_key(http::header::ALT_SVC));
        assert!(!res.headers().contains_key(http::header::CONNECTION));

        let raw = String::from_utf8(default_http1_response_bytes(http::StatusCode::NOT_FOUND)).unwrap();
        assert!(raw.starts_with("HTTP/1.1 404 Not Found\r\ndate: "));
        assert!(raw.ends_with("\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"));
    }
}
