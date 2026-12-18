//! HTTP/1.x request inspection: identify the protocol and extract the `Host` header.

use crate::{AppProtocol, Outcome, valid_host_name};

const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

pub(crate) fn probe(data: &[u8]) -> Outcome {
    let known = METHODS.iter().any(|method| {
        let length = method.len().min(data.len());
        method[..length] == data[..length]
    });
    if !known {
        return Outcome::Unknown;
    }
    let mut lines = data.split_inclusive(|&byte| byte == b'\n');
    let Some(request) = lines.next().and_then(complete) else {
        return Outcome::Incomplete;
    };
    if !(request.ends_with(b" HTTP/1.1") || request.ends_with(b" HTTP/1.0")) {
        return Outcome::Unknown;
    }
    let connect = request.starts_with(b"CONNECT ");
    if connect
        && !request
            .get(8..request.len() - 9)
            .is_some_and(connect_target)
    {
        return Outcome::Unknown;
    }
    for line in lines {
        let Some(line) = complete(line) else {
            return Outcome::Incomplete;
        };
        // An empty line terminates the request headers.
        if line.is_empty() {
            return Outcome::done(
                if connect {
                    AppProtocol::HttpConnect
                } else {
                    AppProtocol::Http
                },
                None,
            );
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            if connect {
                return Outcome::Unknown;
            }
            continue;
        };
        if !connect && line[..colon].eq_ignore_ascii_case(b"host") {
            return Outcome::done(AppProtocol::Http, host(&line[colon + 1..]));
        }
    }
    Outcome::Incomplete
}

/// CONNECT uses authority-form with an explicit port; its target is not the proxy server hostname.
fn connect_target(target: &[u8]) -> bool {
    let Some(colon) = target.iter().rposition(|&byte| byte == b':') else {
        return false;
    };
    let (name, port) = (&target[..colon], &target[colon + 1..]);
    if port.is_empty()
        || !port.iter().all(u8::is_ascii_digit)
        || !std::str::from_utf8(port)
            .ok()
            .and_then(|text| text.parse::<u16>().ok())
            .is_some_and(|port| port != 0)
    {
        return false;
    }
    if name.starts_with(b"[") && name.ends_with(b"]") {
        return std::str::from_utf8(&name[1..name.len() - 1])
            .ok()
            .and_then(|text| text.parse::<std::net::Ipv6Addr>().ok())
            .is_some();
    }
    valid_host_name(name).is_some()
        || std::str::from_utf8(name)
            .ok()
            .and_then(|text| text.parse::<std::net::Ipv4Addr>().ok())
            .is_some()
}

/// Strip trailing LF or CRLF; returns `None` if the line is incomplete.
fn complete(line: &[u8]) -> Option<&[u8]> {
    let line = line.strip_suffix(b"\n")?;
    Some(line.strip_suffix(b"\r").unwrap_or(line))
}

/// `Host` has the form `host[:port]`; IP literals (including bracketed IPv6) are not treated as hostnames.
fn host(value: &[u8]) -> Option<String> {
    let value = value.trim_ascii();
    let name = match value.iter().rposition(|&byte| byte == b':') {
        Some(colon) if value[colon + 1..].iter().all(u8::is_ascii_digit) => &value[..colon],
        _ => value,
    };
    valid_host_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(host: Option<&str>) -> Outcome {
        Outcome::done(AppProtocol::Http, host.map(Into::into))
    }

    #[test]
    fn extracts_host_header() {
        let request =
            b"GET /index.html HTTP/1.1\r\nUser-Agent: curl\r\nHOST: Example.COM:8080\r\n\r\n";
        assert_eq!(probe(request), http(Some("example.com")));
        assert_eq!(
            probe(b"POST / HTTP/1.0\nhost:a.example.org\n"),
            http(Some("a.example.org"))
        );
    }

    #[test]
    fn incomplete_until_host_or_end_of_headers() {
        let request = b"GET / HTTP/1.1\r\nAccept: */*\r\nHost: example.com\r\n";
        for length in 0..request.len() {
            assert_eq!(
                probe(&request[..length]),
                Outcome::Incomplete,
                "first {length} bytes"
            );
        }
    }

    #[test]
    fn identified_without_usable_host() {
        assert_eq!(probe(b"GET / HTTP/1.0\r\n\r\n"), http(None));
        for value in ["1.2.3.4", "1.2.3.4:80", "[::1]:8080", "a b"] {
            let request = format!("GET / HTTP/1.1\r\nHost: {value}\r\n");
            assert_eq!(probe(request.as_bytes()), http(None), "{value}");
        }
    }

    #[test]
    fn unknown_for_other_methods_and_versions() {
        assert_eq!(probe(b"FETCH / HTTP/1.1\r\n"), Outcome::Unknown);
        assert_eq!(probe(b"GETX"), Outcome::Unknown);
        assert_eq!(probe(b"PRI * HTTP/2.0\r\n"), Outcome::Unknown);
        assert_eq!(probe(b"GET / RTSP/1.0\r\n"), Outcome::Unknown);
    }

    #[test]
    fn connect_requires_complete_headers_and_valid_authority() {
        for authority in ["example.com:443", "127.0.0.1:80", "[::1]:443"] {
            let message = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            for length in 0..message.len() {
                assert_eq!(
                    crate::stream(&message.as_bytes()[..length]),
                    Outcome::Incomplete
                );
            }
            assert_eq!(
                crate::stream(message.as_bytes()),
                Outcome::done(AppProtocol::HttpConnect, None)
            );
        }
        for authority in [
            "",
            "example.com",
            "example.com:0",
            "example.com:65536",
            "example.com:x",
            "http://example.com:443",
            "/:443",
            "::1:443",
            "[bad]:443",
            "a b:443",
        ] {
            let message = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            assert_eq!(
                crate::stream(message.as_bytes()),
                Outcome::Unknown,
                "{authority}"
            );
        }
        assert_eq!(
            probe(b"CONNECT example.com:443 HTTP/1.1\r\nbad\r\n\r\n"),
            Outcome::Unknown
        );
        assert_eq!(probe(b"CONNECT HTTP/1.1\r\n\r\n"), Outcome::Unknown);
        // absolute-form may also be accepted by regular HTTP servers and does not prove proxy usage on its own.
        assert_eq!(
            probe(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            http(Some("example.com"))
        );
    }
}
