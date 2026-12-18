//! Identifies the application-layer protocol from a connection's initial bytes and extracts metadata such as hostname.
//!
//! Performs pure byte parsing with no I/O. Callers re-invoke as more data arrives until a final outcome is reached.
//! Use [`stream`] for byte streams (TCP) and [`DatagramInspector`] for datagrams (UDP).

mod http;
pub mod ja4;
mod quic;
mod socks;
mod ssh;
mod tls;

#[cfg(test)]
mod fixtures;

pub use flow::AppProtocol;
pub use quic::DatagramInspector;

/// Maximum buffer size. Inputs exceeding this without a match are treated as unknown.
pub const MAX_BUFFER: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    pub protocol: AppProtocol,
    /// Extracted from SNI for TLS/QUIC or the `Host` header for HTTP; `None` if absent or an IP literal.
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Done(Inspection),
    /// Data is incomplete; read more bytes and retry.
    Incomplete,
    /// Does not match any recognized protocol or is malformed; further reads will not help.
    Unknown,
}

impl Outcome {
    fn done(protocol: AppProtocol, host: Option<String>) -> Self {
        Self::Done(Inspection { protocol, host })
    }
}

/// Inspect the client message format at the start of a byte stream; does not imply server acceptance.
pub fn stream(data: &[u8]) -> Outcome {
    if data.len() > MAX_BUFFER {
        return Outcome::Unknown;
    }
    let mut pending = false;
    for probe in [tls::probe, http::probe, ssh::probe, socks::probe] {
        match probe(data) {
            Outcome::Done(inspection) => return Outcome::Done(inspection),
            Outcome::Incomplete => pending = true,
            Outcome::Unknown => {}
        }
    }
    if pending {
        Outcome::Incomplete
    } else {
        Outcome::Unknown
    }
}

/// Hostname must be an ASCII domain name (RFC 6066, RFC 9110); IP literals, empty values, and invalid characters are rejected.
fn valid_host_name(name: &[u8]) -> Option<String> {
    let name = name.strip_suffix(b".").unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let text = std::str::from_utf8(name).ok()?;
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        || text.split('.').any(str::is_empty)
        || text.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_to_each_protocol() {
        let tls = fixtures::record(&fixtures::client_hello(&[fixtures::sni_extension(
            "example.com",
        )]));
        assert_eq!(
            stream(&tls),
            Outcome::done(AppProtocol::Tls, Some("example.com".into()))
        );
        assert_eq!(
            stream(b"GET / HTTP/1.1\r\nHost: example.com\r\n"),
            Outcome::done(AppProtocol::Http, Some("example.com".into()))
        );
        assert_eq!(
            stream(b"SSH-2.0-OpenSSH_9.6\r\n"),
            Outcome::done(AppProtocol::Ssh, None)
        );
    }

    #[test]
    fn waits_while_any_protocol_remains_possible() {
        assert_eq!(stream(b""), Outcome::Incomplete);
        assert_eq!(stream(b"S"), Outcome::Incomplete);
        assert_eq!(stream(b"GE"), Outcome::Incomplete);
        assert_eq!(stream(&[0x16]), Outcome::Incomplete);
    }

    #[test]
    fn unknown_when_every_protocol_is_ruled_out() {
        assert_eq!(stream(b"\x00\x01binary"), Outcome::Unknown);
        assert_eq!(stream(b"220 smtp ready\r\n"), Outcome::Unknown);
        assert_eq!(stream(&vec![0x16; MAX_BUFFER + 1]), Outcome::Unknown);
    }
}
