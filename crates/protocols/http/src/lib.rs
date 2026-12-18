//! HTTP outbound and inbound. CONNECT tunnels are forwarded transparently over HTTP/1.1, HTTP/2, or HTTP/3.
mod client;
pub mod server;
pub mod uri;
pub use client::{Carrier, Client, Config, Credentials};
use outbound::Target;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};
pub const MAX_HEADER: usize = 16 * 1024;

/// Does not read ahead into the body or tunnel payload; suitable for request headers and CONNECT response headers.
async fn read_header<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    first: Option<u8>,
) -> io::Result<Vec<u8>> {
    let mut bytes = first.into_iter().collect::<Vec<_>>();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= MAX_HEADER {
            return Err(invalid("HTTP request or response header too large"));
        }
        bytes.push(stream.read_u8().await?);
    }
    Ok(bytes)
}

/// Parse a request authority, optionally supplying the default port.
pub fn parse_authority(value: &str, default_port: Option<u16>) -> io::Result<Target> {
    if value.is_empty()
        || value.contains(['@', '/', '\\', ' ', '\t', '\r', '\n', '#'])
        || value.bytes().any(|byte| byte.is_ascii_control())
        || value.parse::<http::uri::Authority>().is_err()
    {
        return Err(invalid("invalid proxy target"));
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest
            .split_once(']')
            .ok_or_else(|| invalid("invalid IPv6 address"))?;
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| invalid("invalid IPv6 address"))?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(
                suffix
                    .strip_prefix(':')
                    .ok_or_else(|| invalid("invalid IPv6 address"))?,
            )
        };
        (host, port)
    } else {
        match value.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            _ => (value, None),
        }
    };
    if host.is_empty() || host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(invalid("invalid proxy target"));
    }
    let port = match port {
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| invalid("invalid target port"))?,
        None => default_port.ok_or_else(|| invalid("missing target port"))?,
    };
    Ok(Target {
        host: host.into(),
        port,
    })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
