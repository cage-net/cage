//! HTTP proxy inbound: unauthenticated local HTTP/1 entry point and HTTPS/H2/H3/MASQUE server with Digest SHA-256 authentication.
pub(crate) mod digest;
mod fallback;
mod forward;
mod forward_http;
pub(crate) mod udp;

pub use digest::{Digest, Failure, Verifiers, verifier};
pub use fallback::{read_http_head, serve_http1_fallback};
pub use forward::{
    Context, Handler, Listener, ServerConfig, User, handle_h2, handle_h3, handle_http1,
    is_http1_proxy, is_proxy_request,
};
pub use udp::{DgramRoutes, H3DgramContext, spawn_dgram_reader};

use inbound::{Completion, Kind, Outcome, Request, Responder};
use outbound::{Io, Stream};
use std::{collections::HashSet, io};
use tokio::io::{AsyncRead, AsyncWriteExt};

struct Response {
    tunnel: bool,
}
impl Responder for Response {
    fn respond<'a>(&'a self, stream: &'a mut dyn Stream, outcome: Outcome) -> Io<'a, ()> {
        Box::pin(async move {
            let bytes: &[u8] = match outcome {
                Outcome::Connected if self.tunnel => b"HTTP/1.1 200 Connection Established\r\n\r\n",
                Outcome::Connected => return Ok(()),
                Outcome::Rejected => {
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                }
                Outcome::Failed => {
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                }
            };
            stream.write_all(bytes).await?;
            stream.flush().await
        })
    }
}

pub async fn accept<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> io::Result<Request> {
    parse_head(&crate::read_header(stream, None).await?)
}

/// Used when a mixed inbound listener has already read the first byte.
pub async fn accept_after_first<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    first: u8,
) -> io::Result<Request> {
    parse_head(&crate::read_header(stream, Some(first)).await?)
}

/// Convert a complete HTTP/1 request head into an inbound request.
pub fn parse_head(bytes: &[u8]) -> io::Result<Request> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut parsed = httparse::Request::new(&mut headers);
    if !parsed
        .parse(bytes)
        .map_err(|_| crate::invalid("invalid HTTP request header"))?
        .is_complete()
    {
        return Err(crate::invalid("incomplete HTTP request header"));
    }
    let method = parsed
        .method
        .ok_or_else(|| crate::invalid("invalid HTTP request line"))?;
    let uri = parsed.path.ok_or_else(|| crate::invalid("invalid HTTP target"))?;
    if method == "CONNECT" {
        return Ok(Request {
            authorization: None,
            user_id: None,
            target: crate::parse_authority(uri, None)?,
            protocol: inbound::InboundProtocol::Http,
            kind: Kind::Tcp {
                initial_upload: Vec::new(),
                completion: Completion::Bidirectional,
            },
            responder: Box::new(Response { tunnel: true }),
        });
    }
    if uri.contains('#') {
        return Err(crate::invalid("invalid HTTP target"));
    }
    let uri: http::Uri = uri.parse().map_err(|_| crate::invalid("invalid HTTP target"))?;
    if !uri
        .scheme_str()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http"))
    {
        return Err(crate::invalid("HTTP target must be an absolute HTTP URI"));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| crate::invalid("invalid HTTP target"))?
        .as_str();
    let target = crate::parse_authority(authority, Some(80))?;
    let mut omitted: HashSet<String> = [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "upgrade",
        "te",
        "host",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for header in parsed
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("connection"))
    {
        let value = std::str::from_utf8(header.value)
            .map_err(|_| crate::invalid("invalid HTTP Connection header"))?;
        for token in value.split(',').map(str::trim) {
            let token = http::header::HeaderName::from_bytes(token.as_bytes())
                .map_err(|_| crate::invalid("invalid HTTP Connection header"))?;
            if matches!(
                token.as_str(),
                "content-length" | "transfer-encoding" | "host"
            ) {
                return Err(crate::invalid("HTTP Connection header contains message-framing field"));
            }
            omitted.insert(token.as_str().to_owned());
        }
    }
    let lengths: Vec<_> = parsed
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-length"))
        .collect();
    let transfers: Vec<_> = parsed
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("transfer-encoding"))
        .collect();
    if lengths.len() > 1 || transfers.len() > 1 || !lengths.is_empty() && !transfers.is_empty() {
        return Err(crate::invalid("conflicting HTTP body framing headers"));
    }
    if let Some(length) = lengths.first() {
        let text = std::str::from_utf8(length.value)
            .map_err(|_| crate::invalid("invalid HTTP Content-Length header"))?;
        if text.is_empty()
            || !text.bytes().all(|b| b.is_ascii_digit())
            || text.parse::<u64>().is_err()
        {
            return Err(crate::invalid("invalid HTTP Content-Length header"));
        }
    }
    if let Some(transfer) = transfers.first() {
        if !std::str::from_utf8(transfer.value)
            .ok()
            .and_then(|v| v.rsplit(',').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("chunked"))
            || parsed.version != Some(1)
        {
            return Err(crate::invalid("invalid HTTP Transfer-Encoding header"));
        }
    }
    let version = if parsed.version == Some(0) {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };
    let mut forwarded = format!(
        "{method} {} {version}\r\n",
        uri.path_and_query().map_or("/", |v| v.as_str())
    )
    .into_bytes();
    for header in parsed.headers.iter() {
        if omitted.contains(&header.name.to_ascii_lowercase()) {
            continue;
        }
        forwarded.extend_from_slice(header.name.as_bytes());
        forwarded.extend_from_slice(b": ");
        forwarded.extend_from_slice(header.value);
        forwarded.extend_from_slice(b"\r\n");
    }
    forwarded
        .extend_from_slice(format!("Host: {authority}\r\nConnection: close\r\n\r\n").as_bytes());
    Ok(Request {
        authorization: None,
        user_id: None,
        target,
        protocol: inbound::InboundProtocol::Http,
        kind: Kind::Tcp {
            initial_upload: forwarded,
            completion: Completion::Response,
        },
        responder: Box::new(Response { tunnel: false }),
    })
}
