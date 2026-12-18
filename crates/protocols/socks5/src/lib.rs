//! SOCKS5 client, server, and protocol codec.
//! The client implements the shared outbound interface; the server handles only the protocol, leaving routing and forwarding to the host.

mod client;
pub mod server;
pub mod uri;
pub use client::Client;

use std::io;
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const NO_AUTH: u8 = 0;
const USER_PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHODS: u8 = 0xff;

#[derive(Clone)]
pub struct Credentials {
    username: String,
    password: String,
}

impl Credentials {
    pub fn new(username: String, password: String) -> Result<Self, &'static str> {
        if !(1..=255).contains(&username.len()) || !(1..=255).contains(&password.len()) {
            return Err("SOCKS5 username and password must each be 1 to 255 bytes");
        }
        Ok(Self { username, password })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    EmptyHost,
    HostTooLong,
    InvalidPort,
}

#[derive(Debug)]
pub enum HandshakeError {
    /// Target address cannot be encoded.
    Target(Error),
    Io(io::Error),
    /// Server rejected the authentication method offered by the client.
    MethodRejected,
    AuthenticationFailed,
    /// Server refused the connection request with the given reply code.
    Refused(u8),
    /// Reply does not conform to the SOCKS5 format.
    Malformed,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Target(_) => f.write_str("target address cannot be encoded"),
            HandshakeError::Io(error) => error.fmt(f),
            HandshakeError::MethodRejected => {
                f.write_str("server rejected the configured authentication method")
            }
            HandshakeError::AuthenticationFailed => {
                f.write_str("invalid SOCKS5 username or password")
            }
            HandshakeError::Refused(code) => {
                write!(f, "server refused connection (reply code {code})")
            }
            HandshakeError::Malformed => f.write_str("invalid server reply format"),
        }
    }
}

impl From<io::Error> for HandshakeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Bound address (`BND`) returned in a server reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    pub host: String,
    pub port: u16,
}

/// Performs an unauthenticated SOCKS5 `CONNECT` handshake on an existing stream. Once complete, the stream is connected to the target.
pub async fn connect<S>(stream: &mut S, host: &str, port: u16) -> Result<(), HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_with_credentials(stream, host, port, None)
        .await
        .map(|_| ())
}

pub async fn connect_with_credentials<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    credentials: Option<&Credentials>,
) -> Result<Bound, HandshakeError> {
    let request = connect_request(host, port).map_err(HandshakeError::Target)?;
    negotiate(stream, &request, credentials).await
}

/// Performs an unauthenticated SOCKS5 `UDP ASSOCIATE` handshake on an existing stream and returns the UDP relay's bound address.
/// The stream must remain open; closing it terminates the association.
pub async fn associate<S>(stream: &mut S) -> Result<Bound, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    associate_with_credentials(stream, None).await
}

pub async fn associate_with_credentials<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    credentials: Option<&Credentials>,
) -> Result<Bound, HandshakeError> {
    // Client does not know its sending address in advance; per RFC 1928, send an all-zero address and port.
    negotiate(stream, &ASSOCIATE_REQUEST, credentials).await
}

const ASSOCIATE_REQUEST: [u8; 10] = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];

/// Initiates a BIND request and reads the bound listen address. After the remote peer connects, call `accept_bind` to read the second reply.
pub async fn bind<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    credentials: Option<&Credentials>,
) -> Result<Bound, HandshakeError> {
    let request = bind_request(host, port).map_err(HandshakeError::Target)?;
    negotiate(stream, &request, credentials).await
}

/// Reads the second BIND reply and returns the connected peer's address on success.
pub async fn accept_bind<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Bound, HandshakeError> {
    read_reply(stream).await
}

async fn negotiate<S>(
    stream: &mut S,
    request: &[u8],
    credentials: Option<&Credentials>,
) -> Result<Bound, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let method = if credentials.is_some() {
        USER_PASSWORD
    } else {
        NO_AUTH
    };
    offer_method(stream, method).await?;
    if let Some(credentials) = credentials {
        send_credentials(stream, credentials).await?;
    }
    exchange(stream, request).await
}

async fn offer_method<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: u8,
) -> Result<(), HandshakeError> {
    stream.write_all(&[5, 1, method]).await?;
    stream.flush().await?;
    match stream.read_u16().await?.to_be_bytes() {
        [5, chosen] if chosen == method => {}
        [5, NO_ACCEPTABLE_METHODS] => return Err(HandshakeError::MethodRejected),
        _ => return Err(HandshakeError::Malformed),
    }
    Ok(())
}

async fn send_credentials<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    credentials: &Credentials,
) -> Result<(), HandshakeError> {
    let username = credentials.username.as_bytes();
    let password = credentials.password.as_bytes();
    let mut request = Vec::with_capacity(3 + username.len() + password.len());
    request.extend_from_slice(&[1, username.len() as u8]);
    request.extend_from_slice(username);
    request.push(password.len() as u8);
    request.extend_from_slice(password);
    stream.write_all(&request).await?;
    stream.flush().await?;
    match stream.read_u16().await?.to_be_bytes() {
        [1, 0] => Ok(()),
        [1, _] => Err(HandshakeError::AuthenticationFailed),
        _ => Err(HandshakeError::Malformed),
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &[u8],
) -> Result<Bound, HandshakeError> {
    stream.write_all(request).await?;
    stream.flush().await?;
    read_reply(stream).await
}

async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Bound, HandshakeError> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        return Err(HandshakeError::Malformed);
    }
    if header[1] != 0 {
        return Err(HandshakeError::Refused(header[1]));
    }
    let host = match header[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            IpAddr::from(octets).to_string()
        }
        4 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            IpAddr::from(octets).to_string()
        }
        3 => {
            let length = stream.read_u8().await?;
            if length == 0 {
                return Err(HandshakeError::Malformed);
            }
            let mut name = vec![0u8; usize::from(length)];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| HandshakeError::Malformed)?
        }
        _ => return Err(HandshakeError::Malformed),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(Bound {
        host,
        port: u16::from_be_bytes(port),
    })
}

fn push_address(bytes: &mut Vec<u8>, host: &str) -> Result<(), Error> {
    if host.is_empty() {
        return Err(Error::EmptyHost);
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            bytes.push(1);
            bytes.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            bytes.push(4);
            bytes.extend_from_slice(&address.octets());
        }
        Err(_) => {
            let name = host.as_bytes();
            if name.len() > u8::MAX as usize {
                return Err(Error::HostTooLong);
            }
            bytes.extend_from_slice(&[3, name.len() as u8]);
            bytes.extend_from_slice(name);
        }
    }
    Ok(())
}

pub fn encode_address(host: &str, port: u16) -> Result<Vec<u8>, Error> {
    let mut address = Vec::new();
    encode_address_into(&mut address, host, port)?;
    Ok(address)
}

/// Appends a SOCKS address and port to an existing buffer.
pub fn encode_address_into(bytes: &mut Vec<u8>, host: &str, port: u16) -> Result<(), Error> {
    push_address(bytes, host)?;
    bytes.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

pub fn connect_request(host: &str, port: u16) -> Result<Vec<u8>, Error> {
    if host.is_empty() {
        return Err(Error::EmptyHost);
    }
    if port == 0 {
        return Err(Error::InvalidPort);
    }
    let mut request = vec![5, 1, 0];
    push_address(&mut request, host)?;
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

fn bind_request(host: &str, port: u16) -> Result<Vec<u8>, Error> {
    let mut request = vec![5, 2, 0];
    request.extend(encode_address(host, port)?);
    Ok(request)
}

/// UDP datagram header: `RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT`, immediately followed by the payload.
pub fn udp_header(host: &str, port: u16) -> Result<Vec<u8>, Error> {
    if host.is_empty() {
        return Err(Error::EmptyHost);
    }
    if port == 0 {
        return Err(Error::InvalidPort);
    }
    let mut header = vec![0, 0, 0];
    push_address(&mut header, host)?;
    header.extend_from_slice(&port.to_be_bytes());
    Ok(header)
}

/// Parses a UDP datagram forwarded by the server, returning the source address, port, and payload offset.
/// Returns `None` if malformed or fragmented (non-zero `FRAG`; reassembly is not supported).
pub fn parse_udp(datagram: &[u8]) -> Option<(Bound, usize)> {
    let address = datagram.strip_prefix(&[0, 0, 0])?;
    let (target, length) = parse_address(address)?;
    (target.port != 0).then_some((target, length + 3))
}

/// Parses a SOCKS address and port, returning the address and the number of bytes consumed.
pub fn parse_address(address: &[u8]) -> Option<(Bound, usize)> {
    let (atyp, rest) = address.split_first()?;
    let (host, length) = match atyp {
        1 => (
            IpAddr::from(<[u8; 4]>::try_from(rest.get(..4)?).ok()?).to_string(),
            4,
        ),
        4 => (
            IpAddr::from(<[u8; 16]>::try_from(rest.get(..16)?).ok()?).to_string(),
            16,
        ),
        3 => {
            let length = usize::from(*rest.first()?);
            if length == 0 {
                return None;
            }
            (
                String::from_utf8(rest.get(1..1 + length)?.to_vec()).ok()?,
                1 + length,
            )
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(rest.get(length..length + 2)?.try_into().ok()?);
    Some((Bound { host, port }, 1 + length + 2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn encodes_connect_targets() {
        assert_eq!(
            connect_request("1.2.3.4", 443).unwrap(),
            [5, 1, 0, 1, 1, 2, 3, 4, 1, 187]
        );
        assert_eq!(
            &connect_request("example.com", 80).unwrap()[..6],
            &[5, 1, 0, 3, 11, b'e']
        );
        assert_eq!(&connect_request("::1", 1080).unwrap()[..4], &[5, 1, 0, 4]);
    }

    /// Simulates a server with fixed reply bytes, returning the handshake result and bytes sent by the client.
    async fn handshake(replies: &[u8], host: &str) -> (Result<(), HandshakeError>, Vec<u8>) {
        let (mut client, mut server) = duplex(1024);
        let replies = replies.to_vec();
        let peer = tokio::spawn(async move {
            // The client may abort before reading, so write errors are harmless.
            let _ = server.write_all(&replies).await;
            let _ = server.shutdown().await;
            let mut received = Vec::new();
            let _ = server.read_to_end(&mut received).await;
            received
        });
        let result = connect(&mut client, host, 443).await;
        drop(client);
        (result, peer.await.unwrap())
    }

    #[tokio::test]
    async fn completes_handshake_for_every_bound_address_type() {
        let ok = [5, 0];
        for bound in [
            &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0][..],
            &[
                5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ][..],
            &[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 0][..],
        ] {
            let (result, sent) = handshake(&[&ok[..], bound].concat(), "example.com").await;
            result.unwrap();
            assert_eq!(&sent[..3], &[5, 1, 0]);
            assert_eq!(&sent[3..8], &[5, 1, 0, 3, 11]);
        }
    }

    #[tokio::test]
    async fn reports_refusals_and_malformed_replies() {
        let (result, _) = handshake(&[5, 0xff], "a.com").await;
        assert!(matches!(result, Err(HandshakeError::MethodRejected)));
        let (result, _) = handshake(&[4, 0], "a.com").await;
        assert!(matches!(result, Err(HandshakeError::Malformed)));
        let (result, _) = handshake(&[5, 0, 5, 5, 0, 1], "a.com").await;
        assert!(matches!(result, Err(HandshakeError::Refused(5))));
        let (result, _) = handshake(&[5, 0, 5, 0, 1, 1], "a.com").await;
        assert!(matches!(result, Err(HandshakeError::Malformed)));
        let (result, _) = handshake(&[5, 0, 5, 0, 0, 9], "a.com").await;
        assert!(matches!(result, Err(HandshakeError::Malformed)));
        // Reply truncated mid-stream.
        let (result, _) = handshake(&[5, 0, 5, 0, 0, 1, 0], "a.com").await;
        assert!(matches!(result, Err(HandshakeError::Io(_))));
    }

    #[tokio::test]
    async fn rejects_unencodable_target_before_sending_the_request() {
        let (result, sent) = handshake(&[5, 0], "").await;
        assert!(matches!(
            result,
            Err(HandshakeError::Target(Error::EmptyHost))
        ));
        assert!(sent.is_empty());
    }

    #[tokio::test]
    async fn associate_returns_bound_address_for_every_type() {
        for (bound, expected) in [
            (
                &[5, 0, 0, 1, 10, 0, 0, 7, 0x1f, 0x90][..],
                ("10.0.0.7", 8080),
            ),
            (&[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 53][..], ("abc", 53)),
        ] {
            let (mut client, mut server) = duplex(1024);
            let reply = [&[5, 0][..], bound].concat();
            let peer = tokio::spawn(async move {
                let mut greeting = [0u8; 3];
                server.read_exact(&mut greeting).await.unwrap();
                let mut request = [0u8; 10];
                server.write_all(&reply[..2]).await.unwrap();
                server.read_exact(&mut request).await.unwrap();
                server.write_all(&reply[2..]).await.unwrap();
                request
            });
            let address = associate(&mut client).await.unwrap();
            assert_eq!((address.host.as_str(), address.port), expected);
            assert_eq!(peer.await.unwrap(), [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[test]
    fn udp_header_round_trips() {
        for (host, port) in [("1.2.3.4", 443), ("example.com", 53), ("::1", 9)] {
            let mut datagram = udp_header(host, port).unwrap();
            let header = datagram.len();
            datagram.extend_from_slice(b"payload");
            let (source, offset) = parse_udp(&datagram).unwrap();
            assert_eq!(
                (source.host.as_str(), source.port, offset),
                (host, port, header)
            );
            assert_eq!(&datagram[offset..], b"payload");
        }
        assert_eq!(&udp_header("1.2.3.4", 1).unwrap()[..4], &[0, 0, 0, 1]);
    }

    #[test]
    fn parse_udp_rejects_fragments_and_truncation() {
        let mut datagram = udp_header("1.2.3.4", 443).unwrap();
        assert!(parse_udp(&datagram).is_some());
        assert!(parse_udp(&datagram[..8]).is_none());
        datagram[2] = 1;
        assert!(parse_udp(&datagram).is_none());
        assert!(parse_udp(&[]).is_none());
    }
}
