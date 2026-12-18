//! VLESS (version 0) request header encoding. Ports and lengths are big-endian.

use outbound::{Stream, Target};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use tokio::io::AsyncReadExt;

const VERSION: u8 = 0;
const COMMAND_TCP: u8 = 0x01;
const COMMAND_UDP: u8 = 0x02;
const ADDRESS_IPV4: u8 = 0x01;
const ADDRESS_DOMAIN: u8 = 0x02;
const ADDRESS_IPV6: u8 = 0x03;

#[derive(Debug, PartialEq, Eq)]
pub enum CodecError {
    EmptyHost,
    HostTooLong,
    InvalidPort,
}

/// TCP request: version, UUID, addons length (0), command, port, and address.
pub fn request(uuid: [u8; 16], host: &str, port: u16) -> Result<Vec<u8>, CodecError> {
    request_with(COMMAND_TCP, uuid, host, port)
}

/// UDP request: same header as TCP with the UDP command; followed bidirectionally by 2-byte length-prefixed datagram frames.
pub fn udp_request(uuid: [u8; 16], host: &str, port: u16) -> Result<Vec<u8>, CodecError> {
    request_with(COMMAND_UDP, uuid, host, port)
}

fn request_with(command: u8, uuid: [u8; 16], host: &str, port: u16) -> Result<Vec<u8>, CodecError> {
    if host.is_empty() {
        return Err(CodecError::EmptyHost);
    }
    if port == 0 {
        return Err(CodecError::InvalidPort);
    }
    let mut request = vec![VERSION];
    request.extend_from_slice(&uuid);
    request.extend_from_slice(&[0, command]);
    request.extend_from_slice(&port.to_be_bytes());
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            request.push(ADDRESS_IPV4);
            request.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            request.push(ADDRESS_IPV6);
            request.extend_from_slice(&address.octets());
        }
        Err(_) => {
            let length = u8::try_from(host.len()).map_err(|_| CodecError::HostTooLong)?;
            request.extend_from_slice(&[ADDRESS_DOMAIN, length]);
            request.extend_from_slice(host.as_bytes());
        }
    }
    Ok(request)
}

pub(crate) fn with_vision(mut request: Vec<u8>) -> Vec<u8> {
    // protobuf Addons.flow = field 1 (length-delimited).
    let flow = crate::VISION.as_bytes();
    let mut addons = vec![(flow.len() + 2) as u8, 0x0a, flow.len() as u8];
    addons.extend_from_slice(flow);
    request.splice(17..18, addons);
    request
}

/// Read command and destination address after version and identity, consuming only the request header.
pub(crate) async fn read_destination(stream: &mut dyn Stream) -> io::Result<(u8, Target)> {
    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }
    let command = stream.read_u8().await?;
    if !matches!(command, COMMAND_TCP | COMMAND_UDP) {
        return Err(invalid("unsupported VLESS command"));
    }
    let port = stream.read_u16().await?;
    if port == 0 {
        return Err(invalid("invalid VLESS target port"));
    }
    let host = match stream.read_u8().await? {
        ADDRESS_IPV4 => {
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await?;
            Ipv4Addr::from(bytes).to_string()
        }
        ADDRESS_IPV6 => {
            let mut bytes = [0; 16];
            stream.read_exact(&mut bytes).await?;
            Ipv6Addr::from(bytes).to_string()
        }
        ADDRESS_DOMAIN => {
            let n = usize::from(stream.read_u8().await?);
            if n == 0 {
                return Err(invalid("empty VLESS target host"));
            }
            let mut bytes = vec![0; n];
            stream.read_exact(&mut bytes).await?;
            let host = String::from_utf8(bytes).map_err(|_| invalid("invalid VLESS target host"))?;
            if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(invalid("invalid VLESS target host"));
            }
            host
        }
        _ => return Err(invalid("invalid VLESS address type")),
    };
    let target = Target { host, port };
    Ok((command, target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_each_address_type() {
        let uuid = [7u8; 16];
        let head = |request: &[u8]| {
            assert_eq!(request[0], 0);
            assert_eq!(&request[1..17], &uuid);
            request[17..].to_vec()
        };
        // Addons length 0, TCP command, port, address type, and address.
        assert_eq!(
            head(&request(uuid, "1.2.3.4", 443).unwrap()),
            [0, 1, 1, 187, 1, 1, 2, 3, 4]
        );
        assert_eq!(
            head(&udp_request(uuid, "1.2.3.4", 53).unwrap()),
            [0, 2, 0, 53, 1, 1, 2, 3, 4]
        );
        assert_eq!(
            head(&request(uuid, "a.io", 80).unwrap()),
            [0, 1, 0, 80, 2, 4, b'a', b'.', b'i', b'o']
        );
        let v6 = head(&request(uuid, "::1", 8080).unwrap());
        assert_eq!(&v6[..5], &[0, 1, 0x1f, 0x90, 3]);
        assert_eq!(v6.len(), 5 + 16);
    }

    #[test]
    fn rejects_unencodable_targets() {
        assert_eq!(request([0; 16], "", 80), Err(CodecError::EmptyHost));
        assert_eq!(request([0; 16], "a.com", 0), Err(CodecError::InvalidPort));
        assert_eq!(
            request([0; 16], &"a".repeat(256), 80),
            Err(CodecError::HostTooLong)
        );
        assert!(request([0; 16], &"a".repeat(255), 80).is_ok());
    }
}
