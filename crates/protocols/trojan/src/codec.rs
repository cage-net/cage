use outbound::Target;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Trojan request")
}

pub(crate) fn address(target: &Target) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            result.push(1);
            result.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            result.push(4);
            result.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let host = target.host.as_bytes();
            if host.is_empty()
                || host.len() > 255
                || host.iter().any(|c| c.is_ascii_whitespace() || *c == 0)
            {
                return Err(invalid());
            }
            result.extend_from_slice(&[3, host.len() as u8]);
            result.extend_from_slice(host);
        }
    }
    result.extend_from_slice(&target.port.to_be_bytes());
    Ok(result)
}

pub(crate) fn request(hash: &[u8; 56], command: u8, target: &Target) -> io::Result<Vec<u8>> {
    if command == 1 && target.port == 0 {
        return Err(invalid());
    }
    let mut result = hash.to_vec();
    result.extend_from_slice(b"\r\n");
    result.push(command);
    result.extend_from_slice(&address(target)?);
    result.extend_from_slice(b"\r\n");
    Ok(result)
}

pub(crate) async fn read_address<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
) -> io::Result<Target> {
    let host = match stream.read_u8().await? {
        1 => {
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await?;
            Ipv4Addr::from(bytes).to_string()
        }
        4 => {
            let mut bytes = [0; 16];
            stream.read_exact(&mut bytes).await?;
            Ipv6Addr::from(bytes).to_string()
        }
        3 => {
            let length = stream.read_u8().await? as usize;
            let mut bytes = vec![0; length];
            stream.read_exact(&mut bytes).await?;
            if bytes.is_empty() || bytes.iter().any(|c| c.is_ascii_whitespace() || *c == 0) {
                return Err(invalid());
            }
            String::from_utf8(bytes).map_err(|_| invalid())?
        }
        _ => return Err(invalid()),
    };
    Ok(Target {
        host,
        port: stream.read_u16().await?,
    })
}

pub(crate) async fn crlf<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> io::Result<()> {
    let mut bytes = [0; 2];
    stream.read_exact(&mut bytes).await?;
    if bytes != *b"\r\n" {
        return Err(invalid());
    }
    Ok(())
}

/// Returns `None` when the frame is incomplete. Consumes bytes only once a full frame is available so reads remain cancellation-safe.
pub(crate) fn packet(bytes: &[u8]) -> io::Result<Option<(Target, Vec<u8>, usize)>> {
    let Some(&atyp) = bytes.first() else {
        return Ok(None);
    };
    let address_len = match atyp {
        1 => 7,
        4 => 19,
        3 => {
            let Some(&length) = bytes.get(1) else {
                return Ok(None);
            };
            if length == 0 {
                return Err(invalid());
            }
            4 + length as usize
        }
        _ => return Err(invalid()),
    };
    if bytes.len() < address_len + 4 {
        return Ok(None);
    }
    let port = u16::from_be_bytes([bytes[address_len - 2], bytes[address_len - 1]]);
    if port == 0 {
        return Err(invalid());
    }
    let host = match atyp {
        1 => Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[1..5]).unwrap()).to_string(),
        4 => Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[1..17]).unwrap()).to_string(),
        _ => {
            let value = &bytes[2..address_len - 2];
            if value.iter().any(|c| c.is_ascii_whitespace() || *c == 0) {
                return Err(invalid());
            }
            String::from_utf8(value.to_vec()).map_err(|_| invalid())?
        }
    };
    let length = u16::from_be_bytes([bytes[address_len], bytes[address_len + 1]]) as usize;
    if &bytes[address_len + 2..address_len + 4] != b"\r\n" {
        return Err(invalid());
    }
    let end = address_len + 4 + length;
    if bytes.len() < end {
        return Ok(None);
    }
    Ok(Some((
        Target { host, port },
        bytes[address_len + 4..end].to_vec(),
        end,
    )))
}
