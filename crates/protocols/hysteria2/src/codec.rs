use outbound::Target;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) fn varint(out: &mut Vec<u8>, value: usize) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else {
        out.extend_from_slice(&((value as u32) | 0x80000000).to_be_bytes());
    }
}

pub(crate) async fn read_varint(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let length = 1usize << (first >> 6);
    let mut value = (first & 63) as u64;
    for _ in 1..length {
        value = (value << 8) | reader.read_u8().await? as u64;
    }
    Ok(value)
}

pub(crate) async fn read_string(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = read_varint(reader).await?;
    if length > 4096 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Response too long"));
    }
    let mut bytes = vec![0; length as usize];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub(crate) fn address(target: &Target) -> io::Result<String> {
    if target.host.is_empty()
        || target.host.len() > 253
        || target.port == 0
        || target
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(if target.host.contains(':') {
        if target.host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    })
}

pub(crate) fn target(address: &[u8]) -> Option<Target> {
    let address = std::str::from_utf8(address).ok()?;
    let (host, port) = address.rsplit_once(':')?;
    let target = Target {
        host: host.trim_start_matches('[').trim_end_matches(']').into(),
        port: port.parse().ok()?,
    };
    self::address(&target).ok()?;
    Some(target)
}

pub(crate) fn take_varint(input: &mut &[u8]) -> Option<usize> {
    let first = *input.first()?;
    let length = 1usize << (first >> 6);
    let bytes = input.get(..length)?;
    let value = bytes[1..]
        .iter()
        .fold((first & 63) as u64, |v, b| (v << 8) | *b as u64);
    *input = &input[length..];
    usize::try_from(value).ok()
}
