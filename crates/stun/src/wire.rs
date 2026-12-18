use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(crate) const COOKIE: u32 = 0x2112a442;
pub(crate) type Transaction = [u8; 12];

pub(crate) fn request(id: Transaction, change: Option<u32>) -> Vec<u8> {
    let mut packet = Vec::with_capacity(28);
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&(if change.is_some() { 8_u16 } else { 0 }).to_be_bytes());
    packet.extend_from_slice(&COOKIE.to_be_bytes());
    packet.extend_from_slice(&id);
    if let Some(flags) = change {
        packet.extend_from_slice(&3_u16.to_be_bytes());
        packet.extend_from_slice(&4_u16.to_be_bytes());
        packet.extend_from_slice(&flags.to_be_bytes());
    }
    packet
}

#[derive(Debug, Default)]
pub(crate) struct Response {
    pub mapped: Option<SocketAddr>,
    pub origin: Option<SocketAddr>,
    pub other: Option<SocketAddr>,
    pub error_code: Option<u16>,
}

fn address(value: &[u8], xor: bool, id: Transaction) -> Option<SocketAddr> {
    if value.len() < 4 || value[0] != 0 {
        return None;
    }
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    let mut bytes = value[4..].to_vec();
    if xor {
        port ^= (COOKIE >> 16) as u16;
        for (byte, mask) in bytes
            .iter_mut()
            .zip(COOKIE.to_be_bytes().into_iter().chain(id))
        {
            *byte ^= mask;
        }
    }
    let ip = match (value[1], bytes.len()) {
        (1, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        (2, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => return None,
    };
    (port != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast()))
    .then_some(SocketAddr::new(ip, port))
}

/// Unrelated packets are ignored; malformed packets with a matching transaction are errors.
pub(crate) fn response(packet: &[u8], id: Transaction) -> Result<Option<Response>, ()> {
    if packet.len() < 20 || packet[4..8] != COOKIE.to_be_bytes() || packet[8..20] != id {
        return Ok(None);
    }
    let kind = u16::from_be_bytes([packet[0], packet[1]]);
    let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if !matches!(kind, 0x0101 | 0x0111) || !length.is_multiple_of(4) || packet.len() != length + 20
    {
        return Err(());
    }
    let mut result = Response::default();
    let mut plain_mapped = None;
    let mut offset = 20;
    while offset < packet.len() {
        let header = packet.get(offset..offset + 4).ok_or(())?;
        let attr = u16::from_be_bytes([header[0], header[1]]);
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        offset += 4;
        let value = packet.get(offset..offset + len).ok_or(())?;
        match attr {
            0x0020 | 0x0001 | 0x802b | 0x802c => {
                let decoded = address(value, attr == 0x0020, id).ok_or(())?;
                let field = match attr {
                    0x0020 => &mut result.mapped,
                    0x0001 => &mut plain_mapped,
                    0x802b => &mut result.origin,
                    _ => &mut result.other,
                };
                if field.replace(decoded).is_some() {
                    return Err(());
                }
            }
            0x0009 => {
                if value.len() < 4
                    || value[2] & !7 != 0
                    || value[3] > 99
                    || result.error_code.is_some()
                {
                    return Err(());
                }
                let code = value[2] as u16 * 100 + value[3] as u16;
                if !(300..=699).contains(&code) {
                    return Err(());
                }
                result.error_code = Some(code);
            }
            _ => {}
        }
        offset += (len + 3) & !3;
        if offset > packet.len() {
            return Err(());
        }
    }
    if kind == 0x0111 {
        result.error_code.ok_or(())?;
    } else {
        if result.error_code.is_some() {
            return Err(());
        }
        result.mapped = result.mapped.or(plain_mapped);
        result.mapped.ok_or(())?;
    }
    Ok(Some(result))
}
