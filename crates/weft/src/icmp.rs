//! ICMP Echo and error replies. Callers are responsible for local-address filtering, rate limiting, and output budgeting.

use crate::packet::PacketError;
use crate::wire::{Ipv4Packet, Ipv6Packet, checksum, emit_ip, parse_ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackKind {
    Unreachable { code: u8 },
    PacketTooBig { mtu: u32 },
    TimeExceeded { code: u8 },
    ParameterProblem { code: u8, pointer: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotedTransport {
    Tcp { sequence: u32 },
    Udp { length: u16, checksum: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feedback {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub quoted_len: usize,
    pub transport: QuotedTransport,
    pub kind: FeedbackKind,
}

/// Validates the complete outer IP/ICMP packet and quoted original header, extracting a quote that may be truncated.
/// Does not verify upper-layer checksums missing from truncated quotes; receivers must still match against real transmit state rather than acting on the 4-tuple alone.
pub fn decode_error(packet: &[u8]) -> Result<Option<Feedback>, PacketError> {
    let (source, destination, protocol, message) =
        parse_ip(packet).map_err(|_| PacketError::Malformed)?;
    if protocol != if destination.is_ipv6() { 58 } else { 1 } {
        return Ok(None);
    }
    if invalid_source(source) || invalid_destination(destination) {
        return Ok(None);
    }
    verify_message(source, destination, message)?;
    let field = u32::from_be_bytes(message[4..8].try_into().unwrap());
    let kind = match (destination.is_ipv6(), message[0], message[1]) {
        (false, 3, 4) => FeedbackKind::PacketTooBig { mtu: field & 65535 },
        (false, 3, code @ 0..=15) | (true, 1, code @ 0..=7) => FeedbackKind::Unreachable { code },
        (false, 11, code @ 0..=1) | (true, 3, code @ 0..=1) => FeedbackKind::TimeExceeded { code },
        (false, 12, code @ 0..=2) => FeedbackKind::ParameterProblem {
            code,
            pointer: field >> 24,
        },
        (true, 2, 0) => FeedbackKind::PacketTooBig { mtu: field },
        (true, 4, code @ 0..=3) => FeedbackKind::ParameterProblem {
            code,
            pointer: field,
        },
        _ => return Ok(None),
    };
    let quote = &message[8..];
    let (local, remote, length, protocol, offset, more_fragments) =
        match quote.first().map(|b| b >> 4) {
            Some(4) if destination.is_ipv4() => {
                if quote.len() < 20 {
                    return Err(PacketError::Malformed);
                }
                let hlen = usize::from(quote[0] & 15) * 4;
                if hlen < 20 || hlen > quote.len() {
                    return Err(PacketError::Malformed);
                }
                let ip = Ipv4Packet::new_unchecked(quote);
                if !ip.verify_checksum() || usize::from(ip.total_len()) < hlen {
                    return Err(PacketError::Malformed);
                }
                if ip.frag_offset() != 0 {
                    return Ok(None);
                }
                (
                    IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&quote[12..16]).unwrap())),
                    IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&quote[16..20]).unwrap())),
                    usize::from(ip.total_len()),
                    quote[9],
                    hlen,
                    ip.more_frags(),
                )
            }
            Some(6) if destination.is_ipv6() => {
                if quote.len() < 40 {
                    return Err(PacketError::Malformed);
                }
                let Some((protocol, offset, _, more_fragments)) = upper_v6(quote) else {
                    return Ok(None);
                };
                (
                    IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&quote[8..24]).unwrap())),
                    IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(&quote[24..40]).unwrap(),
                    )),
                    40 + usize::from(u16::from_be_bytes(quote[4..6].try_into().unwrap())),
                    protocol,
                    offset,
                    more_fragments,
                )
            }
            _ => return Err(PacketError::Malformed),
        };
    if destination != local
        || local.is_unspecified()
        || remote.is_unspecified()
        || remote.is_multicast()
        || matches!(remote, IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Ok(None);
    }
    if !matches!(protocol, 6 | 17) {
        return Ok(None);
    }
    let minimum = if protocol == 6 { 20 } else { 8 };
    if length < offset + minimum {
        return Err(PacketError::Malformed);
    }
    let header = quote
        .get(offset..offset + 8)
        .ok_or(PacketError::Malformed)?;
    let local = SocketAddr::new(local, u16::from_be_bytes(header[..2].try_into().unwrap()));
    let remote = SocketAddr::new(remote, u16::from_be_bytes(header[2..4].try_into().unwrap()));
    let transport = if protocol == 6 {
        QuotedTransport::Tcp {
            sequence: u32::from_be_bytes(header[4..8].try_into().unwrap()),
        }
    } else {
        let udp_len = u16::from_be_bytes(header[4..6].try_into().unwrap());
        // First fragment carries the full datagram's UDP length, which may exceed this fragment's payload; non-initial fragments carry no UDP header.
        if udp_len < 8 || (!more_fragments && usize::from(udp_len) > length - offset) {
            return Err(PacketError::Malformed);
        }
        QuotedTransport::Udp {
            length: udp_len,
            checksum: u16::from_be_bytes(header[6..8].try_into().unwrap()),
        }
    };
    Ok(Some(Feedback {
        local,
        remote,
        quoted_len: length,
        transport,
        kind,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    PortUnreachable,
    ProtocolUnreachable,
    PacketTooBig {
        mtu: u32,
    },
    ReassemblyTimeExceeded,
    ParameterProblem {
        code: u8,
        pointer: u32,
        allow_multicast: bool,
    },
}

/// Generates an error reply without modifying the original packet. Returns None if the original packet belongs to a category that must not elicit an error reply.
/// Quotes up to a 576-byte reply for IPv4 or 1280 bytes for IPv6, further bounded by the device MTU.
pub fn error_reply(
    original: &[u8],
    kind: ErrorKind,
    mtu: usize,
    multicast_source: Option<IpAddr>,
) -> Result<Option<Vec<u8>>, PacketError> {
    let (source, destination, length, upper, offset, pointer, multicast) =
        match original.first().map(|b| b >> 4) {
            Some(4) => {
                let ip = Ipv4Packet::new_checked(original).map_err(|_| PacketError::Malformed)?;
                if ip.header_len() < 20 || !ip.verify_checksum() {
                    return Err(PacketError::Malformed);
                }
                if ip.src_addr().is_unspecified()
                    || ip.src_addr().is_multicast()
                    || ip.src_addr().is_broadcast()
                    || ip.dst_addr().is_broadcast()
                    || ip.frag_offset() != 0
                {
                    return Ok(None);
                }
                (
                    IpAddr::V4(ip.dst_addr()),
                    IpAddr::V4(ip.src_addr()),
                    usize::from(ip.total_len()),
                    ip.next_header(),
                    usize::from(ip.header_len()),
                    9,
                    ip.dst_addr().is_multicast(),
                )
            }
            Some(6) => {
                let ip = Ipv6Packet::new_checked(original).map_err(|_| PacketError::Malformed)?;
                if ip.version() != 6 {
                    return Err(PacketError::Malformed);
                }
                if ip.src_addr().is_unspecified() || ip.src_addr().is_multicast() {
                    return Ok(None);
                }
                let length = ip.total_len();
                let allow_incomplete =
                    matches!(kind, ErrorKind::ParameterProblem { code: 0 | 3, .. });
                let Some((upper, offset, pointer, _)) =
                    upper_v6_for_error(&original[..length], allow_incomplete)
                else {
                    return Ok(None);
                };
                (
                    IpAddr::V6(ip.dst_addr()),
                    IpAddr::V6(ip.src_addr()),
                    length,
                    upper,
                    offset,
                    pointer,
                    ip.dst_addr().is_multicast(),
                )
            }
            _ => return Err(PacketError::Malformed),
        };
    let ipv6 = source.is_ipv6();
    let multicast_exception = ipv6
        && (matches!(kind, ErrorKind::PacketTooBig { .. })
            || matches!(
                kind,
                ErrorKind::ParameterProblem {
                    code: 2,
                    allow_multicast: true,
                    ..
                }
            ));
    if source.is_unspecified() || (multicast && !multicast_exception) {
        return Ok(None);
    }
    // Neither IPv4 error types nor ICMPv6 errors (type < 128) may trigger another error reply.
    if ((!ipv6 && upper == 1) || (ipv6 && upper == 58))
        && original.get(offset).is_none_or(|&ty| {
            if ipv6 {
                ty < 128 || ty == 137
            } else {
                matches!(ty, 3 | 4 | 5 | 11 | 12)
            }
        })
    {
        return Ok(None);
    }
    let (ty, code, field) = match (ipv6, kind) {
        (false, ErrorKind::PortUnreachable) => (3, 3, 0),
        (false, ErrorKind::ProtocolUnreachable) => (3, 2, 0),
        (false, ErrorKind::PacketTooBig { mtu }) if (68..=65535).contains(&mtu) => (3, 4, mtu),
        (false, ErrorKind::ReassemblyTimeExceeded) => (11, 1, 0),
        (
            false,
            ErrorKind::ParameterProblem {
                code: 0, pointer, ..
            },
        ) if (pointer as usize) < offset => (12, 0, pointer << 24),
        (true, ErrorKind::PortUnreachable) => (1, 4, 0),
        (true, ErrorKind::ProtocolUnreachable) => (4, 1, pointer as u32),
        (true, ErrorKind::PacketTooBig { mtu }) if mtu > 0 => (2, 0, mtu),
        (true, ErrorKind::ReassemblyTimeExceeded) => (3, 1, 0),
        (
            true,
            ErrorKind::ParameterProblem {
                code: 3,
                pointer: 0,
                ..
            },
        ) => (4, 3, 0),
        (true, ErrorKind::ParameterProblem { code, pointer, .. })
            if code <= 2 && (pointer as usize) < length =>
        {
            (4, code, pointer)
        }
        _ => return Err(PacketError::Malformed),
    };
    let source = if multicast {
        let Some(source) = multicast_source
            .filter(|ip| ip.is_ipv6() && !ip.is_multicast() && !ip.is_unspecified())
        else {
            return Ok(None);
        };
        source
    } else {
        source
    };
    let header = if ipv6 { 40 } else { 20 };
    let limit = mtu.min(if ipv6 { 1280 } else { 576 });
    let quoted = length.min(limit.checked_sub(header + 8).ok_or(PacketError::TooLarge)?);
    if quoted < if ipv6 { 40 } else { length.min(offset + 8) } {
        return Err(PacketError::TooLarge);
    }
    let mut reply = vec![0; header + 8 + quoted];
    reply[header] = ty;
    reply[header + 1] = code;
    reply[header + 4..header + 8].copy_from_slice(&field.to_be_bytes());
    reply[header + 8..].copy_from_slice(&original[..quoted]);
    emit_ip(&mut reply, source, destination, if ipv6 { 58 } else { 1 });
    fill_checksum(source, destination, &mut reply[header..]);

    Ok(Some(reply))
}

// Only locates the upper-layer protocol and Next Header offset so IPv6 extension headers do not cause accidental replies to ICMP errors.
fn upper_v6(packet: &[u8]) -> Option<(u8, usize, usize, bool)> {
    upper_v6_for_error(packet, false)
}

fn upper_v6_for_error(packet: &[u8], allow_incomplete: bool) -> Option<(u8, usize, usize, bool)> {
    let mut protocol = packet[6];
    let mut offset = 40;
    let mut pointer = 6;
    let mut more_fragments = false;
    for _ in 0..=16 {
        if offset > 40 + 2048 {
            return None;
        }
        let length = match protocol {
            0 | 43 | 60 => (usize::from(*packet.get(offset + 1)?) + 1) * 8,
            44 => {
                let field =
                    u16::from_be_bytes(packet.get(offset + 2..offset + 4)?.try_into().ok()?);
                if field & 0xfff8 != 0 {
                    return None;
                }
                more_fragments |= field & 1 != 0;
                8
            }
            _ => return Some((protocol, offset, pointer, more_fragments)),
        };
        if offset + length > packet.len() {
            // Send Parameter Problem for a truncated extension header only when the following next header is known to be a non-ICMP upper layer.
            if allow_incomplete
                && packet
                    .get(offset)
                    .is_some_and(|next| matches!(next, 6 | 17 | 59))
            {
                return Some((packet[offset], packet.len(), pointer, more_fragments));
            }
            return None;
        }
        pointer = offset;
        protocol = packet[offset];
        offset += length;
    }
    None
}

/// Returns the reply source IP and complete IP packet; callers must still verify the source is a local address and apply rate limiting.
pub fn echo_reply(packet: &[u8], mtu: usize) -> Result<Option<(IpAddr, Vec<u8>)>, PacketError> {
    let (source, destination, protocol, message) =
        parse_ip(packet).map_err(|_| PacketError::Malformed)?;
    let ipv6 = source.is_ipv6();
    if protocol != if ipv6 { 58 } else { 1 } {
        return Ok(None);
    }
    if invalid_source(source) || invalid_destination(destination) {
        return Ok(None);
    }
    verify_message(source, destination, message)?;
    if message[0] != if ipv6 { 128 } else { 8 } {
        return Ok(None);
    }
    if message[1] != 0 {
        return Err(PacketError::Malformed);
    }
    let header = if ipv6 { 40 } else { 20 };
    let length = header + message.len();
    if length > mtu || (!ipv6 && length > 65535) {
        return Err(PacketError::TooLarge);
    }
    let mut output = vec![0; length];
    emit_ip(&mut output, destination, source, protocol);
    output[header..].copy_from_slice(message);
    output[header] = if ipv6 { 129 } else { 0 };
    fill_checksum(destination, source, &mut output[header..]);
    Ok(Some((destination, output)))
}

fn invalid_source(ip: IpAddr) -> bool {
    ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

fn invalid_destination(ip: IpAddr) -> bool {
    ip.is_multicast() || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

fn verify_message(source: IpAddr, destination: IpAddr, message: &[u8]) -> Result<(), PacketError> {
    if message.len() < 8 {
        return Err(PacketError::Malformed);
    }
    let pseudo = if source.is_ipv6() {
        checksum::pseudo_header(source, destination, 58, message.len())
    } else {
        0
    };
    if checksum::combine(&[pseudo, checksum::data(message)]) != 0xffff {
        return Err(PacketError::Malformed);
    }
    Ok(())
}

fn fill_checksum(source: IpAddr, destination: IpAddr, message: &mut [u8]) {
    message[2..4].fill(0);
    let pseudo = if source.is_ipv6() {
        checksum::pseudo_header(source, destination, 58, message.len())
    } else {
        0
    };
    let value = !checksum::combine(&[pseudo, checksum::data(message)]);
    message[2..4].copy_from_slice(&value.to_be_bytes());
}
