//! ICMP encoding and bounded parsing without relying on host endianness or unaligned struct dereferencing.
use crate::{ProbeKey, ReplyKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        data.get(offset..offset + 2)?.try_into().ok()?,
    ))
}
fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(byte) = chunks.remainder().first() {
        sum += (*byte as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
pub(crate) fn echo_request(key: &ProbeKey) -> Vec<u8> {
    let payload_len = key.payload_len.max(key.nonce.len());
    let mut packet = vec![0; 8 + payload_len];
    packet[0] = if key.destination.is_ipv4() { 8 } else { 128 };
    packet[4..6].copy_from_slice(&key.identifier.to_be_bytes());
    packet[6..8].copy_from_slice(&key.sequence.to_be_bytes());
    packet[8..16].copy_from_slice(&key.nonce);
    // The ICMPv6 checksum includes the IPv6 pseudo-header and is computed by the kernel's ICMPv6 socket TX path.
    if key.destination.is_ipv4() {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// Returns the upper-layer payload after the IP header, its protocol number, and destination address; allows payloads truncated inside ICMP error quotations.
fn ip_payload(data: &[u8]) -> Option<(&[u8], u8, IpAddr)> {
    match data.first()? >> 4 {
        4 => {
            if data.len() < 20 {
                return None;
            }
            let length = ((data[0] & 15) as usize) * 4;
            if length < 20 || u16_at(data, 6)? & 0x1fff != 0 {
                return None;
            }
            let destination = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
            Some((data.get(length..)?, data[9], destination.into()))
        }
        6 => {
            if data.len() < 40 {
                return None;
            }
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&data[24..40]).ok()?);
            let mut next = data[6];
            let mut offset = 40;
            // Hop-by-Hop, Routing, Destination Options, AH, and first Fragment; do not guess past ESP or unknown extensions.
            for _ in 0..8 {
                if next == 58 {
                    return Some((data.get(offset..)?, next, destination.into()));
                }
                let extension = data.get(offset..)?;
                let length = match next {
                    0 | 43 | 60 => (*extension.get(1)? as usize + 1) * 8,
                    51 => (*extension.get(1)? as usize + 2) * 4,
                    44 => {
                        if u16_at(extension, 2)? & 0xfff8 != 0 {
                            return None;
                        }
                        8
                    }
                    _ => return None,
                };
                if extension.len() < length {
                    return None;
                }
                next = extension[0];
                offset += length;
            }
            None
        }
        _ => None,
    }
}
fn match_echo(header: &[u8], key: &ProbeKey, require_nonce: bool) -> bool {
    if header.len() < 8
        || header[1] != 0
        || u16_at(header, 4) != Some(key.identifier)
        || u16_at(header, 6) != Some(key.sequence)
    {
        return false;
    }
    // ICMP errors may quote only the 8-byte original ICMP header; validate the extra nonce when present.
    let extra = &header[8..];
    if require_nonce {
        let expected = key.payload_len.max(key.nonce.len());
        extra.len() >= expected && extra[..8] == key.nonce
    } else {
        extra
            .iter()
            .zip(key.nonce)
            .all(|(left, right)| *left == right)
    }
}
pub(crate) fn parse_reply(data: &[u8], source: IpAddr, key: &ProbeKey) -> Option<ReplyKind> {
    if source.is_ipv4() != key.destination.is_ipv4() {
        return None;
    }
    // On Darwin, IPv4 receives include the IP header, whereas IPv6 typically starts at the ICMPv6 header.
    let expected = if key.destination.is_ipv4() { 1 } else { 58 };
    let icmp = if matches!(data.first().map(|byte| byte >> 4), Some(4 | 6)) {
        let (payload, protocol, _) = ip_payload(data)?;
        if protocol != expected {
            return None;
        }
        payload
    } else {
        data
    };
    if icmp.len() < 8 {
        return None;
    }
    let kind = icmp[0];
    let code = icmp[1];
    let echo_reply = if key.destination.is_ipv4() { 0 } else { 129 };
    if kind == echo_reply {
        return (source == key.destination && match_echo(icmp, key, true))
            .then_some(ReplyKind::EchoReply);
    }
    let reply = if key.destination.is_ipv4() {
        match (kind, code) {
            (11, 0) => ReplyKind::TimeExceeded,
            (3, 4) => ReplyKind::PacketTooBig {
                mtu: u16_at(icmp, 6)? as u32,
            },
            (3, 0..=15) => ReplyKind::Unreachable { code },
            (12, 0..=2) => ReplyKind::ParameterProblem { code },
            _ => return None,
        }
    } else {
        match (kind, code) {
            (3, 0) => ReplyKind::TimeExceeded,
            (1, 0..=7) => ReplyKind::Unreachable { code },
            (2, 0) => ReplyKind::PacketTooBig {
                mtu: u32_at(icmp, 4)?,
            },
            (4, 0..=2) => ReplyKind::ParameterProblem { code },
            _ => return None,
        }
    };
    let (quoted, protocol, destination) = ip_payload(icmp.get(8..)?)?;
    let echo_request = if key.destination.is_ipv4() { 8 } else { 128 };
    if protocol != expected
        || destination != key.destination
        || quoted.first() != Some(&echo_request)
        || !match_echo(quoted, key, false)
    {
        return None;
    }
    // Incoming checksums are verified by the kernel. Darwin may byte-swap fields in the quoted IP header before delivery,
    // so recomputing the ICMP checksum in userspace would reject valid Time Exceeded replies.
    Some(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(destination: &str) -> ProbeKey {
        ProbeKey {
            destination: destination.parse().unwrap(),
            identifier: 0x1234,
            sequence: 1,
            nonce: *b"abcdefgh",
            payload_len: 8,
        }
    }
    fn ipv4(payload: &[u8], destination: Ipv4Addr) -> Vec<u8> {
        let mut header = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 192, 0, 2, 4];
        header.extend_from_slice(&destination.octets());
        header.extend_from_slice(payload);
        header
    }
    fn ipv6(payload: &[u8], destination: Ipv6Addr, next: u8) -> Vec<u8> {
        let mut header = vec![0; 40];
        header[0] = 0x60;
        header[6] = next;
        header[7] = 1;
        header[24..40].copy_from_slice(&destination.octets());
        header.extend_from_slice(payload);
        header
    }
    fn quoted_error(kind: u8, code: u8, key: &ProbeKey, extra: usize) -> Vec<u8> {
        let request = echo_request(key);
        let mut bytes = vec![kind, code, 0, 0, 0, 0, 0, 0];
        let quote = match key.destination {
            IpAddr::V4(ip) => ipv4(&request[..8 + extra], ip),
            IpAddr::V6(ip) => ipv6(&request[..8 + extra], ip, 58),
        };
        bytes.extend(quote);
        bytes
    }
    #[test]
    fn echo_request_has_wire_order_identifiers_and_known_ipv4_checksum() {
        let packet = echo_request(&key("1.1.1.1"));
        assert_eq!(
            packet,
            [
                8, 0, 0x54, 0x35, 0x12, 0x34, 0, 1, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h'
            ]
        );
        assert_eq!(checksum(&packet), 0);
        let packet = echo_request(&key("2001:db8::1"));
        assert_eq!(&packet[..8], &[128, 0, 0, 0, 0x12, 0x34, 0, 1]);
    }
    #[test]
    fn echo_replies_require_destination_identifier_sequence_and_nonce() {
        for destination in ["1.1.1.1", "2001:db8::1"] {
            let key = key(destination);
            let mut reply = echo_request(&key);
            reply[0] = if key.destination.is_ipv4() { 0 } else { 129 };
            assert_eq!(
                parse_reply(&reply, key.destination, &key),
                Some(ReplyKind::EchoReply)
            );
            assert!(parse_reply(&reply[..8], key.destination, &key).is_none());
            for offset in [1, 4, 6, 8] {
                let mut unrelated = reply.clone();
                unrelated[offset] ^= 1;
                assert!(
                    parse_reply(&unrelated, key.destination, &key).is_none(),
                    "{destination}, byte {offset}"
                );
            }
            let other = if key.destination.is_ipv4() {
                "192.0.2.1"
            } else {
                "2001:db8::2"
            }
            .parse()
            .unwrap();
            assert!(parse_reply(&reply, other, &key).is_none());
        }
    }
    #[test]
    fn ipv4_time_exceeded_accepts_minimum_quote_but_rejects_unrelated_probes() {
        let key = key("1.1.1.1");
        let router: IpAddr = "192.0.2.1".parse().unwrap();
        let reply = quoted_error(11, 0, &key, 0);
        assert_eq!(
            parse_reply(&reply, router, &key),
            Some(ReplyKind::TimeExceeded)
        );
        let wrapped = ipv4(&reply, "192.0.2.4".parse().unwrap());
        assert_eq!(
            parse_reply(&wrapped, router, &key),
            Some(ReplyKind::TimeExceeded)
        );
        for offset in [8 + 9, 8 + 16, 8 + 20 + 4, 8 + 20 + 6] {
            let mut unrelated = reply.clone();
            unrelated[offset] ^= 1;
            assert!(
                parse_reply(&unrelated, router, &key).is_none(),
                "quoted offset {offset}"
            );
        }
        let mut partial_nonce = quoted_error(11, 0, &key, 1);
        assert_eq!(
            parse_reply(&partial_nonce, router, &key),
            Some(ReplyKind::TimeExceeded)
        );
        *partial_nonce.last_mut().unwrap() ^= 1;
        assert!(parse_reply(&partial_nonce, router, &key).is_none());
    }
    #[test]
    fn ipv6_time_exceeded_walks_extension_headers_and_rejects_later_fragments() {
        let key = key("2001:db8::1");
        let router: IpAddr = "2001:db8::2".parse().unwrap();
        let reply = quoted_error(3, 0, &key, 0);
        assert_eq!(
            parse_reply(&reply, router, &key),
            Some(ReplyKind::TimeExceeded)
        );
        let mut payload = vec![58, 0, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&echo_request(&key)[..8]);
        let mut with_extension = vec![3, 0, 0, 0, 0, 0, 0, 0];
        with_extension.extend(ipv6(&payload, "2001:db8::1".parse().unwrap(), 0));
        assert_eq!(
            parse_reply(&with_extension, router, &key),
            Some(ReplyKind::TimeExceeded)
        );
        with_extension[8 + 6] = 44; // Fragment Header
        with_extension[8 + 40 + 3] = 8; // Non-initial fragment; its payload must not be interpreted as an Echo header.
        assert!(parse_reply(&with_extension, router, &key).is_none());
        let mut invalid_extension = reply.clone();
        invalid_extension[8 + 6] = 0;
        invalid_extension[8 + 40 + 1] = 255;
        assert!(parse_reply(&invalid_extension, router, &key).is_none());
    }
    #[test]
    fn network_errors_are_distinct_from_ttl_expiration_and_echo_success() {
        let key4 = key("1.1.1.1");
        let source4 = "192.0.2.1".parse().unwrap();
        assert_eq!(
            parse_reply(&quoted_error(3, 3, &key4, 0), source4, &key4),
            Some(ReplyKind::Unreachable { code: 3 })
        );
        let mut mtu4 = quoted_error(3, 4, &key4, 0);
        mtu4[6..8].copy_from_slice(&1280u16.to_be_bytes());
        assert_eq!(
            parse_reply(&mtu4, source4, &key4),
            Some(ReplyKind::PacketTooBig { mtu: 1280 })
        );
        let key6 = key("2001:db8::1");
        let source6 = "2001:db8::2".parse().unwrap();
        let mut mtu6 = quoted_error(2, 0, &key6, 0);
        mtu6[4..8].copy_from_slice(&1500u32.to_be_bytes());
        assert_eq!(
            parse_reply(&mtu6, source6, &key6),
            Some(ReplyKind::PacketTooBig { mtu: 1500 })
        );
        assert_eq!(
            parse_reply(&quoted_error(4, 1, &key6, 0), source6, &key6),
            Some(ReplyKind::ParameterProblem { code: 1 })
        );
        assert!(parse_reply(&quoted_error(11, 1, &key4, 0), source4, &key4).is_none());
    }
    #[test]
    fn truncated_headers_and_malformed_ipv4_options_are_ignored() {
        for (destination, source, kind) in [
            ("1.1.1.1", "192.0.2.1", 11),
            ("2001:db8::1", "2001:db8::2", 3),
        ] {
            let key = key(destination);
            let source = source.parse().unwrap();
            let reply = quoted_error(kind, 0, &key, 0);
            for length in 0..reply.len() {
                assert!(
                    parse_reply(&reply[..length], source, &key).is_none(),
                    "{destination}, length {length}"
                );
            }
        }
        let key = key("1.1.1.1");
        let mut reply = quoted_error(11, 0, &key, 0);
        reply[8] = 0x4f;
        assert!(parse_reply(&reply, "192.0.2.1".parse().unwrap(), &key).is_none());
    }
    #[test]
    fn variable_payload_echo_verifies_checksum_length_and_packet_too_big_quote() {
        for (destination, payload_len) in [
            ("1.1.1.1", 1472usize),
            ("1.1.1.1", 1373usize),
            ("2001:db8::1", 1452usize),
            ("2001:db8::1", 1233usize),
        ] {
            let mut probe_key = key(destination);
            probe_key.payload_len = payload_len;
            let packet = echo_request(&probe_key);
            assert_eq!(packet.len(), 8 + payload_len);
            if probe_key.destination.is_ipv4() {
                assert_eq!(checksum(&packet), 0);
            }
            let mut reply = packet.clone();
            reply[0] = if probe_key.destination.is_ipv4() { 0 } else { 129 };
            assert_eq!(
                parse_reply(&reply, probe_key.destination, &probe_key),
                Some(ReplyKind::EchoReply)
            );
            // A truncated Echo Reply must not pass as a full-length packet.
            assert!(parse_reply(&reply[..reply.len() - 1], probe_key.destination, &probe_key).is_none());
            // Still matches when a router quotes only the original IP header + 8-byte ICMP header in Packet Too Big.
            let router: IpAddr = if probe_key.destination.is_ipv4() {
                "192.0.2.1"
            } else {
                "2001:db8::2"
            }
            .parse()
            .unwrap();
            let mut ptb = if probe_key.destination.is_ipv4() {
                let mut err = quoted_error(3, 4, &probe_key, 0);
                err[6..8].copy_from_slice(&1420u16.to_be_bytes());
                err
            } else {
                let mut err = quoted_error(2, 0, &probe_key, 0);
                err[4..8].copy_from_slice(&1420u32.to_be_bytes());
                err
            };
            assert_eq!(
                parse_reply(&ptb, router, &probe_key),
                Some(ReplyKind::PacketTooBig { mtu: 1420 })
            );
            ptb[0] = 99;
            assert!(parse_reply(&ptb, router, &probe_key).is_none());
        }
    }
}
