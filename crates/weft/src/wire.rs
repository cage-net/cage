//! IP header views and Internet checksum helpers for this stack. Packet ownership and protocol policy are handled by upper layers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) mod checksum {
    use super::IpAddr;

    pub fn combine(parts: &[u16]) -> u16 {
        let mut sum: u64 = parts.iter().map(|&part| u64::from(part)).sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    /// Returns the uncomplemented network-byte-order one's-complement sum; a trailing odd byte is treated as the high byte of the final 16-bit word.
    pub fn data(bytes: &[u8]) -> u16 {
        let (words, tail) = bytes.as_chunks::<2>();
        let mut sum: u64 = words
            .iter()
            .map(|word| u64::from(u16::from_be_bytes(*word)))
            .sum();
        if let Some(&last) = tail.first() {
            sum += u64::from(last) << 8;
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    pub fn pseudo_header(source: IpAddr, destination: IpAddr, protocol: u8, length: usize) -> u16 {
        let addresses = match (source, destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                combine(&[data(&source.octets()), data(&destination.octets())])
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                combine(&[data(&source.octets()), data(&destination.octets())])
            }
            _ => unreachable!("IP address families must match"),
        };
        combine(&[
            addresses,
            u16::from(protocol),
            (length >> 16) as u16,
            length as u16,
        ])
    }
}

pub(crate) struct Ipv4Packet<T>(T);

impl<T: AsRef<[u8]>> Ipv4Packet<T> {
    pub fn new_unchecked(bytes: T) -> Self {
        Self(bytes)
    }
    pub fn new_checked(bytes: T) -> Result<Self, ()> {
        let packet = Self(bytes);
        let bytes = packet.0.as_ref();
        if bytes.len() < 20
            || packet.version() != 4
            || packet.header_len() < 20
            || usize::from(packet.header_len()) > usize::from(packet.total_len())
            || bytes.len() < usize::from(packet.total_len())
        {
            return Err(());
        }
        Ok(packet)
    }
    pub fn version(&self) -> u8 {
        self.0.as_ref()[0] >> 4
    }
    pub fn header_len(&self) -> u8 {
        (self.0.as_ref()[0] & 15) * 4
    }
    pub fn total_len(&self) -> u16 {
        u16::from_be_bytes(self.0.as_ref()[2..4].try_into().unwrap())
    }
    pub fn ident(&self) -> u16 {
        u16::from_be_bytes(self.0.as_ref()[4..6].try_into().unwrap())
    }
    pub fn dont_frag(&self) -> bool {
        self.0.as_ref()[6] & 0x40 != 0
    }
    pub fn more_frags(&self) -> bool {
        self.0.as_ref()[6] & 0x20 != 0
    }
    pub fn frag_offset(&self) -> u16 {
        (u16::from_be_bytes(self.0.as_ref()[6..8].try_into().unwrap()) & 0x1fff) * 8
    }
    pub fn ecn(&self) -> u8 {
        self.0.as_ref()[1] & 3
    }
    pub fn next_header(&self) -> u8 {
        self.0.as_ref()[9]
    }
    pub fn src_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(<[u8; 4]>::try_from(&self.0.as_ref()[12..16]).unwrap())
    }
    pub fn dst_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(<[u8; 4]>::try_from(&self.0.as_ref()[16..20]).unwrap())
    }
    pub fn verify_checksum(&self) -> bool {
        checksum::data(&self.0.as_ref()[..usize::from(self.header_len())]) == 0xffff
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Ipv4Packet<T> {
    pub fn set_header_len(&mut self, length: u8) {
        self.0.as_mut()[0] = 0x40 | (length / 4);
    }
    pub fn set_total_len(&mut self, length: u16) {
        self.0.as_mut()[2..4].copy_from_slice(&length.to_be_bytes());
    }
    pub fn set_ident(&mut self, ident: u16) {
        self.0.as_mut()[4..6].copy_from_slice(&ident.to_be_bytes());
    }
    pub fn set_dont_frag(&mut self, value: bool) {
        self.0.as_mut()[6] = (self.0.as_ref()[6] & !0x40) | if value { 0x40 } else { 0 };
    }
    pub fn set_more_frags(&mut self, value: bool) {
        self.0.as_mut()[6] = (self.0.as_ref()[6] & !0x20) | if value { 0x20 } else { 0 };
    }
    pub fn set_frag_offset(&mut self, offset: u16) {
        let flags = self.0.as_ref()[6] & 0xe0;
        let field = (u16::from(flags) << 8) | ((offset / 8) & 0x1fff);
        self.0.as_mut()[6..8].copy_from_slice(&field.to_be_bytes());
    }
    pub fn set_ecn(&mut self, ecn: u8) {
        self.0.as_mut()[1] = (self.0.as_ref()[1] & !3) | (ecn & 3);
    }
    pub fn fill_checksum(&mut self) {
        self.0.as_mut()[10..12].fill(0);
        let value = !checksum::data(&self.0.as_ref()[..usize::from(self.header_len())]);
        self.0.as_mut()[10..12].copy_from_slice(&value.to_be_bytes());
    }
}

pub(crate) struct Ipv6Packet<T>(T);

impl<T: AsRef<[u8]>> Ipv6Packet<T> {
    pub fn new_checked(bytes: T) -> Result<Self, ()> {
        if bytes.as_ref().len() < 40 {
            return Err(());
        }
        let packet = Self(bytes);
        if packet.version() != 6 || packet.0.as_ref().len() < packet.total_len() {
            return Err(());
        }
        Ok(packet)
    }
    pub fn version(&self) -> u8 {
        self.0.as_ref()[0] >> 4
    }
    pub fn total_len(&self) -> usize {
        40 + usize::from(u16::from_be_bytes(
            self.0.as_ref()[4..6].try_into().unwrap(),
        ))
    }
    pub fn next_header(&self) -> u8 {
        self.0.as_ref()[6]
    }
    pub fn src_addr(&self) -> Ipv6Addr {
        Ipv6Addr::from(<[u8; 16]>::try_from(&self.0.as_ref()[8..24]).unwrap())
    }
    pub fn dst_addr(&self) -> Ipv6Addr {
        Ipv6Addr::from(<[u8; 16]>::try_from(&self.0.as_ref()[24..40]).unwrap())
    }
}

/// Encodes an optionless IP header. Caller must have validated length and address families.
pub(crate) fn emit_ip(output: &mut [u8], source: IpAddr, destination: IpAddr, protocol: u8) {
    let length = output.len();
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            output[..20].fill(0);
            output[0] = 0x45;
            output[2..4].copy_from_slice(&(length as u16).to_be_bytes());
            output[6] = 0x40;
            output[8] = 64;
            output[9] = protocol;
            output[12..16].copy_from_slice(&source.octets());
            output[16..20].copy_from_slice(&destination.octets());
            Ipv4Packet::new_unchecked(output).fill_checksum();
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            output[..40].fill(0);
            output[0] = 0x60;
            output[4..6].copy_from_slice(&((length - 40) as u16).to_be_bytes());
            output[6] = protocol;
            output[7] = 64;
            output[8..24].copy_from_slice(&source.octets());
            output[24..40].copy_from_slice(&destination.octets());
        }
        _ => unreachable!("IP address families must match"),
    }
}

/// Validates an unfragmented IP header and returns source/destination addresses, upper-layer protocol, and payload.
pub(crate) fn parse_ip(packet: &[u8]) -> Result<(IpAddr, IpAddr, u8, &[u8]), ()> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            let ip = Ipv4Packet::new_checked(packet)?;
            if !ip.verify_checksum() || ip.more_frags() || ip.frag_offset() != 0 {
                return Err(());
            }
            let header = usize::from(ip.header_len());
            Ok((
                ip.src_addr().into(),
                ip.dst_addr().into(),
                ip.next_header(),
                &packet[header..usize::from(ip.total_len())],
            ))
        }
        Some(6) => {
            let ip = Ipv6Packet::new_checked(packet)?;
            Ok((
                ip.src_addr().into(),
                ip.dst_addr().into(),
                ip.next_header(),
                &packet[40..ip.total_len()],
            ))
        }
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_headers_and_fragment_updates_match_reference_bytes() {
        use etherparse::{IpNumber, Ipv4Header, Ipv6Header};
        for length in [8, 9, 1280, 65515] {
            let mut output = vec![0xa5; 20 + length];
            let source = Ipv4Addr::new(192, 0, 2, 1);
            let destination = Ipv4Addr::new(198, 51, 100, 2);
            emit_ip(&mut output, source.into(), destination.into(), 17);
            let mut reference = Ipv4Header::new(
                length as u16,
                64,
                IpNumber::UDP,
                source.octets(),
                destination.octets(),
            )
            .unwrap();
            reference.header_checksum = reference.calc_header_checksum();
            assert_eq!(&output[..20], reference.to_bytes().as_slice());
            for (offset, more, ecn) in [(0, true, 0), (8, true, 1), (65528, false, 3)] {
                let mut ours = Ipv4Packet::new_unchecked(&mut output[..]);
                ours.set_ident(0xabcd);
                ours.set_dont_frag(false);
                ours.set_more_frags(more);
                ours.set_frag_offset(offset);
                ours.set_ecn(ecn);
                ours.fill_checksum();
                reference.identification = 0xabcd;
                reference.dont_fragment = false;
                reference.more_fragments = more;
                reference.fragment_offset = (offset / 8).try_into().unwrap();
                reference.ecn = ecn.try_into().unwrap();
                reference.header_checksum = reference.calc_header_checksum();
                assert_eq!(&output[..20], reference.to_bytes().as_slice());
                let decoded = Ipv4Packet::new_checked(&output[..]).unwrap();
                assert_eq!(decoded.frag_offset(), offset);
                assert!(decoded.verify_checksum());
            }
        }
        for length in [8, 9, 1280, 65535] {
            let mut output = vec![0xa5; 40 + length];
            let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
            let destination: Ipv6Addr = "2001:db8::2".parse().unwrap();
            emit_ip(&mut output, source.into(), destination.into(), 58);
            let reference = Ipv6Header {
                source: source.octets(),
                destination: destination.octets(),
                next_header: IpNumber::IPV6_ICMP,
                payload_length: length as u16,
                hop_limit: 64,
                ..Default::default()
            };
            assert_eq!(output[..40], reference.to_bytes());
        }
    }

    #[test]
    fn checksum_matches_independent_reference_at_word_and_packet_boundaries() {
        use etherparse::checksum::Sum16BitWords;
        let reference =
            |bytes: &[u8]| !u16::from_be(Sum16BitWords::new().add_slice(bytes).ones_complement());
        let mut bytes = vec![0; 65535];
        let mut state = 0x1234_5678u32;
        for byte in &mut bytes {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        for length in (0..=257).chain([1279, 1280, 1500, 32767, 65534, 65535]) {
            assert_eq!(
                checksum::data(&bytes[..length]),
                reference(&bytes[..length])
            );
        }
        assert_eq!(checksum::data(&[0xff; 65535]), reference(&[0xff; 65535]));
        for (source, destination) in [
            ("192.0.2.1", "198.51.100.255"),
            ("2001:db8::1", "2001:db8:ffff::abcd"),
        ] {
            let source: IpAddr = source.parse().unwrap();
            let destination: IpAddr = destination.parse().unwrap();
            let mut addresses = Vec::new();
            for ip in [source, destination] {
                match ip {
                    IpAddr::V4(ip) => addresses.extend_from_slice(&ip.octets()),
                    IpAddr::V6(ip) => addresses.extend_from_slice(&ip.octets()),
                }
            }
            for protocol in [1, 6, 17, 58] {
                for length in [0, 1, 8, 20, 1280, 65535] {
                    let mut pseudo = addresses.clone();
                    if source.is_ipv4() {
                        pseudo.extend_from_slice(&[0, protocol]);
                        pseudo.extend_from_slice(&(length as u16).to_be_bytes());
                    } else {
                        pseudo.extend_from_slice(&(length as u32).to_be_bytes());
                        pseudo.extend_from_slice(&[0, 0, 0, protocol]);
                    }
                    assert_eq!(
                        checksum::pseudo_header(source, destination, protocol, length),
                        reference(&pseudo)
                    );
                }
            }
        }
    }
}
